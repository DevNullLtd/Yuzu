/**
 * test_antivirus_local_dispatcher.cpp -- execute-path coverage for the
 * antivirus plugin's Windows leg (Wave-3 native/argv+WMI+registry
 * acquisition migration).
 *
 * test_antivirus_parsers.cpp already covers every pure parsing/rendering
 * function (plist parsing, sysext parsing, WSC product-state decode,
 * exclusion-line rendering) as fixture-driven unit tests -- but nothing in
 * this branch previously exercised the plugin's actual execute() path: real
 * WMI queries against SecurityCenter2/Defender, and real
 * RegOpenKeyExW/RegEnumValueW calls against the live Defender exclusion
 * registry keys. This file closes that gap the same way
 * test_registry_local_dispatcher.cpp (PR1.7) does: load the ACTUAL built
 * antivirus.dll via PluginHandle::load and drive it through
 * yuzu::agent::LocalDispatcher, the same in-process dispatch mechanism used
 * for manual verification on a real Windows host.
 *
 * Scope, deliberately: assertions are host-config-agnostic (no assumption
 * about what AV product is installed, whether Defender is even the active
 * engine, or whether the test runs elevated) -- they pin CONTRACT shape
 * (rc, well-formed output, typed status lines) rather than specific product
 * data, the same posture test_registry_local_dispatcher.cpp takes toward
 * "own sid may not resolve on a system account" (WARN + skip rather than
 * fail). The av_exclusions completeness fix (win_profiles.hpp's
 * ValueNameEnumeration) is pinned narrowly: whatever the host's real
 * permission/exclusion state, the output must never silently claim
 * "exclusion_count|0" while also reporting a permission_denied or partial
 * status for the same run -- that combination is exactly the false-clean
 * read the fix exists to prevent.
 *
 * products and status answer in the protection row schema: exactly one
 * leading `status|<action>|...` row, rc 0, a declared result status, and
 * every other line a schema row or a detail line of a kept kind, and the
 * daily-sync reader (parse_protection_rows) accepts the answer: it is not a
 * missing or bad status row, and no row is dropped or cut. The
 * Linux/macOS legs are covered by test_antivirus_legs.cpp over an injected
 * host. Windows-only; the plugin's WMI/registry code is a no-op elsewhere.
 */

#include <catch2/catch_test_macros.hpp>

#include <string>
#include "test_getenv.hpp"

#ifdef _WIN32

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>

#include "local_dispatcher.hpp"
#include "sync_source_protection.hpp"

#include <cstdlib>
#include <filesystem>
#include <initializer_list>
#include <sstream>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

// Locate the real antivirus.dll built by agents/plugins/antivirus/meson.build.
// Mirrors test_registry_local_dispatcher.cpp's find_registry_plugin --
// returns an empty path (never fails) when not found, so a build invoked
// without the agent plugins must skip this test, not fail it.
fs::path find_antivirus_plugin() {
    const std::string lib_name = "antivirus.dll";

    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT")) {
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "antivirus" /
                                lib_name);
    }
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "antivirus" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "antivirus" / lib_name);
    candidates.emplace_back(fs::path{"build-windows"} / "agents" / "plugins" / "antivirus" /
                            lib_name);

    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

// Splits a captured output block into its lines, dropping empties.
std::vector<std::string> split_lines(const std::string& captured) {
    std::vector<std::string> lines;
    std::istringstream iss(captured);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty())
            lines.push_back(line);
    }
    return lines;
}

// The one-status-row contract of products and status.
void check_schema_answer(const yuzu::agent::LocalDispatcher::Result& result,
                         const std::string& action, std::string_view row_kind,
                         std::initializer_list<std::string_view> detail_kinds) {
    CHECK(result.rc == 0);
    CHECK(result.result_status != YUZU_RESULT_STATUS_UNDECLARED);
    const auto lines = split_lines(result.captured);
    REQUIRE_FALSE(lines.empty());
    CHECK(lines[0].starts_with("status|" + action + "|"));
    std::size_t status_rows = 0;
    for (const auto& line : lines) {
        if (line.starts_with("status|")) {
            ++status_rows;
            continue;
        }
        bool known = line.starts_with(std::string(row_kind) + "|");
        for (const auto kind : detail_kinds)
            known = known || line.starts_with(std::string(kind) + "|");
        CHECK(known);
    }
    CHECK(status_rows == 1);

    // The reader takes the answer as it is: a host that answers `ok` has its rows read, and any
    // other level is the plugin's own status with its own token, never a reader rejection.
    const auto section = yuzu::agent::parse_protection_rows(row_kind, action, result.captured);
    CHECK(section.reason != "agent:no_status_row");
    CHECK(section.reason != "agent:bad_status");
    CHECK_FALSE(section.reason.starts_with("agent:rows_dropped="));
    CHECK(section.reason != "agent:row_cap");
}

bool any_line_starts_with(const std::vector<std::string>& lines, std::string_view prefix) {
    for (const auto& l : lines) {
        if (l.starts_with(prefix))
            return true;
    }
    return false;
}

} // namespace

TEST_CASE("antivirus plugin: products/status/av_exclusions execute via "
          "LocalDispatcher against real WMI/registry",
          "[antivirus][windows][local_dispatcher]") {
    auto plugin_path = find_antivirus_plugin();
    if (plugin_path.empty()) {
        WARN("antivirus.dll not found (build_agent=false?) -- skipping "
             "LocalDispatcher execute-path test");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* descriptor = handle->descriptor();
    REQUIRE(descriptor != nullptr);

    yuzu::agent::LocalDispatcher dispatcher;

    SECTION("products: real WMI SecurityCenter2 query, one status row then av_product "
            "rows regardless of installed AV") {
        // Zero products, some products or an absent namespace are all
        // legitimate; what matters is the call reached WMI and answered in the
        // schema without throwing/crashing.
        check_schema_answer(dispatcher.run(descriptor, "products"), "products", "av_product", {});
    }

    SECTION("status: real Defender status query, one status row then an av_status row "
            "regardless of engine state") {
        check_schema_answer(dispatcher.run(descriptor, "status"), "status", "av_status",
                            {"definition_version", "last_quick_scan"});
    }

    SECTION("av_exclusions: real registry enumeration, never a false-clean read") {
        auto result = dispatcher.run(descriptor, "av_exclusions");
        CHECK(result.rc == 0);
        auto lines = split_lines(result.captured);

        const bool saw_exclusion = any_line_starts_with(lines, "exclusion|");
        const bool saw_zero = any_line_starts_with(lines, "exclusion_count|0");
        const bool saw_permission_denied = any_line_starts_with(lines, "permission_denied|");
        const bool saw_not_available = any_line_starts_with(lines, "not_available|");
        const bool saw_partial = any_line_starts_with(lines, "partial|");

        // Some typed line must be present -- av_exclusions_win always emits
        // at least one of these (falls back to "exclusion_count|0" only when
        // NOTHING else was written and no status was forwarded). Computed
        // into a local bool first -- Catch2's expression decomposition
        // rejects operator|| directly inside CHECK(), even parenthesized.
        const bool saw_any_typed_line = saw_exclusion || saw_zero || saw_permission_denied ||
                                        saw_not_available || saw_partial;
        CHECK(saw_any_typed_line);

        // The regression this test exists to pin: "exclusion_count|0" is
        // av_exclusions_win's total-silence fallback (total == 0 &&
        // !status_forwarded) -- it must never coexist with a
        // permission_denied/not_available/partial line, because that would
        // mean a real failure was reported AND the false-clean zero-count
        // line still went out. On a real host this is naturally satisfied
        // by the existing status_forwarded guard; this test pins the
        // observable contract end-to-end rather than trusting the guard by
        // reading the source.
        if (saw_zero) {
            const bool saw_conflicting_failure =
                saw_permission_denied || saw_not_available || saw_partial;
            CHECK_FALSE(saw_conflicting_failure);
        }
    }
}

#endif // _WIN32
