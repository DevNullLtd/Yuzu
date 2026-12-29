/**
 * test_windows_updates_win_actions.cpp -- Wave 3 PR33d remediation
 * (code-review finding: the WUA/WMI native migration -- the primary point
 * of this branch on Windows -- had no test that proves the real code path
 * executes; test_windows_updates_parsers.cpp only #includes the pure
 * windows_updates_parsers.hpp header and never calls do_installed/do_missing).
 * Loads the ACTUAL built windows_updates plugin (windows_updates.dll, the
 * same artifact the agent daemon loads in production) via
 * PluginHandle::load and drives it through yuzu::agent::LocalDispatcher --
 * the same in-process dispatch pattern test_registry_local_dispatcher.cpp
 * established for other Windows-only plugins.
 *
 * Scope, deliberately: only `installed` (the Windows Update Agent history and the
 * bounded WMI Win32_QuickFixEngineering query) is exercised here. Both reads are
 * local-only (no network). The case fails when the history read reports a failure.
 * `missing` (WUA COM async search) is deliberately left out: even bounded
 * to 120s, it may contact Windows Update servers, which is exactly the
 * network-dependent-unit-test risk CLAUDE.md's test-efficiency discipline
 * warns against on an isolated CI runner -- that path stays covered by the
 * manual real-MSVC-build verification this branch's commit history records,
 * not by an automated unit-suite test here.
 *
 * Windows-only; the plugin's WMI/WUA code is a no-op elsewhere.
 *
 * Adversarial-review remediation (both external reviewers, independently):
 * a plugin the loader could not find or load used to WARN-and-return here,
 * which passed with zero assertions -- CLAUDE.md floors exactly this shape
 * ("a false-green test offered as closure evidence for a blocking
 * finding"). tests/meson.build's link_depends on windows_updates_plugin_lib
 * orders the plugin build ahead of this test binary, so on a correctly
 * configured Windows CI leg the plugin is ALWAYS present; its absence is
 * now a real regression, not a benign skip case, so it is a REQUIRE.
 *
 * Disclosed residual gap: the prefix-only assertion below (`update|`)
 * cannot fully discriminate the migrated native WMI path from a
 * hypothetically-reverted PowerShell Get-HotFix implementation, because
 * output wire-format compatibility was intentionally preserved across the
 * migration (verified against the merge-base's PowerShell output). What
 * this test DOES prove: the real plugin DLL loads, LocalDispatcher reaches
 * its `installed` handler, and that handler executes to completion against
 * a real bounded WMI query without crashing or hanging -- closing the
 * "revert-survivor" gap this file was added for, short of full
 * mechanism-level discrimination (which would need an injected WMI
 * adapter -- a larger change than this migration's own scope).
 */
#include <catch2/catch_test_macros.hpp>

#include <string>
#include "test_getenv.hpp"

#ifdef _WIN32

#include <yuzu/agent/plugin_loader.hpp>
#include "plugin_pin.hpp"
#include <yuzu/plugin.h>

#include "local_dispatcher.hpp"

#include <cstdlib>
#include <filesystem>
#include <regex>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

namespace {

// Mirrors test_registry_local_dispatcher.cpp's find_registry_plugin, pointed
// at the windows_updates plugin's own build output.
fs::path find_windows_updates_plugin() {
    const std::string lib_name = "windows_updates.dll";

    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT")) {
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "windows_updates" /
                                lib_name);
    }
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "windows_updates" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "windows_updates" / lib_name);
    candidates.emplace_back(fs::path{"build-windows"} / "agents" / "plugins" / "windows_updates" /
                            lib_name);

    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

struct LoadedPlugin {
    yuzu::agent::PluginHandle handle;
    const YuzuPluginDescriptor* descriptor;
};

std::optional<LoadedPlugin> load_windows_updates_plugin() {
    auto plugin_path = find_windows_updates_plugin();
    if (plugin_path.empty())
        return std::nullopt;
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    if (!handle.has_value())
        return std::nullopt;
    yuzu::test::pin_loaded_plugin(*handle); // #7872: bounded helpers can outlive dlclose
    const auto* descriptor = handle->descriptor();
    if (!descriptor)
        return std::nullopt;
    return LoadedPlugin{std::move(*handle), descriptor};
}

} // namespace

TEST_CASE("windows_updates plugin (Windows): installed reads the update history and the QFE "
          "list as 5-cell rows with ISO dates, or says which source failed",
          "[windows_updates][windows][actions]") {
    auto plugin = load_windows_updates_plugin();
    // Hard failure, not WARN-and-skip: the plugin build is guaranteed
    // ordered ahead of this test (tests/meson.build link_depends), so its
    // absence is a real regression this test exists to catch.
    REQUIRE(plugin.has_value());

    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(plugin->descriptor, "installed");
    CHECK(result.rc == 0);
    // The update history must have answered: a successful read reports only the row cap or a short
    // collection. A failed, timed-out or unavailable read is named here, even when the QFE rows arrive.
    INFO(result.result_provenance);
    CHECK((result.result_provenance.find("wua_history") == std::string::npos ||
           result.result_provenance == "windows_updates:wua_history:row_cap" ||
           result.result_provenance == "windows_updates:wua_history:short_collection"));

    // `update|identifier|description|install_date|source`, or the sentinel `status|none|<reason>`.
    const auto cells = [](const std::string& line) {
        std::vector<std::string> out(1);
        for (std::size_t i = 0; i < line.size(); ++i) {
            if (line[i] == '\\' && i + 1 < line.size()) {
                out.back() += line[i];
                out.back() += line[++i];
            } else if (line[i] == '|')
                out.emplace_back();
            else
                out.back() += line[i];
        }
        return out;
    };
    const auto iso_or_dash = [](const std::string& d) {
        static const std::regex shape(R"(-|\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}Z)?)");
        return std::regex_match(d, shape);
    };
    std::size_t rows = 0;
    std::size_t sources = 0;
    std::istringstream in(result.captured);
    for (std::string line; std::getline(in, line);) {
        if (line.empty())
            continue;
        const auto c = cells(line);
        INFO(line);
        REQUIRE(c.size() >= 3);
        ++rows;
        if (c.size() == 3) {
            CHECK(c[0] == "status");
            CHECK(c[1] == "none");
            continue;
        }
        REQUIRE(c.size() == 5);
        CHECK(c[0] == "update");
        CHECK(iso_or_dash(c[3]));
        CHECK((c[4] == "wua_history" || c[4] == "qfe"));
        ++sources;
    }
    // Every dispatch answers with at least one row: data, or the sentinel naming why not.
    CHECK(rows >= 1);
    CHECK(sources <= rows);
}

#endif // _WIN32
