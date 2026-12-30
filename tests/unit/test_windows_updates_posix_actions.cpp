/**
 * test_windows_updates_posix_actions.cpp -- Wave 3 PR33d remediation
 * (code-review finding: the migrated windows_updates argv paths had no test
 * that proves the real argv reaches the real tool -- test_windows_updates_parsers.cpp
 * only #includes the pure windows_updates_parsers.hpp header, so it stays
 * green even if do_installed/do_missing were reverted to a shell string).
 * Loads the ACTUAL built windows_updates plugin (windows_updates.dylib/.so,
 * the same artifact the agent daemon loads in production) via
 * PluginHandle::load and drives it through yuzu::agent::LocalDispatcher --
 * the same pattern test_users_posix_actions.cpp established for the users
 * plugin's POSIX argv migration.
 *
 * Scope is deliberately narrower than test_users_posix_actions.cpp: only
 * the `installed` action is exercised here. `installed` acquires purely
 * local data (the package database on Linux, system_profiler on macOS) so it is fast and
 * network-free, matching this codebase's test-efficiency discipline. The
 * `missing`/`pending_reboot` actions' real acquisitions (apt/yum on Linux,
 * softwareupdate -l on macOS) contact a package repository or Apple's
 * servers respectively and can legitimately take up to their full deadline
 * (10-60s) on a network-isolated CI runner -- adding those to the shared
 * unit suite risks exactly the flakiness/slowness CLAUDE.md's test
 * discipline warns against, so they are deliberately left for a separate,
 * opt-in integration test rather than folded in here.
 *
 * Adversarial-review remediation (both external reviewers, independently):
 * a plugin the loader could not find or load used to WARN-and-return here,
 * which passed with zero assertions -- CLAUDE.md floors exactly this shape
 * ("a false-green test offered as closure evidence for a blocking
 * finding"). tests/meson.build's link_depends on windows_updates_plugin_lib
 * orders the plugin build ahead of this test binary, so on a correctly
 * configured CI leg the plugin is ALWAYS present; its absence is now a real
 * regression (a broken build/packaging step), not a benign "plugin
 * variant not built" case, so it is a REQUIRE, not a WARN.
 *
 * Disclosed residual gap: `installed`'s prefix-only assertion below
 * (`update|`/`package|`) cannot fully discriminate the migrated native
 * argv path from a hypothetically-reverted shell implementation, because
 * output wire-format compatibility was intentionally preserved across the
 * migration -- the retired implementation emitted the identical prefixes
 * (verified against the merge-base). What this test DOES prove: the real
 * plugin DSO loads, LocalDispatcher reaches its `installed` handler, and
 * that handler executes to completion against the real local OS tooling
 * without crashing or hanging (rc == 0, a recognised row shape, not bare
 * silence) -- closing the "revert-survivor" gap this file was added for,
 * short of full mechanism-level discrimination (which would need injected
 * WMI/argv adapters -- a larger change than this migration's own scope).
 */
#include <catch2/catch_test_macros.hpp>
#include "test_getenv.hpp"

#ifndef _WIN32

#include <yuzu/agent/plugin_loader.hpp>
#include "plugin_pin.hpp"
#include <yuzu/plugin.h>

#include "local_dispatcher.hpp"

#include <cstdlib>
#include <filesystem>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

#if defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

// Mirrors test_users_posix_actions.cpp's find_users_plugin, pointed at the
// windows_updates plugin's own build output. Empty path on failure --
// callers here REQUIRE a non-empty result rather than skip (see the file
// header comment): tests/meson.build's link_depends guarantees the plugin
// is built before this test runs, so "not found" means a real regression.
fs::path find_windows_updates_plugin() {
    const std::string lib_name = std::string{"windows_updates"} + kPluginExt;

    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT")) {
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "windows_updates" /
                                lib_name);
    }
    // Meson launches tests with CWD=build root; agents/ sits alongside tests/.
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "windows_updates" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "windows_updates" / lib_name);
    candidates.emplace_back(fs::path{"build-macos"} / "agents" / "plugins" / "windows_updates" /
                            lib_name);
    candidates.emplace_back(fs::path{"build-linux"} / "agents" / "plugins" / "windows_updates" /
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

namespace {

/// The cells of an `installed` row; `\|` is an escaped pipe inside a cell.
std::vector<std::string> cells_of(const std::string& line) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < line.size(); ++i) {
        if (line[i] == '\\' && i + 1 < line.size()) {
            out.back() += line[i];
            out.back() += line[++i];
        } else if (line[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += line[i];
        }
    }
    return out;
}

bool iso_or_dash(const std::string& d) {
    static const std::regex shape(R"(-|\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}Z)?)");
    return std::regex_match(d, shape);
}

/// Every output line is a 5-cell data row of `kind` whose date cell is ISO or `-`, or the 3-cell
/// `status|none|<reason>` sentinel; returns the data rows.
std::vector<std::vector<std::string>> data_rows(const std::string& captured, const std::string& kind) {
    std::vector<std::vector<std::string>> rows;
    std::istringstream in(captured);
    for (std::string line; std::getline(in, line);) {
        if (line.empty())
            continue;
        INFO(line);
        auto c = cells_of(line);
        REQUIRE(c.size() >= 3);
        if (c.size() == 3) { // the row a failed or empty read writes
            CHECK(c[0] == "status");
            CHECK(c[1] == "none");
            continue;
        }
        REQUIRE(c.size() == 5);
        CHECK(c[0] == kind);
        CHECK(iso_or_dash(c[3]));
        rows.push_back(std::move(c));
    }
    return rows;
}

} // namespace

TEST_CASE("windows_updates plugin: installed returns 5-cell rows with ISO dates from the real "
          "local source",
          "[windows_updates][posix_actions]") {
    auto plugin = load_windows_updates_plugin();
    // Hard failure, not WARN-and-skip: the plugin build is guaranteed
    // ordered ahead of this test (tests/meson.build link_depends), so its
    // absence is a real regression this test exists to catch, not a
    // benign "plugin not built this configuration" case.
    REQUIRE(plugin.has_value());

    yuzu::agent::LocalDispatcher dispatcher;
    auto result = dispatcher.run(plugin->descriptor, "installed");
    CHECK(result.rc == 0);
#if defined(__APPLE__)
    // The install history is the document system_profiler writes: its entries are rows from
    // install_history, or the one sentinel row naming why the run gave none.
    const auto rows = data_rows(result.captured, "update");
    for (const auto& r : rows)
        CHECK(r[4] == "install_history");
    CHECK_FALSE(result.captured.empty());
#else
    // The test host has a dpkg or rpm database: its packages are rows, never the sentinel.
    const auto rows = data_rows(result.captured, "package");
    REQUIRE_FALSE(rows.empty());
    for (const auto& r : rows)
        CHECK((r[4] == "dpkg" || r[4] == "rpm"));
#endif
}

#endif // !_WIN32
