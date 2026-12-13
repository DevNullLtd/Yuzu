/**
 * test_component_inventory_local_dispatcher.cpp -- loads the ACTUAL built component_inventory
 * plugin (component_inventory.dylib / .so / .dll) via PluginHandle::load and drives it through
 * yuzu::agent::LocalDispatcher.
 *
 * RUNS ON ALL THREE PLATFORMS, deliberately: no platform guard on this TU (a guarded dispatcher TU
 * is how a sibling plugin once shipped a compiled-out Windows leg and stayed green). Only the
 * expectations differ per host.
 *
 * `scan`, `native` and `sweep` are dispatched on Windows ONLY, and there for real: the Windows leg reads
 * the Program Files trees of the host, and the roots (from the shell's known-folder lookup) cannot be
 * pointed at a temporary tree, so the case costs three real walks, each ending only at the plugin's own
 * limits (45 s, 400,000 directory entries). That is more than any agent shard has room for, so the case
 * is hidden from every shard ([.]) and runs as its own entry, 'component_inventory windows host walk'
 * in tests/meson.build, selected by the tag [component_inventory_host_walk]; the descriptor,
 * unknown-action and unknown-`kinds` cases stay in the shards on every OS. On Linux and macOS a dispatch would walk this
 * host's real application roots for the same bound, which the unit suites must not do, and the plugin
 * takes its roots from nothing a request or the environment can supply. The populated answers are
 * pinned in test_component_scan.cpp, test_component_native_scan.cpp and test_component_sweep.cpp over
 * an in-memory tree and a materialised one, the Windows leg's own behaviour in test_fs_walk_win.cpp (the shared
 * leg) and test_component_fs_win.cpp (the plugin's roots and planning), and the real
 * end-to-end run is the sample capture taken against a host.
 *
 * MUTATION: adding a sixth action, changing a declared leg, or loading the wrong plugin fails the
 * descriptor case; putting the planned-leg reporter back on the Windows path, or letting `native`
 * reach the unknown-action guard, fails the Windows case (an `unsupported` row); an exception out of
 * the Windows leg fails it through the internal_error token and the return code; pairing the Windows
 * `native` action with another OS's candidate test or parser (no .dll is a candidate, or no PE is
 * described) fails its `pe` row check; leaving WindowsApps out of a Windows action's walk policy fails
 * the token and path checks where the test account can list it or the walk completes. A constrained
 * status row names its stop cause alone, so those two checks bite only there, and no wire observable
 * separates the two builds otherwise.
 *
 * `python` and `node` have no Windows leg yet (#8440): on Windows a dispatch answers the shared planned row at
 * once, so it is cheap and stays in the shards; removing the report_planned call on that path, or letting
 * either reach the unknown-action guard or a walk, fails the planned-row case.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "local_dispatcher.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::vector<std::string> captured_rows(const std::string& captured) {
    std::vector<std::string> out;
    std::istringstream ss(captured);
    std::string line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (!line.empty())
            out.push_back(line);
    }
    return out;
}

/// Under `meson test` (MESON_BUILD_ROOT is always set) a missing plugin means the build is
/// genuinely broken and must NOT report "All tests passed".
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
void require_plugin_or_skip() {
    if (std::getenv("MESON_BUILD_ROOT") != nullptr) {
        FAIL("component_inventory plugin library not found under meson test -- the plugin did not "
             "build, or link_depends is not forcing it to build before this test runs");
    }
    WARN("component_inventory plugin library not found -- skipping the LocalDispatcher round-trip");
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

fs::path find_plugin() {
    const std::string lib_name = std::string{"component_inventory"} + kPluginExt;
    std::vector<fs::path> candidates;
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    auto* build_root = std::getenv("MESON_BUILD_ROOT");
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    if (build_root)
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "component_inventory" /
                                lib_name);
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "component_inventory" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "component_inventory" / lib_name);
    for (const char* b : {"build-macos", "build-linux", "build-windows"})
        candidates.emplace_back(fs::path{b} / "agents" / "plugins" / "component_inventory" / lib_name);
    for (const auto& c : candidates)
        if (std::error_code ec; fs::exists(c, ec))
            return c;
    return {};
}

struct LoadedPlugin {
    yuzu::agent::PluginHandle handle;
    const YuzuPluginDescriptor* descriptor{nullptr};
    explicit operator bool() const { return descriptor != nullptr; }
};

std::optional<LoadedPlugin> load_plugin() {
    auto path = find_plugin();
    if (path.empty())
        return std::nullopt;
    auto loaded = yuzu::agent::PluginHandle::load(path);
    if (!loaded)
        return std::nullopt;
    const auto* d = loaded->descriptor();
    if (!d)
        return std::nullopt;
    return LoadedPlugin{std::move(*loaded), d};
}

} // namespace

TEST_CASE("component_inventory plugin: exactly five actions, `scan`, `native`, `python`, `node` and `sweep`, with "
          "the declared legs",
          "[runtime][component_inventory][descriptors]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    CHECK(std::string_view{plugin->descriptor->name} == "component_inventory");
    CHECK(std::string_view{plugin->descriptor->version} == "1.3.0");

    std::vector<std::string> actions;
    for (const char* const* a = plugin->descriptor->actions; a && *a; ++a)
        actions.emplace_back(*a);
    REQUIRE(actions.size() == 5);
    CHECK(actions[0] == "scan");
    CHECK(actions[1] == "native");
    CHECK(actions[2] == "python");
    CHECK(actions[3] == "node");
    CHECK(actions[4] == "sweep");

    REQUIRE(plugin->descriptor->action_descriptors != nullptr);
    REQUIRE(plugin->descriptor->action_descriptor_count == 5);
    for (std::size_t i = 0; i < 5; ++i) {
        const auto& d = plugin->descriptor->action_descriptors[i];
        CHECK(std::string_view{d.action} == actions[i]);
        CHECK(d.linux_leg.support == YUZU_SUPPORT_SUPPORTED);
        CHECK(d.linux_leg.rung == 1);
        CHECK(d.macos_leg.support == YUZU_SUPPORT_SUPPORTED);
        CHECK(d.macos_leg.rung == 1);
        if (i < 2) {
            // scan and native: Windows is SUPPORTED on the measured scope (one elevated host with a
            // refused directory, which answered constrained), and says so.
            CHECK(d.windows_leg.support == YUZU_SUPPORT_SUPPORTED);
            CHECK(d.windows_leg.rung == 1);
            REQUIRE(d.windows_leg.fallback != nullptr);
            CHECK(std::string_view{d.windows_leg.fallback}.contains("measured on one host"));
        } else if (actions[i] == "sweep") {
            CHECK(d.windows_leg.support == YUZU_SUPPORT_SUPPORTED);
            CHECK(d.windows_leg.rung == 1);
        } else {
            // python and node: no Windows leg yet (#8440).
            CHECK(d.windows_leg.support == YUZU_SUPPORT_PLANNED);
        }
    }
}

TEST_CASE("component_inventory plugin: an unknown action is refused with one non-status line",
          "[component_inventory][actions]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(plugin->descriptor, "no_such_action");
    CHECK(result.rc != 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "unknown action: no_such_action");

    // The request-supplied name goes through safe_output_field: a pipe cannot open a second field.
    const auto hostile = dispatcher.run(plugin->descriptor, "no|such\\");
    CHECK(hostile.rc != 0);
    const auto hrows = captured_rows(hostile.captured);
    REQUIRE(hrows.size() == 1);
    CHECK(hrows[0] == "unknown action: no\\|such/");
}

TEST_CASE("component_inventory plugin: `sweep` with an unknown kind is refused with one non-status line and walks "
          "nothing",
          "[component_inventory][actions]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    // The pipe goes through safe_output_field, as an unknown action's does.
    for (const auto& [value, line] : {std::pair{"bogus", "unknown kind: bogus"},
                                      std::pair{"java|x", "unknown kind: java\\|x"}}) {
        const YuzuParam kinds{"kinds", value};
        const auto result = dispatcher.run(plugin->descriptor, "sweep", {&kinds, 1});
        CHECK(result.rc == 1);
        CHECK(captured_rows(result.captured) == std::vector<std::string>{line}); // no status row: no walk
    }
}

#if defined(_WIN32)
namespace {

[[nodiscard]] std::string ascii_lower(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return s;
}

/// %ProgramFiles% in the walk's form (`/` separators), or empty. Only this test reads the environment:
/// the plugin names its roots through the shell's known-folder lookup, never an environment variable.
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
[[nodiscard]] std::string program_files_walk_form() {
    const char* v = std::getenv("ProgramFiles");
    std::string out = v != nullptr ? v : "";
    std::ranges::replace(out, '\\', '/');
    return out;
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

} // namespace

// HIDDEN ([.]): three real walks of this host's Program Files, up to 45 s each, which no agent shard has
// room for. It runs as the 'component_inventory windows host walk' entry (tests/meson.build).
TEST_CASE("component_inventory plugin: on Windows scan, native and sweep answer a real status row, never unsupported",
          "[.][component_inventory_host_walk]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    const std::string program_files = program_files_walk_form();
    for (const char* action : {"scan", "native"}) {
        INFO(action);
        const auto result = dispatcher.run(plugin->descriptor, action);
        CHECK(result.rc == 0); // a degraded read is not a failed command; an exception out of the leg is
        const auto rows = captured_rows(result.captured);
        REQUIRE_FALSE(rows.empty());
        const std::string prefix = std::string{"status|"} + action + "|";
        const bool supported = rows[0].starts_with(prefix + "supported|");
        const bool constrained = rows[0].starts_with(prefix + "constrained|");
        CHECK((supported || constrained)); // never `unsupported`, never the planned row
        CHECK(rows[0].find("windows:planned") == std::string::npos);
        CHECK(rows[0].find("internal_error") == std::string::npos);
        CHECK((result.result_status == YUZU_RESULT_STATUS_OK || result.result_status == YUZU_RESULT_STATUS_CONSTRAINED));
        // Only the status row first, then component rows of this action's kind.
        const std::string kind = std::string{"comp|"} + (std::string_view{action} == "scan" ? "java" : "native") + "|";
        for (std::size_t i = 1; i < rows.size(); ++i)
            CHECK(rows[i].starts_with(kind));

        // The checks below need a walk that happened: not a root on a non-fixed drive, not a failed
        // known-folder lookup (both answer with nothing to look at).
        const auto has = [&](std::string_view token) { return rows[0].find(token) != std::string::npos; };
        if (has("network_fs_skipped") || has("mount_table_unreadable"))
            continue;

        // WindowsApps is kept out of BOTH actions (the plugin's policy is windows_walk_policy, run on every
        // OS in test_component_fs_win.cpp). No row lies under it; and where the walk finished and the
        // directory is really there, the status row says it was passed over. A constrained row names its
        // stop cause alone, so the token check applies to a supported row only.
        if (!program_files.empty()) {
            const std::string apps = ascii_lower(program_files) + "/windowsapps/";
            for (std::size_t i = 1; i < rows.size(); ++i)
                CHECK(ascii_lower(rows[i]).find(apps) == std::string::npos);
            std::error_code ec;
            const auto where = fs::symlink_status(fs::path{program_files} / "WindowsApps", ec);
            if (supported && !ec && where.type() == fs::file_type::directory)
                CHECK(has("windows:component_inventory:package_tree_skipped"));
        }

        // `native` on Windows reads PE files: a walk that spent its whole time left none to read a
        // candidate, but any other ending still writes the rows it reached, and Program Files holds
        // versioned DLLs. Another OS's candidate test or parser here would write none. This is the first
        // contact of the PE reader with real DLLs: a failure here is a defect to chase, not a flake.
        if (std::string_view{action} == "native" && !has("budget_time")) {
            CHECK(std::ranges::any_of(rows, [](const std::string& r) {
                return r.starts_with("comp|native|") && r.find("|pe|") != std::string::npos;
            }));
        }
    }

    // One walk for both kinds with a Windows leg; python and node answer the planned row.
    // A sweep may write 3 MiB of row text, past the dispatcher's 2 MiB default capture.
    const auto result = dispatcher.run(plugin->descriptor, "sweep", {}, 4u * 1024 * 1024);
    CHECK(result.rc == 0);
    CHECK_FALSE(result.truncated);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() >= 5);
    const auto status_of = [&rows](std::size_t i, const std::string& action) {
        return rows[i].starts_with("status|" + action + "|supported|") ||
               rows[i].starts_with("status|" + action + "|constrained|");
    };
    CHECK(status_of(0, "sweep"));
    CHECK(status_of(1, "scan"));
    CHECK(rows[2] == "status|python|unsupported|windows:planned");
    CHECK(rows[3] == "status|node|unsupported|windows:planned");
    CHECK(status_of(4, "native"));
    for (std::size_t i = 0; i < 5; ++i)
        CHECK(rows[i].find("internal_error") == std::string::npos);
    for (std::size_t i = 5; i < rows.size(); ++i)
        CHECK((rows[i].starts_with("comp|java|") || rows[i].starts_with("comp|native|")));
    // The live wiring: the sweep reads `native` under that kind's policy with the PE reader, so it
    // writes PE rows under the same conditions as the `native` action above.
    const auto native_has = [&rows](std::string_view token) {
        return rows[4].find(token) != std::string::npos;
    };
    if (!native_has("budget_time") && !native_has("network_fs_skipped") &&
        !native_has("mount_table_unreadable")) {
        CHECK(std::ranges::any_of(rows, [](const std::string& r) {
            return r.starts_with("comp|native|") && r.find("|pe|") != std::string::npos;
        }));
    }
    CHECK((result.result_status == YUZU_RESULT_STATUS_OK || result.result_status == YUZU_RESULT_STATUS_CONSTRAINED));
}

TEST_CASE("component_inventory plugin: on Windows python and node answer the planned row at once",
          "[component_inventory][actions]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    for (const char* action : {"python", "node"}) {
        const auto result = dispatcher.run(plugin->descriptor, action);
        CHECK(result.rc == 0); // a planned leg is not a failed command
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == std::string{"status|"} + action + "|unsupported|windows:planned");
        CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
    }
}
#endif
