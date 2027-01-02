/**
 * test_components_local_dispatcher.cpp -- loads the ACTUAL built components
 * plugin (components.dylib / .so / .dll) via PluginHandle::load and drives it through
 * yuzu::agent::LocalDispatcher.
 *
 * RUNS ON ALL THREE PLATFORMS, deliberately: no platform guard on this TU (a guarded dispatcher TU
 * is how a sibling plugin once shipped a compiled-out Windows leg and stayed green). Only the
 * expectations differ per host.
 *
 * `java`, `native` and `sweep` are dispatched on Windows ONLY, and there for real: the Windows leg reads
 * the Program Files trees of the host, and the roots (from the shell's known-folder lookup) cannot be
 * pointed at a temporary tree, so the case costs three real walks, each ending only at the plugin's own
 * limits (43 s of walking, 2,000,000 directory entries a slice). That is more than any agent shard has room for, so the case
 * is hidden from every shard ([.]) and runs as its own entry, 'components windows host walk'
 * in tests/meson.build, selected by the tag [components_host_walk]; the descriptor,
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
 * described) fails its `pe` row check where the walk answers `supported`; leaving WindowsApps out of a Windows action's walk policy fails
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

#include "component_cursor.hpp"        // seal_cursor: a token sealed under a key that is not the plugin's
#include "component_fixture_tree.hpp" // build_zip: a planted archive
#include "file_search_test_support.hpp" // QuietDeviceLoad
#include "local_dispatcher.hpp"
#include "test_helpers.hpp" // yuzu::test::TempDir
#include "test_getenv.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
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
    if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr) {
        FAIL("components plugin library not found under meson test -- the plugin did not "
             "build, or link_depends is not forcing it to build before this test runs");
    }
    WARN("components plugin library not found -- skipping the LocalDispatcher round-trip");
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
    const std::string lib_name = std::string{"components"} + kPluginExt;
    std::vector<fs::path> candidates;
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT");
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    if (build_root)
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "components" /
                                lib_name);
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "components" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "components" / lib_name);
    for (const char* b : {"build-macos", "build-linux", "build-windows"})
        candidates.emplace_back(fs::path{b} / "agents" / "plugins" / "components" / lib_name);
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

TEST_CASE("components plugin: exactly five actions, `java`, `native`, `python`, `node` and `sweep`, with "
          "the declared legs",
          "[runtime][components][descriptors]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    CHECK(std::string_view{plugin->descriptor->name} == "components");
    CHECK(std::string_view{plugin->descriptor->version} == "1.3.0");

    std::vector<std::string> actions;
    for (const char* const* a = plugin->descriptor->actions; a && *a; ++a)
        actions.emplace_back(*a);
    REQUIRE(actions.size() == 5);
    CHECK(actions[0] == "java");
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
            // java and native: Windows is SUPPORTED on the measured scope (one elevated host with a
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

TEST_CASE("components plugin: an unknown action is refused with one non-status line",
          "[components][actions]") {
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

TEST_CASE("components plugin: `sweep` with an unknown kind is refused with one non-status line and walks "
          "nothing",
          "[components][actions]") {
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

// ---- the `root` parameter: one directory read in place of the machine roots ----

namespace {

#if defined(_WIN32)
constexpr std::string_view kHostOs = "windows";
#elif defined(__APPLE__)
constexpr std::string_view kHostOs = "macos";
#else
constexpr std::string_view kHostOs = "linux";
#endif

/// A salted scratch directory in its canonical spelling, so that no component of the root the plugin is
/// given is a link (macOS keeps its temporary directory behind one).
struct RootTree {
    yuzu::test::TempDir tmp{"yuzu_test_cmp_root_"};
    fs::path root;
    RootTree() {
        fs::create_directories(tmp.path);
        root = fs::canonical(tmp.path);
    }
    void write(const fs::path& rel, const std::string& bytes) const {
        fs::create_directories((root / rel).parent_path());
        std::ofstream f(root / rel, std::ios::binary);
        f << bytes;
    }
};

[[nodiscard]] std::string status_prefix(std::string_view action, std::string_view level) {
    return "status|" + std::string(action) + "|" + std::string(level) + "|";
}

// Every answer of a slice ends with its coverage row; a pass that ends in one slice has no cursor row.
constexpr std::string_view kWhole = "coverage|complete|slices=1|prior_gaps=0|consistency=single_pass";
constexpr std::string_view kNotWhole = "coverage|partial|slices=1|prior_gaps=0|consistency=single_pass";

} // namespace

TEST_CASE("components plugin: java and native read the one root a request names and nothing else",
          "[runtime][components][operator_root]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const yuzu::file_search_test::QuietDeviceLoad quiet; // the host's load is not what this case tests
    RootTree t;
    t.write("app/lib/widget-1.2.3.jar", yuzu::components::fixture::build_zip({yuzu::components::fixture::stored("a.class", "x")}).bytes);
    const std::string root = t.root.string();
    const YuzuParam param{"root", root.c_str()};

    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(plugin->descriptor, "java", {&param, 1});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 3); // the status row, the one archive under the root, the coverage row: no cursor row
    CHECK(rows[0].starts_with(status_prefix("java", "supported")));
    CHECK(rows[1].starts_with("comp|java|widget|1.2.3|filename|"));
    CHECK(rows[2] == kWhole);
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);

    // native over the same root: no shared library there, so nothing is read, and the answer says it is whole.
    const auto native = dispatcher.run(plugin->descriptor, "native", {&param, 1});
    const auto nrows = captured_rows(native.captured);
    REQUIRE(nrows.size() == 2);
    CHECK(nrows[0].starts_with(status_prefix("native", "supported")));
    CHECK(nrows[1] == kWhole);
}

TEST_CASE("components plugin: a root that cannot be read is a constrained answer naming why, and nothing is walked",
          "[runtime][components][operator_root]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const yuzu::file_search_test::QuietDeviceLoad quiet;
    RootTree t;
    t.write("a-file.txt", "text");
    const std::string missing = (t.root / "missing").string();
    const std::string a_file = (t.root / "a-file.txt").string();
    struct Case {
        const char* what;
        std::string root;
        const char* cause;
    };
    std::vector<Case> cases = {{"relative", "relative/dir", "root_invalid"},
                               {"dot component", t.root.string() + "/../x", "root_invalid"},
                               {"missing", missing, "root_not_found"},
                               {"a file", a_file, "root_not_directory"}};
#if !defined(_WIN32)
    cases.push_back({"the filesystem root", "/", "root_invalid"});
    cases.push_back({"a pseudo filesystem", "/proc/self", "root_refused"});
    std::error_code ec;
    fs::create_directory_symlink(t.root, t.root / "link", ec);
    if (!ec)
        cases.push_back({"a link at the root", (t.root / "link").string(), "root_link"});
#endif
    // python and node have a leg on Linux and macOS only (their Windows answer is the planned row, below).
    std::vector<const char*> actions = {"java", "native"};
#if !defined(_WIN32)
    actions.push_back("python");
    actions.push_back("node");
#endif
    yuzu::agent::LocalDispatcher dispatcher;
    for (const Case& c : cases) {
        INFO(c.what);
        const YuzuParam param{"root", c.root.c_str()};
        for (const char* action : actions) {
            INFO(action);
            const auto result = dispatcher.run(plugin->descriptor, action, {&param, 1});
            CHECK(result.rc == 0); // a degraded read is not a failed command
            CHECK(captured_rows(result.captured) ==
                  std::vector<std::string>{status_prefix(action, "constrained") + std::string(kHostOs) +
                                               ":components:" + c.cause,
                                           std::string(kNotWhole)});
            CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        }
    }
}

#if !defined(_WIN32)
TEST_CASE("components plugin: python and node read the root a request names",
          "[runtime][components][operator_root]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const yuzu::file_search_test::QuietDeviceLoad quiet;
    RootTree t;
    t.write("lib/node_modules/leftpad/package.json", R"({"name":"leftpad","version":"1.3.0"})");
    t.write("lib/python3.12/site-packages/demo-2.0.dist-info/METADATA", "Name: demo\nVersion: 2.0\n");
    const std::string root = t.root.string();
    const YuzuParam param{"root", root.c_str()};
    yuzu::agent::LocalDispatcher dispatcher;

    const auto node = captured_rows(dispatcher.run(plugin->descriptor, "node", {&param, 1}).captured);
    REQUIRE(node.size() == 3);
    CHECK(node[0].starts_with(status_prefix("node", "supported")));
    CHECK(node[1].starts_with("comp|node|leftpad|1.3.0|"));
    CHECK(node[2] == kWhole);
    const auto py = captured_rows(dispatcher.run(plugin->descriptor, "python", {&param, 1}).captured);
    REQUIRE(py.size() == 3);
    CHECK(py[0].starts_with(status_prefix("python", "supported")));
    CHECK(py[1].starts_with("comp|python|demo|2.0|"));
    CHECK(py[2] == kWhole);
}
#endif

// ---- the `cursor` parameter: a token this walk does not accept is refused before anything is walked ----

TEST_CASE("components plugin: a cursor this walk does not accept answers bad_cursor and walks nothing",
          "[runtime][components][operator_root][cursor]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const yuzu::file_search_test::QuietDeviceLoad quiet;
    RootTree t;
    t.write("app/lib/widget-1.2.3.jar", yuzu::components::fixture::build_zip({yuzu::components::fixture::stored("a.class", "x")}).bytes);
    const std::string root = t.root.string();

    // A well-formed token sealed under a key that is not the plugin's (the plugin's is drawn in its own process
    // memory and never leaves it), for a walk of this very root.
    yuzu::components::CursorKey other_key{};
    other_key.fill(0x5a);
    yuzu::components::WalkPlan plan;
    plan.os = std::string(kHostOs);
    plan.action = "java";
    plan.operator_root = root;
    plan.kinds.push_back({"java", {root}, 32, 3000, 20000});
    yuzu::components::WalkCursor other;
    other.cursor = yuzu::shared::file_search::Cursor{yuzu::components::plan_hash(plan)};
    other.carry.kind_count = 1;
    other.carry.started = {true};
    other.cursor.sequence = 1;
    other.cursor.position.after = "x";
    const std::string foreign = yuzu::components::seal_cursor(other, other_key);
    REQUIRE_FALSE(foreign.empty());

    yuzu::agent::LocalDispatcher dispatcher;
    for (const std::string& cursor : {std::string("cc1.garbage.00000000000000000000000000000000"), foreign,
                                      std::string(70000, 'a')}) {
        INFO(cursor.substr(0, 40));
        const std::array<YuzuParam, 2> params{{{"root", root.c_str()}, {"cursor", cursor.c_str()}}};
        for (const char* action : {"java", "native"}) {
            INFO(action);
            const auto result = dispatcher.run(plugin->descriptor, action, {params.data(), params.size()});
            CHECK(result.rc == 0);
            // the one status row: nothing was walked, so no component row and no coverage row
            CHECK(captured_rows(result.captured) ==
                  std::vector<std::string>{status_prefix(action, "constrained") + std::string(kHostOs) +
                                           ":components:bad_cursor"});
            CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        }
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
    const char* v = yuzu::test::get_env("ProgramFiles");
    std::string out = v != nullptr ? v : "";
    std::ranges::replace(out, '\\', '/');
    return out;
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

} // namespace

// HIDDEN ([.]): three real walks of this host's Program Files, up to 43 s of walking each, which no agent shard has
// room for. It runs as the 'components windows host walk' entry (tests/meson.build).
TEST_CASE("components plugin: on Windows java, native and sweep answer a real status row, never unsupported",
          "[.][components_host_walk]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    const std::string program_files = program_files_walk_form();
    for (const char* action : {"java", "native"}) {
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
        // Only the status row first, then component rows of this action's kind, the gap rows of
        // places the walk could not read, the closing coverage row and, when the slice ends with work left, its cursor row.
        const std::string kind = std::string{"comp|"} + (std::string_view{action} == "java" ? "java" : "native") + "|";
        for (std::size_t i = 1; i < rows.size(); ++i)
            CHECK((rows[i].starts_with(kind) || rows[i].starts_with("gap|") ||
                   rows[i].starts_with("coverage|") || rows[i].starts_with("cursor|")));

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
                CHECK(has("windows:components:package_tree_skipped"));
        }

        // `native` on Windows reads PE files, and Program Files holds versioned DLLs, so a whole answer lists
        // them: another OS's candidate test or parser here would write none. Only a `supported` row promises
        // a whole walk; how far a constrained one got depends on the host and its load.
        if (std::string_view{action} == "native" && supported) {
            CHECK(std::ranges::any_of(rows, [](const std::string& r) {
                return r.starts_with("comp|native|") && r.find("|pe|") != std::string::npos;
            }));
        }
    }

    // One walk for both kinds with a Windows leg; python and node answer the planned row.
    // A sweep may write 3 MiB of row text, past the dispatcher's 2 MiB default capture. It reads no `root`: one
    // naming a directory with a planted archive changes nothing it walks, and no row comes from under it. This is
    // the only dispatch of `sweep` that walks, so the proof rides on it: a second walk would be another 43 s.
    RootTree named;
    named.write("app/lib/yuzu-sweep-root-probe-7.7.7.jar",
                yuzu::components::fixture::build_zip({yuzu::components::fixture::stored("a.class", "x")}).bytes);
    const std::string named_root = named.root.string();
    const YuzuParam root{"root", named_root.c_str()};
    const auto result = dispatcher.run(plugin->descriptor, "sweep", {&root, 1}, 4u * 1024 * 1024);
    CHECK(result.captured.find("yuzu-sweep-root-probe") == std::string::npos);
    CHECK(result.rc == 0);
    CHECK_FALSE(result.truncated);
    const auto rows = captured_rows(result.captured);
    // A sweep that did not walk is its status row alone, and only a loaded or busy host may end one that way:
    // the token is one of the walk's own load or budget endings, never internal_error or an unnamed one.
    if (rows.size() == 1) {
        const std::string prefix = "status|sweep|constrained|windows:components:";
        CHECK(std::ranges::any_of(
            std::array{"walk_in_progress", "device_busy", "budget_time", "budget_entries"},
            [&](std::string_view ending) { return rows[0] == prefix + std::string(ending); }));
        return;
    }
    REQUIRE(rows.size() >= 5);
    const auto status_of = [&rows](std::size_t i, const std::string& action) {
        return rows[i].starts_with("status|" + action + "|supported|") ||
               rows[i].starts_with("status|" + action + "|constrained|");
    };
    CHECK(status_of(0, "sweep"));
    CHECK(status_of(1, "java"));
    CHECK(rows[2] == "status|python|unsupported|windows:planned");
    CHECK(rows[3] == "status|node|unsupported|windows:planned");
    CHECK(status_of(4, "native"));
    for (std::size_t i = 0; i < 5; ++i)
        CHECK(rows[i].find("internal_error") == std::string::npos);
    for (std::size_t i = 5; i < rows.size(); ++i)
        CHECK((rows[i].starts_with("comp|java|") || rows[i].starts_with("comp|native|") ||
               rows[i].starts_with("gap|") || rows[i].starts_with("coverage|") || rows[i].starts_with("cursor|")));
    // The live wiring: the sweep reads `native` under that kind's policy with the PE reader, so it
    // writes PE rows under the same condition as the `native` action above.
    if (rows[4].starts_with("status|native|supported|")) {
        CHECK(std::ranges::any_of(rows, [](const std::string& r) {
            return r.starts_with("comp|native|") && r.find("|pe|") != std::string::npos;
        }));
    }
    CHECK((result.result_status == YUZU_RESULT_STATUS_OK || result.result_status == YUZU_RESULT_STATUS_CONSTRAINED));
}

TEST_CASE("components plugin: on Windows python and node answer the planned row at once",
          "[components][actions]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    const YuzuParam bad_root{"root", "not a root at all"}; // never read: the planned row comes first
    for (const char* action : {"python", "node"}) {
        const auto result = dispatcher.run(plugin->descriptor, action, {&bad_root, 1});
        CHECK(result.rc == 0); // a planned leg is not a failed command
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == std::string{"status|"} + action + "|unsupported|windows:planned");
        CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
    }
}

TEST_CASE("components plugin: on Windows python and node answer the planned row to a request that carries a cursor",
          "[components][actions][cursor]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    // A token no process issued: with a leg it would be bad_cursor, and the planned row says there is no leg to refuse it.
    const std::array<YuzuParam, 2> params{{{"root", "not a root at all"}, {"cursor", "cc1.garbage.00000000000000000000000000000000"}}};
    for (const char* action : {"python", "node"}) {
        INFO(action);
        const auto result = dispatcher.run(plugin->descriptor, action, {params.data(), params.size()});
        CHECK(result.rc == 0);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0] == std::string{"status|"} + action + "|unsupported|windows:planned");
        CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    }
}
#endif
