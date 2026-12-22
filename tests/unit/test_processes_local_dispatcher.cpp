/**
 * test_processes_local_dispatcher.cpp -- loads the ACTUAL built processes plugin via
 * PluginHandle::load and drives its filtered actions through yuzu::agent::LocalDispatcher, so the
 * real per-OS shell runs on the build host. Modelled on
 * test_process_introspect_local_dispatcher.cpp.
 *
 * UNGUARDED TU on all three platforms; only per-OS assertions inside a test body are #if'd. The
 * cases filter to the test's OWN pid, except the one unfiltered `detail` case, which lists the
 * host. Nothing is spawned, and the cases assert shape, never host values.
 *
 * Tagged [processes].
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>
#include "plugin_pin.hpp"
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include <processes_detail_rows.hpp> // kDetailColumns
#include <processes_open_files_rows.hpp> // kOpenFilesColumns

#include "local_dispatcher.hpp"
#include "pkg_inventory_test_support.hpp"

#include <cstdlib>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#include <process.h> // _getpid
#else
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using yuzu::test::pkg_inventory_support::captured_rows;

namespace {

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

fs::path find_plugin() {
    const std::string lib_name = std::string{"processes"} + kPluginExt;
    std::vector<fs::path> roots;
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    if (const auto* build_root = std::getenv("MESON_BUILD_ROOT"))
        roots.emplace_back(build_root);
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    for (const char* root : {"", "..", "build-macos", "build-linux", "build-windows"})
        roots.emplace_back(root);
    for (const auto& root : roots) {
        const auto candidate = root / "agents" / "plugins" / "processes" / lib_name;
        if (std::error_code ec; fs::exists(candidate, ec))
            return candidate;
    }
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
    yuzu::test::pin_loaded_plugin(*loaded); // #7872: bounded helpers can outlive dlclose
    const auto* d = loaded->descriptor();
    if (!d)
        return std::nullopt;
    return LoadedPlugin{std::move(*loaded), d};
}

/// Under `meson test` (MESON_BUILD_ROOT is set) a missing plugin means the build is broken and must
/// not report "All tests passed".
void require_plugin_or_skip() {
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    if (std::getenv("MESON_BUILD_ROOT") != nullptr)
        FAIL("processes plugin library not found under meson test -- the plugin did not build");
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    WARN("processes plugin library not found -- skipping the LocalDispatcher round-trip");
}

using Params = std::map<std::string, std::string>;

yuzu::agent::LocalDispatcher::Result run(const LoadedPlugin& plugin, const std::string& action,
                                         const Params& params) {
    std::vector<YuzuParam> raw;
    for (const auto& [key, value] : params)
        raw.push_back({key.c_str(), value.c_str()});
    yuzu::agent::LocalDispatcher dispatcher;
    return dispatcher.run(plugin.descriptor, action, raw);
}

/// One row's fields, split on every '|' that is not escaped.
std::vector<std::string> fields_of(std::string_view row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|')
            out.back() += row[++i];
        else if (row[i] == '|')
            out.emplace_back();
        else
            out.back() += row[i];
    }
    return out;
}

std::string own_pid() {
#if defined(_WIN32)
    return std::to_string(_getpid());
#else
    return std::to_string(static_cast<long>(::getpid()));
#endif
}

} // namespace

TEST_CASE("processes plugin: list with a pid filter answers that one process", "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "list", {{"pid", own_pid()}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].starts_with("proc|" + own_pid() + "|"));

    const auto none = run(*plugin, "list", {{"pid", own_pid()}, {"name", "|no process has this|"}});
    CHECK(none.rc == 0);
    CHECK(captured_rows(none.captured).empty());
}

TEST_CASE("processes plugin: a name filter reads the whole name of a process whose name is cut",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    // This test program's name has 16 bytes: Linux keeps 15 and macOS may hold 16 of them. The
    // text after the cut is read from the image, so a value that lies there is a match, and one
    // that is not in the name is a definite no, not a process the filter could not be judged on.
    const auto found = run(*plugin, "list", {{"pid", own_pid()}, {"name", "agent_tests"}});
    CHECK(found.rc == 0);
    CHECK(captured_rows(found.captured).size() == 1);
    CHECK(found.result_status != YUZU_RESULT_STATUS_CONSTRAINED);

    const auto none = run(*plugin, "list", {{"pid", own_pid()}, {"name", "no-such-name"}});
    CHECK(none.rc == 0);
    CHECK(captured_rows(none.captured).empty());
    CHECK(none.result_status != YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(none.result_provenance.empty());
}

TEST_CASE("processes plugin: a list that could not judge a process says so in its status",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    // Whether some process on this host cannot be judged against a name is the host's to decide
    // (a cut name whose image the agent may not read), so the case holds the pair together: a list
    // that left one out is constrained and names it, and one that did not is not constrained.
    for (const char* action : {"list", "query"}) {
        const auto result = run(*plugin, action, {{"name", "no-process-has-this-long-a-name-at-all"}});
        INFO(action);
        const bool unjudged = result.rc != 0; // query: error|filter_unevaluated|name
        const bool constrained = result.result_status == YUZU_RESULT_STATUS_CONSTRAINED;
        const bool says_so =
            result.result_provenance.find("filter_unevaluated") != std::string::npos;
        if (unjudged || constrained) {
            CHECK(says_so);
            CHECK(constrained);
        } else {
            CHECK(captured_rows(result.captured).size() <= 1); // none, or query's found|false
            CHECK(result.result_provenance.empty());
        }
    }
}

TEST_CASE("processes plugin: query over a real listing is never answered as not listed",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "query", {{"name", "|no process has this|"}});
    const auto rows = captured_rows(result.captured);
    REQUIRE_FALSE(rows.empty());
    // A cut 15-byte name on a shared Linux runner can leave the name filter unjudged, so both
    // answers are allowed; neither is a listing the OS did not give.
    const bool judged = result.rc == 0 && rows[0] == "found|false";
    const bool unjudged = result.rc == 1 && rows[0] == "error|filter_unevaluated|name";
    CHECK((judged || unjudged));
    for (const auto& row : rows)
        CHECK_FALSE(row.starts_with("error|not_listed|"));
}

TEST_CASE("processes plugin: a filter an action does not take, or cannot parse, is refused",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    struct Case {
        std::string action;
        Params params;
        std::string row;
    };
    const Case cases[] = {
        {"list", {{"user", "root"}}, "error|filter_not_supported|user"},
        {"list", {{"min_age", "60"}}, "error|filter_not_supported|min_age"},
        {"list", {{"pid", "first"}}, "error|filter_invalid|pid"},
        {"query", {{"name", "x"}, {"pid", own_pid()}}, "error|filter_not_supported|pid"},
        {"query", {{"name", "x"}, {"path", "/"}}, "error|filter_not_supported|path"},
    };
    for (const auto& c : cases) {
        INFO(c.action << " -> " << c.row);
        const auto result = run(*plugin, c.action, c.params);
        CHECK(result.rc == 1);
        CHECK(captured_rows(result.captured) == std::vector<std::string>{c.row});
    }
}

// Shape only: this test binary's own image can be over the hash cap or be replaced by a rebuild.
TEST_CASE("processes plugin: list_hashed and list_tree with a pid filter answer that one process",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto hashed = run(*plugin, "list_hashed", {{"pid", own_pid()}});
    CHECK(hashed.rc == 0);
    const auto hashed_rows = captured_rows(hashed.captured);
    REQUIRE(hashed_rows.size() == 1);
    CHECK(hashed_rows[0].starts_with("proc|" + own_pid() + "|"));

    const auto tree = run(*plugin, "list_tree", {{"pid", own_pid()}});
    CHECK(tree.rc == 0);
    const auto tree_rows = captured_rows(tree.captured);
    REQUIRE(tree_rows.size() == 1);
    CHECK(tree_rows[0].starts_with("proc|" + own_pid() + "|"));

    for (const char* action : {"list_hashed", "list_tree"}) {
        const auto refused = run(*plugin, action, {{"user", "root"}});
        CHECK(refused.rc == 1);
        CHECK(captured_rows(refused.captured) ==
              std::vector<std::string>{"error|filter_not_supported|user"});
    }
}

TEST_CASE("processes plugin: detail with a pid filter answers that process and a summary",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "detail", {{"pid", own_pid()}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    INFO(result.captured);
    REQUIRE(rows.size() == 2);
    const auto process = fields_of(rows[0]);
    const auto summary = fields_of(rows[1]);
    REQUIRE(process.size() == yuzu::processes::kDetailColumns.size());
    REQUIRE(summary.size() == yuzu::processes::kDetailColumns.size());
    CHECK(process[0] == "process");
    CHECK(process[1] == own_pid());
    const std::string owner = process[4];
#if defined(_WIN32)
    CHECK(owner.starts_with("S-1-"));
#else
    CHECK(owner == std::to_string(::geteuid()));
#endif
    CHECK(summary[0] == "summary");
    CHECK(summary[24] == "complete"); // only this pid was read, and it was read whole
    CHECK(summary[28] == "1");        // rows_written

    // The id the row carries selects the row again through the user filter.
    const auto owned = run(*plugin, "detail", {{"pid", own_pid()}, {"user", owner}});
    const auto owned_rows = captured_rows(owned.captured);
    REQUIRE(owned_rows.size() == 2);
    CHECK(fields_of(owned_rows[0])[1] == own_pid());
}

TEST_CASE("processes plugin: detail with a user filter given as this account's name matches by id",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto first = run(*plugin, "detail", {{"pid", own_pid()}});
    const auto first_rows = captured_rows(first.captured);
    REQUIRE(first_rows.size() == 2);
    const auto process = fields_of(first_rows[0]);
    const std::string& owner = process[5]; // owner_name, with its status in [6]
    if (process[6] != "ok" || owner.empty())
        return; // no account name for this process: this host cannot show the name path
    const auto named = run(*plugin, "detail", {{"pid", own_pid()}, {"user", owner}});
    const auto rows = captured_rows(named.captured);
    REQUIRE(rows.size() == 2);
    CHECK(fields_of(rows[0])[1] == own_pid());
}

TEST_CASE("processes plugin: a user filter over 512 bytes is refused before anything is read",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "detail", {{"user", std::string(513, 'u')}});
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "error|filter_invalid|user");
    CHECK(rows[0].find("summary") == std::string::npos);
    CHECK(run(*plugin, "detail", {{"pid", own_pid()}, {"user", std::string(512, 'u')}}).rc == 0);
}

TEST_CASE("processes plugin: detail for a pid no process has writes no process row",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "detail", {{"pid", "2147483000"}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    INFO(result.captured);
    REQUIRE_FALSE(rows.empty());
    CHECK(fields_of(rows.back())[0] == "summary");
#if defined(__linux__)
    // /proc may hide other accounts' processes: that is one unreadable row, never an exited one.
    CHECK(rows.size() <= 2);
#else
    CHECK(rows.size() == 1);
#endif
}

TEST_CASE("processes plugin: detail with no filter ends in one summary that agrees with its status",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "detail", {});
    CHECK(result.rc == 0);
    REQUIRE_FALSE(result.truncated);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() >= 2);
    for (const auto& row : rows) {
        const auto fields = fields_of(row);
        INFO(row);
        REQUIRE(fields.size() == yuzu::processes::kDetailColumns.size());
        CHECK(fields[0] == (&row == &rows.back() ? "summary" : "process"));
    }
    const auto summary = fields_of(rows.back());
    CHECK(summary[28] == std::to_string(rows.size() - 1));
    if (summary[24] == "complete") {
        CHECK(result.result_provenance.empty());
        CHECK(result.result_status != YUZU_RESULT_STATUS_CONSTRAINED);
    } else {
        CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(result.result_provenance == "processes:detail:" + summary[25]);
    }
}

TEST_CASE("processes plugin: detail refuses a filter it does not take before it reads anything",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    for (const char* key : {"sha256", "path"}) {
        const auto result = run(*plugin, "detail", {{key, "x"}});
        CHECK(result.rc == 1);
        CHECK(captured_rows(result.captured) ==
              std::vector<std::string>{std::string{"error|filter_not_supported|"} + key});
    }
    const auto invalid = run(*plugin, "detail", {{"min_age", "soon"}});
    CHECK(invalid.rc == 1);
    CHECK(captured_rows(invalid.captured) == std::vector<std::string>{"error|filter_invalid|min_age"});
}

TEST_CASE("processes plugin: open_files on this process ends in one summary that agrees with its status",
          "[processes]") {
    auto plugin = load_plugin();
    if (!plugin) {
        require_plugin_or_skip();
        return;
    }
    const auto result = run(*plugin, "open_files", {{"pid", own_pid()}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    INFO(result.captured);
    REQUIRE(rows.size() >= 1);
    std::size_t summaries = 0;
    for (const auto& row : rows) {
        const auto fields = fields_of(row);
        REQUIRE(fields.size() == yuzu::processes::kOpenFilesColumns.size());
        if (fields[0] == "summary")
            ++summaries;
        else
            CHECK(fields[1] == own_pid());
    }
    CHECK(summaries == 1);
    const auto summary = fields_of(rows.back());
    REQUIRE(summary[0] == "summary");
    if (summary[yuzu::processes::kOpenFilesDescriptorColumns] == "complete") {
        CHECK(result.result_provenance.empty());
        CHECK(result.result_status != YUZU_RESULT_STATUS_CONSTRAINED);
    } else {
        CHECK(result.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(result.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(result.result_provenance ==
              "processes:open_files:" + summary[yuzu::processes::kOpenFilesDescriptorColumns + 1]);
    }
}
