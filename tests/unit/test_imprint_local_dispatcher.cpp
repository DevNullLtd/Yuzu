/**
 * test_imprint_local_dispatcher.cpp -- loads the ACTUAL built Imprint plugin via
 * PluginHandle::load and drives `configure` through yuzu::agent::LocalDispatcher, with the
 * store in a scratch data directory. Also pins the containment template with an injected leg
 * that throws, and that unloading joins the maintenance worker.
 *
 * Unguarded TU on all three platforms; only the plugin's file extension is #if'd. No test sleeps:
 * the store is observed through a second connection after each call returns.
 */
#include <catch2/catch_test_macros.hpp>

#include <sqlite3.h>

#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp>

#include "imprint_db.hpp"
#include "imprint_maintenance.hpp"
#include "local_dispatcher.hpp"
#include "test_bounded_return.hpp"
#include "test_helpers.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace yuzu::imprint;

namespace {

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

struct ScratchDir : yuzu::test::TempDir {
    explicit ScratchDir(std::string_view prefix) : yuzu::test::TempDir(prefix) {
        std::error_code ec;
        fs::create_directories(path, ec);
    }
};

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

fs::path find_plugin() {
    const std::string name = std::string{"imprint"} + kPluginExt;
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    const char* build_root = std::getenv("MESON_BUILD_ROOT");
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    std::vector<fs::path> candidates;
    if (build_root != nullptr)
        candidates.push_back(fs::path{build_root} / "agents" / "plugins" / "imprint" / name);
    candidates.push_back(fs::path{"agents"} / "plugins" / "imprint" / name);
    candidates.push_back(fs::path{".."} / "agents" / "plugins" / "imprint" / name);
    for (const auto& c : candidates) {
        if (fs::exists(c))
            return c;
    }
    return {};
}

std::optional<yuzu::agent::PluginHandle> load_plugin() {
    const auto path = find_plugin();
    if (path.empty())
        return std::nullopt;
    auto loaded = yuzu::agent::PluginHandle::load(path);
    if (!loaded)
        return std::nullopt;
    return std::move(*loaded);
}

using Result = yuzu::agent::LocalDispatcher::Result;

/// One loaded plugin, initialised against a scratch data directory and shut down on scope exit.
struct Running {
    ScratchDir dir{"yuzu_test_imprint_plugin_"};
    std::optional<yuzu::agent::PluginHandle> plugin = load_plugin();
    yuzu::agent::StandalonePluginContext ctx{"imprint", {{"agent.data_dir", dir.path.string()}}};
    bool initialised = false;

    Running() = default;
    void start() {
        REQUIRE(plugin.has_value());
        REQUIRE(plugin->descriptor()->init(ctx.get()) == 0);
        initialised = true;
    }
    void stop() {
        if (initialised)
            plugin->descriptor()->shutdown(ctx.get());
        initialised = false;
    }
    ~Running() { stop(); }

    Result run(std::vector<YuzuParam> params = {}) {
        yuzu::agent::LocalDispatcher dispatcher;
        return dispatcher.run(plugin->descriptor(), "configure", params);
    }
    fs::path store() const { return dir.path / "imprint.db"; }
};

/// One statement run through a second connection, for the store files these tests damage.
void exec_raw(const fs::path& store, const char* sql) {
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open_v2(store.string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK);
    char* err = nullptr;
    const int rc = sqlite3_exec(raw, sql, nullptr, nullptr, &err);
    INFO(sql << " -> " << (err ? err : ""));
    sqlite3_free(err);
    sqlite3_close(raw);
    REQUIRE(rc == SQLITE_OK);
}

/// The stored settings as a second connection reads them.
Settings stored_settings(const fs::path& store) {
    auto db = ImprintDb::open(store);
    REQUIRE(db.has_value());
    auto s = (*db)->settings();
    REQUIRE(s.has_value());
    return *s;
}

int throwing_leg() { throw std::runtime_error("injected"); }

int seam_execute(YuzuCommandContext* raw, const char* /*action*/, const YuzuParam* /*params*/,
                 std::size_t /*param_count*/) {
    yuzu::CommandContext ctx{raw};
    return execute_contained(ctx, "linux:leg:exception", &throwing_leg);
}
const char* const kSeamActions[] = {"configure", nullptr};
const YuzuPluginDescriptor kSeam = {YUZU_PLUGIN_ABI_VERSION, "imprint_seam", "1.0.0",
                                    "test fake",             kSeamActions,   nullptr,
                                    nullptr,                 seam_execute,   nullptr};

} // namespace

TEST_CASE("imprint plugin: configure with no parameter answers the defaults and changes nothing",
          "[imprint][actions]") {
    Running r;
    r.start();
    // The free-disk floor is the one setting that depends on the machine running the test: zero
    // it so the state row is the same on a full disk.
    REQUIRE(r.run({{"free_disk_floor_bytes", "0"}}).rc == 0);
    const auto before = stored_settings(r.store());

    const auto result = r.run();
    CHECK(result.rc == 0);
    CHECK(result.result_status == YUZU_RESULT_STATUS_OK);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 8);
    CHECK(rows[0] == "setting|enabled|true");
    CHECK(rows[1] == "setting|tags_enabled|true");
    CHECK(rows[2] == "setting|budget_bytes|4294967296");
    CHECK(rows[3] == "setting|free_disk_floor_bytes|0");
    CHECK(rows[4] == "indexing|state|active");
    CHECK(rows[5].rfind("store|data_bytes|", 0) == 0);
    CHECK(rows[6].rfind("store|physical_bytes|", 0) == 0);
    CHECK(rows[7] == "store|entries|0"); // an empty store holds no entry
    CHECK(stored_settings(r.store()) == before);
}

TEST_CASE("imprint plugin: configure reports the entry count, and unknown when it cannot be read",
          "[imprint][actions]") {
    // ADR-3019 D8 item 2: the budget is reported with the entry count. Entries are names, the unit
    // coverage rows count, so a hard-linked file with two names is two entries.
    Running r;
    r.start();
    {
        auto db = ImprintDb::open(r.store());
        REQUIRE(db.has_value());
        const auto volume = *(*db)->upsert_volume("vol-a", "/vol/a", "ext4", false, 1);
        const auto root = *(*db)->ensure_dir(volume, std::nullopt, "", 0, 0);
        const auto dir = *(*db)->ensure_dir(volume, root, "docs", 1, 5);
        FileInfo f;
        f.volume_id = volume;
        f.incarnation_known = true;
        const auto file = *(*db)->put_file(f);
        REQUIRE((*db)->add_path(file, dir, "a").has_value());
        REQUIRE((*db)->add_path(file, dir, "b").has_value());
        REQUIRE((*db)->add_path(file, root, "c").has_value());
    }
    const auto counted = r.run();
    REQUIRE(counted.rc == 0);
    CHECK(captured_rows(counted.captured)[7] == "store|entries|3");

    // A count that cannot be read is `unknown` and the answer still carries the rest: never 0.
    exec_raw(r.store(), "DROP TABLE paths");
    const auto unreadable = r.run();
    CHECK(unreadable.rc == 0);
    const auto rows = captured_rows(unreadable.captured);
    REQUIRE(rows.size() == 8);
    CHECK(rows[7] == "store|entries|unknown");
}

TEST_CASE("imprint plugin: a switch set through configure is the stored switch", "[imprint][actions]") {
    Running r;
    r.start();
    auto off = r.run({{"enabled", "false"}});
    CHECK(off.rc == 0);
    CHECK(captured_rows(off.captured)[0] == "setting|enabled|false");
    CHECK(captured_rows(off.captured)[4] == "indexing|state|off");
    CHECK_FALSE(stored_settings(r.store()).enabled);

    // A request that does not name the switch leaves it where it is, and says so.
    const auto budget = r.run({{"budget_bytes", "268435456"}});
    CHECK(budget.rc == 0);
    CHECK(captured_rows(budget.captured)[0] == "setting|enabled|false");
    CHECK(captured_rows(budget.captured)[2] == "setting|budget_bytes|268435456");
    CHECK_FALSE(stored_settings(r.store()).enabled);

    CHECK(r.run({{"enabled", "true"}, {"tags_enabled", "false"}}).rc == 0);
    const auto s = stored_settings(r.store());
    CHECK(s.enabled);
    CHECK_FALSE(s.tags_enabled);
}

TEST_CASE("imprint plugin: a budget below the minimum is accepted and reported as too small",
          "[imprint][actions]") {
    Running r;
    r.start();
    const auto result = r.run({{"budget_bytes", "1048576"}, {"free_disk_floor_bytes", "0"}});
    CHECK(result.rc == 0);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 8);
    CHECK(rows[2] == "setting|budget_bytes|1048576");
    CHECK(rows[4] == "indexing|state|disabled_budget_too_small");
}

TEST_CASE("imprint plugin: a malformed parameter refuses the whole request", "[imprint][actions]") {
    Running r;
    r.start();
    const auto before = stored_settings(r.store());
    const std::vector<std::vector<YuzuParam>> bad = {
        {{"enabled", "yes"}},
        {{"enabled", "false"}, {"budget_bytes", "12abc"}},
        {{"enabled", "false"}, {"budget_bytes", "-5"}},
        {{"enabled", "false"}, {"free_disk_floor_bytes", ""}},
        {{"enabled", "false"}, {"budget_bytes", "99999999999999999999"}},
        {{"tags_enabled", "TRUE"}},
    };
    for (const auto& params : bad) {
        const auto result = r.run(params);
        CHECK(result.rc == 1);
        const auto rows = captured_rows(result.captured);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].rfind("error|", 0) == 0);
        // The valid half of a refused request is not stored either.
        CHECK(stored_settings(r.store()) == before);
    }
}

TEST_CASE("imprint plugin: a store that cannot be opened leaves the plugin loaded and answers a failed row",
          "[imprint][actions]") {
    Running r;
    // A directory where the store should be: the open fails closed and moves nothing.
    REQUIRE(fs::create_directory(r.store()));
    r.start();
    const auto result = r.run({{"enabled", "false"}});
    CHECK(result.rc == 1);
    CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(result.result_provenance == "imprint:store_unavailable");
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].rfind("error|store_unavailable: ", 0) == 0);
    CHECK(fs::is_directory(r.store()));
}

TEST_CASE("imprint plugin: an unknown action is refused with its name escaped", "[imprint][actions]") {
    Running r;
    r.start();
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(r.plugin->descriptor(), "no|such\naction");
    CHECK(result.rc == 1);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "unknown action: " + yuzu::util::safe_output_field("no|such\naction"));
}

TEST_CASE("imprint plugin: the descriptor declares configure supported on every OS", "[imprint][actions]") {
    auto plugin = load_plugin();
    REQUIRE(plugin.has_value());
    const YuzuPluginDescriptor* d = plugin->descriptor();
    REQUIRE(d->action_descriptor_count == 1);
    const auto& a = d->action_descriptors[0];
    CHECK(std::string{a.action} == "configure");
    CHECK(a.linux_leg.support == YUZU_SUPPORT_SUPPORTED);
    CHECK(a.macos_leg.support == YUZU_SUPPORT_SUPPORTED);
    CHECK(a.windows_leg.support == YUZU_SUPPORT_SUPPORTED);
}

TEST_CASE("imprint plugin: unloading joins the worker and a second shutdown is harmless",
          "[imprint][lifecycle]") {
    Running r;
    r.start();
    REQUIRE(r.run({{"enabled", "false"}}).rc == 0); // wakes the worker
    yuzu::test::must_return_within(std::chrono::seconds{10}, "imprint plugin shutdown", [&] {
        r.plugin->descriptor()->shutdown(r.ctx.get());
        r.plugin->descriptor()->shutdown(r.ctx.get());
    });
    r.initialised = false;
    CHECK_FALSE(stored_settings(r.store()).enabled);
}

TEST_CASE("imprint execute_contained: a throwing leg writes one typed error row", "[imprint][seam]") {
    yuzu::agent::LocalDispatcher dispatcher;
    const auto result = dispatcher.run(&kSeam, "configure");
    CHECK(result.rc == 1);
    const auto rows = captured_rows(result.captured);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0] == "error|linux:leg:exception");
    CHECK(result.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(result.result_provenance == "linux:leg:exception");
}

TEST_CASE("imprint contained: a leg that throws runs the handler once and answers 1, whatever the handler does",
          "[imprint][seam]") {
    // `contained` is the one containment init and execute share: nothing a leg or a handler throws
    // may unwind across the plugin boundary.
    int handled = 0;
    CHECK(contained([] { return 0; }, [&] { ++handled; }) == 0);
    CHECK(handled == 0);

    CHECK(contained([]() -> int { throw std::runtime_error("injected"); }, [&] { ++handled; }) == 1);
    CHECK(handled == 1);

    CHECK(contained([]() -> int { throw 7; }, [&] { ++handled; }) == 1); // not a std::exception
    CHECK(handled == 2);

    // A handler that throws too (an allocation failure while reporting) still answers 1.
    CHECK(contained([]() -> int { throw std::runtime_error("injected"); },
                    [&] {
                        ++handled;
                        throw std::runtime_error("handler");
                    }) == 1);
    CHECK(handled == 3);
}
