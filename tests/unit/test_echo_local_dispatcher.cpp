/**
 * test_echo_local_dispatcher.cpp -- loads the ACTUAL built echo plugin
 * (echo.dylib/.so/.dll) via PluginHandle::load and drives init() + status
 * through LocalDispatcher / StandalonePluginContext (with a real KvStore, so
 * the plugin's heartbeat.* publish is observable).
 *
 * Covers the #1567 chain the pure-part tests cannot: corrupt echo.db at boot ->
 * quarantine -> db_health status line -> reconcile into the heartbeat KV keys
 * (idempotent replay) -> the #1846 status keys. Unguarded on every OS.
 *
 * Also pins the default-on contract at the plugin seam the unit-test exe cannot
 * reach (echo_plugin.cpp is not linked there): no `<src>_enabled` seed at init, the
 * destructive purge refusing an unreadable enable flag, and `snapshot` reporting partial.
 */
#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#ifdef _WIN32
// Before anything that can pull in <windows.h> (it would drag in the old winsock.h): the
// loopback socket pair in the process-name case below is real Winsock.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <sqlite3.h>

#include <yuzu/agent/kv_store.hpp>
#include <yuzu/agent/plugin_loader.hpp>
#include <yuzu/agent/process_enum.hpp>
#include <yuzu/agent/subprocess_runner.hpp> // the agent stop latch
#include <yuzu/plugin.h>
#include <yuzu/plugin.hpp>

#include "../../agents/plugins/echo/src/echo_open_retry.hpp" // open_retry_delay: the offline case bounds its shutdown by it
#include "local_dispatcher.hpp"
#include "test_bounded_return.hpp"
#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

#if defined(_WIN32)
constexpr const char* kPluginExt = ".dll";
#elif defined(__APPLE__)
constexpr const char* kPluginExt = ".dylib";
#else
constexpr const char* kPluginExt = ".so";
#endif

fs::path find_echo_plugin() {
    const std::string lib_name = std::string{"echo"} + kPluginExt;
    std::vector<fs::path> candidates;
    if (auto* build_root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        candidates.emplace_back(fs::path{build_root} / "agents" / "plugins" / "echo" / lib_name);
    candidates.emplace_back(fs::path{"agents"} / "plugins" / "echo" / lib_name);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / "echo" / lib_name);
    candidates.emplace_back(fs::path{"build-macos"} / "agents" / "plugins" / "echo" / lib_name);
    candidates.emplace_back(fs::path{"build-windows"} / "agents" / "plugins" / "echo" / lib_name);
    candidates.emplace_back(fs::path{"build-linux"} / "agents" / "plugins" / "echo" / lib_name);
    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

std::vector<std::string> rows_of(const std::string& captured) {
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

std::optional<std::string> row_with_prefix(const std::vector<std::string>& rows,
                                           const std::string& p) {
    for (const auto& r : rows)
        if (r.rfind(p, 0) == 0)
            return r;
    return std::nullopt;
}

// Registered capture sources: one `<src>_last_status` health line each. The registry source
// is the 17th (Windows-only, but its health lines are emitted on every OS). Not derived from
// capture_sources(): that table lives in a TU this executable does not link.
constexpr std::size_t kEchoSourceCount = 17;

size_t count_containing(const std::vector<std::string>& rows, const std::string& needle) {
    size_t n = 0;
    for (const auto& r : rows)
        if (r.find(needle) != std::string::npos)
            ++n;
    return n;
}

// Count the `<src>_enabled` rows init left in echo_config (raw read, no plugin code).
int enabled_rows_in(const fs::path& db_path) {
    yuzu::test::SqliteHandleOwner<sqlite3> owner;
    REQUIRE(sqlite3_open_v2(db_path.string().c_str(), &owner.db, SQLITE_OPEN_READONLY, nullptr) ==
            SQLITE_OK);
    // sqlite3_exec with a callback: no statement handle to finalize on a failing REQUIRE.
    int n = -1;
    REQUIRE(sqlite3_exec(
                owner.db,
                "SELECT count(*) FROM echo_config WHERE key LIKE '%\\_enabled' ESCAPE '\\'",
                [](void* out, int, char** vals, char**) {
                    *static_cast<int*>(out) = std::atoi(vals[0]);
                    return 0;
                },
                &n, nullptr) == SQLITE_OK);
    return n;
}

// Make ONLY the read of `echo_config.value` for `key` fail (at step), from a second
// connection to the plugin's open echo.db; every other key still reads. `value`
// becomes a VIRTUAL generated column whose expression overflows for that one key; the
// expression is row-dependent, so a stored value is written first (init stores none).
// (Same technique as make_config_key_unreadable in test_echo_aggregator.cpp.)
void make_config_key_unreadable(const fs::path& db_path, const std::string& key) {
    yuzu::test::SqliteHandleOwner<sqlite3> owner;
    REQUIRE(sqlite3_open(db_path.string().c_str(), &owner.db) == SQLITE_OK);
    sqlite3_busy_timeout(owner.db, 5000);
    const auto sql =
        std::format("INSERT INTO echo_config (key, value) VALUES ('{0}', 'true') "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value; "
                    "ALTER TABLE echo_config RENAME COLUMN value TO value_raw; "
                    "ALTER TABLE echo_config ADD COLUMN value TEXT GENERATED ALWAYS AS "
                    "(CASE WHEN key = '{0}' THEN abs(-9223372036854775808 + 0 * length(key)) "
                    "ELSE value_raw END) VIRTUAL;",
                    key);
    REQUIRE(sqlite3_exec(owner.db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
}

// Run `sql` on a fresh raw connection to the plugin's echo.db (no plugin code) and return the
// rows as text, NULL as "" (empty for a statement that returns none: the seeding writes below
// use it too). A second connection to a WAL database sees what the plugin committed.
std::vector<std::vector<std::string>> raw_sql(const fs::path& db_path, const std::string& sql) {
    yuzu::test::SqliteHandleOwner<sqlite3> owner;
    REQUIRE(sqlite3_open(db_path.string().c_str(), &owner.db) == SQLITE_OK);
    sqlite3_busy_timeout(owner.db, 5000);
    std::vector<std::vector<std::string>> rows;
    REQUIRE(sqlite3_exec(
                owner.db, sql.c_str(),
                [](void* out, int n, char** vals, char**) {
                    std::vector<std::string> row;
                    for (int i = 0; i < n; ++i)
                        row.emplace_back(vals[i] ? vals[i] : "");
                    static_cast<std::vector<std::vector<std::string>>*>(out)->push_back(
                        std::move(row));
                    return 0;
                },
                &rows, nullptr) == SQLITE_OK);
    return rows;
}

// `<key>|<value>` line of the plugin's `status` action.
std::optional<std::string> plugin_status_value(yuzu::agent::LocalDispatcher& d,
                                               const YuzuPluginDescriptor* desc,
                                               const std::string& key) {
    const auto rows = rows_of(d.run(desc, "status").captured);
    const auto line = row_with_prefix(rows, key + "|");
    if (!line)
        return std::nullopt;
    return line->substr(key.size() + 1);
}

std::int64_t now_epoch_s() {
    return static_cast<std::int64_t>(std::time(nullptr));
}

// Write one echo_config row on a second connection (no plugin code).
void set_echo_config(const fs::path& db_path, const std::string& key, const std::string& value) {
    (void)raw_sql(db_path, std::format("INSERT INTO echo_config (key, value) VALUES ('{0}', '{1}') "
                                       "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                                       key, value));
}

// The agent's stop latch is one process-wide flag in the agent core, read by the loaded plugin.
// Raise it for a scope and put back whatever was there, so a failed assertion cannot leave the
// rest of this executable looking stopped.
struct StopLatch {
    const bool previous = yuzu::agent::subprocess_cancel_requested();
    StopLatch() { yuzu::agent::request_subprocess_cancel(true); }
    ~StopLatch() { yuzu::agent::request_subprocess_cancel(previous); }
    StopLatch(const StopLatch&) = delete;
    StopLatch& operator=(const StopLatch&) = delete;
};

// One initialised Echo plugin over a data directory, with its dispatcher. Every case reaches
// desc->shutdown only through shutdown() below, so an explicit shutdown and the destructor after a
// failed REQUIRE are bounded alike (yuzu::test::must_return_within: a hung shutdown ends the test
// process with a named message instead of hanging to the meson timeout).
//
// The loaded plugin is a process singleton. The session restores what a case paused, but it
// cannot restore the source-health ledger, the retention-guard counters or the pid-name map:
// they live in that singleton and init() does not clear them, so a case asserts on what it
// changed, never on a count that another case could have moved.
struct EchoSession {
    const YuzuPluginDescriptor* desc;
    yuzu::agent::StandalonePluginContext ctx;
    yuzu::agent::LocalDispatcher d;
    // The bound on shutdown(); a case whose shutdown has a tighter, derived bound replaces it.
    // A real plugin shutdown is legitimately slower under a sanitizer, so this liveness backstop
    // stretches by kSpinScale (must_return_within itself applies its bound exactly).
    std::chrono::seconds shutdown_bound = yuzu::test::kReturnBound * yuzu::test::kSpinScale;

    EchoSession(const YuzuPluginDescriptor* descriptor, const fs::path& data_dir, yuzu::agent::KvStore& kv)
        : desc(descriptor), ctx("echo", {{"agent.data_dir", data_dir.string()}}, &kv) {
        REQUIRE(desc->init(ctx.get()) == 0); // a failed init is not followed by a shutdown
        live_ = true;
    }
    EchoSession(const EchoSession&) = delete;
    EchoSession& operator=(const EchoSession&) = delete;
    ~EchoSession() { shutdown(); }

    // Pause one source. The pair is recorded FIRST, so a failed configure still gets restored.
    void pause_source(std::string source, std::string tick) {
        const std::string key = source + "_enabled";
        paused_.emplace_back(std::move(source), std::move(tick));
        const YuzuParam pause[] = {{key.c_str(), "false"}};
        REQUIRE(d.run(desc, "configure", pause).rc == 0);
    }

    // Idempotent. CHECK only: this also runs during unwind.
    void shutdown() {
        if (!live_)
            return;
        live_ = false;
        for (const auto& [source, tick] : paused_) {
            const std::string key = source + "_enabled";
            const YuzuParam resume[] = {{key.c_str(), "true"}};
            CHECK(d.run(desc, "configure", resume).rc == 0);
            (void)d.run(desc, tick);
        }
        yuzu::test::must_return_within(shutdown_bound, "echo plugin shutdown",
                                       [&] { desc->shutdown(ctx.get()); });
    }

private:
    bool live_ = false;
    std::vector<std::pair<std::string, std::string>> paused_;
};

} // namespace

TEST_CASE("echo plugin: corrupt boot quarantines, publishes the fleet signal, status reports it",
          "[echo][local_dispatcher][corruption]") {
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_local_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());

    SECTION("corrupt echo.db -> one quarantine file, db_health, KV publish, idempotent replay") {
        {
            std::ofstream bad(dir_guard.path / "echo.db", std::ios::binary);
            bad << std::string(8192, 'X'); // not a SQLite file
        }
        {
            EchoSession first{desc, dir_guard.path, *kv};

            size_t quarantined_files = 0;
            std::string quarantine_name;
            for (const auto& e : fs::directory_iterator(dir_guard.path))
                if (e.path().filename().string().rfind("echo.db.corrupt-", 0) == 0) {
                    ++quarantined_files;
                    quarantine_name = e.path().filename().string();
                }
            CHECK(quarantined_files == 1);

            auto& d = first.d;
            const auto rows = rows_of(d.run(desc, "status").captured);
            const auto health = row_with_prefix(rows, "db_health|quarantined|");
            REQUIRE(health.has_value());
            const auto epoch = health->substr(std::string{"db_health|quarantined|"}.size());
            CHECK(row_with_prefix(rows, "config|perf_capture_method|").has_value());
            CHECK(row_with_prefix(rows, "config|procperf_procs_seen|").has_value());
            CHECK(count_containing(rows, "_last_status|") == kEchoSourceCount);
            CHECK(count_containing(rows, "_last_status_at|") == kEchoSourceCount);
            CHECK(count_containing(rows, "_consecutive_failures|") == kEchoSourceCount);

            CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"1"});
            const auto last = kv->get("echo", "heartbeat.db_quarantine_last");
            REQUIRE(last.has_value());
            CHECK(last == std::optional<std::string>{epoch + ":" + quarantine_name});
            first.shutdown();

            // Second init on the same data dir: replay is idempotent.
            EchoSession second{desc, dir_guard.path, *kv};
            CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"1"});
            CHECK(kv->get("echo", "heartbeat.db_quarantine_last") == last);
        }
    }

    SECTION("failed `last` publish is not re-counted; counter advances once per quarantine") {
        const auto quarantine_basenames = [&] {
            std::vector<std::string> names;
            for (const auto& e : fs::directory_iterator(dir_guard.path)) {
                const auto n = e.path().filename().string();
                if (n.rfind("echo.db.corrupt-", 0) == 0)
                    names.push_back(n);
            }
            // directory_iterator order is unspecified, not creation order. The
            // `.corrupt-<epoch>[-n]` basenames are fixed-width-epoch and sort
            // lexicographically == chronologically (quarantine_corrupt_db's own
            // disambiguator picks '-1', '-2', ... which also sort after the
            // bare epoch), so a plain sort recovers a deterministic oldest-first
            // order for names[0]/names[1] below.
            std::sort(names.begin(), names.end());
            return names;
        };
        const auto corrupt_db = [&] {
            std::ofstream bad(dir_guard.path / "echo.db", std::ios::binary | std::ios::trunc);
            bad << std::string(8192, 'X');
        };
        const auto init_shutdown = [&] {
            EchoSession session{desc, dir_guard.path, *kv};
            session.shutdown();
        };

        // Block only the `last` key on the kv table (INSERT and UPDATE).
        // Owner declared before the open: sqlite3_open populates the handle even on
        // failure, so a failing REQUIRE still unwinds through a live owner.
        yuzu::test::SqliteHandleOwner<sqlite3> owner;
        REQUIRE(sqlite3_open((dir_guard.path / "kv_store.db").string().c_str(), &owner.db) ==
                SQLITE_OK);
        const auto exec = [&](const char* sql) {
            return sqlite3_exec(owner.db, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
        };
        REQUIRE(exec("CREATE TRIGGER block_last_ins BEFORE INSERT ON kv_store "
                     "WHEN NEW.key = 'heartbeat.db_quarantine_last' "
                     "BEGIN SELECT RAISE(ABORT, 'blocked'); END;"));
        REQUIRE(exec("CREATE TRIGGER block_last_upd BEFORE UPDATE ON kv_store "
                     "WHEN NEW.key = 'heartbeat.db_quarantine_last' "
                     "BEGIN SELECT RAISE(ABORT, 'blocked'); END;"));

        corrupt_db();
        init_shutdown();
        init_shutdown(); // replay with `last` still failing: must not re-increment
        CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"1"});
        CHECK_FALSE(kv->get("echo", "heartbeat.db_quarantine_last").has_value());

        REQUIRE(exec("DROP TRIGGER block_last_ins"));
        REQUIRE(exec("DROP TRIGGER block_last_upd"));
        init_shutdown();
        auto names = quarantine_basenames();
        REQUIRE(names.size() == 1);
        const auto first_last = kv->get("echo", "heartbeat.db_quarantine_last");
        REQUIRE(first_last.has_value());
        CHECK(first_last->ends_with(":" + names[0]));
        CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"1"});

        // A second quarantine advances the counter exactly once and `last` names the newer file.
        corrupt_db();
        init_shutdown();
        names = quarantine_basenames();
        CHECK(names.size() == 2);
        CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"2"});
        const auto second_last = kv->get("echo", "heartbeat.db_quarantine_last");
        REQUIRE(second_last.has_value());
        CHECK(second_last != first_last);
        bool names_a_listed_file = false;
        for (const auto& n : names)
            if (second_last->ends_with(":" + n) &&
                n != first_last->substr(first_last->find(':') + 1))
                names_a_listed_file = true;
        CHECK(names_a_listed_file);

        // Only the two bridged heartbeat keys exist: the private ledger is not
        // `heartbeat.`-prefixed.
        auto hb = kv->list("echo", "heartbeat.");
        std::sort(hb.begin(), hb.end());
        CHECK(hb == std::vector<std::string>{"heartbeat.db_corruption_total",
                                             "heartbeat.db_quarantine_last"});

        // An unreadable ledger is warn-only: never overwritten, count not reset.
        REQUIRE(kv->set("echo", "db_health.ledger", "garbage"));
        init_shutdown();
        CHECK(kv->get("echo", "db_health.ledger") == std::optional<std::string>{"garbage"});
        CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"2"});
    }

    SECTION("a torn `total` publish withholds the identity: never a stale total with a newer last") {
        const auto quarantine_basenames = [&] {
            std::vector<std::string> names;
            for (const auto& e : fs::directory_iterator(dir_guard.path)) {
                const auto n = e.path().filename().string();
                if (n.rfind("echo.db.corrupt-", 0) == 0)
                    names.push_back(n);
            }
            // directory_iterator order is unspecified, not creation order. The
            // `.corrupt-<epoch>[-n]` basenames are fixed-width-epoch and sort
            // lexicographically == chronologically (quarantine_corrupt_db's own
            // disambiguator picks '-1', '-2', ... which also sort after the
            // bare epoch), so a plain sort recovers a deterministic oldest-first
            // order for names[0]/names[1] below.
            std::sort(names.begin(), names.end());
            return names;
        };
        const auto corrupt_db = [&] {
            std::ofstream bad(dir_guard.path / "echo.db", std::ios::binary | std::ios::trunc);
            bad << std::string(8192, 'X');
        };
        const auto init_shutdown = [&] {
            EchoSession session{desc, dir_guard.path, *kv};
            session.shutdown();
        };

        // First quarantine publishes cleanly.
        corrupt_db();
        init_shutdown();
        auto names = quarantine_basenames();
        REQUIRE(names.size() == 1);
        const auto first_last = kv->get("echo", "heartbeat.db_quarantine_last");
        REQUIRE(first_last.has_value());
        CHECK(first_last->ends_with(":" + names[0]));
        CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"1"});

        // Block only the `total` key on the kv table (INSERT and UPDATE).
        yuzu::test::SqliteHandleOwner<sqlite3> owner;
        REQUIRE(sqlite3_open((dir_guard.path / "kv_store.db").string().c_str(), &owner.db) ==
                SQLITE_OK);
        const auto exec = [&](const char* sql) {
            return sqlite3_exec(owner.db, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
        };
        REQUIRE(exec("CREATE TRIGGER block_total_ins BEFORE INSERT ON kv_store "
                     "WHEN NEW.key = 'heartbeat.db_corruption_total' "
                     "BEGIN SELECT RAISE(ABORT, 'blocked'); END;"));
        REQUIRE(exec("CREATE TRIGGER block_total_upd BEFORE UPDATE ON kv_store "
                     "WHEN NEW.key = 'heartbeat.db_corruption_total' "
                     "BEGIN SELECT RAISE(ABORT, 'blocked'); END;"));

        // Second quarantine: the ledger advances but `total` cannot publish, so
        // `last` must be withheld too -- never a stale total paired with a
        // newer identity.
        corrupt_db();
        init_shutdown();
        names = quarantine_basenames();
        REQUIRE(names.size() == 2);
        CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"1"});
        CHECK(kv->get("echo", "heartbeat.db_quarantine_last") == first_last); // identity withheld

        REQUIRE(exec("DROP TRIGGER block_total_ins"));
        REQUIRE(exec("DROP TRIGGER block_total_upd"));
        init_shutdown();
        CHECK(kv->get("echo", "heartbeat.db_corruption_total") == std::optional<std::string>{"2"});
        const auto second_last = kv->get("echo", "heartbeat.db_quarantine_last");
        REQUIRE(second_last.has_value());
        CHECK(second_last->ends_with(":" + names[1]));
    }

    SECTION("clean boot -> db_health|ok|0") {
        EchoSession session{desc, dir_guard.path, *kv};
        const auto rows = rows_of(session.d.run(desc, "status").captured);
        CHECK(row_with_prefix(rows, "db_health|ok|0").has_value());
        CHECK_FALSE(kv->get("echo", "heartbeat.db_corruption_total").has_value());
    }
}

TEST_CASE("echo plugin: every source is enabled by default with no stored flag; an unreadable flag "
          "refuses a purge and makes a snapshot partial",
          "[echo][local_dispatcher][default-on]") {
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_local_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;
    const auto db_path = dir_guard.path / "echo.db";

    SECTION("a fresh init seeds no flag; formerly opt-in sources read enabled and run") {
        // init used to write `<src>_enabled=false` for four of these; the registry
        // default now supplies "true", so a fresh data dir stores nothing.
        CHECK(enabled_rows_in(db_path) == 0);

        // `registry` is Windows-only, but status lists every registered source's flag on
        // every OS (unsupported ones record nothing), so it is asserted here everywhere.
        const auto rows = rows_of(d.run(desc, "status").captured);
        for (const char* src :
             {"module", "software", "netconn", "mapdrive", "netqual", "procperf", "registry"}) {
            INFO("source=" << src);
            CHECK(row_with_prefix(rows, std::format("config|{}_enabled|true", src)).has_value());
        }

        // The registry source's fifteen health keys are always present, at their "not
        // running" defaults before any tick has written them.
        for (const char* kv : {"registry_capture_method|none", "registry_watch_roots|0",
                               "registry_watch_roots_unarmed|0", "registry_roots_unreadable|0",
                               "registry_roots_capped|0", "registry_etw_events|0",
                               "registry_etw_dropped|0", "registry_etw_lost|0",
                               "registry_attr_attributed|0", "registry_attr_ambiguous|0",
                               "registry_attr_none|0", "registry_offline_roots|0",
                               "registry_offline_roots_unreadable|0",
                               "registry_offline_roots_deferred|0",
                               "registry_offline_discovery_incomplete|0"}) {
            INFO("key=" << kv);
            const auto expected = std::format("config|{}", kv);
            CHECK(row_with_prefix(rows, expected) == std::optional<std::string>{expected});
        }

        // The per-app leg of collect_perf is gated on source_enabled("procperf"):
        // with no stored flag it must run (baseline / unsupported_platform /
        // counters_unavailable by OS), never report source_disabled.
        const auto perf = rows_of(d.run(desc, "collect_perf").captured);
        const auto leg = row_with_prefix(perf, "echo|collect_procperf|");
        REQUIRE(leg.has_value());
        CHECK_FALSE(leg->ends_with("|source_disabled"));
    }

    SECTION("purge_source refuses when the enable flag cannot be read") {
        make_config_key_unreadable(db_path, "module_enabled");

        const YuzuParam module_params[] = {{"source", "module"}};
        const auto refused = d.run(desc, "purge_source", module_params);
        CHECK(refused.rc == 1);
        CHECK(refused.captured.find("error|config_unreadable") != std::string::npos);

        // Control: a source whose flag still reads is refused for the OTHER reason
        // (enabled by default), so the first refusal is the unreadable-flag guard.
        const YuzuParam process_params[] = {{"source", "process"}};
        const auto control = d.run(desc, "purge_source", process_params);
        CHECK(control.rc == 1);
        CHECK(control.captured.find("error|source_not_paused") != std::string::npos);
    }

    SECTION("snapshot reports partial, not complete, when an enable flag cannot be read") {
        // An unreadable flag skips its source through skip_token() and never raises
        // IncompleteCaptureError, so only the flag read in do_snapshot can name it.
        make_config_key_unreadable(db_path, "module_enabled");

        const auto snap = d.run(desc, "snapshot");
        CHECK(snap.rc != 0);
        const auto line = row_with_prefix(rows_of(snap.captured), "echo|snapshot|");
        REQUIRE(line.has_value());
        CHECK(line->starts_with("echo|snapshot|partial|"));
        CHECK(line->find("module") != std::string::npos);
    }
}

// #3864: echo_plugin.cpp is not linked into the unit exe, so the start-time scrub call in init()
// is reachable only here. On a host whose process source runs from the event stream nothing
// else rewrites the baseline a polling build left, so deleting that call must fail this case.
TEST_CASE("echo plugin: init rewrites a process baseline an earlier build left with command lines",
          "[echo][local_dispatcher][process-baseline]") {
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_local_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    const auto db_path = dir_guard.path / "echo.db";

    // First start creates echo.db and its schema.
    {
        EchoSession first{desc, dir_guard.path, *kv}; // its destructor shuts the plugin down
    }

    // What an earlier build wrote (synthetic): the process array with a `cmdline` per entry.
    // 'process' is diff_state_key("process") (echo_aggregator.cpp), a TU this exe does not link.
    const std::string legacy =
        R"([{"pid":10,"ppid":1,"name":"psql","cmdline":"psql postgresql://user:S3cret@db","user":"svc"},)"
        R"({"pid":11,"ppid":1,"name":"sshd","cmdline":"sshd -D","user":"root"}])";
    (void)raw_sql(db_path,
                  std::format("INSERT INTO echo_state (collector, state_json, updated_at) "
                              "VALUES ('process', '{}', 0) "
                              "ON CONFLICT(collector) DO UPDATE SET state_json = excluded.state_json",
                              legacy));
    const std::string read_baseline = "SELECT state_json FROM echo_state WHERE collector = 'process'";
    // Control: the seed took, so a clean row afterwards is the scrub's doing.
    const auto seeded = raw_sql(db_path, read_baseline);
    REQUIRE(seeded.size() == 1);
    REQUIRE(seeded[0][0].find("S3cret") != std::string::npos);

    EchoSession session{desc, dir_guard.path, *kv};

    // Read before dispatching any action: the standalone context fires no trigger, so only
    // init() can have rewritten the row.
    const auto cleaned = raw_sql(db_path, read_baseline);
    REQUIRE(cleaned.size() == 1);
    CHECK(cleaned[0][0].find("S3cret") == std::string::npos);
    CHECK(cleaned[0][0].find("cmdline") == std::string::npos);
    CHECK(cleaned[0][0].find("psql") != std::string::npos);
    CHECK(cleaned[0][0].find("sshd") != std::string::npos);
}

TEST_CASE("echo plugin: db_budget_bytes validates, persists and shows in status with the budget counters",
          "[echo][local_dispatcher][budget]") {
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_local_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;

    const auto status_value = [&](const std::string& key) {
        return plugin_status_value(d, desc, key);
    };

    SECTION("a fresh database reports the default budget and zeroed counters") {
        CHECK(status_value("db_budget_bytes") == std::optional<std::string>{"262144000"});
        CHECK(status_value("budget_over_bytes") == std::optional<std::string>{"0"});
        CHECK(status_value("budget_evicted_hourly_rows_total") == std::optional<std::string>{"0"});
        // There are no raw rows, so there is no raw-row eviction counter.
        CHECK_FALSE(status_value("budget_evicted_raw_rows_total").has_value());
        CHECK(status_value("db_auto_vacuum") == std::optional<std::string>{"incremental"});
        CHECK(status_value("module_dedup_overflow_total") == std::optional<std::string>{"0"});
        CHECK(status_value("tcp_closing_dedup_overflow_total") == std::optional<std::string>{"0"});
        // #2626: the store's shape is always reported, and a healthy open says so.
        CHECK(status_value("config|schema_version") == std::optional<std::string>{"10"});
        CHECK(status_value("config|warehouse_tables_ok") == std::optional<std::string>{"true"});
        // db_size_bytes is now used pages + WAL, never zero for an initialised database.
        const auto size = status_value("db_size_bytes");
        REQUIRE(size.has_value());
        CHECK(std::stoll(*size) > 0);
    }

    SECTION("a value below the minimum or not a whole number is refused and changes nothing") {
        for (const char* bad : {"33554431", "abc", "-1", "1e9", "32MiB", "0"}) {
            INFO("value=" << bad);
            const YuzuParam params[] = {{"db_budget_bytes", bad}};
            const auto r = d.run(desc, "configure", params);
            CHECK(r.rc == 1);
            CHECK(r.captured.find("error|db_budget_bytes must be a whole number of bytes >= 33554432") !=
                  std::string::npos);
            CHECK(status_value("db_budget_bytes") == std::optional<std::string>{"262144000"});
        }
    }

    SECTION("the minimum is accepted, applied and reported") {
        const YuzuParam params[] = {{"db_budget_bytes", "33554432"}};
        const auto r = d.run(desc, "configure", params);
        CHECK(r.rc == 0);
        CHECK(r.captured.find("config|db_budget_bytes|33554432") != std::string::npos);
        CHECK(status_value("db_budget_bytes") == std::optional<std::string>{"33554432"});
    }

    SECTION("the retired retention_days parameter is not a recognised setting") {
        const YuzuParam params[] = {{"retention_days", "30"}};
        const auto r = d.run(desc, "configure", params);
        CHECK(r.rc == 1);
        CHECK(r.captured.find("error|no valid configuration parameters provided") != std::string::npos);
        CHECK_FALSE(status_value("retention_days").has_value());
    }

    SECTION("an invalid budget in a request with a valid change rejects the whole request") {
        const YuzuParam params[] = {{"process_enabled", "false"}, {"db_budget_bytes", "5"}};
        const auto r = d.run(desc, "configure", params);
        CHECK(r.rc == 1);
        CHECK(status_value("config|process_enabled") == std::optional<std::string>{"true"}); // nothing written
    }

    SECTION("a maintenance pass on a small database is a clean no-op for the budget") {
        const auto r = d.run(desc, "rollup");
        CHECK(r.rc == 0);
        CHECK(status_value("budget_over_bytes") == std::optional<std::string>{"0"});
        CHECK(status_value("budget_evicted_hourly_rows_total") == std::optional<std::string>{"0"});
    }

    SECTION("the dictionary sweep is reported and paced by its last-run marker") {
        // The sweep runs inside the maintenance pass, weekly, paced by `dict_gc_last_ts`. The
        // starved bump (the live-set scan outrunning its deadline) is not driven here: the
        // deadline is a ladder inside the plugin with no seam, and a test may not wait on a clock.
        const auto db_path = dir_guard.path / "echo.db";
        const auto marker = [&] { return std::stoll(status_value("dict_gc_last_ts").value_or("-1")); };
        const auto set_marker = [&](std::int64_t v) {
            set_echo_config(db_path, "dict_gc_last_ts", std::to_string(v));
        };

        // never swept: every key is reported as 0, the reply keeps its rows_aggregated line
        CHECK(status_value("dict_gc_last_ts") == std::optional<std::string>{"0"});
        CHECK(status_value("dict_gc_last_attempt_ts") == std::optional<std::string>{"0"});
        CHECK(status_value("dict_gc_starved_streak") == std::optional<std::string>{"0"});
        CHECK(status_value("dict_gc_starved_total") == std::optional<std::string>{"0"});
        const auto before_first = now_epoch_s();
        const auto first = d.run(desc, "rollup");
        CHECK(first.rc == 0);
        CHECK(first.captured.find("echo|rollup|0|rows_aggregated") != std::string::npos);
        CHECK(marker() >= before_first); // an empty dictionary is swept at once

        // swept a day ago: the week has not elapsed, the marker is left alone
        const auto yesterday = now_epoch_s() - 86400;
        set_marker(yesterday);
        CHECK(d.run(desc, "rollup").rc == 0);
        CHECK(marker() == yesterday);

        // swept eight days ago: due, so the sweep runs and the marker advances
        const auto before_due = now_epoch_s();
        set_marker(before_due - 8 * 86400);
        CHECK(d.run(desc, "rollup").rc == 0);
        CHECK(marker() >= before_due);

        CHECK(status_value("dict_gc_starved_total") == std::optional<std::string>{"0"});
    }

    SECTION("a starved sweep is retried a day after its attempt, not weekly and not every pass") {
        // The done marker is eight days old (due under the weekly rule) in both cases, so only the
        // retry state can decide: a streak above 0 is paced by the attempt marker alone.
        const auto db_path = dir_guard.path / "echo.db";
        const auto eight_days_ago = now_epoch_s() - 8 * 86400;
        set_echo_config(db_path, "dict_gc_last_ts", std::to_string(eight_days_ago));
        set_echo_config(db_path, "dict_gc_starved_streak", "2");

        // attempted an hour ago: not due; nothing moves
        set_echo_config(db_path, "dict_gc_last_attempt_ts", std::to_string(now_epoch_s() - 3600));
        CHECK(d.run(desc, "rollup").rc == 0);
        CHECK(status_value("dict_gc_last_ts") ==
              std::optional<std::string>{std::to_string(eight_days_ago)});
        CHECK(status_value("dict_gc_starved_streak") == std::optional<std::string>{"2"});

        // attempted two days ago: due; the scan finishes (nothing in the dictionary), the streak
        // resets and the done marker advances
        const auto before_retry = now_epoch_s();
        set_echo_config(db_path, "dict_gc_last_attempt_ts",
                        std::to_string(before_retry - 2 * 86400));
        CHECK(d.run(desc, "rollup").rc == 0);
        CHECK(status_value("dict_gc_starved_streak") == std::optional<std::string>{"0"});
        CHECK(std::stoll(status_value("dict_gc_last_ts").value_or("-1")) >= before_retry);
    }

    SECTION("an agent stop ends a due sweep and the pass is not counted as starved") {
        // The sweep polls the agent's stop latch where it polls its deadline, so a rollup that
        // finds the latch raised gives up at its first check: no deletion, no done marker, and
        // none of the three starved markers moves (the stop is not a signal about the database).
        const auto db_path = dir_guard.path / "echo.db";
        const auto eight_days_ago = now_epoch_s() - 8 * 86400;
        set_echo_config(db_path, "dict_gc_last_ts", std::to_string(eight_days_ago));
        {
            const StopLatch stop;
            CHECK(d.run(desc, "rollup").rc == 0);
        }
        CHECK(status_value("dict_gc_last_ts") ==
              std::optional<std::string>{std::to_string(eight_days_ago)});
        CHECK(status_value("dict_gc_starved_total") == std::optional<std::string>{"0"});
        CHECK(status_value("dict_gc_starved_streak") == std::optional<std::string>{"0"});
        CHECK(status_value("dict_gc_last_attempt_ts") == std::optional<std::string>{"0"});
    }

    SECTION("an unreadable budget setting reads as unknown, not as the default, and the pass is "
            "skipped") {
        // An unreadable setting is not "within budget" and not the 250 MiB default: status says
        // `unknown` for both figures it feeds, and a rollup still succeeds without evicting.
        make_config_key_unreadable(dir_guard.path / "echo.db", "db_budget_bytes");
        CHECK(status_value("db_budget_bytes") == std::optional<std::string>{"unknown"});
        CHECK(status_value("budget_over_bytes") == std::optional<std::string>{"unknown"});
        const auto r = d.run(desc, "rollup");
        CHECK(r.rc == 0);
        CHECK(status_value("budget_evicted_hourly_rows_total") == std::optional<std::string>{"0"});
    }
}

TEST_CASE("echo plugin: configure reports a write that failed after earlier ones persisted as a "
          "partial commit, and a first write that failed as the flat error (#2155)",
          "[echo][local_dispatcher][configure]") {
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_local_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;

    const auto db_path = dir_guard.path / "echo.db";
    // A write the plugin cannot make: a trigger that aborts any insert or update of `key` in
    // echo_config, from a second connection. A deterministic stand-in for a busy or failing
    // database (no timing involved); every other key still writes.
    const auto block = [&](const std::string& key) {
        (void)raw_sql(db_path,
                      std::format("CREATE TRIGGER yuzu_test_block_ins BEFORE INSERT ON echo_config "
                                  "WHEN NEW.key = '{0}' BEGIN SELECT RAISE(ABORT, 'blocked'); END;"
                                  "CREATE TRIGGER yuzu_test_block_upd BEFORE UPDATE ON echo_config "
                                  "WHEN NEW.key = '{0}' BEGIN SELECT RAISE(ABORT, 'blocked'); END;",
                                  key));
    };
    const auto unblock = [&] {
        (void)raw_sql(db_path, "DROP TRIGGER yuzu_test_block_ins; DROP TRIGGER yuzu_test_block_upd;");
    };
    const auto stored = [&](const std::string& key) -> std::optional<std::string> {
        const auto rows =
            raw_sql(db_path, std::format("SELECT value FROM echo_config WHERE key = '{}'", key));
        if (rows.empty())
            return std::nullopt;
        return rows[0][0];
    };
    // Index of the first line starting with `prefix`, or npos: the lines' ORDER is part of the
    // contract (the partial line comes before the error that ends the reply).
    const auto line_index = [](const std::vector<std::string>& rows, const std::string& prefix) {
        for (std::size_t i = 0; i < rows.size(); ++i)
            if (rows[i].rfind(prefix, 0) == 0)
                return i;
        return std::string::npos;
    };

    SECTION("the first write failing is the flat error: no partial line, no typed status") {
        block("fast_interval_seconds");
        const YuzuParam params[] = {{"fast_interval", "30"}, {"slow_interval", "120"}};
        const auto r = d.run(desc, "configure", params);
        const auto rows = rows_of(r.captured);
        CHECK(r.rc == 1);
        CHECK(row_with_prefix(rows, "error|fast_interval_seconds could not be saved").has_value());
        CHECK_FALSE(row_with_prefix(rows, "partial|").has_value());
        CHECK_FALSE(row_with_prefix(rows, "config|fast_interval_seconds").has_value());
        CHECK_FALSE(row_with_prefix(rows, "status|ok").has_value());
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNDECLARED);
        CHECK_FALSE(stored("slow_interval_seconds") == std::optional<std::string>{"120"});
        unblock();
    }

    SECTION("a later write failing lists what persisted before the error, and types the reply "
            "PARTIAL") {
        block("slow_interval_seconds");
        const YuzuParam params[] = {{"fast_interval", "30"}, {"slow_interval", "120"}};
        const auto r = d.run(desc, "configure", params);
        const auto rows = rows_of(r.captured);
        CHECK(r.rc == 1);
        const auto applied = line_index(rows, "config|fast_interval_seconds|30");
        const auto partial = line_index(rows, "partial|applied|fast_interval_seconds");
        const auto error = line_index(rows, "error|slow_interval_seconds could not be saved");
        REQUIRE(applied != std::string::npos);
        REQUIRE(partial != std::string::npos);
        REQUIRE(error != std::string::npos);
        CHECK(applied < partial);
        CHECK(partial < error);
        CHECK(r.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(r.result_provenance == "echo:configure_partial_commit");
        CHECK_FALSE(row_with_prefix(rows, "status|ok").has_value());
        // A failed call does not re-register triggers: the saved interval is live only after a
        // restart or a call that succeeds (documented in the manual and README).
        CHECK_FALSE(row_with_prefix(rows, "trigger|echo.fast|re-registered").has_value());
        // The saved key really is saved; the one that failed is not.
        CHECK(stored("fast_interval_seconds") == std::optional<std::string>{"30"});
        CHECK_FALSE(stored("slow_interval_seconds") == std::optional<std::string>{"120"});
        unblock();
    }

    SECTION("a source toggle that took effect is listed too, ahead of a later failed write") {
        block("process_stabilization_exclusions");
        const YuzuParam params[] = {{"service_enabled", "false"},
                                    {"process_stabilization_exclusions", R"(["chrome.exe"])"}};
        const auto r = d.run(desc, "configure", params);
        const auto rows = rows_of(r.captured);
        CHECK(r.rc == 1);
        const auto partial = line_index(rows, "partial|applied|service_enabled");
        const auto error =
            line_index(rows, "error|process_stabilization_exclusions could not be saved");
        REQUIRE(partial != std::string::npos);
        REQUIRE(error != std::string::npos);
        CHECK(partial < error);
        CHECK(r.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(stored("service_enabled") == std::optional<std::string>{"false"});
        CHECK_FALSE(stored("process_stabilization_exclusions").has_value());
        unblock();
    }
}


TEST_CASE("echo plugin: purge_source reports a stopped sweep and a pinned log in its reply and "
          "its typed status",
          "[echo][local_dispatcher][purge]") {
    // The reply line and the typed status are the plugin's own wiring over EchoDatabase::
    // purge_source (whose PurgeResult the store cases pin), so they are read here through the
    // loaded plugin. No sleep, no thread: the sweep's stop is the agent latch, raised for a scope,
    // and the busy checkpoint is a reader on a second connection.
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_local_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;

    const auto db_path = dir_guard.path / "echo.db";
    set_echo_config(db_path, "process_enabled", "false"); // the purge needs a paused source
    const YuzuParam params[] = {{"source", "process"}};
    const auto reply_of = [](const yuzu::agent::LocalDispatcher::Result& r) {
        const auto rows = rows_of(r.captured);
        REQUIRE(rows.size() == 1);
        return nlohmann::json::parse(rows[0]);
    };

    SECTION("a stop request: both pending, the dictionary wins, nothing counted as starved") {
        {
            const StopLatch stop;
            const auto r = d.run(desc, "purge_source", params);
            CHECK(r.rc == 0);
            const auto reply = reply_of(r);
            CHECK(reply.at("source") == "process");
            CHECK(reply.at("status") == "purged");
            CHECK(reply.at("dictionary_pending") == true);
            CHECK(reply.at("wal_checkpoint_pending") == true);
            CHECK(r.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
            CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
            CHECK(r.result_provenance == "echo:purge_dictionary_pending");
        }
        CHECK(plugin_status_value(d, desc, "dict_gc_starved_total") ==
              std::optional<std::string>{"0"});

        // The same purge once the stop is gone finishes both halves and declares nothing partial.
        const auto rerun = d.run(desc, "purge_source", params);
        CHECK(rerun.rc == 0);
        const auto reply = reply_of(rerun);
        CHECK(reply.at("dictionary_pending") == false);
        CHECK(reply.at("wal_checkpoint_pending") == false);
        CHECK(rerun.result_status == YUZU_RESULT_STATUS_UNDECLARED);
    }

    SECTION("a reader that pins the log: only the checkpoint is pending") {
        // A write through a second connection leaves frames in the log; a reader that begins on
        // them holds a read mark, and the purge's TRUNCATE checkpoint (busy timeout 0) cannot
        // reset the log. The owner closes the reader on every path.
        set_echo_config(db_path, "yuzu_test_pin", "1");
        {
            yuzu::test::SqliteHandleOwner<sqlite3> reader;
            REQUIRE(sqlite3_open_v2(db_path.string().c_str(), &reader.db, SQLITE_OPEN_READONLY,
                                    nullptr) == SQLITE_OK);
            REQUIRE(sqlite3_exec(reader.db, "BEGIN; SELECT COUNT(*) FROM echo_config;", nullptr,
                                 nullptr, nullptr) == SQLITE_OK);

            const auto r = d.run(desc, "purge_source", params);
            CHECK(r.rc == 0);
            const auto reply = reply_of(r);
            CHECK(reply.at("dictionary_pending") == false);
            CHECK(reply.at("wal_checkpoint_pending") == true);
            CHECK(r.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
            CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
            CHECK(r.result_provenance == "echo:purge_wal_pending");
        }
        const auto rerun = d.run(desc, "purge_source", params);
        CHECK(rerun.rc == 0);
        CHECK(reply_of(rerun).at("wal_checkpoint_pending") == false);
        CHECK(rerun.result_status == YUZU_RESULT_STATUS_UNDECLARED);
    }
}


TEST_CASE("echo plugin: a rollup pass on an over-budget legacy database evicts to the byte target, "
          "converts it to incremental auto_vacuum and publishes the result",
          "[echo][local_dispatcher][budget]") {
    // The public-path proof of the plugin-owned budget lifecycle (enforce_budget, the conversion
    // gate and the post-pass hygiene that do_rollup runs), which the run_budget cases cannot
    // reach. The loaded plugin is driven through the frozen C ABI, so a test has no seam to shrink
    // the thresholds: this uses the production constants (a 32 MiB budget leaves a 16 MiB data
    // target; the conversion wants a 32 MiB freelist) and pays for it in disk, about 55 MiB in the
    // temp directory. The data is sized past the 32 MiB budget itself (not only its 16 MiB data
    // target) so that `budget_over_bytes` is non-zero before any pass has run. No clock or timing
    // assertion, no process. Measured at 0.54 s with `yuzu_agent_tests --durations=yes` on an
    // Apple M4 (the writes are page-sized zeroblobs on one WAL connection, and three passes run:
    // one that can evict nothing, one the retention clock guard skips, then the evicting one that
    // also runs the conversion VACUUM); at
    // the 3-6x I/O amplification the shared CI runners show under load that is two to three
    // seconds.
    constexpr std::int64_t kMiB = 1024 * 1024;
    constexpr std::int64_t kMinBudget = 32 * kMiB;

    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_budget_rollup_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    const auto db_path = dir_guard.path / "echo.db";

    // A database as an older build left it: auto_vacuum none, and 16 MiB of pages the plugin will
    // find free once the pad rows are deleted below (the evicted rows add to them).
    (void)raw_sql(db_path,
                  "PRAGMA auto_vacuum=0; CREATE TABLE yuzu_test_pad(x BLOB);"
                  "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 16) "
                  "INSERT INTO yuzu_test_pad SELECT zeroblob(1048576) FROM n;");

    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;

    // Thirty-four ~1 MiB hourly service rows (each carries a 1 MiB last_binary_path), 49 to 82
    // hours old -- past the 48 h floor: 34 MiB of data, over the 32 MiB budget and the 16 MiB
    // target. Plus one small row 47 hours old, which the 48 h floor must keep. Then free the pad,
    // so the file is mostly free pages.
    const auto now = static_cast<std::int64_t>(std::time(nullptr));
    (void)raw_sql(
        db_path,
        std::format("WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < 33) "
                    "INSERT INTO service_hourly_r (hour_ts,name_id,last_binary_path) "
                    "SELECT {0} - 49 * 3600 - i * 3600, i, hex(zeroblob(524288)) FROM n;"
                    "INSERT INTO service_hourly_r (hour_ts,name_id) VALUES ({0} - 47 * 3600, 99);"
                    "DELETE FROM yuzu_test_pad;",
                    now));

    const std::string budget_text = std::to_string(kMinBudget);
    const YuzuParam budget_param[] = {{"db_budget_bytes", budget_text.c_str()}};
    REQUIRE(d.run(desc, "configure", budget_param).rc == 0);

    // Before the pass: nothing evicted, the legacy file is not incremental, and it is over target.
    const auto size_before = plugin_status_value(d, desc, "db_size_bytes");
    REQUIRE(size_before.has_value());
    CHECK(std::stoll(*size_before) > kMinBudget - 16 * kMiB);
    CHECK(plugin_status_value(d, desc, "budget_evicted_hourly_rows_total").value_or("<absent>") ==
          "0");
    CHECK(plugin_status_value(d, desc, "db_auto_vacuum") == std::optional<std::string>{"none"});
    // The overage is measured when asked, not cached from a pass: this database is over its
    // budget before any pass has ever run (a gauge that starts at 0 would hide it).
    const auto over_before = plugin_status_value(d, desc, "budget_over_bytes");
    REQUIRE(over_before.has_value());
    CHECK(std::stoll(*over_before) > 0);

    // A pass that can take nothing still reports the overage and evicts nothing: pause service
    // (the exemption keeps its rows), so the only over-budget data is exempt.
    const YuzuParam pause_service[] = {{"service_enabled", "false"}};
    REQUIRE(d.run(desc, "configure", pause_service).rc == 0);
    REQUIRE(d.run(desc, "rollup").rc == 0);
    // Paused service rows are exempt: all 35 survive. The counter is NOT asserted as 0: any other
    // enabled source may hold hourly rows past the 48 h floor (the Windows netconn history
    // backfill does on a long-lived runner), and the pass rightly evicts those. What the pass
    // evicted is the baseline for the checks below.
    {
        const auto kept = raw_sql(db_path, "SELECT count(*) FROM service_hourly_r");
        REQUIRE(kept.size() == 1);
        CHECK(kept[0][0] == "35");
    }
    const auto evicted_total = [&] {
        return std::stoll(plugin_status_value(d, desc, "budget_evicted_hourly_rows_total")
                              .value_or("-1"));
    };
    const auto evicted_by_paused_pass = evicted_total();
    const auto over_paused = plugin_status_value(d, desc, "budget_over_bytes");
    REQUIRE(over_paused.has_value());
    CHECK(std::stoll(*over_paused) > 0);
    const YuzuParam resume_service[] = {{"service_enabled", "true"}};
    REQUIRE(d.run(desc, "configure", resume_service).rc == 0);

    // A pass whose retention step sees a clock-guard event skips the budget (a clock the guard
    // distrusts must not drive eviction). run_retention writes its anchor `retention_guard_last_pass`
    // on every pass; making that one write fail raises a guard failure with no decline. The WHEN
    // clause leaves the eviction counters' own echo_config writes alone, so a pass that did run
    // the budget would still evict, and the evicting pass below proves the skip was not a disarm.
    // The guard counters live in the plugin singleton and survive init/shutdown, so earlier cases in
    // this process may have moved them: the assertions are on the change this pass makes.
    const auto guard_value = [&](const std::string& line_prefix) -> std::int64_t {
        const auto line = row_with_prefix(rows_of(d.run(desc, "status").captured), line_prefix);
        return line ? std::stoll(line->substr(line_prefix.size())) : 0;
    };
    const auto skips_before = guard_value("retention_guard|__budget__|");
    const auto clock_failures_before = guard_value("retention_guard_failed|__clock_state__|");
    const auto failures_before = guard_value("retention_guard_failures_total|");
    const auto declines_before = guard_value("retention_guard_declines_total|");

    (void)raw_sql(db_path,
                  "CREATE TRIGGER yuzu_test_block_anchor_ins BEFORE INSERT ON echo_config "
                  "WHEN NEW.key = 'retention_guard_last_pass' "
                  "BEGIN SELECT RAISE(ABORT, 'blocked'); END;"
                  "CREATE TRIGGER yuzu_test_block_anchor_upd BEFORE UPDATE ON echo_config "
                  "WHEN NEW.key = 'retention_guard_last_pass' "
                  "BEGIN SELECT RAISE(ABORT, 'blocked'); END;");
    REQUIRE(d.run(desc, "rollup").rc == 0);
    // The skip is its own line and in neither total: one failure (the anchor write), no decline.
    CHECK(guard_value("retention_guard|__budget__|") == skips_before + 1);
    CHECK(guard_value("retention_guard_failed|__clock_state__|") == clock_failures_before + 1);
    CHECK(guard_value("retention_guard_failures_total|") == failures_before + 1);
    CHECK(guard_value("retention_guard_declines_total|") == declines_before);
    CHECK(evicted_total() == evicted_by_paused_pass);
    {
        const auto kept = raw_sql(db_path, "SELECT count(*) FROM service_hourly_r");
        REQUIRE(kept.size() == 1);
        CHECK(kept[0][0] == "35");
    }
    (void)raw_sql(db_path, "DROP TRIGGER yuzu_test_block_anchor_ins;"
                           "DROP TRIGGER yuzu_test_block_anchor_upd;");

    const auto pass = d.run(desc, "rollup");
    REQUIRE(pass.rc == 0);

    // The evicting pass ends with a TRUNCATE checkpoint, so the WAL file is empty (or gone); a
    // PASSIVE one would leave the pass's own writes in it.
    std::error_code wal_ec;
    const auto wal_size = fs::file_size(fs::path{db_path.string() + "-wal"}, wal_ec);
    CHECK((wal_ec || wal_size == 0));

    // Eviction ran on the public path and took the hourly rows (enforce_budget in do_rollup); there
    // is no raw-row counter to report.
    CHECK(evicted_total() >= evicted_by_paused_pass + 34);
    CHECK_FALSE(plugin_status_value(d, desc, "budget_evicted_raw_rows_total").has_value());
    // Only the 47 h row is left: the 48 h floor holds.
    const auto left = raw_sql(db_path, "SELECT count(*) FROM service_hourly_r");
    REQUIRE(left.size() == 1);
    CHECK(left[0][0] == "1");

    // The measured size dropped to within the budget and the overage is published as zero.
    const auto size_after = plugin_status_value(d, desc, "db_size_bytes");
    REQUIRE(size_after.has_value());
    CHECK(std::stoll(*size_after) < std::stoll(*size_before));
    CHECK(std::stoll(*size_after) <= kMinBudget);
    CHECK(plugin_status_value(d, desc, "budget_over_bytes") == std::optional<std::string>{"0"});

    // The conversion gate (maybe_vacuum_to_incremental in the same pass): data was under target and
    // the freelist large, so the one-off VACUUM ran, succeeded and cleared its deferral marker.
    CHECK(plugin_status_value(d, desc, "db_auto_vacuum") == std::optional<std::string>{"incremental"});
    const auto deferred =
        raw_sql(db_path, "SELECT value FROM echo_config WHERE key = 'auto_vacuum_deferred_at'");
    REQUIRE(deferred.size() == 1);
    CHECK(deferred[0][0] == "0");
}

namespace {

#ifdef _WIN32
using SockT = SOCKET;
using SockLen = int;
constexpr SockT kNoSock = INVALID_SOCKET;
constexpr int kShutWrite = SD_SEND; // half-close: send our FIN, keep the socket
void close_sock(SockT s) { ::closesocket(s); }
int last_os_error() { return ::WSAGetLastError(); }
bool is_timeout(int e) { return e == WSAETIMEDOUT; } // what a timed-out SO_RCVTIMEO recv reports
#else
using SockT = int;
using SockLen = socklen_t;
constexpr SockT kNoSock = -1;
constexpr int kShutWrite = SHUT_WR; // half-close: send our FIN, keep the socket
void close_sock(SockT s) { ::close(s); }
int last_os_error() { return errno; }
bool is_timeout(int e) { return e == EAGAIN || e == EWOULDBLOCK; } // a timed-out SO_RCVTIMEO recv
#endif

// "<call>: OS error <code>" for the socket call that just failed. Read the code before any other
// call can overwrite it; the text is what a failed `== ""` / `== "fin"` prints (standard rule 6).
std::string os_failure(const char* call) {
    return std::format("{}: OS error {}", call, last_os_error());
}

std::uint32_t current_pid() {
#ifdef _WIN32
    return static_cast<std::uint32_t>(::GetCurrentProcessId());
#else
    return static_cast<std::uint32_t>(::getpid());
#endif
}

// The tcp tier's rows for one loopback remote endpoint, every process's. The tier keeps neither the
// local port nor the pid, so the endpoint alone cannot single out a socket of this process: other
// sockets on the host can share it (#7872). The first tick of a fresh database diffs against an
// empty baseline, so every socket the host has open at that moment is recorded, live or closing,
// and one whose peer is 127.0.0.1:<port> is a row on the same endpoint. Such a socket is often
// unnamed: a closing socket no process owns any more (TIME_WAIT and the like), or one whose
// owner's descriptors this user cannot read. Port numbers are shared too: a closed connection's
// peer leaves a TIME_WAIT socket naming the port after the port itself is free to bind again, and
// on Linux an auto-bound connect can be handed a port this process still holds, for a different
// destination. Columns: process_name, then the comma-separated column list in `extra`, which is
// spliced into the SQL as written: a literal of the caller's, never a value from a row or the host.
std::vector<std::vector<std::string>> loopback_tcp_rows(const fs::path& db_path, int remote_port,
                                                        std::string_view extra = {}) {
    return raw_sql(db_path,
                   std::format("SELECT process_name{}{} FROM tcp_hourly WHERE remote_addr = "
                               "'127.0.0.1' AND remote_port = {} ORDER BY process_name",
                               extra.empty() ? "" : ", ", extra, remote_port));
}

// The rows a failed count prints, one per line, cells separated by '|'.
std::string dump_rows(const std::vector<std::vector<std::string>>& rows) {
    std::string out;
    for (const auto& row : rows) {
        for (const auto& cell : row)
            out += cell + "|";
        out += "\n";
    }
    return out;
}

// On Linux, the kernel's own lines naming the port (as either end), so a failed count shows each
// socket's state, local and peer endpoints, uid and inode (inode 0: no process owns it), which the
// tier does not keep. Elsewhere, and if the table cannot be read, a note saying so. It reads the
// whole table, so the cases call it only once a count has already gone wrong (`table_if`).
std::string socket_table_lines_for_port(int port) {
#ifdef __linux__
    std::ifstream in("/proc/net/tcp");
    if (!in)
        return "(/proc/net/tcp unreadable)\n";
    const auto needle = std::format(":{:04X} ", port);
    std::string line;
    std::string out;
    while (std::getline(in, line))
        if (line.find(needle) != std::string::npos)
            out += line + "\n";
    return out.empty() ? "(no /proc/net/tcp line names the port)\n" : out;
#else
    (void)port;
    return "(socket table not captured on this platform)\n";
#endif
}

// The socket table for the port when `wrong` is set, else nothing: the read is for a failure
// message, and Catch2 builds an INFO message whether or not an assertion then fails.
std::string table_if(bool wrong, int port) {
    return wrong ? socket_table_lines_for_port(port) : std::string{};
}

// Two ESTABLISHED loopback sockets owned by this process: a listener on 127.0.0.1 (kernel-chosen
// port, so no fixed port), a client connected to it and the accepted end. All in this thread, no
// process spawned: connect completes in the kernel before accept is called.
struct LoopbackPair {
    SockT listener{kNoSock};
    SockT client{kNoSock};
    SockT server{kNoSock};
    int listener_port{0};
    int client_port{0};

    LoopbackPair() = default;
    LoopbackPair(const LoopbackPair&) = delete;
    LoopbackPair& operator=(const LoopbackPair&) = delete;
    ~LoopbackPair() {
        for (const SockT s : {server, client, listener})
            if (s != kNoSock)
                close_sock(s);
    }

    // "" once the pair is established, else the call that failed and its OS code
    // ("bind: OS error 1"), so a failed `REQUIRE(pair.open() == "")` prints the cause.
    [[nodiscard]] std::string open() {
#ifdef _WIN32
        static const int winsock_rc = [] {
            WSADATA wsa;
            return ::WSAStartup(MAKEWORD(2, 2), &wsa); // returns the error code itself
        }();
        if (winsock_rc != 0)
            return std::format("WSAStartup: OS error {}", winsock_rc);
#endif
        std::string failure;
        const auto port_of = [&failure](SockT s) {
            sockaddr_in a{};
            SockLen len = sizeof a;
            if (::getsockname(s, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
                failure = os_failure("getsockname");
                return 0;
            }
            return static_cast<int>(ntohs(a.sin_port));
        };
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        if (::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1)
            return os_failure("inet_pton");
        listener = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listener == kNoSock)
            return os_failure("socket (listener)");
        if (::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0)
            return os_failure("bind");
        if (::listen(listener, 1) != 0)
            return os_failure("listen");
        listener_port = port_of(listener);
        if (!failure.empty())
            return failure;
        addr.sin_port = htons(static_cast<std::uint16_t>(listener_port));
        client = ::socket(AF_INET, SOCK_STREAM, 0);
        if (client == kNoSock)
            return os_failure("socket (client)");
        if (::connect(client, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0)
            return os_failure("connect");
        server = ::accept(listener, nullptr, nullptr);
        if (server == kNoSock)
            return os_failure("accept");
        client_port = port_of(client);
        return failure;
    }
};

// Blocks until the peer's FIN arrives (recv returns 0), which leaves this end in CLOSE_WAIT. A
// blocking kernel event, not a poll: nothing is sent on the pair, so 0 can only mean the FIN. The
// receive is bounded by `bound`, so a missing FIN is a "timeout" return, never a hang. The 5 s
// default is a failure deadline that only a missing FIN reaches, not a performance limit; the
// normal-path FIN latency is not recorded (#8234), so none is claimed. Recorded figures (macOS,
// 2026-11-18): with no FIN pending and a 50 ms bound the recv returned in 0.051 s; with the
// half-close removed from the closing_dedup case the 5 s deadline fired and the case failed as
// `"timeout" == "fin"`, the whole test process taking 6.2 s.
// Returns "fin" (recv == 0), "timeout" (the bound passed with nothing to read), or the failing call
// and its OS code ("setsockopt (SO_RCVTIMEO): OS error 9", "recv: unexpected data"), so a failed
// `== "fin"` prints the cause (standard rule 6).
std::string wait_for_peer_fin(SockT s, std::chrono::milliseconds bound = std::chrono::seconds{5}) {
    char buf[16];
#ifdef _WIN32
    const DWORD timeout_ms = static_cast<DWORD>(bound.count());
    if (::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms),
                     sizeof timeout_ms) != 0)
        return os_failure("setsockopt (SO_RCVTIMEO)");
    const int n = ::recv(s, buf, static_cast<int>(sizeof buf), 0);
#else
    timeval timeout{};
    timeout.tv_sec = static_cast<time_t>(bound.count() / 1000);
    timeout.tv_usec = static_cast<suseconds_t>((bound.count() % 1000) * 1000);
    if (::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) != 0)
        return os_failure("setsockopt (SO_RCVTIMEO)");
    const ssize_t n = ::recv(s, buf, sizeof buf, 0);
#endif
    if (n == 0)
        return "fin";
    if (n > 0)
        return "recv: unexpected data";
    const int err = last_os_error();
    if (is_timeout(err))
        return "timeout";
    return std::format("recv: OS error {}", err);
}

} // namespace

// The bounded receive's other half: the CLOSE_WAIT cases below only ever call wait_for_peer_fin with
// a FIN already sent, so deleting its timeout would fail none of them. Nothing is sent here, so the
// only way out of the recv is the timeout expiring (or an error, which this case reports as the
// failing call and OS code rather than as a timeout). This is the standard's permitted bounded
// negative wait (a "did not happen" can only be seen by waiting; a slow host can make it pass
// vacuously, never fail) and the bound is short. It requires the "timeout" outcome, never the
// elapsed time: Windows rounds a short SO_RCVTIMEO up. must_return_within turns a deleted timeout
// into a named exit instead of a hang to the shard timeout.
TEST_CASE("loopback: a receive with no FIN pending times out", "[echo][loopback_fin]") {
    LoopbackPair pair;
    REQUIRE(pair.open() == "");
    std::string outcome;
    yuzu::test::must_return_within(yuzu::test::kReturnBound, "wait_for_peer_fin with no FIN pending", [&] {
        outcome = wait_for_peer_fin(pair.server, std::chrono::milliseconds{50});
    });
    CHECK(outcome == "timeout");
    // A failing call reports itself and its OS code, never "timeout" (no socket is touched).
    CHECK(wait_for_peer_fin(kNoSock, std::chrono::milliseconds{50})
              .starts_with("setsockopt (SO_RCVTIMEO): OS error "));
}

TEST_CASE("echo plugin: status counts each source's finest tier and query and export "
          "read the hourly views as buckets",
          "[echo][local_dispatcher][tiers]") {
    // Roll-up is the only store, so there is no raw row to count or list: `status` reports the
    // finest tier's row count and its oldest bucket, and `query` / `export` return hour BUCKETS in
    // the old column shape (ts = the bucket start, action = bucket, snapshot_id = 0).
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_tiers_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    const auto db_path = dir_guard.path / "echo.db";
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;

    // Two process buckets (hours 100 and 101 of the epoch), written the way the fold writes them.
    (void)raw_sql(
        db_path,
        "INSERT INTO echo_dict (text) VALUES ('a.exe'), ('u'), ('p.exe');"
        "INSERT INTO process_hourly_r (hour_ts, name_id, user_id, parent_name_id, start_count, "
        "stop_count) VALUES "
        "(360000, (SELECT id FROM echo_dict WHERE text = 'a.exe'), "
        " (SELECT id FROM echo_dict WHERE text = 'u'), (SELECT id FROM echo_dict WHERE text = 'p.exe'), 2, 1),"
        "(363600, (SELECT id FROM echo_dict WHERE text = 'a.exe'), "
        " (SELECT id FROM echo_dict WHERE text = 'u'), (SELECT id FROM echo_dict WHERE text = 'p.exe'), 1, 0);");

    SECTION("status: rows and oldest bucket of the finest tier, under the one name") {
        CHECK(plugin_status_value(d, desc, "config|process_rows") == std::optional<std::string>{"2"});
        // The retired spelling of the row count, and the retired settings and counters, are gone.
        CHECK_FALSE(plugin_status_value(d, desc, "config|process_live_rows").has_value());
        CHECK_FALSE(plugin_status_value(d, desc, "retention_days").has_value());
        for (const char* key : {"config|usage_gap_count", "config|usage_gap_lost_events",
                                "config|usage_gap_last_ts", "config|usage_lag_events"})
            CHECK_FALSE(plugin_status_value(d, desc, key).has_value());
        CHECK(plugin_status_value(d, desc, "config|process_oldest_ts") ==
              std::optional<std::string>{"360000"});
        // A source with nothing folded reports 0 / 0, and the plain baseline table has its own key.
        CHECK(plugin_status_value(d, desc, "config|tcp_rows") == std::optional<std::string>{"0"});
        CHECK(plugin_status_value(d, desc, "config|tcp_oldest_ts") == std::optional<std::string>{"0"});
        // The per-boot netqual baseline lives in a plain table: the key is always reported, but
        // whether the collector has already written a row is up to the OS (Windows may have), so
        // only its presence and form are pinned.
        const auto boot_rows = plugin_status_value(d, desc, "config|netqual_boot_rows");
        REQUIRE(boot_rows.has_value());
        CHECK(!boot_rows->empty());
        CHECK(boot_rows->find_first_not_of("0123456789") == std::string::npos);
    }

    SECTION("query: one line per hour bucket, shaped like the old event rows") {
        const YuzuParam params[] = {{"type", "process"}, {"from", "0"}, {"to", "400000"}};
        const auto r = d.run(desc, "query", params);
        REQUIRE(r.rc == 0);
        const auto rows = rows_of(r.captured);
        REQUIRE(rows.size() == 3);
        CHECK(rows[0] == "360000|process|bucket|0|a.exe start=2 stop=1");
        CHECK(rows[1] == "363600|process|bucket|0|a.exe start=1 stop=0");
        CHECK(rows[2] == "total|2");
        // A window after both buckets is empty, and one that starts mid-hour still reaches the
        // bucket that began before it (a bucket is in range when it ends after `from`).
        const YuzuParam late[] = {{"type", "process"}, {"from", "400000"}, {"to", "500000"}};
        CHECK(rows_of(d.run(desc, "query", late).captured) == std::vector<std::string>{"total|0"});
        const YuzuParam mid[] = {{"type", "process"}, {"from", "361000"}, {"to", "400000"}};
        CHECK(rows_of(d.run(desc, "query", mid).captured).size() == 3); // 361000 is inside bucket 360000
        const YuzuParam second[] = {{"type", "process"}, {"from", "364000"}, {"to", "400000"}};
        const auto only_second = rows_of(d.run(desc, "query", second).captured);
        REQUIRE(only_second.size() == 2); // the 363600 bucket and the total
        CHECK(only_second[0].rfind("363600|process|bucket|0|", 0) == 0);
    }

    SECTION("export: JSON rows carry ts, snapshot_id 0 and action bucket beside the tier columns") {
        const YuzuParam params[] = {{"type", "process"}, {"from", "0"}, {"to", "400000"}};
        const auto r = d.run(desc, "export", params);
        REQUIRE(r.rc == 0);
        const auto j = nlohmann::json::parse(r.captured);
        REQUIRE(j.is_array());
        REQUIRE(j.size() == 2);
        CHECK(j[0]["ts"] == "360000");
        CHECK(j[0]["snapshot_id"] == "0");
        CHECK(j[0]["action"] == "bucket");
        CHECK(j[0]["name"] == "a.exe");
        CHECK(j[0]["start_count"] == "2");
        CHECK(j[1]["start_count"] == "1");
    }
}

TEST_CASE("echo plugin: a polled tcp row is named by the process source, and stays unnamed once "
          "that source is paused",
          "[echo][local_dispatcher][pidname]") {
    // The poll legs set a socket's pid but never its process name, so on this host the only thing
    // that names a stored tcp row is the plugin's pid -> name map (filled from the process poll).
    // That map is plugin-private behind the frozen C ABI, hence the public path: a real socket
    // pair owned by this process, one `collect_fast`, and a read of what the hourly tcp tier stored.
    //
    // Why real loopback sockets (the test-efficiency rule asks for the justification): the only
    // input `collect_fast` takes through the frozen ABI is the OS socket table itself. There is no
    // seam to hand the loaded .dylib/.so/.dll a fixture connection list (the collector is a free
    // function the plugin calls directly), so the one way to put a row with THIS pid in front of
    // the poll leg is to own a socket. Loopback is the cheapest such socket: no network, no DNS
    // for its own addresses (the collector skips 127.0.0.1), kernel-chosen ports, torn down with
    // the pair. The remaining host dependence is the collector's reverse-DNS pass over whatever
    // OTHER sockets the host has open, bounded by its 3 s per-snapshot budget (the plugin has no
    // switch to turn it off). The poll leg is the path for an unprivileged macOS user and for
    // Linux and Windows always; as root on macOS the nstat stream becomes the primary tcp source
    // and bypasses the poll leg, so the case is skipped there rather than asserting on a path
    // the host would not take.
#ifdef __APPLE__
    if (::geteuid() == 0) {
        SKIP("running as root on macOS: nstat is the primary tcp source and the poll leg under "
             "test is bypassed");
    }
#endif
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_pidname_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;
    const auto db_path = dir_guard.path / "echo.db";

    // The name the process enumeration reports for this very process: what the poll seeds the map
    // with, so it is the name a correctly named row must carry.
    std::string expected;
    for (const auto& p : yuzu::agent::enumerate_processes())
        if (p.pid == current_pid())
            expected = p.name;
    if (expected.empty()) {
        // A sandbox or container that denies process listing: the poll could not have named
        // this process either, so the case has nothing to check. Same idiom as the root skip.
        SKIP("process enumeration cannot name this process (restricted environment)");
    }

    // The client end of a pair: its remote port is the listener's. The listening socket itself
    // folds into the same tier as remote_addr='*', so the read takes the loopback address only,
    // which also leaves out any other address's row on the same port. The tier keeps no pid or
    // local port: the process name is the key that carries the attribution, and other sockets on
    // the host can share the endpoint (`loopback_tcp_rows`), so the legs count rows by name rather
    // than all rows on the endpoint (#7872).
    const auto rows_named = [](const std::vector<std::vector<std::string>>& rows,
                               std::string_view name) {
        return std::ranges::count_if(rows, [&](const auto& row) { return row[0] == name; });
    };

    LoopbackPair first;
    REQUIRE(first.open() == "");
    {
        const auto r = d.run(desc, "collect_fast");
        INFO(r.captured);
        const auto rows = loopback_tcp_rows(db_path, first.listener_port);
        const auto named = rows_named(rows, expected);
        INFO("rows for remote_port " << first.listener_port << ":\n"
                                     << dump_rows(rows) << "socket table:\n"
                                     << table_if(named != 1, first.listener_port));
        CHECK(named == 1);
    }

    // A confirmed disable forgets the map: a socket opened afterwards is stored unnamed rather
    // than under a name the paused source would no longer have learned.
    // The session records the pause first and restores the source (and ticks it once) on every
    // exit path, so a failed REQUIRE cannot leave the process singleton paused.
    session.pause_source("process", "collect_fast");
    LoopbackPair second;
    REQUIRE(second.open() == "");
    {
        const auto r = d.run(desc, "collect_fast");
        INFO(r.captured);
        // Every socket is unnamed now, so another socket on the endpoint folds into the same
        // unnamed row; one the map had named under this process's name is the failure. The unnamed
        // count therefore cannot tell this socket's row from another socket's: the leg's claim is
        // the second check, that nothing on the endpoint carries the forgotten name.
        const auto rows = loopback_tcp_rows(db_path, second.listener_port);
        const auto unnamed = rows_named(rows, "");
        const auto named = rows_named(rows, expected);
        INFO("rows for remote_port " << second.listener_port << ":\n"
                                     << dump_rows(rows) << "socket table:\n"
                                     << table_if(unnamed != 1 || named != 0, second.listener_port));
        CHECK(unnamed == 1);
        CHECK(named == 0);
    }

    // The unwind the restore above exists for, taken on purpose: a second session pauses the source
    // and a thrown local type leaves its scope, the same unwind a failed REQUIRE causes. Its
    // destructor must put the flag back and shut the plugin down (bounded) without terminating.
    // The paused flag is asserted BEFORE the throw, so the final read is not vacuous.
    session.shutdown();
    struct Unwound {};
    try {
        EchoSession unwound{desc, dir_guard.path, *kv};
        unwound.pause_source("process", "collect_fast");
        REQUIRE(plugin_status_value(unwound.d, desc, "config|process_enabled") ==
                std::optional<std::string>{"false"});
        throw Unwound{};
    } catch (const Unwound&) {
    }
    const auto restored = raw_sql(db_path, "SELECT value FROM echo_config WHERE key = 'process_enabled'");
    REQUIRE(restored.size() == 1);
    CHECK(restored[0][0] == "true");
}

TEST_CASE("echo plugin: a closing tcp socket whose insert failed is recorded on the next tick, not "
          "lost to the hourly de-duplication",
          "[echo][local_dispatcher][closing_dedup]") {
    // A socket first seen already closing is recorded once per hour per (process, remote). The
    // hour's seen-set must advance only when the rows commit: a tick whose insert fails persists
    // neither the rows nor the baseline, so the next tick re-derives the same first sighting and
    // must still record it. A seen-set committed before the insert would swallow that row for the
    // rest of the hour. The set is plugin-private behind the frozen C ABI, so the case drives the
    // public path: an accepted socket in CLOSE_WAIT, a trigger that fails the first tick's insert,
    // then a second tick.
    //
    // Real loopback sockets, as in the process-name case above: the only input collect_fast takes
    // is the OS socket table, and a socket pair owned by this process is the cheapest way to put a
    // closing socket in front of it. No process, no timing assumption (the CLOSE_WAIT state is
    // reached by a recv for the peer's FIN, bounded at 5 s so a missing FIN fails the case rather
    // than hanging it). The client is half-closed, not closed: it sends its FIN but this process
    // keeps the client socket, and with it the port, for the whole case.
    //
    // The row is this process's row on the endpoint, not every row on it. Other sockets on the host
    // can name the same remote endpoint (`loopback_tcp_rows`), and this first tick diffs against an
    // empty baseline, so each of them is a row too: on loaded shared runners an unnamed one was
    // the second row of #7872. A socket of ANOTHER process with this binary's name whose peer is
    // 127.0.0.1:<client port> folds into this very row (a parallel shard of this binary accepting a
    // loopback connection from that port number, which on Linux an auto-bound connect can share),
    // so the row's count is checked to be at least one, not exactly one; such a socket can also
    // supply the row when this socket's own was lost (a false green, as with any count). That one
    // diff of a socket first seen closing yields one event is the synthetic diff cases' to prove
    // ("closing-state rule matrix", test_echo_diff.cpp); that the retry tick records the row once,
    // not twice, is checked by no case now.
    //
    // Limits. The plugin's hourly set belongs to the loaded plugin, not to this database: while
    // the library stays mapped (on Linux it does) it outlives this session, so an earlier echo
    // tick in this process and hour that admitted this row's key would leave the row unrecorded
    // here (a false red). And the set clears itself when the hour changes and when it is full
    // (20,000 keys), so a clear between the two ticks lets this case pass even if a failed insert
    // consumed the key (a false green).
    //
    // As root on macOS the nstat stream is the
    // primary tcp source and bypasses the poll leg under test, so the case is skipped there.
#ifdef __APPLE__
    if (::geteuid() == 0) {
        SKIP("running as root on macOS: nstat is the primary tcp source and the poll leg under "
             "test is bypassed");
    }
#endif
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_closing_dedup_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;
    const auto db_path = dir_guard.path / "echo.db";

    // The name the process enumeration reports for this very process: the poll names this
    // process's sockets with it, so it is what singles out this process's row. A sandbox or
    // container that denies process listing also denies the collector sight of this process's
    // sockets: nothing to check there. Same idiom as the process-name case.
    std::string own_name;
    for (const auto& p : yuzu::agent::enumerate_processes())
        if (p.pid == current_pid())
            own_name = p.name;
    if (own_name.empty()) {
        SKIP("process enumeration cannot name this process (restricted environment)");
    }

    // The accepted end becomes CLOSE_WAIT once the client closes and its FIN has arrived; that
    // end still has an fd here, so both the macOS fd walk and the Linux inode map keep it.
    LoopbackPair pair;
    REQUIRE(pair.open() == "");
    REQUIRE(::shutdown(pair.client, kShutWrite) == 0);
    REQUIRE(wait_for_peer_fin(pair.server) == "fin");

    // The accepted end's row: its remote port is the client's. A first sighting already closing
    // is recorded as a connection.
    // Read on the loopback address as well as the port, so no other address's row can match.
    const auto endpoint_rows = [&] {
        return loopback_tcp_rows(db_path, pair.client_port, "connect_count");
    };

    (void)raw_sql(db_path, "CREATE TRIGGER yuzu_test_block_tcp BEFORE INSERT ON tcp_hourly_r "
                           "BEGIN SELECT RAISE(ABORT, 'blocked'); END;");
    {
        const auto r = d.run(desc, "collect_fast");
        INFO(r.captured);
        CHECK(r.rc == 1);
    }
    // Every row on the endpoint, not only this process's: the trigger refuses every insert, so the
    // failed tick can have stored none at all.
    CHECK(endpoint_rows().empty());
    (void)raw_sql(db_path, "DROP TRIGGER yuzu_test_block_tcp;");

    {
        const auto r = d.run(desc, "collect_fast");
        INFO(r.captured);
        CHECK(r.rc == 0);
    }
    const auto rows = endpoint_rows();
    std::vector<std::vector<std::string>> own;
    for (const auto& row : rows)
        if (row[0] == own_name)
            own.push_back(row);
    {
        // Every row on the endpoint and, on Linux, the kernel's view of the port, so a recurrence
        // shows which sockets the rows came from (#7872).
        const bool counted = own.size() == 1 && !own[0][1].empty() && own[0][1] != "0" &&
                             own[0][1].find_first_not_of("0123456789") == std::string::npos;
        INFO("rows for remote_port " << pair.client_port << " (process_name|connect_count):\n"
                                     << dump_rows(rows) << "socket table:\n"
                                     << table_if(!counted, pair.client_port));
        REQUIRE(own.size() == 1);
        CHECK(counted);
    }

    // The half-closed client is still this process's and still on its port. A close_sock instead of
    // the half-close would free the port for another socket to bind (holding it does not stop every
    // sharing of the number, see `loopback_tcp_rows`), and getsockname on the closed socket would
    // fail.
    sockaddr_in local{};
    SockLen local_len = sizeof local;
    REQUIRE(pair.client != kNoSock);
    REQUIRE(::getsockname(pair.client, reinterpret_cast<sockaddr*>(&local), &local_len) == 0);
    CHECK(static_cast<int>(ntohs(local.sin_port)) == pair.client_port);
}

TEST_CASE("echo plugin: a query over a retired $X_Live name fails as an unknown table",
          "[echo][local_dispatcher][sql]") {
    // The sixteen raw capture tables are gone and no view answers for their names, so a stored
    // query, schedule or result-set producer gets an error, never an empty answer that reads as
    // "nothing happened". A query over a tier view still answers.
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_retired_sql_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;

    const YuzuParam retired[] = {{"sql", "SELECT * FROM $Process_Live"}};
    const auto r = d.run(desc, "sql", retired);
    CHECK(r.rc == 1);
    const auto rows = rows_of(r.captured);
    CHECK(row_with_prefix(rows, "error|unknown table: $Process_Live").has_value());
    CHECK_FALSE(row_with_prefix(rows, "__schema__").has_value());
    CHECK_FALSE(row_with_prefix(rows, "__total__").has_value());

    const YuzuParam live[] = {{"sql", "SELECT * FROM $Process_Hourly"}};
    const auto ok = d.run(desc, "sql", live);
    CHECK(ok.rc == 0);
    CHECK(row_with_prefix(rows_of(ok.captured), "__total__|0").has_value()); // empty, not an error
    CHECK(ok.result_status == YUZU_RESULT_STATUS_OK);
    CHECK(ok.result_completeness == YUZU_RESULT_COMPLETENESS_FULL);

    // Both replies end in the same total, but only one query reached SQLITE_DONE.
    (void)raw_sql(dir_guard.path / "echo.db",
                  "WITH RECURSIVE nums(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM nums WHERE n < 101) "
                  "INSERT INTO echo_config(key,value) SELECT 'test-row-' || n, 'a' FROM nums");
    const YuzuParam bad_alias[] = {{"sql", "SELECT 1 AS \"a|b\""}};
    const auto rejected = d.run(desc, "sql", bad_alias);
    REQUIRE(rejected.rc == 1);
    REQUIRE(rows_of(rejected.captured) == std::vector<std::string>{"error|SQL projection cannot be represented in Echo row output"});
    for (const char* cell : {"CAST(X'610062' AS TEXT)", "'a|b'",
                             "CAST(X'610a62' AS TEXT)", "CAST(X'0d5f5f736368656d615f5f' AS TEXT)", "'__schema__x'", "'__total__'", "'error'"}) {
        const auto sql = std::format("SELECT 'neighbor' AS name, 1 AS n UNION ALL SELECT {}, 2", cell);
        const YuzuParam params[] = {{"sql", sql.c_str()}};
        const auto reply = d.run(desc, "sql", params);
        REQUIRE(reply.rc == 0);
        REQUIRE(rows_of(reply.captured) == std::vector<std::string>{"__schema__|name|n", "neighbor|1", "__total__|2"});
        CHECK(reply.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(reply.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(reply.result_provenance == "echo:sql_row_unrepresentable");
    }

    const YuzuParam trailing_cr[] = {{"sql", "SELECT 'neighbor' AS name UNION ALL SELECT CAST(X'610d' AS TEXT)"}};
    const auto partial = d.run(desc, "sql", trailing_cr);
    REQUIRE(partial.rc == 0);
    CHECK(rows_of(partial.captured) == std::vector<std::string>{"__schema__|name", "neighbor", "__total__|2"});
    CHECK(partial.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);

    // LocalDispatcher invokes the real plugin and host output callback. The repaired
    // bytes remain readable, but the host must override the plugin's Full declaration.
    const YuzuParam invalid_utf8[] = {{"sql", "SELECT CAST(X'ff61' AS TEXT) AS name"}};
    const auto repaired = d.run(desc, "sql", invalid_utf8);
    REQUIRE(repaired.rc == 0);
    CHECK(row_with_prefix(rows_of(repaired.captured), "?a").has_value());
    CHECK(repaired.result_status == YUZU_RESULT_STATUS_OK);
    CHECK(repaired.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(repaired.result_provenance == "host:output_repaired");

    for (const int limit : {10000, 10001}) {
        const auto sql = std::format("SELECT a.value FROM echo_config a, echo_config b "
                                     "WHERE a.key LIKE 'test-row-%' AND b.key LIKE 'test-row-%' LIMIT {}", limit);
        const YuzuParam params[] = {{"sql", sql.c_str()}};
        const auto reply = d.run(desc, "sql", params);
        REQUIRE(reply.rc == 0);
        CHECK(row_with_prefix(rows_of(reply.captured), "__total__|") == "__total__|10000");
        CHECK(reply.result_status == (limit == 10000 ? YUZU_RESULT_STATUS_OK : YUZU_RESULT_STATUS_CONSTRAINED));
        CHECK(reply.result_completeness == (limit == 10000 ? YUZU_RESULT_COMPLETENESS_FULL : YUZU_RESULT_COMPLETENESS_PARTIAL));
        CHECK(reply.result_provenance == (limit == 10000 ? "" : "echo:sql_row_limit"));
    }
}

// #7290: the v10 roll-up migration failed. The plugin must LOAD (init succeeds), answer `status`
// with the reason, refuse everything else with the same error, publish the heartbeat tag the fleet
// gauge reads, leave the file exactly as found, and stop its retry thread promptly at shutdown
// (the first retry is a minute away; stop() must not wait it out). The offline -> online
// transition is not driven here: it needs the production 60 s first delay to be shortened, which
// would be a test-only knob in shipped code. The pure loop tests cover the retry mechanics.
TEST_CASE("echo plugin: a failed v10 migration loads Echo offline with the reason and shuts down promptly",
          "[echo][local_dispatcher][offline]") {
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_offline_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    const auto db_path = dir_guard.path / "echo.db";

    // A v9 file the roll-up migration cannot convert: a retired daily tier holding a bucket
    // stamped in milliseconds (outside years 0001-9999) beside the schema version marker.
    raw_sql(db_path,
            "CREATE TABLE echo_config (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');"
            "INSERT INTO echo_config VALUES ('schema_version', '9');"
            "CREATE TABLE process_daily (id INTEGER PRIMARY KEY AUTOINCREMENT, day_ts INTEGER NOT NULL "
            "DEFAULT 0, name TEXT NOT NULL DEFAULT '', user TEXT NOT NULL DEFAULT '', start_count "
            "INTEGER NOT NULL DEFAULT 0, stop_count INTEGER NOT NULL DEFAULT 0);"
            "INSERT INTO process_daily VALUES (NULL, 1793613600000, 'a', 'u', 3, 1);");

    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;
    // The bound derives from the first retry delay, taken from the header so it follows the
    // schedule: a shutdown that waits out the first back-off is exactly the regression this case
    // exists to catch, so the general 120 s bound would be too loose here. Half the delay, not the
    // whole: the back-off began when init returned, before shutdown() is called, so a shutdown that
    // waits it out returns slightly BEFORE a bound equal to the delay expires (measured with the
    // stop() wake-up removed: 2 of 4 runs at the full delay were not caught). It is passed
    // unscaled: this bound is the property under test, not a liveness backstop, and the first
    // back-off does not stretch under a sanitizer.
    session.shutdown_bound = yuzu::echo::open_retry_delay(1) / 2;

    const auto status = d.run(desc, "status");
    CHECK(status.rc == 1);
    const auto rows = rows_of(status.captured);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].rfind("error|", 0) == 0); // the server gates on a leading error|
    CHECK(rows[1] == "storage_state|offline|migration_failed");
    CHECK(kv->get("echo", "heartbeat.storage_offline") == std::optional<std::string>{"migration_failed"});

    // any other action refuses with the error line alone
    const auto fast = d.run(desc, "collect_fast");
    CHECK(fast.rc == 1);
    const auto fast_rows = rows_of(fast.captured);
    REQUIRE(fast_rows.size() == 1);
    CHECK(fast_rows[0].rfind("error|", 0) == 0);

    // shutdown ends the retry thread without waiting out its first back-off (the session bounds it
    // by half that delay, and ends the test process with a message if it is exceeded)
    session.shutdown();

    // the file is still the v9 database with the retired row intact
    CHECK(raw_sql(db_path, "SELECT value FROM echo_config WHERE key = 'schema_version'")[0][0] == "9");
    CHECK(raw_sql(db_path, "SELECT COUNT(*) FROM process_daily")[0][0] == "1");
}

// #6366: the v8 step flips the eight formerly opt-in sources' stored "false" to "true" once. This
// drives it through the real plugin init(): a file below v8 reads them enabled in `status` and is
// at the current schema version; a file already at v8 keeps an operator's "false".
TEST_CASE("echo plugin: init upgrades a pre-v8 database's formerly-off sources, and a v8 file keeps an opt-out",
          "[echo][local_dispatcher][upgrade]") {
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_v8_upgrade_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    const auto db_path = dir_guard.path / "echo.db";

    const auto seed = [&](const char* version) {
        raw_sql(db_path,
                "CREATE TABLE echo_config (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');"
                "INSERT INTO echo_config VALUES ('schema_version', '" + std::string{version} + "');"
                "INSERT INTO echo_config VALUES ('procperf_enabled', 'false');"
                "INSERT INTO echo_config VALUES ('netqual_enabled', 'false');");
        REQUIRE(raw_sql(db_path, "SELECT value FROM echo_config WHERE key = 'procperf_enabled'")[0][0] ==
                "false");
    };

    SECTION("a v7 file: the formerly-off sources read enabled and the file is at the current version") {
        seed("7");
        EchoSession session{desc, dir_guard.path, *kv};
        auto& d = session.d;
        const auto rows = rows_of(d.run(desc, "status").captured);
        CHECK(row_with_prefix(rows, "config|procperf_enabled|true").has_value());
        CHECK(row_with_prefix(rows, "config|netqual_enabled|true").has_value());
        CHECK(raw_sql(db_path, "SELECT value FROM echo_config WHERE key = 'schema_version'")[0][0] ==
              "10");
    }

    SECTION("a v8 file: an operator's false is kept") {
        seed("8");
        EchoSession session{desc, dir_guard.path, *kv};
        auto& d = session.d;
        const auto rows = rows_of(d.run(desc, "status").captured);
        CHECK(row_with_prefix(rows, "config|procperf_enabled|false").has_value());
        CHECK(row_with_prefix(rows, "config|netqual_enabled|false").has_value());
        CHECK(raw_sql(db_path, "SELECT value FROM echo_config WHERE key = 'schema_version'")[0][0] ==
              "10");
    }
}

TEST_CASE("echo plugin: a failing cursor source backs off on the real tick, and a changed "
          "slow_interval ends the back-off",
          "[echo][local_dispatcher][cursor][retry]") {
    // The back-off deadline is an absolute time computed from the tick period in force when the
    // tick failed. After a period change it is stale (hours out after 7200 s, then 30 s), so a
    // changed slow_interval must end every back-off; a re-assert of the same value keeps it.
    // The cursor read is made to fail by renaming the echo_cursor table from a second
    // connection: the source keeps its cursor (nothing is written) and the tick reports
    // capture_incomplete, then retry_backoff while the delay holds.
    const auto plugin_path = find_echo_plugin();
    if (plugin_path.empty()) {
        if (yuzu::test::get_env("MESON_BUILD_ROOT") != nullptr)
            FAIL("echo plugin library not found under meson test");
        WARN("echo plugin library not found -- skipping (run from the build root or via meson test)");
        return;
    }
    auto handle = yuzu::agent::PluginHandle::load(plugin_path);
    REQUIRE(handle.has_value());
    const auto* desc = handle->descriptor();
    REQUIRE(desc != nullptr);
    REQUIRE(desc->init != nullptr);

    yuzu::test::TempDir dir_guard{"yuzu_test_echo_cursor_backoff_"};
    std::error_code ec;
    fs::create_directories(dir_guard.path, ec);
    auto kv = yuzu::agent::KvStore::open(dir_guard.path / "kv_store.db");
    REQUIRE(kv.has_value());
    EchoSession session{desc, dir_guard.path, *kv};
    auto& d = session.d;

    const auto db_path = dir_guard.path / "echo.db";
    const auto configure = [&](const char* slow) {
        const YuzuParam p[] = {{"slow_interval", slow}};
        REQUIRE(d.run(desc, "configure", p).rc == 0);
    };
    const auto power_line = [&]() {
        const auto rows = rows_of(d.run(desc, "collect_slow").captured);
        return row_with_prefix(rows, "echo|collect_power|");
    };

    configure("7200");
    raw_sql(db_path, "ALTER TABLE echo_cursor RENAME TO echo_cursor_hidden");

    CHECK(power_line() == std::optional<std::string>{"echo|collect_power|0|capture_incomplete"});
    CHECK(power_line() == std::optional<std::string>{"echo|collect_power|0|retry_backoff"});
    const auto next_retry = [&] {
        return row_with_prefix(rows_of(d.run(desc, "status").captured),
                               "config|power_next_retry_at|");
    };
    CHECK(next_retry().has_value());

    SECTION("re-asserting the same interval keeps the back-off") {
        configure("7200");
        CHECK(power_line() == std::optional<std::string>{"echo|collect_power|0|retry_backoff"});
    }
    SECTION("a changed interval ends the back-off: the next tick retries") {
        configure("30");
        CHECK_FALSE(next_retry().has_value());
        CHECK(power_line() == std::optional<std::string>{"echo|collect_power|0|capture_incomplete"});
    }
}
