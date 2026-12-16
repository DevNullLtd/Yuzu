/**
 * test_bounded_store.cpp -- yuzu::agent::BoundedStore (ADR-3008) on real SQLite files in a
 * scratch directory, every SQLite call on the store's own worker thread in agent-core.
 *
 * Healthy calls get 30 s. A call that is meant to miss its deadline gets kMissed and is held on a
 * gate the test owns, so it cannot complete early; the gate shows that its job was taken. No test
 * depends on a slow or hung disk.
 *
 * TEST-EFFICIENCY JUSTIFICATION (disk, clock, thread creation): SQLite files, their locks and the
 * worker thread are the thing under test. Each case uses one small database.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/bounded_store.hpp>

#include "bounded_store_gate.hpp"
#include "bounded_store_seam.hpp" // agents/core/src
#include "test_bounded_return.hpp"
#include "test_helpers.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::BoundedStore;
using yuzu::agent::StoreLimits;
using yuzu::agent::StoreOpened;
using yuzu::agent::StoreOpenOptions;
using yuzu::agent::StoreResult;
using yuzu::agent::StoreStop;
using yuzu::agent::StoreValue;
using Seam = yuzu::agent::detail::BoundedStoreSeam;
using yuzu::agent::detail::StoreHooks;
using yuzu::test::Gate;
using yuzu::test::GateOpener;
using yuzu::test::Joined;
using yuzu::test::kHung;
using yuzu::test::kMissed;
using yuzu::test::must_return_within;

namespace {

constexpr StoreOpenOptions kCreate{.create = true};

/// An open nothing stops.
StoreOpened open_store(const std::string& path, StoreOpenOptions options,
                       std::chrono::milliseconds deadline) {
    StoreStop unused;
    return BoundedStore::open(path, options, deadline, unused);
}

struct CloseRaw {
    void operator()(sqlite3* db) const noexcept { sqlite3_close(db); }
};

/// Another connection to the file, holding its write lock until release().
struct WriteLock {
    std::unique_ptr<sqlite3, CloseRaw> db;
    explicit WriteLock(const std::string& path) {
        sqlite3* raw = nullptr;
        const int rc = sqlite3_open_v2(path.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr);
        db.reset(raw);
        REQUIRE(rc == SQLITE_OK);
        REQUIRE(sqlite3_exec(raw, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK);
    }
    bool release() {
        return sqlite3_exec(db.get(), "COMMIT", nullptr, nullptr, nullptr) == SQLITE_OK;
    }
};

/// A scratch directory spelled without links (macOS /var is one, and no_follow refuses links).
/// A case declares it first: it ends only after every worker it opened has exited, so no case
/// sees another's in the worker counts and no file is held when the directory is removed.
struct Scratch {
    yuzu::test::TempDir dir{"yuzu_test_bounded_store_"};
    std::filesystem::path root;
    std::vector<std::function<bool(std::chrono::milliseconds)>> exits;
    Scratch() {
        std::filesystem::create_directories(dir.path);
        root = std::filesystem::canonical(dir.path);
    }
    ~Scratch() {
        for (const auto& exited : exits)
            (void)exited(30s); // the stores, declared after this, are already gone
    }
    Scratch(const Scratch&) = delete;
    Scratch& operator=(const Scratch&) = delete;
    [[nodiscard]] std::string path(const char* name) const {
        const auto u8 = (root / name).u8string();
        return {u8.begin(), u8.end()};
    }
    [[nodiscard]] BoundedStore opened(const std::string& file, StoreOpenOptions options = kCreate) {
        StoreOpened out = open_store(file, options, 30s);
        INFO(out.error);
        REQUIRE(out.status == BoundedStatus::Completed);
        REQUIRE(out.sqlite_rc == SQLITE_OK);
        REQUIRE(out.store);
        exits.push_back(Seam::exit_waiter_for_test(*out.store));
        return std::move(*out.store);
    }
};

/// A copy of the default VFS whose database files stall the first write after `armed`, and count
/// the writes from then on. In WAL mode only a checkpoint writes the database. It outlives the
/// stores: a case declares it first.
struct StallingVfs {
    sqlite3_vfs vfs{};
    sqlite3_vfs* real = nullptr;
    sqlite3_io_methods io{};
    const sqlite3_io_methods* real_io = nullptr;
    std::shared_ptr<Gate> gate = std::make_shared<Gate>();
    std::atomic<bool> armed{false};
    std::atomic<bool> stall_open{false}; ///< the database open waits on the gate
    std::atomic<int> writes{0};
    static inline StallingVfs* current = nullptr;

    static int write(sqlite3_file* file, const void* data, int size, sqlite3_int64 at) {
        if (current->armed && current->writes++ == 0)
            current->gate->block();
        return current->real_io->xWrite(file, data, size, at);
    }
    static int open(sqlite3_vfs*, const char* name, sqlite3_file* file, int flags, int* out) {
        if (current->stall_open && (flags & SQLITE_OPEN_MAIN_DB))
            current->gate->block();
        const int rc = current->real->xOpen(current->real, name, file, flags, out);
        if (rc == SQLITE_OK && (flags & SQLITE_OPEN_MAIN_DB)) {
            current->real_io = file->pMethods;
            current->io = *file->pMethods;
            current->io.xWrite = &write;
            file->pMethods = &current->io;
        }
        return rc;
    }
    /// The default VFS of agent-core's SQLite for as long as this lives.
    struct Installed {
        StallingVfs& self;
        explicit Installed(StallingVfs& stalling) : self{stalling} {
            current = &self;
            self.real = Seam::default_vfs_for_test();
            self.vfs = *self.real;
            self.vfs.pNext = nullptr;
            self.vfs.zName = "yuzu_test_stall";
            self.vfs.xOpen = &open;
            Seam::register_default_vfs_for_test(self.vfs);
        }
        ~Installed() {
            Seam::register_default_vfs_for_test(*self.real);
            Seam::unregister_vfs_for_test(self.vfs);
        }
        Installed(const Installed&) = delete;
        Installed& operator=(const Installed&) = delete;
    };
    /// A store on `path` whose database file is this VFS's.
    BoundedStore opened(Scratch& scratch, const std::string& path) {
        const Installed installed{*this};
        return scratch.opened(path);
    }
};

constexpr StoreLimits kAll{.max_rows = 1000, .max_bytes = 1 << 20};

StoreResult run(BoundedStore& store, std::string_view sql, std::vector<StoreValue> params = {},
                StoreLimits limits = kAll) {
    return store.exec(sql, params, limits, 30s);
}

void ok(BoundedStore& store, std::string_view sql, std::vector<StoreValue> params = {}) {
    const StoreResult result = run(store, sql, std::move(params));
    INFO(sql << ": " << result.error);
    REQUIRE(result.status == BoundedStatus::Completed);
    REQUIRE(result.sqlite_rc == SQLITE_OK);
}

/// The first column of the first row, as an integer.
std::int64_t count(BoundedStore& store, std::string_view sql) {
    const StoreResult result = run(store, sql);
    REQUIRE(result.rows.size() == 1);
    return std::get<std::int64_t>(result.rows[0].at(0));
}

} // namespace

TEST_CASE("bounded store: open creates the file and close answers", "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    CHECK(std::filesystem::exists(scratch.root / "a.db"));
    const auto closed = store.close(30s);
    CHECK(closed.status == BoundedStatus::Completed);
    CHECK(closed.sqlite_rc == SQLITE_OK);
    CHECK(Seam::live_workers_for_test() == 0);
    CHECK(store.close(30s).status == BoundedStatus::Rejected);
}

TEST_CASE("bounded store: a path that cannot be opened answers its rc and leaves no worker",
          "[bounded_store][agent]") {
    Scratch scratch;
    for (const auto& [path, create] :
         {std::pair{scratch.path("missing/a.db"), true}, std::pair{scratch.path("a.db"), false},
          std::pair{std::string{}, true}, std::pair{scratch.path("a.db") + '\0', true}}) {
        const StoreOpened out = open_store(path, {.create = create}, 30s);
        CHECK(out.status == BoundedStatus::Completed);
        CHECK(out.sqlite_rc == SQLITE_CANTOPEN);
        CHECK(!out.error.empty());
        CHECK(!out.store);
        CHECK(Seam::live_workers_for_test() == 0);
    }
    CHECK(!std::filesystem::exists(scratch.root / "a.db"));
}

#ifndef _WIN32 // SQLite's Windows file layer has no link refusal (bounded_store.hpp)
TEST_CASE("bounded store: no_follow refuses a linked path", "[bounded_store][agent]") {
    Scratch scratch;
    std::filesystem::create_directory(scratch.root / "real");
    std::filesystem::create_directory_symlink(scratch.root / "real", scratch.root / "link");
    const std::string through = scratch.path("link/a.db");
    const StoreOpened refused = open_store(through, kCreate, 30s);
    CHECK(refused.sqlite_rc == SQLITE_CANTOPEN);
    CHECK(!refused.store);
    BoundedStore followed = scratch.opened(through, {.create = true, .no_follow = false});
    CHECK(std::filesystem::exists(scratch.root / "real" / "a.db"));
}
#endif

TEST_CASE("bounded store: destruction without close leaves no worker", "[bounded_store][agent]") {
    Scratch scratch;
    std::function<bool(std::chrono::milliseconds)> exited;
    {
        BoundedStore first = scratch.opened(scratch.path("a.db"));
        BoundedStore moved = std::move(first);
        CHECK(first.close(30s).status == BoundedStatus::Rejected); // moved from
        exited = Seam::exit_waiter_for_test(moved);
    }
    CHECK(exited(30s));
    CHECK(Seam::live_workers_for_test() == 0);
}

TEST_CASE("bounded store: after request_stop, calls are Rejected", "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    const auto exited = Seam::exit_waiter_for_test(store);
    store.request_stop();
    CHECK(store.close(30s).status == BoundedStatus::Rejected);
    CHECK(exited(30s));
}

TEST_CASE("bounded store: each value kind round-trips", "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    ok(store, "CREATE TABLE t(v)");
    const std::vector<StoreValue> values{
        std::monostate{}, std::int64_t{-9223372036854775807}, std::string{"a\0b", 3},
        std::string{},    std::vector<std::uint8_t>{0, 255},  std::vector<std::uint8_t>{}};
    for (const auto& value : values)
        ok(store, "INSERT INTO t VALUES(?1)", {value});
    const StoreResult read = run(store, "SELECT v FROM t ORDER BY rowid");
    CHECK(read.status == BoundedStatus::Completed);
    CHECK(!read.truncated);
    REQUIRE(read.rows.size() == values.size());
    for (std::size_t i = 0; i < values.size(); ++i) {
        INFO("value " << i);
        CHECK(read.rows[i].at(0) == values[i]);
    }
}

TEST_CASE("bounded store: the row cap and the byte cap set truncated", "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    ok(store, "CREATE TABLE t(v)");
    for (const char* v : {"aaaa", "bbbb", "cccc"})
        ok(store, "INSERT INTO t VALUES(?1)", {std::string{v}});
    const std::string_view all = "SELECT v FROM t ORDER BY rowid";
    const StoreResult rows = run(store, all, {}, {.max_rows = 2, .max_bytes = 100});
    CHECK(rows.truncated);
    CHECK(rows.rows.size() == 2);
    const StoreResult bytes = run(store, all, {}, {.max_rows = 10, .max_bytes = 11});
    CHECK(bytes.truncated);
    CHECK(bytes.rows.size() == 2);
    const StoreResult fits = run(store, all, {}, {.max_rows = 3, .max_bytes = 12});
    CHECK(!fits.truncated);
    CHECK(fits.rows.size() == 3);
    // A write with RETURNING is applied in full however few rows come back.
    const StoreResult cut =
        run(store, "UPDATE t SET v = 'z' RETURNING v", {}, {.max_rows = 1, .max_bytes = 100});
    CHECK(cut.truncated);
    CHECK(cut.sqlite_rc == SQLITE_OK);
    CHECK(count(store, "SELECT count(*) FROM t WHERE v = 'z'") == 3);
}

TEST_CASE("bounded store: only one statement runs, and errors carry SQLite's answer",
          "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    ok(store, "CREATE TABLE t(v UNIQUE)");
    ok(store, "INSERT INTO t VALUES(1); -- a comment ;");
    const auto refused = [&](std::string_view sql, int rc) {
        const StoreResult result = run(store, sql);
        INFO(sql);
        CHECK(result.status == BoundedStatus::Completed);
        CHECK(result.sqlite_rc == rc);
        CHECK(!result.error.empty());
        CHECK(result.rows.empty());
    };
    refused("INSERT INTO t VALUES(2); INSERT INTO t VALUES(3)", SQLITE_MISUSE);
    refused("INSERT INTO t VALUES(2); nonsense", SQLITE_MISUSE);
    refused("  -- nothing", SQLITE_MISUSE);
    refused(std::string_view{"SELECT 1\0; DELETE FROM t", 24}, SQLITE_MISUSE);
    refused("nonsense", SQLITE_ERROR);
    refused("INSERT INTO t VALUES(?1)", SQLITE_RANGE);
    refused("INSERT INTO t VALUES(1)", SQLITE_CONSTRAINT);
    refused("SELECT 1.5", SQLITE_MISMATCH);
    CHECK(count(store, "SELECT count(*) FROM t") == 1);
    // A refusal that comes from a result row is after the write.
    refused("UPDATE t SET v = 7 RETURNING 1.5", SQLITE_MISMATCH);
    CHECK(count(store, "SELECT v FROM t") == 7);
}

TEST_CASE("bounded store: autocommit reflects an open transaction, and closing rolls it back",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    {
        BoundedStore store = scratch.opened(path);
        ok(store, "CREATE TABLE t(v)");
        CHECK(run(store, "INSERT INTO t VALUES(1)").autocommit);
        CHECK(!run(store, "BEGIN IMMEDIATE").autocommit);
        CHECK(!run(store, "INSERT INTO t VALUES(2)").autocommit);
        REQUIRE(store.close(30s).status == BoundedStatus::Completed);
    }
    BoundedStore store = scratch.opened(path);
    CHECK(count(store, "SELECT count(*) FROM t") == 1);
}

// Hidden: the figure ADR-3008 D6 records for one call's hand-off to the worker and back.
TEST_CASE("bounded store: measure one call's round trip", "[.][bounded_store_measure]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    std::vector<double> ms;
    for (int i = 0; i < 2000; ++i) {
        const auto before = std::chrono::steady_clock::now();
        const StoreResult result = run(store, "SELECT 1");
        const std::chrono::duration<double, std::milli> took =
            std::chrono::steady_clock::now() - before;
        REQUIRE(result.status == BoundedStatus::Completed);
        ms.push_back(took.count());
    }
    std::sort(ms.begin(), ms.end());
    WARN("SELECT 1 over 2000 calls, ms: p50 " << ms[1000] << " p95 " << ms[1900] << " p99 "
                                              << ms[1980] << " worst " << ms.back());
}

TEST_CASE("bounded store: a statement the caller gave up on does not run, and its transaction "
          "rolls back",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    std::function<bool(std::chrono::milliseconds)> exited;
    {
        BoundedStore store = scratch.opened(path);
        ok(store, "CREATE TABLE t(v)");
        ok(store, "INSERT INTO t VALUES(1)");
        ok(store, "BEGIN IMMEDIATE");
        ok(store, "INSERT INTO t VALUES(2)");
        exited = Seam::exit_waiter_for_test(store);
        const auto gate = std::make_shared<Gate>();
        const GateOpener opener{gate};
        Seam::set_hooks_for_test(store, StoreHooks{.before = [gate] { gate->block(); }});
        StoreResult commit;
        must_return_within(kHung, "exec past its deadline",
                           [&] { commit = store.exec("COMMIT", {}, kAll, kMissed); });
        CHECK(gate->wait_entered());
        CHECK(commit.status == BoundedStatus::TimedOut);
        CHECK(commit.rows.empty());
        CHECK(run(store, "SELECT 1").status == BoundedStatus::Abandoned);
        CHECK(store.close(30s).status == BoundedStatus::Abandoned);
        CHECK(Seam::abandoned_workers_for_test() == 1);
    }
    REQUIRE(exited(30s));
    CHECK(Seam::abandoned_workers_for_test() == 0);
    CHECK(Seam::live_workers_for_test() == 0);
    BoundedStore again = scratch.opened(path);
    CHECK(count(again, "SELECT count(*) FROM t") == 1);
}

TEST_CASE("bounded store: a commit that landed before the caller gave up is kept, and the "
          "abandoned close leaves the WAL",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    const auto wal = scratch.root / "a.db-wal";
    {
        BoundedStore store = scratch.opened(path);
        ok(store, "PRAGMA journal_mode=WAL");
        ok(store, "CREATE TABLE t(v)");
        ok(store, "BEGIN IMMEDIATE");
        ok(store, "INSERT INTO t VALUES(1)");
        const auto exited = Seam::exit_waiter_for_test(store);
        const auto gate = std::make_shared<Gate>();
        const GateOpener opener{gate};
        Seam::set_hooks_for_test(store, StoreHooks{.after = [gate](int) { gate->block(); }});
        StoreResult commit;
        {
            Joined caller{[&] {
                must_return_within(kHung, "exec ended by request_stop",
                                   [&] { commit = store.exec("COMMIT", {}, kAll, 1h); });
            }};
            CHECK(gate->wait_entered()); // the commit has returned on the worker
            store.request_stop();        // the caller gives up on it
        }
        CHECK(commit.status == BoundedStatus::TimedOut);
        CHECK(run(store, "SELECT 1").status == BoundedStatus::Rejected);
        gate->open();
        REQUIRE(exited(30s));
        CHECK(std::filesystem::exists(wal)); // no checkpoint, so SQLite kept the log
    }
    {
        BoundedStore again = scratch.opened(path);
        CHECK(count(again, "SELECT count(*) FROM t") == 1);
        REQUIRE(again.close(30s).status == BoundedStatus::Completed);
    }
    CHECK(std::filesystem::file_size(wal) == 0); // a healthy close checkpoints and empties it
}

TEST_CASE("bounded store: a running statement is cut through the progress handler",
          "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    const auto exited = Seam::exit_waiter_for_test(store);
    const auto running = std::make_shared<Gate>();
    Seam::set_hooks_for_test(store, StoreHooks{.progress = [running] { running->enter(); }});
    StoreResult endless;
    {
        Joined caller{[&] {
            must_return_within(kHung, "endless exec ended by request_stop", [&] {
                endless =
                    store.exec("WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r) "
                               "SELECT count(*) FROM r",
                               {}, kAll, 1h);
            });
        }};
        CHECK(running->wait_entered()); // SQLite is executing it
        store.request_stop();
    }
    CHECK(endless.status == BoundedStatus::TimedOut);
    REQUIRE(exited(30s)); // only the interrupt ends this statement
    CHECK(Seam::live_workers_for_test() == 0);
    CHECK(Seam::abandoned_workers_for_test() == 0);
}

TEST_CASE("bounded store: wal_bytes is the log's size, absent distinct from zero",
          "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    ok(store, "CREATE TABLE t(v)"); // the default journal mode makes no -wal file
    auto size = store.wal_bytes(30s);
    CHECK(size.status == BoundedStatus::Completed);
    CHECK(size.error.empty());
    CHECK(!size.bytes);
    ok(store, "PRAGMA journal_mode=WAL");
    ok(store, "INSERT INTO t VALUES(1)");
    size = store.wal_bytes(30s);
    REQUIRE(size.bytes);
    CHECK(*size.bytes > 0);
    CHECK(*size.bytes == std::filesystem::file_size(scratch.root / "a.db-wal"));
    ok(store, "PRAGMA wal_checkpoint(TRUNCATE)");
    size = store.wal_bytes(30s);
    REQUIRE(size.bytes);
    CHECK(*size.bytes == 0);

    BoundedStore memory = scratch.opened(":memory:");
    CHECK(!memory.wal_bytes(30s).bytes);

    const auto exited = Seam::exit_waiter_for_test(store);
    const auto gate = std::make_shared<Gate>();
    {
        const GateOpener opener{gate};
        Seam::set_hooks_for_test(store, StoreHooks{.before = [gate] { gate->block(); }});
        yuzu::agent::StoreSize late;
        must_return_within(kHung, "wal_bytes past its deadline",
                           [&] { late = store.wal_bytes(kMissed); });
        CHECK(gate->wait_entered());
        CHECK(late.status == BoundedStatus::TimedOut);
        CHECK(!late.bytes);
        CHECK(store.wal_bytes(30s).status == BoundedStatus::Abandoned);
    }
    CHECK(exited(30s));
}

TEST_CASE("bounded store: a lock wait lasts busy_timeout_ms and answers SQLITE_BUSY",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    BoundedStore store = scratch.opened(path, {.create = true, .busy_timeout_ms = 3'600'000});
    BoundedStore brief = scratch.opened(path, {.busy_timeout_ms = 50});
    ok(store, "CREATE TABLE t(v)");
    WriteLock lock{path};
    StoreResult short_wait;
    must_return_within(kHung, "exec with a short busy timeout and a long deadline", [&] {
        short_wait = brief.exec("INSERT INTO t VALUES(1)", {}, kAll, 1h);
    });
    CHECK(short_wait.status == BoundedStatus::Completed);
    CHECK(short_wait.sqlite_rc == SQLITE_BUSY);
    // A lock released during the wait lets the statement through.
    const auto released = std::make_shared<bool>(false);
    Seam::set_hooks_for_test(store, StoreHooks{.busy = [&lock, released] {
                                 if (!*released)
                                     *released = lock.release();
                             }});
    ok(store, "INSERT INTO t VALUES(2)");
    CHECK(*released);
}

TEST_CASE("bounded store: a lock wait ends before the deadline and keeps the store",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    BoundedStore store = scratch.opened(path, {.create = true, .busy_timeout_ms = 3'600'000});
    ok(store, "CREATE TABLE t(v)");
    ok(store, "PRAGMA busy_timeout = 3600000"); // replaces SQLite's handler; has no effect here
    WriteLock lock{path};
    StoreResult result;
    must_return_within(kHung, "exec behind another connection's lock",
                       [&] { result = store.exec("INSERT INTO t VALUES(1)", {}, kAll, kMissed); });
    CHECK(result.status == BoundedStatus::Completed);
    CHECK(result.sqlite_rc == SQLITE_BUSY);
    REQUIRE(lock.release());
    CHECK(count(store, "SELECT count(*) FROM t") == 0);
}

TEST_CASE("bounded store: a write given up on during a lock wait never lands",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    {
        BoundedStore store = scratch.opened(path, {.create = true, .busy_timeout_ms = 3'600'000});
        ok(store, "CREATE TABLE t(v)");
        const auto exited = Seam::exit_waiter_for_test(store);
        WriteLock lock{path};
        const auto gate = std::make_shared<Gate>();
        const GateOpener opener{gate};
        Seam::set_hooks_for_test(store, StoreHooks{.busy = [gate] { gate->block(); }});
        StoreResult insert;
        {
            Joined caller{[&] {
                must_return_within(kHung, "waiting exec ended by request_stop", [&] {
                    insert = store.exec("INSERT INTO t VALUES(1)", {}, kAll, 1h);
                });
            }};
            CHECK(gate->wait_entered()); // the worker is waiting for the lock
            store.request_stop();
        }
        CHECK(insert.status == BoundedStatus::TimedOut);
        REQUIRE(lock.release()); // the lock is free before the worker looks again
        gate->open();
        REQUIRE(exited(30s));
    }
    BoundedStore again = scratch.opened(path);
    CHECK(count(again, "SELECT count(*) FROM t") == 0);
}

TEST_CASE("bounded store: only close() checkpoints; a stop or destruction leaves the WAL",
          "[bounded_store][agent]") {
    Scratch scratch;
    for (const bool stopped : {true, false}) {
        const char* name = stopped ? "stopped.db" : "destroyed.db";
        INFO(name);
        std::function<bool(std::chrono::milliseconds)> exited;
        {
            BoundedStore store = scratch.opened(scratch.path(name));
            ok(store, "PRAGMA journal_mode=WAL");
            ok(store, "CREATE TABLE t(v)");
            exited = Seam::exit_waiter_for_test(store);
            if (stopped)
                store.request_stop(); // idle: no call is running
        }
        REQUIRE(exited(30s));
        CHECK(std::filesystem::file_size(scratch.root / (std::string{name} + "-wal")) > 0);
    }
}

TEST_CASE("bounded store: a close that times out is Abandoned afterwards and leaves the WAL",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    {
        BoundedStore store = scratch.opened(path);
        ok(store, "PRAGMA journal_mode=WAL");
        ok(store, "CREATE TABLE t(v)");
        const auto exited = Seam::exit_waiter_for_test(store);
        const auto gate = std::make_shared<Gate>();
        {
            const GateOpener opener{gate};
            Seam::set_hooks_for_test(store, StoreHooks{.before = [gate] { gate->block(); }});
            yuzu::agent::StoreClosed closed;
            must_return_within(kHung, "close past its deadline",
                               [&] { closed = store.close(kMissed); });
            CHECK(gate->wait_entered());
            CHECK(closed.status == BoundedStatus::TimedOut);
            CHECK(store.close(30s).status == BoundedStatus::Abandoned);
        }
        REQUIRE(exited(30s));
    }
    // A checkpoint would leave the file in place but empty.
    CHECK(std::filesystem::file_size(scratch.root / "a.db-wal") > 0);
}

TEST_CASE("bounded store: open and close keep their deadlines", "[bounded_store][agent]") {
    Scratch scratch;
    const StoreOpened late = open_store(scratch.path("late.db"), kCreate, 0ms);
    CHECK(late.status == BoundedStatus::TimedOut);
    CHECK(!late.store);
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    CHECK(store.close(0ms).status == BoundedStatus::TimedOut);
    CHECK(store.close(30s).status == BoundedStatus::Completed); // nothing ran, so nothing ended
    // The late store has no exit waiter; its thread has only to see the stop.
    const auto until = std::chrono::steady_clock::now() + 30s;
    while (Seam::live_workers_for_test() != 0 && std::chrono::steady_clock::now() < until)
        std::this_thread::yield();
    CHECK(Seam::live_workers_for_test() == 0);
}

TEST_CASE("bounded store: a commit that fails at a truncated write's end is reported",
          "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    ok(store, "PRAGMA foreign_keys = ON");
    ok(store, "CREATE TABLE p(id INTEGER PRIMARY KEY)");
    ok(store, "CREATE TABLE c(p REFERENCES p(id) DEFERRABLE INITIALLY DEFERRED)");
    ok(store, "INSERT INTO p VALUES(1)");
    ok(store, "INSERT INTO c VALUES(1), (1)");
    // The reference is checked at the commit, which the cap reaches before the statement ends.
    const StoreResult cut =
        run(store, "UPDATE c SET p = 2 RETURNING p", {}, {.max_rows = 1, .max_bytes = 100});
    CHECK(cut.status == BoundedStatus::Completed);
    CHECK(cut.truncated);
    CHECK(cut.sqlite_rc == SQLITE_CONSTRAINT);
    CHECK(cut.rows.empty());
    CHECK(count(store, "SELECT count(*) FROM c WHERE p = 1") == 2);
}

TEST_CASE("bounded store: at the abandoned cap open answers Abandoned", "[bounded_store][agent]") {
    Scratch scratch;
    const auto gate = std::make_shared<Gate>();
    {
        const GateOpener opener{gate};
        for (int i = 0; i < 4; ++i) { // kMaxAbandonedStoreWorkers, as ADR-3008 states it
            BoundedStore store = scratch.opened(scratch.path("a.db"));
            Seam::set_hooks_for_test(store, StoreHooks{.before = [gate] { gate->block(); }});
            must_return_within(kHung, "exec on a store to be abandoned", [&] {
                CHECK(store.exec("SELECT 1", {}, kAll, kMissed).status == BoundedStatus::TimedOut);
            });
        }
        CHECK(Seam::abandoned_workers_for_test() == 4);
        const StoreOpened refused = open_store(scratch.path("a.db"), {}, 30s);
        CHECK(refused.status == BoundedStatus::Abandoned);
        CHECK(!refused.store);
    }
    // ~Scratch waits for the four workers; the next open is served once they have gone.
    for (const auto& exited : scratch.exits)
        REQUIRE(exited(30s));
    CHECK(Seam::abandoned_workers_for_test() == 0);
    BoundedStore again = scratch.opened(scratch.path("a.db"));
}

TEST_CASE("bounded store: the longest deadline is not an already spent one",
          "[bounded_store][agent]") {
    Scratch scratch;
    BoundedStore store = scratch.opened(scratch.path("a.db"));
    const StoreResult result = store.exec("SELECT 1", {}, kAll, std::chrono::milliseconds::max());
    CHECK(result.status == BoundedStatus::Completed);
    CHECK(result.rows.size() == 1);
}

TEST_CASE("bounded store: close checkpoints past an open transaction and reports a checkpoint "
          "that cannot finish",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    const auto wal = scratch.root / "a.db-wal";
    {
        BoundedStore store = scratch.opened(path);
        ok(store, "PRAGMA journal_mode=WAL");
        ok(store, "CREATE TABLE t(v)");
        ok(store, "BEGIN IMMEDIATE");
        ok(store, "INSERT INTO t VALUES(1)");
        const auto closed = store.close(30s);
        CHECK(closed.status == BoundedStatus::Completed);
        CHECK(closed.sqlite_rc == SQLITE_OK);
        CHECK(std::filesystem::file_size(wal) == 0);
    }
    BoundedStore store = scratch.opened(path);
    CHECK(count(store, "SELECT count(*) FROM t") == 0);
    ok(store, "INSERT INTO t VALUES(2)");
    const WriteLock lock{path};
    const auto closed = store.close(30s);
    CHECK(closed.status == BoundedStatus::Completed);
    CHECK(closed.sqlite_rc == SQLITE_BUSY);
}

TEST_CASE("bounded store: a close given up on during its checkpoint cuts it",
          "[bounded_store][agent]") {
    StallingVfs stalling;
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    {
        BoundedStore store = stalling.opened(scratch, path);
        ok(store, "PRAGMA journal_mode=WAL");
        ok(store, "CREATE TABLE t(v)");
        ok(store, "INSERT INTO t VALUES(zeroblob(40000))"); // many pages to checkpoint
        const auto exited = Seam::exit_waiter_for_test(store);
        {
            const GateOpener opener{stalling.gate};
            stalling.armed = true;
            yuzu::agent::StoreClosed closed;
            must_return_within(kHung, "close during a stalled checkpoint",
                               [&] { closed = store.close(kMissed); });
            CHECK(stalling.gate->wait_entered()); // the checkpoint is writing the database
            CHECK(closed.status == BoundedStatus::TimedOut);
        }
        REQUIRE(exited(30s));
    }
    CHECK(stalling.writes == 1); // nothing after the write that was already under way
    CHECK(std::filesystem::file_size(scratch.root / "a.db-wal") > 0);
    BoundedStore again = scratch.opened(path);
    CHECK(count(again, "SELECT length(v) FROM t") == 40000);
}

TEST_CASE("bounded store: a stop ends a wait in open and refuses a later one",
          "[bounded_store][agent]") {
    StallingVfs stalling;
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    StoreStop stop;
    StoreOpened waiting;
    {
        const StallingVfs::Installed installed{stalling};
        stalling.stall_open = true;
        const GateOpener opener{stalling.gate};
        {
            // An hour: only the stop can end this wait while the open is stalled.
            Joined caller{[&] {
                must_return_within(kHung, "open ended by its stop",
                                   [&] { waiting = BoundedStore::open(path, kCreate, 1h, stop); });
            }};
            CHECK(stalling.gate->wait_entered()); // the worker is inside the open
            stop.request();
        }
        CHECK(waiting.status == BoundedStatus::TimedOut);
        CHECK(!waiting.store);
    }
    const StoreOpened later = BoundedStore::open(path, kCreate, 30s, stop);
    CHECK(later.status == BoundedStatus::Rejected);
    CHECK(!later.store);
    // Neither store has an exit waiter; the threads have only to finish.
    const auto until = std::chrono::steady_clock::now() + 30s;
    while (Seam::live_workers_for_test() != 0 && std::chrono::steady_clock::now() < until)
        std::this_thread::yield();
    CHECK(Seam::live_workers_for_test() == 0);
}

TEST_CASE("bounded store: close checkpoints a store that ran no statement",
          "[bounded_store][agent]") {
    Scratch scratch;
    const std::string path = scratch.path("a.db");
    const auto wal = scratch.root / "a.db-wal";
    std::function<bool(std::chrono::milliseconds)> exited;
    {
        BoundedStore store = scratch.opened(path);
        ok(store, "PRAGMA journal_mode=WAL");
        ok(store, "CREATE TABLE t(v)");
        exited = Seam::exit_waiter_for_test(store);
    }
    REQUIRE(exited(30s));
    REQUIRE(std::filesystem::file_size(wal) > 0); // left by the destroyed store
    BoundedStore store = scratch.opened(path);
    const auto closed = store.close(30s);
    CHECK(closed.status == BoundedStatus::Completed);
    CHECK(closed.sqlite_rc == SQLITE_OK);
    CHECK(std::filesystem::file_size(wal) == 0);
}
