// PgPool tests (#1320 PR 1, F1 conditions ledger #2): acquire/release,
// exhaustion, failed construction, concurrent acquire + teardown, with_txn.

#include <catch2/catch_test_macros.hpp>

#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../scoped_env.hpp"
#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <fstream>
#include <future>
#include <iterator>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace yuzu::server::pg {

// Friend seam (pg_pool.hpp) for the "does not wait on the pool lock" case: takes the
// lease-path mutex so the test can hold it while another thread reads the breaker.
struct PgPoolTestAccess {
    static std::unique_lock<std::mutex> lock(const PgPool& pool) {
        return std::unique_lock<std::mutex>{pool.mu_};
    }
    // Runs the pool's single breaker-deadline write (the helper both the arm and the clear sites
    // go through) under the lock it requires, so a test can drive the clear without a live
    // database.
    static void set_connect_blocked_until(PgPool& pool,
                                          std::chrono::steady_clock::time_point t) {
        std::lock_guard lk{pool.mu_};
        pool.set_connect_blocked_until_locked(t);
    }
};

} // namespace yuzu::server::pg

using yuzu::server::pg::PgPoolTestAccess;

namespace {

bool select_1_works(PGconn* conn) {
    PgResult res{PQexec(conn, "SELECT 1")};
    return res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1;
}

// A conninfo that can never connect and uses no port: a libpq host that is an absolute path
// names a Unix-socket DIRECTORY, and this one is a salted per-call path (unique_temp_path,
// "yuzu_test_" prefix) that is never created, so the connect fails at once with "No such file or
// directory" on POSIX. No TCP port is involved, so two concurrent jobs on a shared runner cannot
// collide (CLAUDE.md, shared-identity runners). libpq connect-failure text ends in a newline.
// On Windows the same value is a drive path, expected to fail the same way (any refusal by that
// libpq build is still a failed connect); this has not been run on Windows from this tree.
// The path is single-quoted and `\` and `'` are escaped, so a temp directory with a space or a
// backslash cannot split the conninfo.
std::string unconnectable_conninfo() {
    std::string path = yuzu::test::unique_temp_path("yuzu_test_pg_").generic_string();
    std::string quoted;
    for (const char c : path) {
        if (c == '\\' || c == '\'')
            quoted.push_back('\\');
        quoted.push_back(c);
    }
    return "host='" + quoted + "' dbname=nope user=nobody connect_timeout=2";
}

} // namespace

TEST_CASE("PgPool acquire and release", "[pg][pool]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());

    SECTION("acquire yields a working connection") {
        auto lease = pool.acquire();
        REQUIRE(static_cast<bool>(lease));
        CHECK(select_1_works(lease.get()));
        CHECK(pool.in_use() == 1);
        CHECK(pool.open() == 1);
    }

    SECTION("released connections are reused, not reopened") {
        PGconn* first = nullptr;
        {
            auto lease = pool.acquire();
            REQUIRE(static_cast<bool>(lease));
            first = lease.get();
        }
        CHECK(pool.in_use() == 0);
        auto lease = pool.acquire();
        REQUIRE(static_cast<bool>(lease));
        CHECK(lease.get() == first);
        CHECK(pool.open() == 1);
    }

    SECTION("lease move transfers the return obligation") {
        auto a = pool.acquire();
        REQUIRE(static_cast<bool>(a));
        auto b = std::move(a);
        CHECK_FALSE(static_cast<bool>(a));
        CHECK(pool.in_use() == 1);
        b.reset();
        CHECK(pool.in_use() == 0);
        b.reset(); // idempotent
    }

    SECTION("a connection returned mid-transaction is rolled back") {
        {
            auto lease = pool.acquire();
            REQUIRE(static_cast<bool>(lease));
            PgResult begin{PQexec(lease.get(), "BEGIN")};
            REQUIRE(begin.ok());
        } // released without COMMIT/ROLLBACK
        auto lease = pool.acquire();
        REQUIRE(static_cast<bool>(lease));
        CHECK(PQtransactionStatus(lease.get()) == PQTRANS_IDLE);
    }
}

namespace {

std::string show_setting(PgPool& pool, const char* name) {
    auto lease = pool.acquire();
    if (!lease)
        return "no lease";
    PgResult r{PQexec(lease.get(), (std::string("SHOW ") + name).c_str())};
    return r.status() == PGRES_TUPLES_OK && PQntuples(r.get()) == 1 ? PQgetvalue(r.get(), 0, 0) : "?";
}

} // namespace

// A DSN `options` that sets OTHER settings used to switch the pool's two timeouts off, so a store on such a
// DSN waited on a lock or a statement for as long as the holder cared to (chaos run 8, #8842). The pool now
// puts its timeouts FIRST and the operator's `options` text AFTER them, unparsed: the server keeps the last
// value of a setting, so the operator's own timeout wins in any spelling and nothing is guessed from names.
// Kills: skipping the timeouts when `options` is set, dropping or reordering the operator's text, a trailing
// space (a pooler refuses it), a name
// check that mistakes a lookalike (`deadlock_timeout`, `application_name=lock_timeout_x`) for the setting,
// and a merge that loses a trailing backslash or the hyphen spelling.
TEST_CASE("PgPool: merge_pool_timeout_options puts the pool's timeouts first and the operator's text last",
          "[pool][options-merge]") {
    using yuzu::server::pg::merge_pool_timeout_options;
    // No operator text: exactly the pool's two settings and NO trailing space (PgBouncer refuses one).
    CHECK(merge_pool_timeout_options(30000, 10000, "") == "-c statement_timeout=30000 -c lock_timeout=10000");
    CHECK(merge_pool_timeout_options(30000, 10000, "-c search_path=a") ==
          "-c statement_timeout=30000 -c lock_timeout=10000 -c search_path=a");
    CHECK(merge_pool_timeout_options(0, 10000, "-c x=y") == "-c lock_timeout=10000 -c x=y");
    CHECK(merge_pool_timeout_options(30000, 0, "") == "-c statement_timeout=30000");
    // Both off: nothing to add, so the caller passes no `options` keyword and the operator's text stands.
    CHECK(merge_pool_timeout_options(0, 0, "-c x=y").empty());
    // A trailing backslash stays the last character of the operator's own text and swallows nothing.
    CHECK(merge_pool_timeout_options(30000, 10000, "-c application_name=x\\") ==
          "-c statement_timeout=30000 -c lock_timeout=10000 -c application_name=x\\");
    CHECK_FALSE(merge_pool_timeout_options(30000, 10000, "").ends_with(' '));
    CHECK_FALSE(merge_pool_timeout_options(30000, 10000, "-c x=y").ends_with(' '));
}

// The leader elector's dedicated connection opens through `connect_dedicated_with_timeouts`, so the timeouts it
// is bounded by are read back here on the very connection type it uses (the elector's own backend cannot be
// read from outside). Kills: an elector connect that skips the merge (a plain PQconnectdb applies only the DSN's
// own options), and a merge that loses the operator's text.
TEST_CASE("connect_dedicated_with_timeouts: the dedicated connection carries the timeouts and the operator's options",
          "[pg][pool][options-merge]") {
    YUZU_REQUIRE_PG_DB(db);
    using yuzu::server::pg::connect_dedicated_with_timeouts;
    const auto show = [](yuzu::server::pg::PgConn& c, const char* name) {
        PgResult r{PQexec(c.get(), (std::string("SHOW ") + name).c_str())};
        return r.status() == PGRES_TUPLES_OK && PQntuples(r.get()) == 1 ? std::string(PQgetvalue(r.get(), 0, 0))
                                                                         : std::string("?");
    };
    SECTION("a plain DSN gets both timeouts") {
        auto c = connect_dedicated_with_timeouts(db.dsn(), 30000, 10000);
        REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
        CHECK(show(c, "statement_timeout") == "30s");
        CHECK(show(c, "lock_timeout") == "10s");
    }
    SECTION("a DSN with other options keeps them and gets both timeouts") {
        auto c = connect_dedicated_with_timeouts(db.dsn() + " options='-c application_name=dedicated_probe'", 30000, 10000);
        REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
        CHECK(show(c, "application_name") == "dedicated_probe");
        CHECK(show(c, "statement_timeout") == "30s");
        CHECK(show(c, "lock_timeout") == "10s");
    }
    SECTION("an operator-named timeout wins, also as 0") {
        auto c = connect_dedicated_with_timeouts(db.dsn() + " options='-c lock_timeout=0 --statement-timeout=2500'", 30000, 10000);
        REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
        CHECK(show(c, "lock_timeout") == "0");
        CHECK(show(c, "statement_timeout") == "2500ms");
    }
    SECTION("PGOPTIONS counts") {
        yuzu::test::ScopedEnv env{"PGOPTIONS", "-c application_name=dedicated_env"};
        auto c = connect_dedicated_with_timeouts(db.dsn(), 30000, 10000);
        REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
        CHECK(show(c, "application_name") == "dedicated_env");
        CHECK(show(c, "lock_timeout") == "10s");
    }
}

TEST_CASE("PgPool: a DSN options string keeps its own settings and still gets the pool's timeouts",
          "[pg][pool][options-merge]") {
    YUZU_REQUIRE_PG_DB(db);
    const auto pool_with = [&](const std::string& dsn) {
        return PgPool{{.conninfo = dsn, .size = 2, .statement_timeout_ms = 7000, .lock_timeout_ms = 3000}};
    };
    SECTION("other settings in options: both pool timeouts apply, the operator's setting survives") {
        auto pool = pool_with(db.dsn() + " options='-c application_name=pool_merge_test'");
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "application_name") == "pool_merge_test");
        CHECK(show_setting(pool, "statement_timeout") == "7s");
        CHECK(show_setting(pool, "lock_timeout") == "3s");
    }
    SECTION("a timeout the operator names wins, the other stays the pool's") {
        auto pool = pool_with(db.dsn() + " options='-c lock_timeout=2500 -c application_name=pool_merge_test'");
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "lock_timeout") == "2500ms");
        CHECK(show_setting(pool, "statement_timeout") == "7s");
        CHECK(show_setting(pool, "application_name") == "pool_merge_test");
    }
    SECTION("an operator who named a timeout as 0 keeps it") {
        auto pool = pool_with(db.dsn() + " options='-c statement_timeout=0 -c lock_timeout=0'");
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "statement_timeout") == "0");
        CHECK(show_setting(pool, "lock_timeout") == "0");
    }
    SECTION("the long and hyphen spellings and any letter case count as the operator's setting") {
        auto pool = pool_with(db.dsn() + " options='--lock-timeout=0 -c STATEMENT_TIMEOUT=2500'");
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "lock_timeout") == "0");
        CHECK(show_setting(pool, "statement_timeout") == "2500ms");
    }
    SECTION("a lookalike name is not the operator's timeout and does not suppress the pool's") {
        auto pool = pool_with(db.dsn() + " options='-c deadlock_timeout=2s -c application_name=lock_timeout_probe'");
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "lock_timeout") == "3s");
        CHECK(show_setting(pool, "statement_timeout") == "7s");
        CHECK(show_setting(pool, "deadlock_timeout") == "2s");
        CHECK(show_setting(pool, "application_name") == "lock_timeout_probe");
    }
    SECTION("options ending in a backslash still connect, with the timeouts applied") {
        auto pool = pool_with(db.dsn() + " options='-c application_name=pool_bs\\\\'");
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "lock_timeout") == "3s");
        CHECK(show_setting(pool, "statement_timeout") == "7s");
    }
    SECTION("an escaped space in a value survives") {
        auto pool = pool_with(db.dsn() + " options='-c application_name=pool\\\\ merge'");
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "application_name") == "pool merge");
        CHECK(show_setting(pool, "lock_timeout") == "3s");
    }
    SECTION("PGOPTIONS counts the same way") {
        yuzu::test::ScopedEnv env{"PGOPTIONS", "-c application_name=pool_env_test"};
        auto pool = pool_with(db.dsn());
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "application_name") == "pool_env_test");
        CHECK(show_setting(pool, "statement_timeout") == "7s");
        CHECK(show_setting(pool, "lock_timeout") == "3s");
    }
    SECTION("a URI options parameter is carried over too") {
        const std::string uri = db.dsn();
        if (uri.rfind("postgresql://", 0) == 0 || uri.rfind("postgres://", 0) == 0) {
            const std::string sep = uri.find('?') == std::string::npos ? "?" : "&";
            auto pool = pool_with(uri + sep + "options=-c%20application_name%3Dpool_uri_test");
            REQUIRE(pool.valid());
            CHECK(show_setting(pool, "application_name") == "pool_uri_test");
            CHECK(show_setting(pool, "lock_timeout") == "3s");
            CHECK(show_setting(pool, "statement_timeout") == "7s");
        }
    }
    SECTION("no options at all: the pool's timeouts only") {
        auto pool = pool_with(db.dsn());
        REQUIRE(pool.valid());
        CHECK(show_setting(pool, "statement_timeout") == "7s");
        CHECK(show_setting(pool, "lock_timeout") == "3s");
    }
}

TEST_CASE("PgPool exhaustion", "[pg][pool][pg-smoke]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};

    auto held = pool.acquire();
    REQUIRE(static_cast<bool>(held));

    auto denied = pool.try_acquire_for(100ms);
    CHECK_FALSE(static_cast<bool>(denied));
    CHECK(pool.last_error() == "acquire timed out before a connection was available");

    // Zero timeout: the deadline-is-already-past path returns immediately.
    auto denied_now = pool.try_acquire_for(0ms);
    CHECK_FALSE(static_cast<bool>(denied_now));

    held.reset();
    auto granted = pool.try_acquire_for(1000ms);
    CHECK(static_cast<bool>(granted));
}

TEST_CASE("PgPool try_acquire_for fails fast once already saturated instead "
          "of blocking the caller's full timeout "
          "(#2146 gov sre up-2146-a2r1-httplib-worker-cascade)",
          "[pg][pool]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};

    auto held = pool.acquire();
    REQUIRE(static_cast<bool>(held));

    // The pool is now fully saturated (size 1, the one connection leased,
    // none idle) -- exactly the "no idle connection, no spare capacity to
    // open one" condition the fast-fail clamp (Options::saturated_fast_fail,
    // default 500ms) keys off. A caller passing a timeout far longer than
    // that default should still be turned away well under it, never
    // anywhere near the requested timeout -- proving the clamp actually
    // fired rather than the acquire loop blocking to the full deadline. 3s
    // requested vs. a <1.5s bound leaves a wide margin either side of the
    // 500ms default for a loaded CI box.
    const auto t0 = std::chrono::steady_clock::now();
    auto denied = pool.try_acquire_for(3000ms);
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    CHECK_FALSE(static_cast<bool>(denied));
    CHECK(elapsed < 1500ms);
}

TEST_CASE("PgPool try_acquire_for honours a caller deadline shorter than the fast-fail "
          "ceiling rather than lengthening it toward 500ms "
          "(#2146 gov sre up-2146-a2r1-httplib-worker-cascade)",
          "[pg][pool]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};

    auto held = pool.acquire();
    REQUIRE(static_cast<bool>(held));

    // Saturated, same setup as the fast-fail case above, but this caller's
    // OWN deadline (100ms) is already well below Options::saturated_fast_
    // fail's default (500ms). std::min(*deadline, t0+500ms) must take the
    // SHORTER of the two: a regression that computed std::max instead, or
    // that ignored the caller's own deadline once the saturation branch is
    // armed, would still return an empty lease here (identical pass/fail
    // outcome to today), but would take roughly 500ms instead of roughly
    // 100ms -- a defect only an elapsed-time bound like this one catches.
    // 300ms ceiling: 3x margin over the 100ms target, small enough to stay
    // well clear of the 500ms default it needs to discriminate from.
    const auto t0 = std::chrono::steady_clock::now();
    auto denied = pool.try_acquire_for(100ms);
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    CHECK_FALSE(static_cast<bool>(denied));
    CHECK(elapsed < 300ms);
}

TEST_CASE("PgPool::Options::saturated_fast_fail default stays at-or-above every "
          "deliberately-short acquire timeout it must never undercut "
          "(#2146 gov sre up-2146-a2r1-httplib-worker-cascade)",
          "[pg][pool]") {
    // No live database needed: Options is a plain aggregate, and this test
    // only inspects its default member initializer.
    //
    // These reference constants are file-local `constexpr` in their own
    // .cpp (not exported via a header a cross-TU static_assert could
    // reach), so this test HARD-CODES mirrors of the ones pg_pool.hpp's
    // saturated_fast_fail doc comment explicitly reasons against, as of
    // this writing. It cannot detect a future change on the SOURCE side
    // (e.g. someone raising kAcquireRetryTimeout above 500ms in
    // auth_db.cpp) -- only a future drop of saturated_fast_fail's own
    // default below one of these mirrored values. Update the mirrors here
    // if any cited source constant changes.
    constexpr auto kAuthDbAcquireRetryTimeout = 150ms;         // auth_db.cpp
    constexpr auto kNotificationCreateAcquireTimeout = 500ms;  // notification_store.cpp
    constexpr auto kGatewayRouteWriteTimeout = 500ms;          // gateway_route_store.cpp
    constexpr auto kContainmentReadSlotWait = 500ms;           // server.cpp
    // kIngestAcquireTimeout is independently redefined at exactly 500ms in
    // 6 stores (app_usage_store.cpp, software_licensing_store.cpp,
    // software_inventory_store.cpp, inventory_store.cpp,
    // app_perf_daily_store.cpp, device_inventory_store.cpp); one file cited
    // here as the representative mirror since all 6 share the same value.
    constexpr auto kIngestAcquireTimeout = 500ms;              // app_usage_store.cpp (one of 6)

    const auto fast_fail = PgPool::Options{}.saturated_fast_fail;
    CHECK(fast_fail >= kAuthDbAcquireRetryTimeout);
    CHECK(fast_fail >= kNotificationCreateAcquireTimeout);
    CHECK(fast_fail >= kGatewayRouteWriteTimeout);
    CHECK(fast_fail >= kContainmentReadSlotWait);
    CHECK(fast_fail >= kIngestAcquireTimeout);
}

TEST_CASE("PgPool size 0 clamps to 1", "[pg][pool]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 0}};
    CHECK(pool.size() == 1);
    auto lease = pool.acquire();
    REQUIRE(static_cast<bool>(lease));
    CHECK(select_1_works(lease.get()));
}

TEST_CASE("PgPool failed construction", "[pg][pool]") {
    SECTION("malformed conninfo: invalid, sanitized error, empty leases") {
        // The embedded credential must never appear in the error surface
        // (F1 conditions ledger #3 — malformed-conninfo errors quote tokens).
        PgPool pool{{.conninfo = "=quohth4eeQu5 garbage =", .size = 2}};
        CHECK_FALSE(pool.valid());
        auto lease = pool.acquire();
        CHECK_FALSE(static_cast<bool>(lease));
        CHECK(pool.last_error().find("quohth4eeQu5") == std::string::npos);
        CHECK_FALSE(pool.last_error().empty());
    }

    SECTION("unreachable host: valid conninfo, acquire fails with error") {
        // A Unix-socket directory that does not exist: a deterministic failure with no port.
        PgPool pool{{.conninfo = unconnectable_conninfo(), .size = 2}};
        CHECK(pool.valid());
        auto lease = pool.acquire();
        CHECK_FALSE(static_cast<bool>(lease));
        CHECK_FALSE(pool.last_error().empty());
        CHECK(pool.open() == 0);
        CHECK(pool.in_use() == 0);
    }
}

TEST_CASE("PgPool connect_breaker_open follows the breaker: closed, open, expired, re-armed",
          "[pool][breaker]") {
    // No Postgres needed: an unconnectable Unix-socket directory fails every connect at once.
    // A window of 600-800 ms (base == cap, 75-100% jitter) is long enough to read the open
    // state right after the failure and short enough to wait out.
    PgPool pool{{.conninfo = unconnectable_conninfo(),
                 .size = 2,
                 .connect_backoff_base = 800ms,
                 .connect_backoff_cap = 800ms}};
    REQUIRE(pool.valid());

    // The open reading is only asserted when the test thread was not stalled: the window is
    // 600-800 ms, and a scheduler stall between the arming failure and the read (a loaded
    // shared runner) would let it expire legitimately. `t0` is taken BEFORE the failing
    // acquire, so the true time since arming is never more than `t_read - t0`; when that is
    // under kOpenReadBudget (well inside the 600 ms minimum) the breaker must still read open.
    // Otherwise the single assertion is skipped with a note, never failed. No sleep is added.
    auto check_open_after_failed_acquire = [&pool, kOpenReadBudget = 400ms] {
        const auto t0 = std::chrono::steady_clock::now();
        CHECK_FALSE(static_cast<bool>(pool.acquire())); // a failed connect arms the breaker
        const bool open = pool.connect_breaker_open();
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        if (elapsed < kOpenReadBudget) {
            CHECK(open);
        } else {
            WARN("breaker-open assertion skipped: "
                 << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()
                 << " ms elapsed between the failed connect and the read");
        }
    };

    CHECK_FALSE(pool.connect_breaker_open()); // closed before any connect attempt

    check_open_after_failed_acquire();

    // Expiry needs no write: the same stored deadline reads closed once the clock passes it.
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (pool.connect_breaker_open() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(10ms);
    CHECK_FALSE(pool.connect_breaker_open());

    // A new failed connect after expiry arms it again.
    check_open_after_failed_acquire();
}

TEST_CASE("PgPool connect_breaker_open closes at once when the breaker is cleared",
          "[pool][breaker]") {
    // The clear site (a connection that succeeds) writes through the same helper as the arm site,
    // which pairs the stored deadline with the lock-free mirror `connect_breaker_open()` reads. A
    // clear that updated only the deadline would leave the breaker reading open until it expired.
    PgPool pool{{.conninfo = unconnectable_conninfo(),
                 .size = 2,
                 .connect_backoff_base = 30000ms,
                 .connect_backoff_cap = 30000ms}};
    REQUIRE(pool.valid());

    CHECK_FALSE(static_cast<bool>(pool.acquire())); // a failed connect arms a 22-30 s window
    REQUIRE(pool.connect_breaker_open());

    PgPoolTestAccess::set_connect_blocked_until(pool, {}); // what a successful connect does
    CHECK_FALSE(pool.connect_breaker_open());

    // The same helper re-arms it: a future deadline reads open, the cleared value reads closed.
    PgPoolTestAccess::set_connect_blocked_until(pool,
                                                std::chrono::steady_clock::now() + 30s);
    CHECK(pool.connect_breaker_open());
    PgPoolTestAccess::set_connect_blocked_until(pool, {});
    CHECK_FALSE(pool.connect_breaker_open());
}

// The case above drives the helper through a friend seam, so it cannot see a clear site that stops
// calling the helper. This floor scans pg_pool.cpp (comments stripped): the breaker deadline is
// assigned in exactly one place, inside `set_connect_blocked_until_locked`, together with the
// store to the lock-free mirror `connect_breaker_open()` reads. A direct assignment at the arm or
// clear site would update the deadline and leave the mirror stale. It is a source-text floor: it
// fails if a second assignment appears, not if the helper is made ineffective.
TEST_CASE("PgPool assigns the breaker deadline only inside its single writer helper",
          "[pool][breaker][lexical]") {
    std::ifstream in(std::string(YUZU_SERVER_SRC_DIR) + "/pg/pg_pool.cpp", std::ios::binary);
    REQUIRE(in.good());
    const std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    // Strip `//` comments line by line (the file has no `//` inside a string literal that matters
    // here; a stray one only hides text, which makes the counts smaller and the checks fail loud).
    std::string src;
    for (std::size_t at = 0; at < raw.size();) {
        auto end = raw.find('\n', at);
        if (end == std::string::npos)
            end = raw.size();
        const auto line = raw.substr(at, end - at);
        src += line.substr(0, line.find("//"));
        src += '\n';
        at = end + 1;
    }

    const auto is_ident = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
    };
    // Offsets of `name` used as the target of a plain assignment (`name =`, not `name ==`), as a
    // whole identifier (so `connect_blocked_until_rep_` does not match `connect_blocked_until_`).
    const auto assignments = [&](std::string_view name) {
        std::vector<std::size_t> hits;
        for (auto at = src.find(name); at != std::string::npos; at = src.find(name, at + 1)) {
            if (at > 0 && is_ident(src[at - 1]))
                continue;
            auto next = at + name.size();
            if (next < src.size() && is_ident(src[next]))
                continue;
            while (next < src.size() && (src[next] == ' ' || src[next] == '\t'))
                ++next;
            if (next < src.size() && src[next] == '=' &&
                (next + 1 >= src.size() || src[next + 1] != '='))
                hits.push_back(at);
        }
        return hits;
    };

    const auto helper_at = src.find("void PgPool::set_connect_blocked_until_locked(");
    REQUIRE(helper_at != std::string::npos);
    const auto helper_end = src.find("\n}", helper_at);
    REQUIRE(helper_end != std::string::npos);

    const auto deadline = assignments("connect_blocked_until_");
    REQUIRE(deadline.size() == 1);
    CHECK(deadline[0] > helper_at);
    CHECK(deadline[0] < helper_end);

    // The mirror is stored from the same helper and nowhere else.
    constexpr std::string_view kMirrorStore = "connect_blocked_until_rep_.store(";
    std::size_t stores = 0;
    std::size_t store_at = 0;
    for (auto at = src.find(kMirrorStore); at != std::string::npos;
         at = src.find(kMirrorStore, at + 1)) {
        ++stores;
        store_at = at;
    }
    REQUIRE(stores == 1);
    CHECK(store_at > helper_at);
    CHECK(store_at < helper_end);
}

TEST_CASE("PgPool connect_breaker_open does not wait on the pool lock", "[pool][breaker]") {
    PgPool pool{{.conninfo = unconnectable_conninfo(),
                 .size = 2,
                 .connect_backoff_base = 5000ms,
                 .connect_backoff_cap = 5000ms}};
    REQUIRE(pool.valid());

    // Read once while the lock is unheld: closed.
    CHECK_FALSE(pool.connect_breaker_open());

    auto read_under_held_lock = [&pool](bool expect_open) {
        // Hold the lease-path mutex, as a busy lease path would, and read from another thread.
        auto lk = PgPoolTestAccess::lock(pool);
        auto fut = std::async(std::launch::async, [&pool] { return pool.connect_breaker_open(); });
        const auto status = fut.wait_for(2s);
        const bool prompt = status == std::future_status::ready;
        // Release before any assertion can unwind: the future's destructor joins the reader.
        lk.unlock();
        REQUIRE(prompt);
        CHECK(fut.get() == expect_open);
    };

    read_under_held_lock(false);

    CHECK_FALSE(static_cast<bool>(pool.acquire())); // arm (5 s window, outlives this test)
    read_under_held_lock(true);
}

TEST_CASE("PgPool logs a connect failure's libpq text on one line",
          "[pool][log_injection][5513]") {
    // libpq's connect error text spans several lines (a "connection to server ... failed"
    // sentence, then a tab-indented hint) and ends in a newline. The pool wraps it in
    // log_key_token, so one failed attempt is exactly one physical log line. The connection
    // targets a Unix-socket directory that does not exist (no port). The transaction-start
    // failure line (BEGIN) shares the wrapper but cannot be provoked without a connection that
    // fails on its first statement, so it has no test here; the tripwire
    // (tests/test_guardian_spark_log_injection_tripwire.py) covers it.
    PgPool pool{{.conninfo = unconnectable_conninfo(), .size = 1}};
    REQUIRE(pool.valid());
    yuzu::test::LogCapture cap;
    auto lease = pool.acquire();
    cap.stop();
    CHECK_FALSE(static_cast<bool>(lease));

    // F56: the pool reports a FIXED cause, never libpq's raw text (which quotes the parsed
    // host/port/dbname and can carry part of a URI password). One line, no DSN fragment.
    const std::string raw = pool.last_error();
    REQUIRE_FALSE(raw.empty());
    CHECK(raw.find('\n') == std::string::npos);
    CHECK(raw.find("yuzu_test_pg_") == std::string::npos);
    // The log line carries that same fixed cause and nothing of the socket path.
    CHECK(cap.text().find(raw) != std::string::npos);
    CHECK(cap.text().find("yuzu_test_pg_") == std::string::npos);

    const std::string text = cap.text();
    const std::string marker = "PgPool: connection attempt failed:";
    std::size_t lines = 0;
    for (auto pos = text.find(marker); pos != std::string::npos; pos = text.find(marker, pos + 1))
        ++lines;
    REQUIRE(lines >= 1);
    CHECK(static_cast<std::size_t>(std::count(text.begin(), text.end(), '\n')) == lines);
    CHECK(text.find('\t') == std::string::npos);
}

TEST_CASE("PgPool discards a connection lost mid-use", "[pg][pool][pg-smoke]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};

    // Sever the leased connection server-side (the F1 ledger's
    // "connection loss mid-txn" error path), then verify the pool discards
    // it on release instead of recycling a dead handle.
    auto victim = pool.acquire();
    REQUIRE(static_cast<bool>(victim));
    const int victim_pid = PQbackendPID(victim.get());
    REQUIRE(victim_pid > 0);

    {
        auto axe = pool.acquire();
        REQUIRE(static_cast<bool>(axe));
        const std::string kill = "SELECT pg_terminate_backend(" + std::to_string(victim_pid) + ")";
        PgResult res{PQexec(axe.get(), kill.c_str())};
        REQUIRE(res.status() == PGRES_TUPLES_OK);
    }

    // pg_terminate_backend returns when the signal is SENT, not when the
    // backend has exited — poll until the client side observes the loss
    // (cross-platform hardening; the window is tiny but nonzero on a
    // native Windows service).
    bool severed = false;
    for (int i = 0; i < 100 && !severed; ++i) {
        PgResult ping{PQexec(victim.get(), "SELECT 1")};
        severed = ping.status() != PGRES_TUPLES_OK && PQstatus(victim.get()) != CONNECTION_OK;
        if (!severed)
            std::this_thread::sleep_for(50ms);
    }
    CHECK(severed);
    const std::size_t open_before = pool.open();
    victim.reset(); // ...and release must close it, not pool it
    CHECK(pool.open() == open_before - 1);

    // The freed capacity yields a fresh, working connection.
    auto replacement = pool.acquire();
    REQUIRE(static_cast<bool>(replacement));
    CHECK(select_1_works(replacement.get()));
}

TEST_CASE("PgPool concurrent acquire and teardown", "[pg][pool]") {
    YUZU_REQUIRE_PG_DB(db);

    // Each worker holds a lease — which provably keeps the destructor
    // blocked (it waits for every lease to come home) — and then issues a
    // second acquire that exhausts the pool and blocks. Tearing the pool
    // down must wake those blocked acquires with empty leases, then wait
    // for the held leases before completing. The held lease is what makes
    // this race-free: a worker's blocked acquire happens strictly before
    // its own release, and the destructor cannot return before that
    // release.
    constexpr int kWorkers = 2;
    auto pool = std::make_optional<PgPool>(PgPool::Options{.conninfo = db.dsn(), .size = kWorkers});
    REQUIRE(pool->valid());
    // Workers use a raw pointer captured BEFORE they start, never the
    // optional: pool.reset() clears the optional's engaged flag BEFORE
    // ~PgPool() runs (libstdc++ _Optional_payload_base::_M_destroy), and
    // operator-> reads that flag under _GLIBCXX_ASSERTIONS (Meson injects it
    // for buildtype=debug) - an unsynchronised write/read pair TSan reports
    // even though PgPool's own teardown is race-free (#1611).
    PgPool* const raw = &*pool;

    // Catch2 assertion macros are not thread-safe — workers only count via
    // atomics; all CHECKs happen on the main thread after join.
    std::atomic<int> holding{0};
    std::atomic<int> got_lease{0};
    std::atomic<int> woken_empty{0};
    std::atomic<bool> destroyed{false};
    std::vector<std::thread> workers;
    workers.reserve(kWorkers);
    for (int i = 0; i < kWorkers; ++i) {
        workers.emplace_back([&, raw] {
            auto held = raw->acquire();
            if (!held) {
                ++holding; // keep the main thread's wait loop live
                return;
            }
            ++got_lease;
            ++holding;
            auto denied = raw->acquire(); // pool exhausted -> blocks here
            if (!denied)
                ++woken_empty; // woken by shutdown, not by capacity
            held.reset();      // now the destructor may finish
        });
    }

    while (holding.load() < kWorkers)
        std::this_thread::sleep_for(1ms);
    std::this_thread::sleep_for(50ms); // let the second acquires block

    std::thread destroyer{[&] {
        pool.reset();
        destroyed = true;
    }};
    for (auto& w : workers)
        w.join();
    destroyer.join();

    CHECK(destroyed.load());
    CHECK(got_lease.load() == kWorkers);
    CHECK(woken_empty.load() == kWorkers);
}

TEST_CASE("PgPool with_txn", "[pg][pool]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    {
        auto lease = pool.acquire();
        REQUIRE(static_cast<bool>(lease));
        PgResult res{PQexec(lease.get(), "CREATE TABLE t (id INT PRIMARY KEY)")};
        REQUIRE(res.ok());
    }

    auto count_rows = [&] {
        auto lease = pool.acquire();
        REQUIRE(static_cast<bool>(lease));
        PgResult res{PQexec(lease.get(), "SELECT count(*) FROM t")};
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        return std::atoi(PQgetvalue(res.get(), 0, 0));
    };

    SECTION("fn true -> committed") {
        const bool ok = pool.with_txn([](PGconn* c) {
            PgResult res{PQexec(c, "INSERT INTO t (id) VALUES (1)")};
            return res.ok();
        });
        CHECK(ok);
        CHECK(count_rows() == 1);
    }

    SECTION("fn false -> rolled back") {
        const bool ok = pool.with_txn([](PGconn* c) {
            PgResult res{PQexec(c, "INSERT INTO t (id) VALUES (2)")};
            (void)res;
            return false;
        });
        CHECK_FALSE(ok);
        CHECK(count_rows() == 0);
    }

    SECTION("fn swallowing a failed statement cannot fake a commit") {
        // COMMIT on an aborted txn completes as ROLLBACK but reports
        // PGRES_COMMAND_OK — with_txn must detect PQTRANS_INERROR and
        // return false rather than trusting the callback (UP-3).
        const bool ok = pool.with_txn([](PGconn* c) {
            PgResult bad{PQexec(c, "INSERT INTO t (id) VALUES ('not an int')")};
            (void)bad; // callback "forgets" to check
            return true;
        });
        CHECK_FALSE(ok);
        CHECK(count_rows() == 0);
    }

    SECTION("fn throws -> rolled back, exception propagates, conn healthy") {
        CHECK_THROWS_AS(pool.with_txn([](PGconn* c) -> bool {
            PgResult res{PQexec(c, "INSERT INTO t (id) VALUES (3)")};
            throw std::runtime_error("boom");
        }),
                        std::runtime_error);
        CHECK(count_rows() == 0);
        // The pooled connection must come back idle and reusable.
        auto lease = pool.acquire();
        REQUIRE(static_cast<bool>(lease));
        CHECK(PQtransactionStatus(lease.get()) == PQTRANS_IDLE);
    }
}
