// test_pg_retention_guard.cpp — WS-10 (#2508): the shared clock-guarded,
// single-writer, capped retention DELETE (pg/pg_retention_guard.{hpp,cpp}). This
// binds the parts the three prune stores rely on: advisory-lock serialization
// (a lost race SKIPS), the part-6 bootstrap Decline/Proceed policies, the classify
// declines reachable by manipulating the durable anchor (prev_unusable / big_step
// / would_wipe), the unconditional cap, and durable anchor persistence.

#include "pg/pg_retention_guard.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using yuzu::server::pg::ClockGuardedPruneSpec;
using yuzu::server::pg::MissingAnchorPolicy;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using yuzu::server::pg::run_clock_guarded_prune;
using namespace std::chrono_literals;

namespace {

// A scratch store: a `t` table with a ms timestamp column + a retention_meta.
void setup_schema(PgPool& pool) {
    // Multi-statement DDL — PQexec (not exec_params/PQexecParams, which runs a
    // single command). PQexec returns the LAST command's result.
    REQUIRE(pool.with_txn_for(2000ms, [](PGconn* c) {
        PgResult r{PQexec(
            c,
            "CREATE SCHEMA IF NOT EXISTS rg_test;"
            "CREATE TABLE IF NOT EXISTS rg_test.t (id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS rg_test.retention_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "TRUNCATE rg_test.t; DELETE FROM rg_test.retention_meta;")};
        return r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK;
    }));
}

std::int64_t db_now_ms(PgPool& pool) {
    // Production reads the shared PostgreSQL clock. A host-clock anchor can
    // be a few milliseconds ahead of a remote/VM database and correctly trip
    // BadState, obscuring the cap/lock/wipe behavior the fixture intends to test.
    std::int64_t value = 0;
    REQUIRE(pool.with_txn_for(2000ms, [&](PGconn* c) {
        PgResult r = yuzu::server::pg::exec_params(
            c, "SELECT (EXTRACT(EPOCH FROM now())*1000)::bigint",
            std::vector<std::string>{});
        if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) != 1 ||
            PQgetisnull(r.get(), 0, 0))
            return false;
        value = std::stoll(PQgetvalue(r.get(), 0, 0));
        return true;
    }));
    return value;
}

// Seed `n` rows all stamped `age_ms` in the past (so a small window expires them).
void seed(PgPool& pool, int n, std::int64_t age_ms) {
    const std::int64_t ts = db_now_ms(pool) - age_ms;
    REQUIRE(pool.with_txn_for(2000ms, [&](PGconn* c) {
        for (int i = 0; i < n; ++i)
            if (yuzu::server::pg::exec_params(c, "INSERT INTO rg_test.t (ts) VALUES ($1::bigint)",
                                              std::vector<std::string>{std::to_string(ts)})
                    .status() != PGRES_COMMAND_OK)
                return false;
        return true;
    }));
}

std::int64_t count_rows(PgPool& pool) {
    std::int64_t n = -1;
    pool.with_txn_for(2000ms, [&](PGconn* c) {
        PgResult r = yuzu::server::pg::exec_params(c, "SELECT COUNT(*) FROM rg_test.t",
                                                   std::vector<std::string>{});
        if (r.status() != PGRES_TUPLES_OK)
            return false;
        n = std::stoll(PQgetvalue(r.get(), 0, 0));
        return true;
    });
    return n;
}

// Directly set a retention_meta value (to inject a poisoned/old anchor, or the
// settled marker, so the classify declines become reachable in a unit test).
void set_meta(PgPool& pool, const std::string& key, const std::string& value) {
    REQUIRE(pool.with_txn_for(2000ms, [&](PGconn* c) {
        return yuzu::server::pg::exec_params(
                   c,
                   "INSERT INTO rg_test.retention_meta (key,value) VALUES ($1,$2) "
                   "ON CONFLICT (key) DO UPDATE SET value=excluded.value",
                   std::vector<std::string>{key, value})
                   .status() == PGRES_COMMAND_OK;
    }));
}

ClockGuardedPruneSpec spec(std::int64_t window_ms, std::int64_t cap, MissingAnchorPolicy policy,
                           std::int64_t cutoff_align = 0) {
    return ClockGuardedPruneSpec{
        .store_label = "rg_test",
        .target_table = "rg_test.t",
        .ts_column = "ts",
        .now_expr = "(EXTRACT(EPOCH FROM now())*1000)::bigint",
        .meta_table = "rg_test.retention_meta",
        .anchor_key = "t_last_pass_now",
        .settled_key = "t_bootstrap_settled",
        .facts_key = "t_last_anomaly_facts",
        .advisory_lock_key = "hashtext('rg_test:t_prune')",
        .retention_window = window_ms,
        .big_step_floor = 86'400'000,       // 24h
        .implausibility_bound = 86'400'000, // ts is never future
        .min_plausible_reading = 946'684'800'000, // year 2000 in ms
        .cap_per_pass = cap,
        .missing_anchor = policy,
        .cutoff_align = cutoff_align,
    };
}

} // namespace

TEST_CASE("retention guard: bootstrap DECLINES once, then proceeds", "[pg][store][retention-guard]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    seed(pool, 5, 3'600'000); // 5 expired (1h old)
    seed(pool, 1, 0);         // 1 recent — so this is NOT would_wipe (isolates the bootstrap decline)

    auto s = spec(/*window*/ 60'000, /*cap*/ 100, MissingAnchorPolicy::Decline);
    auto r1 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r1.deleted == 0);       // part-6 Decline: no anchor + data → decline
    CHECK(r1.declined);
    CHECK(count_rows(pool) == 6); // nothing deleted yet
    auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.declined);
    CHECK(r2.deleted == 5);       // now proceeds; the recent row survives
    CHECK(count_rows(pool) == 1);
}

TEST_CASE("retention guard: PROCEED policy deletes on the first pass",
          "[pg][store][retention-guard]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    seed(pool, 3, 3'600'000); // 3 expired
    seed(pool, 1, 0);         // 1 recent — not would_wipe

    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.declined); // Proceed never sets no_anchor → proceeds on the first pass
    CHECK(r.deleted == 3);
    CHECK(count_rows(pool) == 1);
}

TEST_CASE("retention guard: a held advisory lock makes the pass SKIP",
          "[pg][store][retention-guard]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    // Set the store up so that, ABSENT the lock, this pass would DELETE (not decline):
    // 4 expired + 1 recent (→ not would_wipe), past bootstrap, with a fresh plausible
    // anchor (→ no Step). The ONLY reason nothing happens is the held lock.
    seed(pool, 4, 3'600'000);
    seed(pool, 1, 0);
    set_meta(pool, "t_bootstrap_settled", "1");
    set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));

    // Hold the SAME advisory-lock key (session-scoped) on an independent backend.
    PgConn holder{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult lk{PQexec(holder.get(), "SELECT pg_advisory_lock(hashtext('rg_test:t_prune'))")};
    REQUIRE(lk.status() == PGRES_TUPLES_OK);

    auto r = run_clock_guarded_prune(pool, spec(60'000, 100, MissingAnchorPolicy::Decline), 2000ms);
    CHECK(r.skipped_lock);
    CHECK(r.deleted == 0);
    CHECK(count_rows(pool) == 5); // untouched — the holder wins the tick
    // Own the PGresult: a bare PQexec() here leaked it, which LeakSanitizer fails the
    // nightly ASan leg on (3,288 bytes, test_pg_retention_guard.cpp).
    PgResult unlock{PQexec(holder.get(), "SELECT pg_advisory_unlock(hashtext('rg_test:t_prune'))")};
    CHECK(unlock.status() == PGRES_TUPLES_OK);
}

TEST_CASE("retention guard: an unusable persisted anchor DECLINES (BadState)",
          "[pg][store][retention-guard]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    seed(pool, 2, 3'600'000);
    set_meta(pool, "t_bootstrap_settled", "1");
    set_meta(pool, "t_last_pass_now", "123"); // below min_plausible_reading → prev_unusable

    auto r = run_clock_guarded_prune(pool, spec(60'000, 100, MissingAnchorPolicy::Decline), 2000ms);
    CHECK(r.anomaly == yuzu::server::audit_retention::Anomaly::BadState);
    CHECK(r.declined);
    CHECK(count_rows(pool) == 2); // declined — nothing deleted
}

TEST_CASE("retention guard: an ahead-of-now anchor DECLINES (BadState, part 3)",
          "[pg][store][retention-guard]") {
    // Part 3 (docs/clock-guarded-retention.md): "Ahead-of-now, negative, or
    // unparseable is an anomaly, never a quiet reset." A persisted anchor in the
    // FUTURE by LESS than the big_step floor must still decline — big_step (part 7)
    // cannot catch it, so only the ahead-of-now sanitiser can. Mirrors the
    // reference AuditStore's `*prev > pg_now` carrier.
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    seed(pool, 2, 3'600'000); // expired
    seed(pool, 1, 0);         // recent → NOT would_wipe (isolates the ahead-of-now clause)
    set_meta(pool, "t_bootstrap_settled", "1");
    // 1h in the FUTURE: ahead-of-now, but well under the 24h big_step floor.
    set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool) + 3'600'000));

    auto r = run_clock_guarded_prune(pool, spec(60'000, 100, MissingAnchorPolicy::Decline), 2000ms);
    CHECK(r.anomaly == yuzu::server::audit_retention::Anomaly::BadState);
    CHECK(r.declined);
    CHECK(count_rows(pool) == 3); // declined — nothing deleted (no silent proceed)
}

TEST_CASE("retention guard: a large clock step DECLINES (Step)", "[pg][store][retention-guard]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    seed(pool, 2, 3'600'000);
    set_meta(pool, "t_bootstrap_settled", "1");
    // A plausible anchor 10 days in the past — |now - anchor| >> the 24h floor.
    set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool) - 10LL * 86'400'000));

    auto r = run_clock_guarded_prune(pool, spec(60'000, 100, MissingAnchorPolicy::Decline), 2000ms);
    CHECK(r.anomaly == yuzu::server::audit_retention::Anomaly::Step);
    CHECK(r.declined);
    CHECK(count_rows(pool) == 2);
}

TEST_CASE("retention guard: an all-expired table DECLINES once (Wipe), then drains",
          "[pg][store][retention-guard]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    seed(pool, 3, 3'600'000); // every row is older than the window → would_wipe
    set_meta(pool, "t_bootstrap_settled", "1");
    set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool))); // fresh, plausible → no Step

    auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
    auto r1 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r1.anomaly == yuzu::server::audit_retention::Anomaly::Wipe);
    CHECK(r1.declined);
    CHECK(count_rows(pool) == 3); // first all-expired pass declines
    // An identical repeat is suppressed and drains (part 4).
    auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.declined);
    CHECK(r2.deleted == 3);
}

TEST_CASE("retention guard: caps deletes per pass, unconditionally",
          "[pg][store][retention-guard]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    // 10 expired + 1 recent (so it is NOT would_wipe → no decline, straight to cap).
    seed(pool, 10, 3'600'000);
    seed(pool, 1, 0);
    set_meta(pool, "t_bootstrap_settled", "1");
    set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));

    auto s = spec(/*window*/ 60'000, /*cap*/ 4, MissingAnchorPolicy::Decline);
    auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.declined);
    CHECK(r.deleted == 4);         // exactly the cap
    CHECK(count_rows(pool) == 7);  // 11 - 4
}

TEST_CASE("retention guard: a pass persists the anchor (survives restart)",
          "[pg][store][retention-guard]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    seed(pool, 1, 3'600'000);
    run_clock_guarded_prune(pool, spec(60'000, 100, MissingAnchorPolicy::Decline), 2000ms);

    // The anchor is a durable retention_meta row (not a process-local value), so a
    // fresh pool (a "restart") reads it back.
    PgPool pool2{{.conninfo = db.dsn(), .size = 2}};
    std::string anchor;
    pool2.with_txn_for(2000ms, [&](PGconn* c) {
        PgResult r = yuzu::server::pg::exec_params(
            c, "SELECT value FROM rg_test.retention_meta WHERE key='t_last_pass_now'",
            std::vector<std::string>{});
        if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) != 1)
            return false;
        anchor = PQgetvalue(r.get(), 0, 0);
        return true;
    });
    CHECK_FALSE(anchor.empty());
    CHECK(std::stoll(anchor) > 946'684'800'000); // a plausible present-day ms epoch
}

TEST_CASE("Retention cutoff preserves boundary rows and raw anchors across midnight",
          "[pg][store][retention-guard][contract-pg-retention-cutoff]") {
    // ClockGuardedPruneSpec::cutoff_align applies to the cutoff only. Fixed SQL
    // readings exercise the real prune before and after midnight, without a
    // wall-clock race or a near-midnight blind spot in the anchor assertion.
    // This tests the helper's clock handling, not consumers' now_expr wiring.
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    setup_schema(pool);

    // Independent connection observes committed state, including a positive
    // before-state. Explicit IDs and timestamp values are the oracle; we do not
    // copy production cutoff arithmetic into the expected-row calculation.
    PgConn observer{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(observer.get()) == CONNECTION_OK);
    PgResult inserted{PQexec(observer.get(),
        "INSERT INTO rg_test.t (id, ts) VALUES "
        "(1, 1727827199999)," // one ms before the first floored cutoff
        "(2, 1727827200000)," // exactly at the first floored cutoff
        "(3, 1727827200001)," // inside the bucket, before the raw cutoff
        "(4, 1727913600000)," // exactly at the next day's floored cutoff
        "(5, 1728086399999)")}; // recent survivor prevents would-wipe
    REQUIRE(inserted.status() == PGRES_COMMAND_OK);
    REQUIRE(std::string{PQcmdTuples(inserted.get())} == "5");

    using Rows = std::vector<std::string>;
    const auto read_rows = [&] {
        PgResult rows{PQexec(observer.get(), "SELECT id, ts FROM rg_test.t ORDER BY id")};
        REQUIRE(rows.status() == PGRES_TUPLES_OK);
        REQUIRE(PQnfields(rows.get()) == 2);
        Rows result;
        for (int i = 0; i < PQntuples(rows.get()); ++i) {
            REQUIRE_FALSE(PQgetisnull(rows.get(), i, 0));
            REQUIRE_FALSE(PQgetisnull(rows.get(), i, 1));
            result.push_back(std::string{PQgetvalue(rows.get(), i, 0)} + ":" +
                             PQgetvalue(rows.get(), i, 1));
        }
        return result;
    };
    const auto read_anchor = [&] {
        PgResult anchor{PQexec(observer.get(),
            "SELECT value FROM rg_test.retention_meta WHERE key='t_last_pass_now'")};
        REQUIRE(anchor.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(anchor.get()) == 1);
        REQUIRE_FALSE(PQgetisnull(anchor.get(), 0, 0));
        return std::string{PQgetvalue(anchor.get(), 0, 0)};
    };
    REQUIRE(read_rows() == Rows{"1:1727827199999", "2:1727827200000", "3:1727827200001",
                               "4:1727913600000", "5:1728086399999"});

    constexpr std::int64_t kDayMs = 86'400'000;
    auto s = spec(2 * kDayMs, 100, MissingAnchorPolicy::Proceed, kDayMs);
    s.now_expr = "1728086399999::bigint"; // one ms before midnight
    const auto first = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(first.error);
    CHECK_FALSE(first.declined);
    CHECK_FALSE(first.skipped_lock);
    CHECK(first.anomaly == yuzu::server::audit_retention::Anomaly::None);
    CHECK(first.deleted == 1);
    CHECK(read_rows() == Rows{"2:1727827200000", "3:1727827200001",
                             "4:1727913600000", "5:1728086399999"});
    CHECK(read_anchor() == "1728086399999");

    s.now_expr = "1728086400001::bigint"; // two ms later, across midnight
    const auto second = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(second.error);
    CHECK_FALSE(second.declined);
    CHECK_FALSE(second.skipped_lock);
    CHECK(second.anomaly == yuzu::server::audit_retention::Anomaly::None);
    CHECK(second.deleted == 2);
    CHECK(read_rows() == Rows{"4:1727913600000", "5:1728086399999"});
    CHECK(read_anchor() == "1728086400001");
}

TEST_CASE("retention guard: a failed txn reports error and deletes nothing",
          "[pg][store][retention-guard]") {
    // Gate on PG being ENABLED (keeps this in the [pg] suite), but the failure path
    // needs no live schema: a parseable-but-unreachable conninfo makes every
    // connection attempt fail, so with_txn_for returns false and the helper must
    // surface error=true / deleted=0 (its documented best-effort contract) rather
    // than throw or silently "succeed" with nothing done.
    YUZU_REQUIRE_PG_DB(db);
    (void)db;
    PgPool bad{{.conninfo = "host=127.0.0.1 port=1 dbname=nope user=nobody connect_timeout=1",
                .size = 1}};
    REQUIRE(bad.valid()); // the conninfo PARSES — the failure is at connect time
    auto r = run_clock_guarded_prune(bad, spec(60'000, 100, MissingAnchorPolicy::Decline), 1000ms);
    CHECK(r.error);
    CHECK(r.deleted == 0);
    CHECK_FALSE(r.declined);
    CHECK_FALSE(r.skipped_lock);
}

// ---------------------------------------------------------------------------------------------
// The optional in-transaction hook (`ClockGuardedPruneSpec::after_delete_sql`).
// ---------------------------------------------------------------------------------------------
namespace {

// A scratch log the hook writes to, one row per hook execution, so a test can count runs and read
// the cutoff the hook was given.
void setup_hook_log(PgPool& pool) {
    REQUIRE(pool.with_txn_for(2000ms, [](PGconn* c) {
        PgResult r{PQexec(c, "CREATE TABLE IF NOT EXISTS rg_test.hook_log (cutoff BIGINT NOT NULL);"
                             "TRUNCATE rg_test.hook_log;")};
        return r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK;
    }));
}

constexpr const char* kHookSql = "INSERT INTO rg_test.hook_log (cutoff) VALUES ($1::bigint)";

std::vector<std::int64_t> hook_cutoffs(PgPool& pool) {
    std::vector<std::int64_t> out;
    REQUIRE(pool.with_txn_for(2000ms, [&](PGconn* c) {
        PgResult r = yuzu::server::pg::exec_params(
            c, "SELECT cutoff FROM rg_test.hook_log ORDER BY cutoff", std::vector<std::string>{});
        if (r.status() != PGRES_TUPLES_OK)
            return false;
        for (int i = 0; i < PQntuples(r.get()); ++i)
            out.push_back(std::stoll(PQgetvalue(r.get(), i, 0)));
        return true;
    }));
    return out;
}

std::optional<std::int64_t> meta_value(PgPool& pool, const std::string& key) {
    std::optional<std::int64_t> out;
    REQUIRE(pool.with_txn_for(2000ms, [&](PGconn* c) {
        PgResult r = yuzu::server::pg::exec_params(
            c, "SELECT value::bigint FROM rg_test.retention_meta WHERE key=$1",
            std::vector<std::string>{key});
        if (r.status() != PGRES_TUPLES_OK)
            return false;
        if (PQntuples(r.get()) == 1)
            out = std::stoll(PQgetvalue(r.get(), 0, 0));
        return true;
    }));
    return out;
}

} // namespace

// Kills: a hook that runs outside the delete's transaction, with a cutoff the delete did not use, or
// more than once per pass.
TEST_CASE("retention guard hook: runs once, in the delete's transaction, with the delete's own cutoff",
          "[pg][store][retention-guard][after-delete-hook]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_hook_log(pool);
    seed(pool, 3, 3'600'000); // 3 expired
    seed(pool, 1, 0);         // 1 recent: not would_wipe

    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.after_delete_sql = kHookSql;
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.error);
    CHECK(r.deleted == 3);
    CHECK(count_rows(pool) == 1);
    const auto cutoffs = hook_cutoffs(pool);
    REQUIRE(cutoffs.size() == 1);
    // The delete's cutoff is exactly the pass's own reading (the persisted anchor) minus the window.
    const auto anchor = meta_value(pool, "t_last_pass_now");
    REQUIRE(anchor.has_value());
    CHECK(cutoffs[0] == *anchor - 60'000);
}

TEST_CASE("retention guard hook: gets the ALIGNED cutoff the delete used",
          "[pg][store][retention-guard][after-delete-hook]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_hook_log(pool);
    seed(pool, 2, 3'600'000'000); // far older than any cutoff
    seed(pool, 1, 0);

    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed, /*cutoff_align*/ 3'600'000);
    s.after_delete_sql = kHookSql;
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r.deleted == 2);
    const auto cutoffs = hook_cutoffs(pool);
    REQUIRE(cutoffs.size() == 1);
    const auto anchor = meta_value(pool, "t_last_pass_now");
    REQUIRE(anchor.has_value());
    const std::int64_t raw = *anchor - 60'000;
    CHECK(cutoffs[0] == (raw / 3'600'000) * 3'600'000);
    CHECK(cutoffs[0] % 3'600'000 == 0);
}

// Kills: a hook that runs on a pass that did not reach the delete.
TEST_CASE("retention guard hook: NOT run when the pass is declined, lock-skipped or finds nothing expired",
          "[pg][store][retention-guard][after-delete-hook]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_hook_log(pool);

    SECTION("declined: the missing-anchor bootstrap decline") {
        seed(pool, 5, 3'600'000);
        seed(pool, 1, 0);
        auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
        s.after_delete_sql = kHookSql;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r.declined);
        CHECK(r.deleted == 0);
        CHECK(count_rows(pool) == 6);
        CHECK(hook_cutoffs(pool).empty());
    }
    SECTION("lock-skipped: another session holds the advisory lock") {
        seed(pool, 4, 3'600'000);
        seed(pool, 1, 0);
        set_meta(pool, "t_bootstrap_settled", "1");
        set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));
        PgConn holder{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        PgResult lk{PQexec(holder.get(), "SELECT pg_advisory_lock(hashtext('rg_test:t_prune'))")};
        REQUIRE(lk.status() == PGRES_TUPLES_OK);
        auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
        s.after_delete_sql = kHookSql;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r.skipped_lock);
        CHECK(count_rows(pool) == 5);
        CHECK(hook_cutoffs(pool).empty());
        PgResult unlock{PQexec(holder.get(), "SELECT pg_advisory_unlock(hashtext('rg_test:t_prune'))")};
        CHECK(unlock.status() == PGRES_TUPLES_OK);
    }
    SECTION("nothing expired: a clean pass with no delete") {
        seed(pool, 3, 0);
        set_meta(pool, "t_bootstrap_settled", "1");
        set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));
        auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
        s.after_delete_sql = kHookSql;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK_FALSE(r.error);
        CHECK_FALSE(r.declined);
        CHECK(r.deleted == 0);
        CHECK(count_rows(pool) == 3);
        CHECK(hook_cutoffs(pool).empty());
    }
}

// Kills: a hook failure that leaves the delete committed (the claim and the delete must stand or fall
// together), or one that is swallowed and reported as success.
TEST_CASE("retention guard hook: a failing hook rolls the delete back and reports error",
          "[pg][store][retention-guard][after-delete-hook]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_hook_log(pool);
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);

    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.after_delete_sql = "INSERT INTO rg_test.hook_log (cutoff) VALUES ($1::bigint / 0)"; // division by zero
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r.error);
    CHECK(r.deleted == 0);
    CHECK(count_rows(pool) == 4);        // the capped delete was undone
    CHECK(hook_cutoffs(pool).empty());
    // The whole pass rolled back, so the persisted anchor was not stamped either.
    CHECK_FALSE(meta_value(pool, "t_last_pass_now").has_value());

    // A hook that returns rows is not a command: it fails the pass the same way.
    s.after_delete_sql = "SELECT $1::bigint";
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r2.error);
    CHECK(count_rows(pool) == 4);

    // Fixing the hook lets the same table prune: nothing about the failed passes stuck.
    s.after_delete_sql = kHookSql;
    const auto r3 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r3.error);
    CHECK(r3.deleted == 3);
    CHECK(count_rows(pool) == 1);
    CHECK(hook_cutoffs(pool).size() == 1);
}

// Kills: a default that is no longer empty, or an empty hook that changes a pass.
TEST_CASE("retention guard hook: an empty hook (the default) changes nothing",
          "[pg][store][retention-guard][after-delete-hook]") {
    CHECK(ClockGuardedPruneSpec{}.after_delete_sql.empty());
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_hook_log(pool);
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);
    const auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    CHECK(s.after_delete_sql.empty());
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.error);
    CHECK(r.deleted == 3);
    CHECK(count_rows(pool) == 1);
    CHECK(hook_cutoffs(pool).empty());
}

// ---------------------------------------------------------------------------------------------
// The optional every-pass repair statement (`ClockGuardedPruneSpec::every_pass_sql`): runs inside the
// guard transaction under the advisory lock, after the anomaly decision and before the nothing-expired
// return, with `$1` = the pass's `now_unit`. Order inside a pass: every-pass, delete, after-delete.
// ---------------------------------------------------------------------------------------------
namespace {

// One log row per statement execution: the tag says which statement ran, `n` is what it recorded; the
// identity column fixes the order the statements ran in.
void setup_every_log(PgPool& pool) {
    REQUIRE(pool.with_txn_for(2000ms, [](PGconn* c) {
        PgResult r{PQexec(c, "CREATE TABLE IF NOT EXISTS rg_test.every_log ("
                             "id BIGSERIAL PRIMARY KEY, tag TEXT NOT NULL, n BIGINT NOT NULL);"
                             "TRUNCATE rg_test.every_log;")};
        return r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK;
    }));
}

// Logs the bound now_unit and, in the same row, how many target rows exist at that moment.
constexpr const char* kEverySql = "INSERT INTO rg_test.every_log (tag, n) VALUES ('every', $1::bigint)";
constexpr const char* kEveryRowsSql =
    "INSERT INTO rg_test.every_log (tag, n) VALUES ('every_rows', (SELECT count(*) FROM rg_test.t) + $1::bigint * 0)";
constexpr const char* kHookLogSql = "INSERT INTO rg_test.every_log (tag, n) VALUES ('hook', $1::bigint)";

std::vector<std::pair<std::string, std::int64_t>> every_log(PgPool& pool) {
    std::vector<std::pair<std::string, std::int64_t>> out;
    REQUIRE(pool.with_txn_for(2000ms, [&](PGconn* c) {
        PgResult r = yuzu::server::pg::exec_params(
            c, "SELECT tag, n FROM rg_test.every_log ORDER BY id", std::vector<std::string>{});
        if (r.status() != PGRES_TUPLES_OK)
            return false;
        for (int i = 0; i < PQntuples(r.get()); ++i)
            out.emplace_back(PQgetvalue(r.get(), i, 0), std::stoll(PQgetvalue(r.get(), i, 1)));
        return true;
    }));
    return out;
}

} // namespace

// Kills: a statement that runs after the delete or the hook (it must see the pre-delete table), that
// runs more than once, or that is bound to anything but the pass's own reading.
TEST_CASE("retention guard every-pass: runs once per pass, BEFORE the delete and the hook, bound to now_unit",
          "[pg][store][retention-guard][every-pass]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_every_log(pool);
    seed(pool, 3, 3'600'000); // 3 expired
    seed(pool, 1, 0);         // 1 recent: not would_wipe

    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.every_pass_sql = kEveryRowsSql;
    s.after_delete_sql = kHookLogSql;
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.error);
    CHECK(r.deleted == 3);
    CHECK(count_rows(pool) == 1);
    const auto log = every_log(pool);
    REQUIRE(log.size() == 2);
    CHECK(log[0].first == "every_rows");
    CHECK(log[0].second == 4); // the table as it was BEFORE the delete
    CHECK(log[1].first == "hook");
    // The hook still gets the delete's own cutoff: the extension changed nothing about it.
    const auto anchor = meta_value(pool, "t_last_pass_now");
    REQUIRE(anchor.has_value());
    CHECK(log[1].second == *anchor - 60'000);
    // $1 is the pass's now_unit, the persisted anchor.
    auto s2 = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s2.every_pass_sql = kEverySql;
    const auto r2 = run_clock_guarded_prune(pool, s2, 2000ms);
    CHECK_FALSE(r2.error);
    const auto log2 = every_log(pool);
    REQUIRE(log2.size() == 3);
    CHECK(log2[2].first == "every");
    CHECK(log2[2].second == *meta_value(pool, "t_last_pass_now"));
}

// Kills: a statement placed after the nothing-expired early return (it must also run on a pass with
// nothing due, which is the very case a damaged bookkeeping row needs repairing in).
TEST_CASE("retention guard every-pass: DOES run on a pass that finds nothing expired",
          "[pg][store][retention-guard][every-pass]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_every_log(pool);
    seed(pool, 3, 0);
    set_meta(pool, "t_bootstrap_settled", "1");
    set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));
    auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
    s.every_pass_sql = kEverySql;
    s.after_delete_sql = kHookLogSql;
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.error);
    CHECK_FALSE(r.declined);
    CHECK(r.deleted == 0);
    CHECK(count_rows(pool) == 3);
    const auto log = every_log(pool);
    REQUIRE(log.size() == 1); // the every-pass statement ran; the after-delete hook did not
    CHECK(log[0].first == "every");
}

// Kills: a statement that repairs on a pass the guard declined (a clock-anomaly pass repairs nothing),
// or on a pass another replica holds the lock for.
TEST_CASE("retention guard every-pass: NOT run when the pass is declined or lock-skipped",
          "[pg][store][retention-guard][every-pass]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_every_log(pool);

    SECTION("declined: the missing-anchor bootstrap decline") {
        seed(pool, 5, 3'600'000);
        seed(pool, 1, 0);
        auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
        s.every_pass_sql = kEverySql;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r.declined);
        CHECK(r.every_pass_changed == 0);
        CHECK(every_log(pool).empty());
        // The decline's own rows committed (anchor, settled marker), and the statement still has not run.
        CHECK(meta_value(pool, "t_last_pass_now").has_value());
    }
    SECTION("declined: an anchor ahead of now (BadState)") {
        seed(pool, 2, 3'600'000);
        seed(pool, 1, 0);
        set_meta(pool, "t_bootstrap_settled", "1");
        set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool) + 7LL * 86'400'000));
        auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
        s.every_pass_sql = kEverySql;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r.declined);
        CHECK(every_log(pool).empty());
        CHECK(count_rows(pool) == 3);
    }
    SECTION("lock-skipped: another session holds the advisory lock") {
        seed(pool, 4, 3'600'000);
        seed(pool, 1, 0);
        set_meta(pool, "t_bootstrap_settled", "1");
        set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));
        PgConn holder{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        PgResult lk{PQexec(holder.get(), "SELECT pg_advisory_lock(hashtext('rg_test:t_prune'))")};
        REQUIRE(lk.status() == PGRES_TUPLES_OK);
        auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
        s.every_pass_sql = kEverySql;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r.skipped_lock);
        CHECK(every_log(pool).empty());
        PgResult unlock{PQexec(holder.get(), "SELECT pg_advisory_unlock(hashtext('rg_test:t_prune'))")};
        CHECK(unlock.status() == PGRES_TUPLES_OK);
    }
}

// Kills: a failure that is swallowed, or one that leaves the delete or the anchor committed.
TEST_CASE("retention guard every-pass: a failing statement fails the whole pass and rolls everything back",
          "[pg][store][retention-guard][every-pass]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_every_log(pool);
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);

    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.every_pass_sql = "INSERT INTO rg_test.every_log (tag, n) VALUES ('every', $1::bigint / 0)"; // division by zero
    s.after_delete_sql = kHookLogSql;
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r.error);
    CHECK(r.deleted == 0);
    CHECK(count_rows(pool) == 4); // nothing was deleted
    CHECK(every_log(pool).empty());
    CHECK_FALSE(meta_value(pool, "t_last_pass_now").has_value()); // the anchor stamp rolled back too

    // A statement that returns rows is not a command: the same refusal.
    s.every_pass_sql = "SELECT $1::bigint";
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r2.error);
    CHECK(count_rows(pool) == 4);

    // A statement that succeeds and then a failing hook: the repair rolls back with the delete.
    s.every_pass_sql = kEverySql;
    s.after_delete_sql = "INSERT INTO rg_test.every_log (tag, n) VALUES ('hook', $1::bigint / 0)";
    const auto r3 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r3.error);
    CHECK(count_rows(pool) == 4);
    CHECK(every_log(pool).empty()); // the every-pass row went with the failed pass

    // Fixing both lets the same table prune: nothing about the failed passes stuck.
    s.after_delete_sql = kHookLogSql;
    const auto r4 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r4.error);
    CHECK(r4.deleted == 3);
    CHECK(count_rows(pool) == 1);
    CHECK(every_log(pool).size() == 2);
}

// The changed-row count is the statement's own command tag, reported only for a committed pass.
TEST_CASE("retention guard every-pass: reports how many rows the statement changed",
          "[pg][store][retention-guard][every-pass]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_every_log(pool);
    seed(pool, 2, 0);
    set_meta(pool, "t_bootstrap_settled", "1");
    set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));
    auto s = spec(60'000, 100, MissingAnchorPolicy::Decline);
    s.every_pass_sql = "INSERT INTO rg_test.every_log (tag, n) SELECT 'two', i FROM generate_series(1, 2) AS i "
                       "WHERE $1::bigint > 0";
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.error);
    CHECK(r.every_pass_changed == 2);
    // A statement that changes nothing reports 0.
    s.every_pass_sql = "INSERT INTO rg_test.every_log (tag, n) SELECT 'none', 1 WHERE $1::bigint < 0";
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.error);
    CHECK(r2.every_pass_changed == 0);
}

// Kills: a default that is no longer empty, or an empty statement that changes a pass (every other
// adopter of the guard must be byte-identical).
TEST_CASE("retention guard every-pass: empty (the default) changes nothing",
          "[pg][store][retention-guard][every-pass]") {
    CHECK(ClockGuardedPruneSpec{}.every_pass_sql.empty());
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_schema(pool);
    setup_every_log(pool);
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);
    const auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    CHECK(s.every_pass_sql.empty());
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.error);
    CHECK(r.deleted == 3);
    CHECK(r.every_pass_changed == 0);
    CHECK(count_rows(pool) == 1);
    CHECK(every_log(pool).empty());
}

// The optional lock wait bound (`ClockGuardedPruneSpec::lock_timeout_ms`, chaos run 8, NEW-2). The pool
// here sets no lock timeout of its own (an operator naming `lock_timeout=0` in `options` has the same
// effect), so only the
// spec's own bound can end a wait on a row an operator transaction holds. Each case runs the pass on
// a thread with a 30 s watchdog that ends the operator's transaction, so a regression FAILS instead of
// hanging the shard.
// Kills: ignoring the field, placing the setting after the hook or after the every-pass statement, a
// wrong unit, a plain `SET` that stays on the connection after a committed pass, and a bound that
// loosens a stricter connection setting.
namespace {

struct LockHolder {
    explicit LockHolder(PgPool& pool) : lease(pool.acquire()) {
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(lease.get(), "BEGIN", std::vector<std::string>{}).status() ==
                PGRES_COMMAND_OK);
        REQUIRE(yuzu::server::pg::exec_params(
                    lease.get(), "UPDATE rg_test.retention_meta SET value = value WHERE key = 'held'",
                    std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }
    void release() {
        if (lease)
            (void)yuzu::server::pg::exec_params(lease.get(), "ROLLBACK", std::vector<std::string>{});
    }
    PgPool::Lease lease;
};

struct TimedPass {
    yuzu::server::pg::ClockGuardedPruneOutcome outcome;
    std::chrono::steady_clock::duration waited{};
    bool bounded = false;
};

// Run the pass on a thread while `holder` keeps the row locked; end the holder after 30 s at most.
TimedPass run_held(PgPool& pool, const ClockGuardedPruneSpec& s, LockHolder& holder) {
    TimedPass t;
    std::atomic<bool> done{false};
    std::thread runner([&] {
        const auto start = std::chrono::steady_clock::now();
        t.outcome = run_clock_guarded_prune(pool, s, 2000ms);
        t.waited = std::chrono::steady_clock::now() - start;
        done = true;
    });
    for (int i = 0; i < 3000 && !done; ++i)
        std::this_thread::sleep_for(10ms);
    t.bounded = done.load();
    holder.release(); // ends the wait at once if the bound regressed, so the thread can be joined
    runner.join();
    return t;
}

std::string show_lock_timeout(PgPool::Lease& lease) {
    PgResult r = yuzu::server::pg::exec_params(lease.get(), "SHOW lock_timeout", std::vector<std::string>{});
    return r.status() == PGRES_TUPLES_OK && PQntuples(r.get()) == 1 ? PQgetvalue(r.get(), 0, 0) : "?";
}

} // namespace

TEST_CASE("retention guard: lock_timeout_ms bounds a hook lock wait, and the setting does not stay on the connection",
          "[pg][store][retention-guard][lock-timeout]") {
    CHECK(ClockGuardedPruneSpec{}.lock_timeout_ms == 0); // the default: the other adopters are unchanged
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 3, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_schema(pool);
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);
    set_meta(pool, "held", "1");
    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.after_delete_sql = "UPDATE rg_test.retention_meta SET value = value || $1::text WHERE key = 'held'";
    s.lock_timeout_ms = 1000;
    {
        LockHolder holder{pool};
        const auto t = run_held(pool, s, holder);
        REQUIRE(t.bounded);
        CHECK(t.outcome.error);
        CHECK(t.outcome.deleted == 0);
        CHECK(t.waited >= 800ms);
        CHECK(t.waited < 15s);
        CHECK(count_rows(pool) == 4); // the delete went with the failed pass
    }
    // The operator's transaction is over: the same spec prunes, and that COMMITTED pass leaves the
    // connection's own setting (none here) alone: a plain SET would still be 1000 ms on it.
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.error);
    CHECK(r2.deleted == 3);
    CHECK(count_rows(pool) == 1);
    auto a = pool.acquire();
    auto b = pool.acquire();
    REQUIRE(a);
    REQUIRE(b);
    CHECK(show_lock_timeout(a) == "0");
    CHECK(show_lock_timeout(b) == "0");
}

TEST_CASE("retention guard: lock_timeout_ms also bounds the every-pass statement",
          "[pg][store][retention-guard][lock-timeout][every-pass]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 3, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_schema(pool);
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);
    set_meta(pool, "held", "1");
    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    // The repair statement writes the held row (a damaged claim in the store, here a plain update).
    s.every_pass_sql = "UPDATE rg_test.retention_meta SET value = value || $1::text WHERE key = 'held'";
    s.lock_timeout_ms = 1000;
    LockHolder holder{pool};
    const auto t = run_held(pool, s, holder);
    REQUIRE(t.bounded);
    CHECK(t.outcome.error);
    CHECK(t.waited >= 800ms);
    CHECK(t.waited < 15s);
    CHECK(count_rows(pool) == 4);
}

TEST_CASE("retention guard: lock_timeout_ms never loosens a stricter connection bound and tightens a looser one",
          "[pg][store][retention-guard][lock-timeout]") {
    YUZU_REQUIRE_PG_DB(db);
    auto run_with_pool_bound = [&](int pool_ms, std::int64_t spec_ms) {
        PgPool pool{{.conninfo = db.dsn(), .size = 3, .statement_timeout_ms = 0, .lock_timeout_ms = pool_ms}};
        setup_schema(pool);
        seed(pool, 3, 3'600'000);
        seed(pool, 1, 0);
        set_meta(pool, "held", "1");
        auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
        s.after_delete_sql = "UPDATE rg_test.retention_meta SET value = value || $1::text WHERE key = 'held'";
        s.lock_timeout_ms = spec_ms;
        LockHolder holder{pool};
        return run_held(pool, s, holder);
    };
    // A stricter pool bound (500 ms) wins over a looser spec (6 s): the pass fails well before 6 s.
    const auto stricter = run_with_pool_bound(500, 6000);
    REQUIRE(stricter.bounded);
    CHECK(stricter.outcome.error);
    CHECK(stricter.waited >= 300ms);
    CHECK(stricter.waited < 3s);
    // A looser pool bound (60 s) is tightened to the spec's 1 s.
    const auto looser = run_with_pool_bound(60'000, 1000);
    REQUIRE(looser.bounded);
    CHECK(looser.outcome.error);
    CHECK(looser.waited >= 800ms);
    CHECK(looser.waited < 15s);
}

// A lock_timeout_ms above PostgreSQL's ceiling (INT32 max) is clamped, not refused: the pass still runs and prunes.
// Kills: passing the raw value (set_config rejects it, so every pass would fail closed forever).
TEST_CASE("retention guard: a lock_timeout_ms above the PostgreSQL ceiling is clamped and the pass prunes",
          "[pg][store][retention-guard][lock-timeout]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 3, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_schema(pool);
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);
    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.lock_timeout_ms = 5'000'000'000LL; // far above 2147483647
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r.error);
    CHECK(r.deleted == 3);
    CHECK(count_rows(pool) == 1);
}

// #9101: a pass that fails on a HELD lock names the hold (a warning, not a DECLINED) and does not leave the
// next pass reading the hold as a clock step. A failed pass rolls its anchor stamp back with everything else,
// so before this a hold longer than big_step_floor made the first pass after the release see a step of
// floor or more and DECLINE. The guard now advances the anchor itself, in a separate short transaction, when
// the reading is a plausible continuation of the stored one (a step below the floor, no anomaly decided).
// Here big_step_floor is 3 s and each held pass waits 0.5 s, so the loop runs the hold well past the floor.
namespace {

std::optional<std::int64_t> meta_int(PgPool& pool, const std::string& key) {
    std::optional<std::int64_t> v;
    pool.with_txn_for(2000ms, [&](PGconn* c) {
        PgResult r = yuzu::server::pg::exec_params(
            c, "SELECT value FROM rg_test.retention_meta WHERE key = $1", std::vector<std::string>{key});
        if (r.status() != PGRES_TUPLES_OK)
            return false;
        if (PQntuples(r.get()) == 1)
            v = std::stoll(PQgetvalue(r.get(), 0, 0));
        return true;
    });
    return v;
}

ClockGuardedPruneSpec held_spec() {
    auto s = spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.big_step_floor = 3000;
    s.after_delete_sql = "UPDATE rg_test.retention_meta SET value = value || $1::text WHERE key = 'held'";
    s.lock_timeout_ms = 500;
    return s;
}

} // namespace

TEST_CASE("retention guard: a hold longer than big_step_floor logs the hold, and the pass after the release is a normal pass",
          "[pg][store][retention-guard][lock-held]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_schema(pool);
    set_meta(pool, "held", "1");
    auto s = held_spec();
    // An ordinary pass first, so there is a stored anchor (nothing is expired yet).
    seed(pool, 1, 0);
    const auto first = run_clock_guarded_prune(pool, s, 2000ms);
    REQUIRE_FALSE(first.error);
    REQUIRE_FALSE(first.declined);
    const auto original_anchor = meta_int(pool, "t_last_pass_now");
    REQUIRE(original_anchor.has_value());
    seed(pool, 3, 3'600'000); // three rows past the window
    REQUIRE(count_rows(pool) == 4);

    std::string logs;
    int held_passes = 0;
    {
        yuzu::test::LogCapture capture;
        // Hold until the DB clock is more than the floor (3 s) past the ORIGINAL anchor, at least 5 passes.
        while (held_passes < 5 || db_now_ms(pool) - *original_anchor <= s.big_step_floor + 1000) {
            LockHolder holder{pool};
            const auto t = run_held(pool, s, holder);
            REQUIRE(t.bounded);
            CHECK(t.outcome.error);
            CHECK(t.outcome.lock_held);
            CHECK(t.outcome.lock_held_stage == "after-delete statement");
            CHECK_FALSE(t.outcome.declined);
            CHECK(t.outcome.deleted == 0);
            CHECK(count_rows(pool) == 4); // the delete went with the failed pass
            REQUIRE(++held_passes < 40);
        }
        capture.stop();
        logs = capture.text();
    }
    // Every held pass named the stage and the hold; none was a DECLINED.
    CHECK(logs.find("blocked at after-delete statement by a lock held on") != std::string::npos);
    CHECK(logs.find("pass rolled back, nothing deleted, retries next pass") != std::string::npos);
    CHECK(logs.find("pg_stat_activity") != std::string::npos);
    CHECK(logs.find("DECLINED") == std::string::npos);
    // The hold outlasted the floor, yet the anchor kept up with the DB clock (it was advanced by the
    // held passes, not left at the original reading).
    const auto anchor_after_hold = meta_int(pool, "t_last_pass_now");
    REQUIRE(anchor_after_hold.has_value());
    CHECK(*anchor_after_hold > *original_anchor);
    CHECK(db_now_ms(pool) - *anchor_after_hold < s.big_step_floor);

    // The operator's transaction is over: a normal pass (no decline, no anomaly) that prunes.
    const auto after = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(after.error);
    CHECK_FALSE(after.lock_held);
    CHECK_FALSE(after.declined);
    CHECK(after.anomaly == yuzu::server::audit_retention::Anomaly::None);
    CHECK(after.deleted == 3);
    CHECK(count_rows(pool) == 1);
}

// The anchor is advanced ONLY for a plausible continuation. Here the stored reading is ten days old (a step
// of far more than the floor) and the step was already classified on an earlier pass (the recorded fact set
// is the one this pass computes, so the pass falls through to the drain and reaches the held hook): the
// failed pass must NOT move the anchor, so the decline that the step is owed is not forgotten.
// Kills: stamping the anchor on every failure (a failed pass would accept a forward clock jump that no
// pass committed).
TEST_CASE("retention guard: a held-lock failure does not advance an anchor that is a big step behind",
          "[pg][store][retention-guard][lock-held]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_schema(pool);
    set_meta(pool, "held", "1");
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);
    auto s = held_spec();
    const std::int64_t ten_days = 10LL * 24 * 3600 * 1000;
    const std::int64_t old_anchor = db_now_ms(pool) - ten_days;
    set_meta(pool, "t_last_pass_now", std::to_string(old_anchor));
    set_meta(pool, "t_bootstrap_settled", "1");
    // The fact set of this pass: has_expired, no would_wipe, a big step, anchor usable, anchor present.
    set_meta(pool, "t_last_anomaly_facts", "h1w0s1p0n0");
    {
        LockHolder holder{pool};
        const auto t = run_held(pool, s, holder);
        REQUIRE(t.bounded);
        CHECK(t.outcome.error);
        CHECK(t.outcome.lock_held);
        CHECK_FALSE(t.outcome.declined);
        CHECK(count_rows(pool) == 4);
    }
    CHECK(meta_int(pool, "t_last_pass_now") == std::optional<std::int64_t>{old_anchor}); // NOT advanced
    // Forget the recorded fact set (as a fresh anomaly would have): the next pass declines on the step.
    REQUIRE(pool.with_txn_for(2000ms, [](PGconn* c) {
        return yuzu::server::pg::exec_params(
                   c, "DELETE FROM rg_test.retention_meta WHERE key = 't_last_anomaly_facts'",
                   std::vector<std::string>{})
                   .status() == PGRES_COMMAND_OK;
    }));
    const auto next = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(next.error);
    CHECK(next.declined);
    CHECK(next.anomaly == yuzu::server::audit_retention::Anomaly::Step);
}

// The anchor is advanced only when it was READ this pass. With no stored anchor (PROCEED policy: the
// pass runs anyway and stamps one), a held-lock failure rolls the stamp back and the advance has no
// reading to continue from, so no anchor appears: the next pass bootstraps as it would have.
// Kills: a first-run stamp committed outside the transaction (it would survive the rollback), and an
// advance turned into an upsert that creates an anchor the pass never read.
TEST_CASE("retention guard: a held-lock failure does not write an anchor the pass never read",
          "[pg][store][retention-guard][lock-held]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_schema(pool);
    set_meta(pool, "held", "1");
    seed(pool, 3, 3'600'000);
    seed(pool, 1, 0);
    auto s = held_spec();
    REQUIRE_FALSE(meta_int(pool, "t_last_pass_now").has_value()); // no stored anchor
    {
        LockHolder holder{pool};
        const auto t = run_held(pool, s, holder);
        REQUIRE(t.bounded);
        CHECK(t.outcome.error);
        CHECK(t.outcome.lock_held);
        CHECK(count_rows(pool) == 4);
    }
    CHECK_FALSE(meta_int(pool, "t_last_pass_now").has_value()); // still none: nothing was advanced
}

// ---------------------------------------------------------------------------------------------
// Update mode (`ClockGuardedPruneSpec::update_set_sql`): the one capped statement is an UPDATE ...
// SET in place of the DELETE; the lock, the anchor, the probes, the anomaly decision, the cap and
// the after-delete hook are the same path. The scratch table `rg_test.u` carries a `dropped_at`
// marker and a `payload`; the spec's timestamp expression is NULL once `dropped_at` is set, so a
// changed row is never selected again (the contract the header states for the SET).
// ---------------------------------------------------------------------------------------------
namespace {

constexpr const char* kUpdTs = "CASE WHEN dropped_at IS NULL THEN ts END";
constexpr const char* kUpdSet = "payload = '', dropped_at = 1";

void setup_update_schema(PgPool& pool) {
    setup_schema(pool);
    REQUIRE(pool.with_txn_for(2000ms, [](PGconn* c) {
        PgResult r{PQexec(
            c,
            "CREATE TABLE IF NOT EXISTS rg_test.u (id BIGSERIAL PRIMARY KEY, ts BIGINT NOT NULL, "
            "dropped_at BIGINT, payload TEXT NOT NULL DEFAULT 'v');"
            "TRUNCATE rg_test.u;")};
        return r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK;
    }));
}

// Seed `n` rows stamped `age_ms` in the past; returns their ids in insertion order.
std::vector<std::int64_t> seed_u(PgPool& pool, int n, std::int64_t age_ms) {
    const std::int64_t ts = db_now_ms(pool) - age_ms;
    std::vector<std::int64_t> ids;
    REQUIRE(pool.with_txn_for(2000ms, [&](PGconn* c) {
        for (int i = 0; i < n; ++i) {
            PgResult r = yuzu::server::pg::exec_params(
                c, "INSERT INTO rg_test.u (ts) VALUES ($1::bigint) RETURNING id",
                std::vector<std::string>{std::to_string(ts)});
            if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) != 1)
                return false;
            ids.push_back(std::stoll(PQgetvalue(r.get(), 0, 0)));
        }
        return true;
    }));
    return ids;
}

std::int64_t count_u(PgPool& pool, const std::string& where = "TRUE") {
    std::int64_t n = -1;
    pool.with_txn_for(2000ms, [&](PGconn* c) {
        PgResult r = yuzu::server::pg::exec_params(
            c, ("SELECT COUNT(*) FROM rg_test.u WHERE " + where).c_str(),
            std::vector<std::string>{});
        if (r.status() != PGRES_TUPLES_OK)
            return false;
        n = std::stoll(PQgetvalue(r.get(), 0, 0));
        return true;
    });
    return n;
}

// A row the update never touched: marker unset, payload as seeded.
std::int64_t count_u_intact(PgPool& pool) {
    return count_u(pool, "dropped_at IS NULL AND payload = 'v'");
}
// A row the update changed: marker set, payload emptied.
std::int64_t count_u_changed(PgPool& pool) {
    return count_u(pool, "dropped_at = 1 AND payload = ''");
}

ClockGuardedPruneSpec update_spec(std::int64_t window_ms, std::int64_t cap,
                                  MissingAnchorPolicy policy) {
    auto s = spec(window_ms, cap, policy);
    s.target_table = "rg_test.u";
    s.ts_column = kUpdTs;
    s.update_set_sql = kUpdSet;
    return s;
}

// A session that holds a row lock on one `rg_test.u` row until it commits or rolls back.
struct UpdateRowHolder {
    UpdateRowHolder(PgPool& pool, std::int64_t id, const std::string& set) : lease(pool.acquire()) {
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(lease.get(), "BEGIN", std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
        REQUIRE(yuzu::server::pg::exec_params(
                    lease.get(), ("UPDATE rg_test.u SET " + set + " WHERE id = $1::bigint").c_str(),
                    std::vector<std::string>{std::to_string(id)})
                    .status() == PGRES_COMMAND_OK);
    }
    void end(const char* verb) {
        if (lease)
            (void)yuzu::server::pg::exec_params(lease.get(), verb, std::vector<std::string>{});
    }
    PgPool::Lease lease;
};

// A session that holds `FOR UPDATE` on one `rg_test.u` row until it commits or rolls back (the
// row lock a concurrent writer takes, without changing the row).
struct RowLockHolder {
    RowLockHolder(PgPool& pool, std::int64_t id) : lease(pool.acquire()) {
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(lease.get(), "BEGIN", std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
        REQUIRE(yuzu::server::pg::exec_params(
                    lease.get(), "SELECT id FROM rg_test.u WHERE id = $1::bigint FOR UPDATE",
                    std::vector<std::string>{std::to_string(id)})
                    .status() == PGRES_TUPLES_OK);
    }
    void end(const char* verb) {
        if (lease)
            (void)yuzu::server::pg::exec_params(lease.get(), verb, std::vector<std::string>{});
    }
    PgPool::Lease lease;
};

// A session that holds a table-level SHARE lock on `rg_test.u` until it commits or rolls back:
// it blocks an UPDATE or DELETE on the table, but not a plain read and not a row-locking read.
struct TableShareHolder {
    explicit TableShareHolder(PgPool& pool) : lease(pool.acquire()) {
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(lease.get(), "BEGIN", std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
        REQUIRE(yuzu::server::pg::exec_params(lease.get(), "LOCK TABLE rg_test.u IN SHARE MODE",
                                              std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }
    void end(const char* verb) {
        if (lease)
            (void)yuzu::server::pg::exec_params(lease.get(), verb, std::vector<std::string>{});
    }
    PgPool::Lease lease;
};

constexpr const char* kHookDroppedCountSql =
    "INSERT INTO rg_test.every_log (tag, n) VALUES ('hook', "
    "(SELECT count(*) FROM rg_test.u WHERE dropped_at IS NOT NULL) + $1::bigint * 0)";

} // namespace

// Kills: an update mode that still deletes, changes a row that is not expired, leaves an
// expired row alone, rewrites the timestamp, or reports a count other than the rows it changed.
TEST_CASE("retention guard update mode: changes exactly the expired rows with the SET and keeps "
          "every row",
          "[pg][store][retention-guard][update-mode]") {
    CHECK(ClockGuardedPruneSpec{}.update_set_sql.empty()); // the default: the statement is a DELETE
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_update_schema(pool);
    seed_u(pool, 3, 3'600'000); // 3 expired (1h old, 60 s window)
    seed_u(pool, 1, 0);         // 1 recent: not would_wipe

    const auto r = run_clock_guarded_prune(
        pool, update_spec(60'000, 100, MissingAnchorPolicy::Proceed), 2000ms);
    CHECK_FALSE(r.error);
    CHECK_FALSE(r.declined);
    CHECK(r.deleted == 3); // the rows the statement changed
    CHECK(r.every_pass_changed == 0);
    CHECK(count_u(pool) == 4); // no row was removed
    CHECK(count_u_changed(pool) == 3);
    CHECK(count_u_intact(pool) == 1); // the recent row is untouched
    // The SET named no timestamp: the three changed rows still carry their original age.
    CHECK(count_u(pool,
                  "ts < " + std::to_string(db_now_ms(pool) - 60'000) + " AND dropped_at = 1") == 3);
}

// Kills: a cap that does not apply to the update, and a statement that selects an already
// changed row again (the pass would never reach the rest, and the drain would not end).
TEST_CASE("retention guard update mode: the cap holds and later passes take the rest, never a "
          "changed row again",
          "[pg][store][retention-guard][update-mode]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_update_schema(pool);
    seed_u(pool, 5, 3'600'000);
    seed_u(pool, 1, 0);

    const auto s = update_spec(60'000, 2, MissingAnchorPolicy::Proceed);
    const auto r1 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r1.deleted == 2); // exactly the cap
    CHECK(count_u_changed(pool) == 2);
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.declined);
    CHECK(r2.deleted == 2);
    CHECK(count_u_changed(pool) == 4);
    const auto r3 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r3.deleted == 1);
    CHECK(count_u_changed(pool) == 5);
    const auto r4 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r4.error);
    CHECK_FALSE(r4.declined);
    CHECK(r4.deleted == 0); // nothing is selected again
    CHECK(count_u(pool) == 6);
    CHECK(count_u_changed(pool) == 5);
    CHECK(count_u_intact(pool) == 1);
}

// Kills: an update that runs on a pass the guard declined, for each of the four anomalies, or a
// hook that runs on one. The identical repeat then drains, as for the delete (part 4).
TEST_CASE(
    "retention guard update mode: a declined pass changes nothing, for each of the four anomalies",
    "[pg][store][retention-guard][update-mode]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_update_schema(pool);
    setup_hook_log(pool);
    using yuzu::server::audit_retention::Anomaly;

    Anomaly expect = Anomaly::None;
    const int expired = 3;
    SECTION("NoAnchor: a Decline store with no settled marker") {
        seed_u(pool, expired, 3'600'000);
        seed_u(pool, 1, 0);
        expect = Anomaly::NoAnchor;
    }
    SECTION("BadState: a stored reading below the plausible floor") {
        seed_u(pool, expired, 3'600'000);
        seed_u(pool, 1, 0);
        set_meta(pool, "t_bootstrap_settled", "1");
        set_meta(pool, "t_last_pass_now", "123");
        expect = Anomaly::BadState;
    }
    SECTION("BadState: a stored reading ahead of the database clock (a backward step)") {
        seed_u(pool, expired, 3'600'000);
        seed_u(pool, 1, 0);
        set_meta(pool, "t_bootstrap_settled", "1");
        set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool) + 3'600'000));
        expect = Anomaly::BadState;
    }
    SECTION("Step: a stored reading ten days old") {
        seed_u(pool, expired, 3'600'000);
        seed_u(pool, 1, 0);
        set_meta(pool, "t_bootstrap_settled", "1");
        set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool) - 10LL * 86'400'000));
        expect = Anomaly::Step;
    }
    SECTION("Wipe: every datable row is expired") {
        seed_u(pool, expired, 3'600'000);
        set_meta(pool, "t_bootstrap_settled", "1");
        set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));
        expect = Anomaly::Wipe;
    }

    auto s = update_spec(60'000, 100, MissingAnchorPolicy::Decline);
    s.after_delete_sql = kHookSql;
    const auto total = count_u(pool);
    const auto r1 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r1.error);
    CHECK(r1.declined);
    CHECK(r1.anomaly == expect);
    CHECK(r1.deleted == 0);
    CHECK(count_u(pool) == total);
    CHECK(count_u_changed(pool) == 0); // not one row changed
    CHECK(count_u_intact(pool) == total);
    CHECK(hook_cutoffs(pool).empty()); // and the hook did not run
    // The next pass is not a repeat of the same anomaly (or is the identical repeat, which drains).
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.error);
    CHECK_FALSE(r2.declined);
    CHECK(r2.deleted == expired);
    CHECK(count_u_changed(pool) == expired);
    CHECK(count_u(pool) == total);
}

// Kills: an update that runs on a pass another replica holds the advisory lock for.
TEST_CASE(
    "retention guard update mode: a held advisory lock makes the pass skip and change nothing",
    "[pg][store][retention-guard][update-mode]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_update_schema(pool);
    seed_u(pool, 4, 3'600'000);
    seed_u(pool, 1, 0);
    set_meta(pool, "t_bootstrap_settled", "1");
    set_meta(pool, "t_last_pass_now", std::to_string(db_now_ms(pool)));
    PgConn holder{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult lk{PQexec(holder.get(), "SELECT pg_advisory_lock(hashtext('rg_test:t_prune'))")};
    REQUIRE(lk.status() == PGRES_TUPLES_OK);

    const auto r = run_clock_guarded_prune(
        pool, update_spec(60'000, 100, MissingAnchorPolicy::Decline), 2000ms);
    CHECK(r.skipped_lock);
    CHECK(r.deleted == 0);
    CHECK(count_u_changed(pool) == 0);
    CHECK(count_u_intact(pool) == 5);
    PgResult unlock{PQexec(holder.get(), "SELECT pg_advisory_unlock(hashtext('rg_test:t_prune'))")};
    CHECK(unlock.status() == PGRES_TUPLES_OK);
}

// Kills: a SET that fails halfway and leaves some rows changed, an error reported as success,
// and an anchor stamped by a pass that rolled back.
TEST_CASE("retention guard update mode: a SET that violates a constraint fails the whole pass",
          "[pg][store][retention-guard][update-mode]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_update_schema(pool);
    seed_u(pool, 3, 3'600'000);
    seed_u(pool, 1, 0);

    auto s = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.update_set_sql = "payload = NULL, dropped_at = 1"; // payload is NOT NULL
    const auto r = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK(r.error);
    CHECK_FALSE(r.lock_held);
    CHECK(r.deleted == 0);
    CHECK(count_u_intact(pool) == 4);
    CHECK(count_u(pool, "dropped_at IS NOT NULL") == 0);
    // The whole pass rolled back, so no anchor or settled marker was written.
    CHECK_FALSE(meta_value(pool, "t_last_pass_now").has_value());

    // A valid SET then prunes the same table: nothing about the failed pass stuck.
    s.update_set_sql = kUpdSet;
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.error);
    CHECK(r2.deleted == 3);
    CHECK(count_u_changed(pool) == 3);
}

// Kills: a failure of the capped update that is not named as such (an operator reading the
// warning must be told which statement waited), and one that leaves the pass half done. The
// wait is on a table-level lock: a row another session holds is skipped in update mode (the
// tests below), so only a lock on the table itself can still make the update wait.
TEST_CASE(
    "retention guard update mode: a lock wait inside the update names the capped update stage",
    "[pg][store][retention-guard][update-mode][lock-held]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_update_schema(pool);
    seed_u(pool, 3, 3'600'000);
    seed_u(pool, 1, 0);

    auto s = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.lock_timeout_ms = 300;
    {
        TableShareHolder holder{pool};
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r.error);
        CHECK(r.lock_held);
        CHECK(r.lock_held_stage == "capped update");
        CHECK(r.deleted == 0);
        holder.end("ROLLBACK");
    }
    CHECK(count_u_intact(pool) == 4); // nothing the failed pass did stayed
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.error);
    CHECK(r2.deleted == 3);
    CHECK(count_u_changed(pool) == 3);
}

// A row another session holds `FOR UPDATE` on is skipped this pass and changed by a later one: the
// pass makes progress instead of waiting on it. The lock wait bound is set so that a pass that
// did wait fails the test (error, lock_held) instead of hanging. Kills: an update-mode subselect
// without SKIP LOCKED (the pass waits on the held row and fails), a skipped row that is changed
// anyway or lost for good, and a skipped row that counts against the cap.
TEST_CASE("retention guard update mode: a row another session holds is skipped, then taken once "
          "it is released",
          "[pg][store][retention-guard][update-mode][skip-locked]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_update_schema(pool);
    const auto expired = seed_u(pool, 3, 3'600'000);
    seed_u(pool, 1, 0);
    const std::int64_t held = expired.front();
    const std::string held_id = std::to_string(held);
    auto s = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.lock_timeout_ms = 1500;

    SECTION("the other due rows change and the held one is left") {
        {
            RowLockHolder holder{pool, held};
            const auto r = run_clock_guarded_prune(pool, s, 2000ms);
            CHECK_FALSE(r.error);
            CHECK_FALSE(r.lock_held);
            CHECK_FALSE(r.skipped_lock);
            CHECK(r.deleted == 2); // the two rows nobody holds
            CHECK(count_u_changed(pool) == 2);
            CHECK(count_u(pool, "id = " + held_id + " AND dropped_at IS NULL AND payload = 'v'") ==
                  1);
            CHECK(count_u(pool) == 4);
            holder.end("ROLLBACK");
        }
        const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK_FALSE(r2.error);
        CHECK(r2.deleted == 1); // the row that was held, taken on the later pass
        CHECK(count_u_changed(pool) == 3);
        CHECK(count_u(pool, "id = " + held_id + " AND dropped_at = 1 AND payload = ''") == 1);
        CHECK(count_u(pool) == 4);
    }
    SECTION("a skipped row does not use up the cap") {
        s.cap_per_pass = 2;
        RowLockHolder holder{pool, held};
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK_FALSE(r.error);
        CHECK(r.deleted == 2); // the cap's worth, taken from the rows that are not held
        CHECK(count_u(pool, "id = " + held_id + " AND dropped_at IS NULL") == 1);
        holder.end("ROLLBACK");
    }
}

// A row another transaction is rewriting is skipped while that transaction is open, and left as
// that transaction wrote it once it commits: here the other transaction makes the row recent, so
// changing it would be a wrong outcome. Kills: an update that overwrites a row another
// transaction rewrote, and one that waits for it.
TEST_CASE("retention guard update mode: a row being rewritten by a concurrent transaction is not "
          "changed",
          "[pg][store][retention-guard][update-mode][skip-locked]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_update_schema(pool);
    const auto expired = seed_u(pool, 3, 3'600'000);
    seed_u(pool, 1, 0);
    const std::int64_t rewritten = expired.front();
    auto s = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.lock_timeout_ms = 1500;

    {
        UpdateRowHolder holder{pool, rewritten, "ts = " + std::to_string(db_now_ms(pool))};
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK_FALSE(r.error);
        CHECK(r.deleted == 2); // the two rows nobody rewrote
        holder.end("COMMIT");
    }
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.error);
    CHECK(r2.deleted == 0); // the rewritten row is now recent, so it is not due
    CHECK(count_u_changed(pool) == 2);
    CHECK(count_u(pool, "id = " + std::to_string(rewritten) +
                            " AND dropped_at IS NULL AND payload = 'v'") == 1);
    CHECK(count_u(pool, "id = " + std::to_string(rewritten) + " AND ts > " +
                            std::to_string(db_now_ms(pool) - 60'000)) ==
          1); // the other transaction's write stands
}

// This test pins the CURRENT delete-mode behaviour, which is tracked in #10949: the delete
// statement does not skip a held row (SKIP LOCKED is update mode only, so a delete takes no
// row-lock clause). A row held by another session makes the delete wait; here that wait runs out
// the pass's lock bound and the pass fails with nothing deleted. It is not the intended end
// state: when #10949 is fixed this test is replaced, not kept. Kills: a SKIP LOCKED (or any
// row-lock clause) leaking into the delete statement.
TEST_CASE("retention guard delete mode: current behaviour (#10949), a row another session holds "
          "blocks the delete",
          "[pg][store][retention-guard][update-mode][skip-locked][lock-held]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .statement_timeout_ms = 0, .lock_timeout_ms = 0}};
    setup_update_schema(pool);
    const auto expired = seed_u(pool, 3, 3'600'000);
    seed_u(pool, 1, 0);
    auto s = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);
    s.update_set_sql = {}; // delete mode
    s.lock_timeout_ms = 300;
    {
        RowLockHolder holder{pool, expired.front()};
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r.error);
        CHECK(r.lock_held);
        CHECK(r.lock_held_stage == "capped delete");
        CHECK(r.deleted == 0);
        CHECK(count_u(pool) == 4); // the delete rolled back whole: no row, held or not, was taken
        holder.end("ROLLBACK");
    }
    const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
    CHECK_FALSE(r2.error);
    CHECK(r2.deleted == 3);
    CHECK(count_u(pool) == 1);
}

// Kills: a hook that runs before the update (it must see the changed rows), more than once,
// with a cutoff other than the one the statement used, or that survives its own failure.
TEST_CASE(
    "retention guard update mode: after_delete_sql runs once, after the update, with the cutoff",
    "[pg][store][retention-guard][update-mode][after-delete-hook]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_update_schema(pool);
    setup_hook_log(pool);
    setup_every_log(pool);
    seed_u(pool, 3, 3'600'000);
    seed_u(pool, 1, 0);
    auto s = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);

    SECTION("once, with the cutoff the statement used") {
        s.after_delete_sql = kHookSql;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK_FALSE(r.error);
        CHECK(r.deleted == 3);
        const auto cutoffs = hook_cutoffs(pool);
        REQUIRE(cutoffs.size() == 1);
        const auto anchor = meta_value(pool, "t_last_pass_now");
        REQUIRE(anchor.has_value());
        CHECK(cutoffs[0] == *anchor - 60'000);
    }
    SECTION("after the update: the hook sees every changed row") {
        s.after_delete_sql = kHookDroppedCountSql;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK_FALSE(r.error);
        const auto log = every_log(pool);
        REQUIRE(log.size() == 1);
        CHECK(log[0].first == "hook");
        CHECK(log[0].second == 3);
    }
    SECTION("a failing hook undoes the update and reports the error") {
        s.after_delete_sql =
            "INSERT INTO rg_test.hook_log (cutoff) VALUES ($1::bigint / 0)"; // division by zero
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r.error);
        CHECK(r.deleted == 0);
        CHECK(count_u_changed(pool) == 0);
        CHECK(count_u_intact(pool) == 4);
        CHECK_FALSE(meta_value(pool, "t_last_pass_now").has_value());
    }
}

// Kills: a default that is not empty, an empty SET that stops deleting, and (pinning the
// documented contract) the loss of the reselection that follows a SET which does not move the
// timestamp expression.
TEST_CASE("retention guard update mode: an empty SET deletes, and a SET that does not move "
          "the timestamp reselects",
          "[pg][store][retention-guard][update-mode]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    setup_update_schema(pool);
    seed_u(pool, 3, 3'600'000);
    seed_u(pool, 1, 0);

    SECTION("empty update_set_sql: the capped statement is the DELETE") {
        auto s = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);
        s.update_set_sql = {};
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK_FALSE(r.error);
        CHECK(r.deleted == 3);
        CHECK(count_u(pool) == 1);
        CHECK(count_u_changed(pool) == 0);
    }
    SECTION("a SET that leaves the timestamp expression unchanged selects the same rows again") {
        auto s = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);
        s.update_set_sql = "payload = 'x'"; // violates the documented contract on purpose
        const auto r1 = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK(r1.deleted == 3);
        const auto r2 = run_clock_guarded_prune(pool, s, 2000ms);
        CHECK_FALSE(r2.declined);
        CHECK(r2.deleted == 3); // the same three rows, selected again
        CHECK(count_u(pool, "payload = 'x'") == 3);
        CHECK(count_u(pool) == 4);
    }
}

// Kills: a log line that says "deleted" for an update, one that keeps saying "deleted" on a decline
// in update mode, and a delete whose log lines say "changed".
TEST_CASE("retention guard update mode: the log says changed, and the delete's lines say deleted",
          "[pg][store][retention-guard][update-mode]") {
    YUZU_REQUIRE_PG_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    const auto fresh = [&] {
        setup_update_schema(pool);
        seed_u(pool, 3, 3'600'000);
        seed_u(pool, 1, 0);
    };
    // One pass under a capture; the log text is read after the capture has stopped.
    const auto logged = [&](const ClockGuardedPruneSpec& s) {
        yuzu::test::LogCapture capture;
        const auto r = run_clock_guarded_prune(pool, s, 2000ms);
        capture.stop();
        return std::make_pair(r, capture.text());
    };

    fresh();
    const auto [changed, changed_log] =
        logged(update_spec(60'000, 100, MissingAnchorPolicy::Proceed));
    REQUIRE(changed.deleted == 3);
    CHECK(changed_log.find("clock_guarded_prune[rg_test]: changed 3 row(s)") != std::string::npos);
    CHECK(changed_log.find("clock_guarded_prune[rg_test]: deleted") == std::string::npos);

    fresh();
    const auto [declined, declined_log] =
        logged(update_spec(60'000, 100, MissingAnchorPolicy::Decline));
    REQUIRE(declined.declined);
    CHECK(declined_log.find("retention paused this pass, changed 0 (possible clock anomaly)") !=
          std::string::npos);
    CHECK(declined_log.find("retention paused this pass, deleted") == std::string::npos);

    fresh();
    auto del = update_spec(60'000, 100, MissingAnchorPolicy::Proceed);
    del.update_set_sql = {};
    const auto [deleted, deleted_log] = logged(del);
    REQUIRE(deleted.deleted == 3);
    CHECK(deleted_log.find("clock_guarded_prune[rg_test]: deleted 3 row(s)") != std::string::npos);
    CHECK(deleted_log.find("clock_guarded_prune[rg_test]: changed") == std::string::npos);
}
