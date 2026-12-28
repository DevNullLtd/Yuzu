/**
 * test_guardian_insert_permanent.cpp - the `permanent` flag of EventInsertResult.
 *
 * A Guardian report whose store failure is PERMANENT (re-sending the same bytes can never
 * succeed) must be told apart from a transient one, because the server answers the gateway
 * `acknowledged=false` (a counted retry) only for the transient kind. Pinned here:
 *   - the pure SQLSTATE classifier, as a table (class 22 and exactly 54000 are permanent);
 *   - the two production sites that set the flag, against real Postgres: the embedded-NUL early
 *     return and an INSERT that fails (an index entry too large, an invalid byte sequence);
 *   - N1: a permanent failure does NOT bump events_ingest_errors_total, a transient one does;
 *   - the transient failures (aborted transaction, pool wait timeout) are never permanent.
 * Every fault case asserts its hook or seam was REACHED, so a hook that silently stopped firing
 * cannot turn a fault test into a passing one.
 */

#include "guaranteed_state_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <random>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;
namespace pg = yuzu::server::pg;

namespace {

yuzu::test::PgTestTemplate permanent_tpl{"guardianstate", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardianstate template: store failed to migrate");
}};

GuaranteedStateEventRow make_event(std::string id) {
    GuaranteedStateEventRow e;
    e.event_id = std::move(id);
    e.rule_id = "rule-perm";
    e.agent_id = "agent-perm";
    e.event_type = "service.stopped";
    e.severity = "high";
    e.guard_type = "service";
    e.guard_category = "event";
    e.detected_value = "stopped";
    e.expected_value = "running";
    e.remediation_action = "none";
    e.timestamp = "2026-12-27T12:00:00Z";
    return e;
}

// Fixed-seed printable text that a btree entry cannot shrink (no repeats for pglz to find).
std::string incompressible(std::size_t n) {
    static constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    std::mt19937_64 rng(0x59555A55ULL);
    std::string out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(kAlphabet[rng() % kAlphabet.size()]);
    return out;
}

// Rows in the events table, read on a direct connection (not through the store under test).
std::string events_count(const std::string& dsn) {
    pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult r{PQexec(conn.get(),
                          "SELECT count(*) FROM guaranteed_state_store.guaranteed_state_events")};
    REQUIRE(r.ok());
    return PQgetvalue(r.get(), 0, 0);
}

} // namespace

TEST_CASE("permanent insert sqlstate: the classifier table",
          "[guardian][store][permanent][sqlstate]") {
    SECTION("permanent: class 22 (data exception) and exactly 54000") {
        for (const char* s : {"22000", "22021", "22P02", "22003", "22001", "22P05", "22P06",
                              "54000"})
            CHECK(is_permanent_insert_sqlstate(s));
    }
    SECTION("retryable: other 54xxx, which one report's bytes do not cause") {
        for (const char* s : {"54001", "54011", "54023"})
            CHECK_FALSE(is_permanent_insert_sqlstate(s));
    }
    SECTION("retryable: constraint, concurrency, resource, shutdown, connection, server faults") {
        for (const char* s : {"23505", "23502", "23503", "23514", "40001", "40P01", "53000",
                              "53100", "53200", "53300", "55P03", "57014", "57P01", "57P02",
                              "57P03", "08000", "08003", "08006", "25P02", "42601", "42P01",
                              "42703", "XX000", "XX001", "58000", "0A000", "21000", "20000"})
            CHECK_FALSE(is_permanent_insert_sqlstate(s));
    }
    SECTION("retryable: no SQLSTATE or a malformed one (a client-made libpq error)") {
        for (const char* s : {"", "2", "22", "220", "2202", "220211", "5400", "540000", "22 21",
                              "22-21", "2202!", "22a21", "54o00", " 2021", "22021 "})
            CHECK_FALSE(is_permanent_insert_sqlstate(s));
        CHECK_FALSE(is_permanent_insert_sqlstate(std::string_view("2202\0", 5)));
        CHECK_FALSE(is_permanent_insert_sqlstate(std::string_view("\0\0\0\0\0", 5)));
    }
}

TEST_CASE("EventInsertResult: permanent is the LAST member and every shorter initialiser stays valid",
          "[guardian][store][permanent][aggregate]") {
    // Mutation 16 moves `permanent` earlier: these initialisers then stop compiling or change
    // meaning (a std::int64_t converting into a bool, the string into the wrong member).
    const EventInsertResult a{EventInsertOutcome::Error, "x"};
    CHECK_FALSE(a.permanent);
    const EventInsertResult b{EventInsertOutcome::Inserted, {}, 42};
    CHECK(b.committed_wall_ns == 42);
    CHECK_FALSE(b.permanent);
    const EventInsertResult c{EventInsertOutcome::Error, "y", 0, true};
    CHECK(c.permanent);
    CHECK(c.error == "y");
    CHECK(EventInsertResult{}.outcome == EventInsertOutcome::Error);
    CHECK_FALSE(EventInsertResult{}.permanent);
}

TEST_CASE("insert_event_classified: an embedded NUL is Error + permanent and counts no ingest error",
          "[pg][guardian][store][permanent][nul]") {
    YUZU_REQUIRE_PG_DB_TPL(db, permanent_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    auto e = make_event("e-nul");
    e.detected_value = std::string("a\0b", 3);
    const auto r = store.insert_event_classified(e);
    CHECK(r.outcome == EventInsertOutcome::Error);
    CHECK(r.permanent);
    CHECK(r.error.find("embedded NUL") != std::string::npos);
    CHECK(store.events_ingest_errors_total() == 0); // N1: attacker-drivable, never the alert counter
    CHECK(store.event_count() == 0);
}

TEST_CASE("insert_event_classified: an oversize indexed text field is Error + permanent (54000)",
          "[pg][guardian][store][permanent][oversize]") {
    YUZU_REQUIRE_PG_DB_TPL(db, permanent_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    const std::string big = incompressible(6 * 1024);

    // event_id, rule_id and severity are device-authored, unbounded and indexed. This case is
    // what settles whether an oversize value is permanent for EACH of them: all three must be.
    SECTION("event_id (the primary key)") {
        auto e = make_event(big);
        const auto r = store.insert_event_classified(e);
        INFO(r.error);
        CHECK(r.outcome == EventInsertOutcome::Error);
        CHECK(r.permanent);
        CHECK(r.error.find("insert failed") != std::string::npos);
        CHECK(store.events_ingest_errors_total() == 0);
    }
    SECTION("rule_id") {
        auto e = make_event("e-big-rule");
        e.rule_id = big;
        const auto r = store.insert_event_classified(e);
        INFO(r.error);
        CHECK(r.outcome == EventInsertOutcome::Error);
        CHECK(r.permanent);
        CHECK(store.events_ingest_errors_total() == 0);
    }
    SECTION("severity") {
        auto e = make_event("e-big-severity");
        e.severity = big;
        const auto r = store.insert_event_classified(e);
        INFO(r.error);
        CHECK(r.outcome == EventInsertOutcome::Error);
        CHECK(r.permanent);
        CHECK(store.events_ingest_errors_total() == 0);
    }
    CHECK(events_count(db.dsn()) == "0");
    CHECK(pool.in_use() == 0); // the failed INSERT returned its connection
}

TEST_CASE("insert_event_classified: a long value that compresses is stored (the rule is not plain length)",
          "[pg][guardian][store][permanent][oversize]") {
    YUZU_REQUIRE_PG_DB_TPL(db, permanent_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    const auto r = store.insert_event_classified(make_event(std::string(6 * 1024, 'a')));
    INFO(r.error);
    CHECK(r.outcome == EventInsertOutcome::Inserted);
    CHECK_FALSE(r.permanent);
}

TEST_CASE("insert_event_classified: an invalid UTF-8 value at store level is Error + permanent (class 22)",
          "[pg][guardian][store][permanent][encoding]") {
    // At store level only: whether a protobuf frame can carry the bytes is a separate question
    // (the wire field is a proto3 string), so this proves the store's own answer, not the wire.
    YUZU_REQUIRE_PG_DB_TPL(db, permanent_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    const auto r = store.insert_event_classified(make_event("e-\xff-bad"));
    INFO(r.error);
    CHECK(r.outcome == EventInsertOutcome::Error);
    CHECK(r.permanent);
    CHECK(store.events_ingest_errors_total() == 0);
    CHECK(events_count(db.dsn()) == "0");
}

TEST_CASE("insert_event_classified: transient faults are Error, NOT permanent, and count",
          "[pg][guardian][store][permanent][transient]") {
    YUZU_REQUIRE_PG_DB_TPL(db, permanent_tpl);

    SECTION("a transaction aborted before commit") {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
        std::atomic<int> reached{0};
        store.set_pre_commit_hook_for_test([&](void* conn) {
            reached.fetch_add(1);
            const pg::PgResult aborted{PQexec(static_cast<PGconn*>(conn), "SELECT 1/0")};
        });
        const auto r = store.insert_event_classified(make_event("e-abort"));
        store.set_pre_commit_hook_for_test(nullptr);
        REQUIRE(reached.load() == 1); // the hook ran: this is the abort path, not a lucky pass
        CHECK(r.outcome == EventInsertOutcome::Error);
        CHECK_FALSE(r.permanent);
        CHECK(r.error.find("transaction aborted before commit") != std::string::npos);
        CHECK(store.events_ingest_errors_total() == 1);
        CHECK(store.event_count() == 0);

        // The same frame stored after the cause is gone: a retry is meaningful for this class.
        CHECK(store.insert_event_classified(make_event("e-abort")).outcome ==
              EventInsertOutcome::Inserted);
    }

    SECTION("a pool wait that times out") {
        PgPool pool{{.conninfo = db.dsn(), .size = 1}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
        auto held = pool.acquire(); // the only connection: the store's insert must wait and give up
        REQUIRE(held);
        REQUIRE(pool.in_use() == 1); // the lease is held, so the timeout below is the pool's
        const auto t0 = std::chrono::steady_clock::now();
        const auto r = store.insert_event_classified(make_event("e-pool"));
        const auto waited = std::chrono::steady_clock::now() - t0;
        CHECK(waited >= std::chrono::milliseconds(400)); // it waited (kIngestTimeout is 500 ms)
        CHECK(r.outcome == EventInsertOutcome::Error);
        CHECK_FALSE(r.permanent);
        CHECK(r.error.find("no database connection") != std::string::npos);
        CHECK(store.events_ingest_errors_total() == 1);
    }
}
