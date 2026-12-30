/**
 * test_outbound_request_store_probe.cpp -- the check of an unclear send on the Postgres request
 * store (outbound_request_store.hpp, migration 6). A request of a definition that finds its record
 * by its key waits in needs_resolution with an open check (`probe_deadline` set) after an unclear
 * send; the sender claims the check like a send, reads, and ends or repeats it. These cases are the
 * store's side: the claim's two arms and their one due-time order, the intent's stored delay, the
 * four settle steps, the release and reclaim of a check claim, the overdue sweep, the operator
 * actions while a check waits, and the views and gauges. The one rule under all of them: no
 * statement moves a request with an open check to pending, retry_wait or dead.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md step 7). The case without that tag needs no database.
 */
#include "outbound_request_store.hpp"

#include "leader_elector.hpp"
#include "outbound_audit_reconciler.hpp"
#include "outbound_request_support.hpp"
#include "outbound_resolution_service.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::server::LeaderElector;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using Err = RequestError;
using S = RequestState;
using yuzu::test::error_of;

namespace {

constexpr const char* kLock = "server_background_leader";
constexpr std::int64_t kEpoch = 100;
constexpr const char* kProbesOpen = "yuzu_server_outbound_probes_open";
constexpr const char* kNeedsResolutionGauge = "yuzu_server_outbound_needs_resolution";
constexpr const char* kNeedsResolutionAgeGauge =
    "yuzu_server_outbound_needs_resolution_oldest_age_seconds";
const std::string kNoToken = "00000000-0000-0000-0000-000000000000";

LeaderFence fence(std::int64_t epoch = kEpoch) {
    return LeaderFence{kLock, epoch};
}

void run_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult res{PQexec(conn.get(), sql.c_str())};
    INFO(sql << " -> " << PQerrorMessage(conn.get()));
    REQUIRE(res.ok());
}

bool sql_refused(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult res{PQexec(conn.get(), sql.c_str())};
    return !res.ok();
}

std::string query(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult res{PQexec(conn.get(), sql.c_str())};
    INFO(sql << " -> " << PQerrorMessage(conn.get()));
    REQUIRE(res.ok());
    std::string out;
    for (int i = 0; i < PQntuples(res.get()); ++i)
        out += std::string{i ? "\n" : ""} + PQgetvalue(res.get(), i, 0);
    return out;
}

void setup_template(const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    OutboundRequestStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("outboundprobe template: store failed to migrate");
    // The fence reads the elector's table; make it, with one leader at epoch kEpoch.
    PgConn conn{PQconnectdb(dsn.c_str())};
    PgResult res{PQexec(
        conn.get(),
        "CREATE SCHEMA IF NOT EXISTS leader_elector;"
        "CREATE TABLE leader_elector.leader_state (lock_key TEXT PRIMARY KEY, "
        "current_leader_epoch BIGINT NOT NULL, holder_id TEXT NOT NULL, acquired_at TIMESTAMPTZ "
        "NOT NULL DEFAULT now());"
        "INSERT INTO leader_elector.leader_state VALUES ('server_background_leader', 100, 'me', "
        "now())")};
    if (!res.ok())
        throw std::runtime_error("outboundprobe template: leader_state not made");
}

yuzu::test::PgTestTemplate probe_tpl{"outboundprobe", &setup_template};

/// A settle of a send (`ProbeStep::None`, `Open`) or of a check (`Again`, `End`).
SettleSpec settle_to(S to, std::string reason, ProbeStep step = ProbeStep::None,
                     std::chrono::seconds probe_delay = std::chrono::seconds{0},
                     bool duplicate = false) {
    SettleSpec s;
    s.to = to;
    s.result = reason;
    s.reason = std::move(reason);
    s.probe = step;
    s.probe_delay = probe_delay;
    s.duplicate_found = duplicate;
    return s;
}

/// Joins every thread it holds on every exit path, including the exception a failed REQUIRE
/// throws: a std::thread destroyed while joinable calls std::terminate.
struct ThreadJoinGuard {
    std::vector<std::thread>& threads;
    ThreadJoinGuard(const ThreadJoinGuard&) = delete;
    ThreadJoinGuard& operator=(const ThreadJoinGuard&) = delete;
    explicit ThreadJoinGuard(std::vector<std::thread>& t) : threads(t) {}
    ~ThreadJoinGuard() {
        for (auto& t : threads)
            if (t.joinable())
                t.join();
    }
};

struct Fixture {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundRequestStore> store;
    std::int64_t next_connection = 0;

    explicit Fixture(std::size_t pool_size = 8) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(probe_tpl);
        INFO("fixture status (blank == database came up OK): " << db->error());
        REQUIRE(db->available());
        pool.emplace(PgPool::Options{.conninfo = db->dsn(), .size = pool_size});
        REQUIRE(pool->valid());
        store = std::make_unique<OutboundRequestStore>(*pool);
        REQUIRE(store->is_open());
        store->set_metrics(&metrics);
    }
    [[nodiscard]] std::string dsn() const { return db->dsn(); }
    void sql(const std::string& text) const { run_sql(dsn(), text); }
    [[nodiscard]] std::string value(const std::string& text) const { return query(dsn(), text); }
    [[nodiscard]] std::string column(const std::string& id, const std::string& col) const {
        return value("SELECT (" + col + ")::text FROM outbound_request_store.request WHERE id = '" +
                     id + "'");
    }
    [[nodiscard]] std::string attempt(const std::string& id, const std::string& col) const {
        return value("SELECT (" + col +
                     ")::text FROM outbound_request_store.attempt WHERE request_id = '" + id +
                     "' ORDER BY attempt_no DESC LIMIT 1");
    }
    [[nodiscard]] std::string count(const std::string& where = "true") const {
        return value("SELECT count(*) FROM outbound_request_store.request WHERE " + where);
    }
    /// Is `col` within five seconds of `seconds` from the database's now()?
    [[nodiscard]] std::string near(const std::string& id, const std::string& col,
                                   std::int64_t seconds) const {
        return column(id, "abs(extract(epoch FROM (" + col + " - now())) - " +
                              std::to_string(seconds) + ") < 5");
    }

    /// `connection` 0 gives each request a connection of its own, so the one-in-flight rule does
    /// not hold back a case that claims several requests. `ordering` is its ordering key.
    std::string enqueue(const std::string& key, std::int64_t connection = 0,
                        const std::optional<std::string>& ordering = std::nullopt) {
        if (connection == 0)
            connection = 1000 + next_connection++;
        NewRequest r;
        r.connection_id = connection;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest = *sha256_bytes("pack-bytes");
        r.definition_id = "create_record";
        r.submitter = "alice";
        r.namespace_key = *namespace_key("alice", connection, "create_record");
        r.caller_key = key;
        r.ordering_key = ordering;
        std::optional<std::string_view> ordering_view;
        if (ordering)
            ordering_view = std::string_view{*ordering};
        r.payload_digest = *payload_digest("example_api", 1, r.pack_digest, "create_record",
                                           connection, 4, "payload-" + key, ordering_view);
        r.variables = std::string{"\0\0\0\1x", 5} + key;
        r.body_bytes = 10;
        const auto out = store->enqueue(r);
        REQUIRE(out.has_value());
        return out->id;
    }
    /// The claim of the oldest due request or check, or nullopt when nothing is due.
    std::optional<RequestRecord> try_claim(const std::vector<std::int64_t>& excluded = {}) const {
        const auto got = store->claim_next(fence(), kClaimTtl, excluded);
        REQUIRE(got.has_value());
        return *got;
    }
    RequestRecord claim() const {
        const auto got = try_claim();
        REQUIRE(got.has_value());
        return *got;
    }
    /// A claimed send with its intent recorded (no probe delay unless given).
    RequestRecord
    claim_with_intent(std::optional<std::chrono::seconds> delay = std::nullopt) const {
        const auto rec = claim();
        REQUIRE(store->record_send_intent(rec.id, *rec.attempt_token, fence(), delay).value());
        return rec;
    }

    /// A request whose send was unclear and whose check is open and due after `delay` (an hour
    /// unless given, so it is not claimed until `make_due`): enqueued, claimed, its intent
    /// recorded with the delay, settled `Open`, and its outcome row stored (the flag cleared), so
    /// the check can be claimed. Its attempt number is 1. Build every such request of a case
    /// before the first `make_due`: the claim takes the oldest due check as well as the oldest
    /// due send.
    std::string unclear(const std::string& key,
                        std::chrono::seconds delay = std::chrono::seconds{3600},
                        std::int64_t connection = 0,
                        const std::optional<std::string>& ordering = std::nullopt) {
        const auto id = enqueue(key, connection, ordering);
        const auto rec = claim();
        REQUIRE(rec.id == id);
        REQUIRE_FALSE(rec.claim_is_probe);
        REQUIRE(store->record_send_intent(id, *rec.attempt_token, fence(), delay).value());
        REQUIRE(
            store
                ->settle(id, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "ambiguous_send", ProbeStep::Open, delay),
                         fence())
                .value());
        REQUIRE(store->mark_audit_written(id, rec.attempt_no, "ambiguous_send").value());
        return id;
    }
    /// Makes the next check of `id` due (its deadline is not moved).
    void make_due(const std::string& id) const {
        sql("UPDATE outbound_request_store.request SET probe_next_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    }
    /// The claim of the check of `id`, which must be the only thing due.
    RequestRecord claim_check(const std::string& id) {
        make_due(id);
        const auto rec = claim();
        REQUIRE(rec.id == id);
        REQUIRE(rec.claim_is_probe);
        return rec;
    }
    /// The claim of the check of `id` with its intent recorded.
    RequestRecord claim_check_with_intent(const std::string& id) {
        const auto rec = claim_check(id);
        REQUIRE(store->record_send_intent(id, *rec.attempt_token, fence()).value());
        return rec;
    }
    /// Makes the claim of `id` lapse, the way a crashed sender leaves it.
    void lapse_claim(const std::string& id) const {
        sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    }
};

} // namespace

// --- the schema ---------------------------------------------------------------------------------

TEST_CASE("request store[pg]: migration v6 adds the check columns, their constraints and the "
          "claim index",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_request_store'") == "6");
    CHECK(f.value("SELECT length(sha256) FROM public.yuzu_schema_migrations WHERE store = "
                  "'outbound_request_store' AND version = 6") == "64");
    const std::vector<std::pair<std::string, std::string>> columns = {
        {"probe_deadline", "timestamp with time zone:false"},
        {"probe_next_at", "timestamp with time zone:false"},
        {"probe_checks", "integer:true"},
        {"probe_delay_s", "integer:false"},
        {"duplicate_found", "boolean:true"},
        {"claim_is_probe", "boolean:true"},
    };
    for (const auto& [name, type] : columns) {
        INFO(name);
        CHECK(f.value("SELECT format_type(a.atttypid, a.atttypmod) || ':' || a.attnotnull::text "
                      "FROM pg_attribute a WHERE a.attrelid = "
                      "'outbound_request_store.request'::regclass AND a.attname = '" +
                      name + "' AND NOT a.attisdropped") == type);
    }
    // No check, no delay, no checks sent and false flags by default.
    CHECK(f.value("SELECT string_agg(column_name || '=' || coalesce(column_default, 'null'), ',' "
                  "ORDER BY column_name) FROM information_schema.columns WHERE table_schema = "
                  "'outbound_request_store' AND table_name = 'request' AND column_name IN "
                  "('probe_checks', 'duplicate_found', 'claim_is_probe', 'probe_deadline')") ==
          "claim_is_probe=false,duplicate_found=false,probe_checks=0,probe_deadline=null");
    CHECK(f.value("SELECT count(*) FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid "
                  "JOIN pg_namespace n ON n.oid = t.relnamespace WHERE n.nspname = "
                  "'outbound_request_store' AND t.relname = 'request' AND c.convalidated AND "
                  "c.conname IN ('request_probe_times_together', 'request_probe_open_state', "
                  "'request_probe_claim_state', 'request_probe_delay_state')") == "4");
    CHECK(f.value("SELECT indexdef LIKE '% (probe_next_at)%' AND indexdef LIKE '% WHERE "
                  "(probe_deadline IS NOT NULL)%' FROM pg_indexes WHERE schemaname = "
                  "'outbound_request_store' AND indexname = 'request_probe_idx'") == "t");
}

TEST_CASE("request store[pg]: the table refuses an open check where none can be and a claim mark "
          "without a check",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.enqueue("k1");
    const auto update = [&](const std::string& set) {
        return "UPDATE outbound_request_store.request SET " + set + " WHERE id = '" + id + "'";
    };
    // The two times come together.
    CHECK(sql_refused(f.dsn(), update("probe_deadline = now() + interval '1 hour'")));
    CHECK(sql_refused(f.dsn(), update("probe_next_at = now()")));
    // A check is open only in needs_resolution or sending: not in a pending request.
    CHECK(sql_refused(f.dsn(), update("probe_deadline = now() + interval '1 hour', probe_next_at "
                                      "= now()")));
    CHECK_FALSE(sql_refused(f.dsn(), update("state = 'needs_resolution', probe_deadline = now() + "
                                            "interval '1 hour', probe_next_at = now()")));
    // The claim mark and the stored delay belong to a sending row.
    CHECK(sql_refused(f.dsn(), update("claim_is_probe = true")));
    CHECK(sql_refused(f.dsn(), update("probe_delay_s = 5")));
    CHECK(sql_refused(f.dsn(), update("probe_checks = -1")));
    CHECK_FALSE(sql_refused(f.dsn(), update("state = 'sending', attempt_token = "
                                            "gen_random_uuid(), claim_expires_at = now() + "
                                            "interval '1 minute', claim_is_probe = true")));
    CHECK_FALSE(sql_refused(f.dsn(), update("probe_delay_s = 5")));
    // A claim mark needs a check: without one the row is refused.
    CHECK(sql_refused(f.dsn(), update("probe_deadline = NULL, probe_next_at = NULL")));
    CHECK(sql_refused(f.dsn(), update("probe_delay_s = -1")));
}

TEST_CASE("request store[pg]: a store whose check objects are damaged does not open",
          "[pg][outbound_request][outbound_probe]") {
    const std::string sabotage = GENERATE(
        as<std::string>{}, "DROP INDEX outbound_request_store.request_probe_idx",
        "ALTER TABLE outbound_request_store.request DROP CONSTRAINT request_probe_times_together",
        "ALTER TABLE outbound_request_store.request DROP CONSTRAINT request_probe_open_state",
        "ALTER TABLE outbound_request_store.request DROP CONSTRAINT request_probe_claim_state",
        "ALTER TABLE outbound_request_store.request DROP CONSTRAINT request_probe_delay_state",
        "ALTER TABLE outbound_request_store.request DROP COLUMN probe_checks",
        // An index with the right name and no predicate would scan every request.
        "DROP INDEX outbound_request_store.request_probe_idx;"
        "CREATE INDEX request_probe_idx ON outbound_request_store.request (probe_next_at)");
    Fixture f;
    INFO(sabotage);
    f.sql(sabotage);
    OutboundRequestStore damaged{*f.pool};
    CHECK_FALSE(damaged.is_open());
}

// --- the claim of a check -----------------------------------------------------------------------

TEST_CASE("request store[pg]: a due check is claimed like a send and marked as a check",
          "[pg][outbound_request][outbound_probe][outbound_claim]") {
    Fixture f;
    const auto id = f.unclear("k1");
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "attempt_no") == "1");
    CHECK(f.column(id, "audit_owed") == "false");
    // Not due: nothing is claimed.
    CHECK_FALSE(f.try_claim().has_value());
    f.make_due(id);
    const auto deadline_before = f.column(id, "probe_deadline");
    const auto rec = f.claim();
    CHECK(rec.id == id);
    CHECK(rec.state == S::Sending);
    CHECK(rec.claim_is_probe);
    CHECK(rec.attempt_no == 2);
    REQUIRE(rec.attempt_token.has_value());
    CHECK(rec.attempt_token->size() == 36);
    REQUIRE(rec.probe_deadline_ms.has_value());
    CHECK(rec.probe_checks == 0);
    CHECK_FALSE(rec.duplicate_found);
    CHECK(f.column(id, "state") == "sending");
    CHECK(f.column(id, "claim_is_probe") == "true");
    // The deadline was fixed when the unclear send was recorded and the claim does not move it.
    CHECK(f.column(id, "probe_deadline") == deadline_before);
    // The claim ends kClaimTtl after the database's own now().
    CHECK(f.near(id, "claim_expires_at", kClaimTtl.count()) == "true");
    CHECK(f.count("state = 'sending'") == "1");
}

TEST_CASE("request store[pg]: a send claim is not marked as a check", "[pg][outbound_request]"
                                                                      "[outbound_probe]") {
    Fixture f;
    const auto id = f.enqueue("k1");
    const auto rec = f.claim();
    CHECK(rec.id == id);
    CHECK_FALSE(rec.claim_is_probe);
    CHECK_FALSE(rec.probe_deadline_ms.has_value());
    CHECK(f.column(id, "claim_is_probe") == "false");
}

TEST_CASE("request store[pg]: a check that is not due, owes a row or is past its deadline is not "
          "claimed",
          "[pg][outbound_request][outbound_probe][outbound_claim]") {
    const std::string change =
        GENERATE(as<std::string>{},
                 // The outcome row of the unclear send is still owed: a claim would end in a settle
                 // that overwrites the reason that row is built from.
                 "audit_owed = true", "probe_next_at = now() + interval '1 hour'",
                 "probe_deadline = now() - interval '1 second', probe_next_at = now() - interval "
                 "'2 seconds'",
                 // The deadline instant itself is past: the arm reads `now() < probe_deadline`.
                 "probe_deadline = now()");
    Fixture f;
    const auto id = f.unclear("k1");
    f.make_due(id);
    INFO(change);
    f.sql("UPDATE outbound_request_store.request SET " + change + " WHERE id = '" + id + "'");
    CHECK_FALSE(f.try_claim().has_value());
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "attempt_no") == "1");
}

TEST_CASE("request store[pg]: a check obeys the one-sending rule and the excluded connections",
          "[pg][outbound_request][outbound_probe][outbound_claim]") {
    Fixture f;
    const auto checked = f.unclear("k1", std::chrono::seconds{3600}, 70);
    const auto later = f.enqueue("k2", 70);
    // The connection's other request is claimed first: while it is sending, the check waits.
    const auto sending = f.claim();
    REQUIRE(sending.id == later);
    f.make_due(checked);
    CHECK_FALSE(f.try_claim().has_value());
    CHECK(f.column(checked, "state") == "needs_resolution");
    REQUIRE(f.store->record_send_intent(later, *sending.attempt_token, fence()).value());
    REQUIRE(
        f.store
            ->settle(later, *sending.attempt_token, settle_to(S::Delivered, "delivered"), fence())
            .value());
    // An excluded connection is not picked either, and keeps its attempt count.
    CHECK_FALSE(f.try_claim({70}).has_value());
    CHECK(f.column(checked, "attempt_no") == "1");
    const auto rec = f.claim();
    CHECK(rec.id == checked);
    CHECK(rec.claim_is_probe);
}

TEST_CASE("request store[pg]: a check is claimed past the request's lifetime and a lost fence "
          "claims nothing",
          "[pg][outbound_request][outbound_probe][outbound_claim]") {
    Fixture f;
    const auto id = f.unclear("k1");
    f.sql("UPDATE outbound_request_store.request SET created_at = now() - interval '2 days', "
          "expires_at = now() - interval '1 second' WHERE id = '" +
          id + "'");
    f.make_due(id);
    const auto lost = f.store->claim_next(fence(kEpoch - 1));
    REQUIRE(lost.has_value());
    CHECK_FALSE(lost->has_value());
    CHECK(f.column(id, "state") == "needs_resolution");
    // A check is a read made by the request itself: the request's own lifetime does not end it.
    const auto expired = f.store->expire_due(10);
    REQUIRE(expired.has_value());
    CHECK(expired->empty());
    const auto rec = f.claim();
    CHECK(rec.id == id);
    CHECK(rec.claim_is_probe);
}

TEST_CASE("request store[pg]: a keyed head with an open check keeps its key, and its own check "
          "is not held back by it",
          "[pg][outbound_request][outbound_probe][outbound_claim][outbound_ordering]") {
    Fixture f;
    const auto head = f.unclear("k1", std::chrono::seconds{3600}, 7, "order-a");
    const auto next = f.enqueue("k2", 7, "order-a");
    // The later request waits for the head, whose check is open.
    CHECK_FALSE(f.try_claim().has_value());
    CHECK(f.column(next, "state") == "pending");
    // The head's own check is claimed: the ordering rule looks only at earlier requests.
    const auto check = f.claim_check(head);
    CHECK(check.id == head);
    REQUIRE(f.store->record_send_intent(head, *check.attempt_token, fence()).value());
    REQUIRE(f.store
                ->settle(head, *check.attempt_token,
                         settle_to(S::NeedsResolution, "probe_retry", ProbeStep::Again,
                                   std::chrono::seconds{3600}),
                         fence())
                .value());
    REQUIRE(f.store->mark_audit_written(head, check.attempt_no, f.column(head, "outcome_reason"))
                .value());
    CHECK_FALSE(f.try_claim().has_value());
    CHECK(f.column(next, "state") == "pending");
    // A check that ended with none holds the key: the request is still needs_resolution.
    const auto again = f.claim_check_with_intent(head);
    REQUIRE(f.store
                ->settle(head, *again.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End), fence())
                .value());
    REQUIRE(f.store->mark_audit_written(head, again.attempt_no, f.column(head, "outcome_reason"))
                .value());
    CHECK_FALSE(f.try_claim().has_value());
    CHECK(f.column(next, "state") == "pending");
    // The operator ends the head: the key is free.
    REQUIRE(f.store->resolve_abandon(head, again.attempt_no).value().applied);
    CHECK(f.claim().id == next);
}

TEST_CASE("request store[pg]: two claimers racing one check give it to one",
          "[pg][outbound_request][outbound_probe][outbound_claim]") {
    Fixture f(16);
    const auto id = f.unclear("k1");
    f.make_due(id);
    // A second store over the same pool is a second server's view of the same table.
    OutboundRequestStore second{*f.pool};
    REQUIRE(second.is_open());
    std::mutex mu;
    std::vector<std::string> won;
    std::vector<std::thread> threads;
    ThreadJoinGuard guard{threads};
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&, t] {
            OutboundRequestStore& s = t % 2 == 0 ? *f.store : second;
            for (int i = 0; i < 3; ++i) {
                const auto got = s.claim_next(fence());
                if (got && got->has_value() && (*got)->claim_is_probe) {
                    const std::lock_guard<std::mutex> lock{mu};
                    won.push_back((*got)->id);
                }
            }
        });
    }
    for (auto& t : threads)
        t.join();
    CHECK(won.size() == 1);
    CHECK(f.column(id, "state") == "sending");
    CHECK(f.column(id, "attempt_no") == "2");
}

TEST_CASE("request store[pg]: sends and checks share one due-time order",
          "[pg][outbound_request][outbound_probe][outbound_claim]") {
    Fixture f(8);
    // A hundred checks that are not due yet, and one send that is: the send is claimed at once.
    std::vector<std::string> ids;
    for (int i = 0; i < 100; ++i)
        ids.push_back(f.enqueue("wait-" + std::to_string(i)));
    const auto send = f.enqueue("send");
    const auto make_checks = [&](const std::string& next) {
        std::string list;
        for (const auto& id : ids)
            list += (list.empty() ? "'" : ",'") + id + "'";
        f.sql("UPDATE outbound_request_store.request SET state = 'needs_resolution', attempt_no = "
              "1, outcome_reason = 'ambiguous_send', probe_next_at = " +
              next + ", probe_deadline = now() + interval '2 hours' WHERE id IN (" + list + ")");
    };
    make_checks("now() + interval '1 hour'");
    const auto first = f.claim();
    CHECK(first.id == send);
    CHECK_FALSE(first.claim_is_probe);
    CHECK_FALSE(f.try_claim().has_value());

    // The same hundred checks, due before a send that has waited longer: the send goes first,
    // and then the checks follow in the order of their own times, one at a time per connection.
    f.sql("UPDATE outbound_request_store.request r SET probe_next_at = now() - interval '10 "
          "minutes' + (n.rn * interval '1 second') FROM (SELECT id, row_number() OVER (ORDER BY "
          "created_at, id) AS rn FROM outbound_request_store.request WHERE state = "
          "'needs_resolution') n WHERE r.id = n.id");
    const auto old_send = f.enqueue("old-send");
    f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now() - interval '1 hour' "
          "WHERE id = '" +
          old_send + "'");
    const auto second = f.claim();
    CHECK(second.id == old_send);
    CHECK_FALSE(second.claim_is_probe);
    const auto check_one = f.claim();
    CHECK(check_one.claim_is_probe);
    CHECK(check_one.id == ids.front());
    const auto check_two = f.claim();
    CHECK(check_two.claim_is_probe);
    CHECK(check_two.id == ids[1]);

    // A check that has waited longer than a due send goes before it.
    f.sql("UPDATE outbound_request_store.request SET probe_next_at = now() - interval '2 hours', "
          "probe_deadline = now() + interval '3 hours' WHERE id = '" +
          ids[50] + "'");
    const auto fresh_send = f.enqueue("fresh-send");
    CHECK(f.column(fresh_send, "state") == "pending");
    const auto third = f.claim();
    CHECK(third.id == ids[50]);
    CHECK(third.claim_is_probe);
}

// --- the send intent ----------------------------------------------------------------------------

TEST_CASE("request store[pg]: the send intent stores the settle delay of a send and counts a "
          "check",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    f.enqueue("with-delay");
    f.enqueue("no-delay");
    const auto with = f.claim();
    const auto without = f.claim();
    CHECK(
        f.store->record_send_intent(with.id, *with.attempt_token, fence(), std::chrono::seconds{90})
            .value());
    CHECK(f.store->record_send_intent(without.id, *without.attempt_token, fence()).value());
    CHECK(f.column(with.id, "probe_delay_s") == "90");
    CHECK(f.column(without.id, "probe_delay_s") == "");
    CHECK(f.column(with.id, "probe_checks") == "0");
    // A token has one intent: a second one is refused and leaves the stored delay as it was.
    CHECK_FALSE(
        f.store->record_send_intent(with.id, *with.attempt_token, fence(), std::chrono::seconds{5})
            .value());
    CHECK(f.column(with.id, "probe_delay_s") == "90");
    // An intent of a token that is not current stores nothing.
    CHECK_FALSE(f.store->record_send_intent(without.id, kNoToken, fence(), std::chrono::seconds{5})
                    .value());
    CHECK(f.column(without.id, "probe_delay_s") == "");
    // A delay the store cannot hold is refused before any statement.
    f.enqueue("bad");
    const auto bad = f.claim();
    CHECK(error_of(f.store->record_send_intent(bad.id, *bad.attempt_token, fence(),
                                               std::chrono::seconds{-1})) == Err::DbError);
    CHECK(error_of(f.store->record_send_intent(bad.id, *bad.attempt_token, fence(),
                                               kMaxProbeDelay + std::chrono::seconds{1})) ==
          Err::DbError);
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.attempt WHERE request_id = '" +
                  bad.id + "'") == "0");
    CHECK(f.store->record_send_intent(bad.id, *bad.attempt_token, fence(), kMaxProbeDelay).value());
}

TEST_CASE("request store[pg]: the intent of a check counts the check and stores no delay",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    const auto rec = f.claim_check(id);
    CHECK(f.column(id, "probe_checks") == "0");
    CHECK(f.store->record_send_intent(id, *rec.attempt_token, fence(), std::chrono::seconds{30})
              .value());
    CHECK(f.column(id, "probe_checks") == "1");
    CHECK(f.column(id, "probe_delay_s") == "");
    CHECK(f.attempt(id, "attempt_no") == "2");
    // The row the sender reads after the intent shows the count.
    const auto read = f.store->get(id, RequestReadScope::all());
    REQUIRE(read.has_value());
    CHECK(read->probe_checks == 1);
    CHECK(read->claim_is_probe);
}

// --- settle -------------------------------------------------------------------------------------

TEST_CASE("request store[pg]: an unclear send settled Open waits for its check with a fixed "
          "deadline",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim_with_intent(std::chrono::seconds{120});
    // A count left by an earlier unclear send of the request is reset by the new one.
    f.sql("UPDATE outbound_request_store.request SET probe_checks = 5 WHERE id = '" + rec.id + "'");
    REQUIRE(f.store
                ->settle(rec.id, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "ambiguous_send", ProbeStep::Open,
                                   std::chrono::seconds{120}),
                         fence())
                .value());
    CHECK(f.column(rec.id, "state") == "needs_resolution");
    CHECK(f.column(rec.id, "outcome_reason") == "ambiguous_send");
    CHECK(f.column(rec.id, "audit_owed") == "true");
    CHECK(f.column(rec.id, "attempt_token IS NULL") == "true");
    CHECK(f.column(rec.id, "claim_is_probe") == "false");
    CHECK(f.column(rec.id, "probe_delay_s") == "");
    CHECK(f.column(rec.id, "probe_checks") == "0");
    CHECK(f.near(rec.id, "probe_next_at", 120) == "true");
    CHECK(f.near(rec.id, "probe_deadline", 120 + kProbeLimit.count()) == "true");
    CHECK(f.attempt(rec.id, "result") == "ambiguous_send");
    const auto head = f.store->head_of(rec.id, RequestReadScope::all());
    REQUIRE(head.has_value());
    CHECK(head->check_open);
    CHECK_FALSE(head->duplicate_found);
}

TEST_CASE("request store[pg]: a check settled Again waits again and keeps its deadline",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    const auto deadline = f.column(id, "probe_deadline");
    const auto rec = f.claim_check_with_intent(id);
    REQUIRE(f.store
                ->settle(id, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "probe_retry", ProbeStep::Again,
                                   std::chrono::seconds{30}),
                         fence())
                .value());
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "outcome_reason") == "probe_retry");
    CHECK(f.column(id, "audit_owed") == "true");
    CHECK(f.column(id, "claim_is_probe") == "false");
    CHECK(f.column(id, "attempt_token IS NULL") == "true");
    CHECK(f.column(id, "probe_checks") == "1");
    CHECK(f.column(id, "probe_deadline") == deadline);
    CHECK(f.near(id, "probe_next_at", 30) == "true");
    CHECK(f.attempt(id, "result") == "probe_retry");

    // The next check is never due later than the deadline, however long the wait asked for.
    REQUIRE(
        f.store->mark_audit_written(id, rec.attempt_no, f.column(id, "outcome_reason")).value());
    const auto again = f.claim_check_with_intent(id);
    REQUIRE(f.store
                ->settle(id, *again.attempt_token,
                         settle_to(S::NeedsResolution, "probe_retry", ProbeStep::Again,
                                   std::chrono::hours{24}),
                         fence())
                .value());
    CHECK(f.column(id, "probe_next_at = probe_deadline") == "true");
    CHECK(f.column(id, "probe_deadline") == deadline);
    CHECK(f.column(id, "probe_checks") == "2");
}

TEST_CASE("request store[pg]: a check settled End closes the check: delivered, none or many",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto one = f.unclear("one");
    const auto none = f.unclear("none");
    const auto many = f.unclear("many");

    const auto rec_one = f.claim_check_with_intent(one);
    SettleSpec delivered = settle_to(S::Delivered, "probe_found", ProbeStep::End);
    delivered.external_ref = "ref-1";
    REQUIRE(f.store->settle(one, *rec_one.attempt_token, delivered, fence()).value());
    CHECK(f.column(one, "state") == "delivered");
    CHECK(f.column(one, "external_ref") == "ref-1");
    CHECK(f.column(one, "outcome_reason") == "probe_found");
    CHECK(f.column(one, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
    CHECK(f.column(one, "audit_owed") == "true");
    CHECK(f.column(one, "duplicate_found") == "false");

    const auto rec_none = f.claim_check_with_intent(none);
    REQUIRE(f.store
                ->settle(none, *rec_none.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End), fence())
                .value());
    CHECK(f.column(none, "state") == "needs_resolution");
    CHECK(f.column(none, "outcome_reason") == "probe_found_none");
    CHECK(f.column(none, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
    CHECK(f.column(none, "duplicate_found") == "false");
    CHECK(f.column(none, "claim_is_probe") == "false");

    const auto rec_many = f.claim_check_with_intent(many);
    REQUIRE(f.store
                ->settle(many, *rec_many.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_many", ProbeStep::End,
                                   std::chrono::seconds{0}, true),
                         fence())
                .value());
    CHECK(f.column(many, "state") == "needs_resolution");
    CHECK(f.column(many, "duplicate_found") == "true");
    CHECK(f.column(many, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");

    // Nothing is left to claim: a closed check is never claimed again.
    CHECK_FALSE(f.try_claim().has_value());
    const auto head = f.store->head_of(many, RequestReadScope::all());
    REQUIRE(head.has_value());
    CHECK_FALSE(head->check_open);
    CHECK(head->duplicate_found);
}

TEST_CASE("request store[pg]: a settle of the other kind of claim changes nothing",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto checked = f.unclear("checked");
    f.enqueue("sent");
    const auto send = f.claim_with_intent();
    const auto check = f.claim_check_with_intent(checked);
    const std::chrono::seconds delay{30};
    // A send claim is settled by None or Open only.
    for (const auto& spec : {settle_to(S::NeedsResolution, "x", ProbeStep::Again, delay),
                             settle_to(S::NeedsResolution, "x", ProbeStep::End),
                             settle_to(S::Delivered, "x", ProbeStep::End)}) {
        CHECK_FALSE(f.store->settle(send.id, *send.attempt_token, spec, fence()).value());
    }
    CHECK(f.column(send.id, "state") == "sending");
    CHECK(f.column(send.id, "outcome_reason") == "");
    // A check claim is settled by Again or End only.
    for (const auto& spec : {settle_to(S::NeedsResolution, "x"), settle_to(S::Delivered, "x"),
                             settle_to(S::RetryWait, "x"), settle_to(S::Dead, "x"),
                             settle_to(S::NeedsResolution, "x", ProbeStep::Open, delay)}) {
        CHECK_FALSE(f.store->settle(checked, *check.attempt_token, spec, fence()).value());
    }
    CHECK(f.column(checked, "state") == "sending");
    CHECK(f.column(checked, "claim_is_probe") == "true");
    CHECK(f.column(checked, "outcome_reason") == "ambiguous_send");
    CHECK(f.attempt(checked, "result IS NULL") == "true");
    // Each still settles with its own kind.
    CHECK(f.store
              ->settle(checked, *check.attempt_token,
                       settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End), fence())
              .value());
    CHECK(
        f.store->settle(send.id, *send.attempt_token, settle_to(S::Delivered, "delivered"), fence())
            .value());
}

TEST_CASE("request store[pg]: a settle that the table of steps does not allow is refused before "
          "any statement",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim_with_intent();
    const std::string& token = *rec.attempt_token;
    const std::chrono::seconds delay{30};
    const auto refused = [&](const SettleSpec& spec) {
        return error_of(f.store->settle(rec.id, token, spec, fence()));
    };
    // Open and Again keep the request in needs_resolution.
    CHECK(refused(settle_to(S::Delivered, "x", ProbeStep::Open, delay)) == Err::DbError);
    CHECK(refused(settle_to(S::RetryWait, "x", ProbeStep::Open, delay)) == Err::DbError);
    CHECK(refused(settle_to(S::Dead, "x", ProbeStep::Open, delay)) == Err::DbError);
    CHECK(refused(settle_to(S::Delivered, "x", ProbeStep::Again, delay)) == Err::DbError);
    CHECK(refused(settle_to(S::RetryWait, "x", ProbeStep::Again, delay)) == Err::DbError);
    // End closes the check in delivered or needs_resolution.
    CHECK(refused(settle_to(S::Dead, "x", ProbeStep::End)) == Err::DbError);
    CHECK(refused(settle_to(S::RetryWait, "x", ProbeStep::End)) == Err::DbError);
    // A duplicate is recorded only by the end of a check in needs_resolution.
    CHECK(refused(settle_to(S::NeedsResolution, "x", ProbeStep::None, {}, true)) == Err::DbError);
    CHECK(refused(settle_to(S::NeedsResolution, "x", ProbeStep::Open, delay, true)) ==
          Err::DbError);
    CHECK(refused(settle_to(S::NeedsResolution, "x", ProbeStep::Again, delay, true)) ==
          Err::DbError);
    CHECK(refused(settle_to(S::Delivered, "x", ProbeStep::End, {}, true)) == Err::DbError);
    // A delay belongs to Open and Again, is never negative and fits a day.
    CHECK(refused(settle_to(S::NeedsResolution, "x", ProbeStep::None, delay)) == Err::DbError);
    CHECK(refused(settle_to(S::NeedsResolution, "x", ProbeStep::End, delay)) == Err::DbError);
    CHECK(refused(settle_to(S::NeedsResolution, "x", ProbeStep::Open, std::chrono::seconds{-1})) ==
          Err::DbError);
    CHECK(refused(settle_to(S::NeedsResolution, "x", ProbeStep::Open,
                            kMaxProbeDelay + std::chrono::seconds{1})) == Err::DbError);
    CHECK(refused(settle_to(S::NeedsResolution, "x", static_cast<ProbeStep>(9))) == Err::DbError);
    // None of it changed the claim.
    CHECK(f.column(rec.id, "state") == "sending");
    CHECK(f.attempt(rec.id, "result IS NULL") == "true");
    CHECK(f.store
              ->settle(rec.id, token,
                       settle_to(S::NeedsResolution, "ambiguous_send", ProbeStep::Open, delay),
                       fence())
              .value());
}

// --- release ------------------------------------------------------------------------------------

TEST_CASE("request store[pg]: a check given back returns to needs_resolution with its reason and "
          "flag, due after the delay",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    const auto deadline = f.column(id, "probe_deadline");
    const auto rec = f.claim_check(id);
    ReleaseSpec hold;
    hold.to = S::NeedsResolution;
    hold.reason = "connection_paused";
    hold.delay = std::chrono::seconds{60};
    CHECK_FALSE(f.store->release_unsent(id, kNoToken, hold, fence()).value());
    CHECK_FALSE(f.store->release_unsent(id, *rec.attempt_token, hold, fence(kEpoch + 1)).value());
    REQUIRE(f.store->release_unsent(id, *rec.attempt_token, hold, fence()).value());
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "outcome_reason") == "ambiguous_send"); // not the hold's reason
    CHECK(f.column(id, "audit_owed") == "false");
    CHECK(f.column(id, "claim_is_probe") == "false");
    CHECK(f.column(id, "attempt_token IS NULL") == "true");
    CHECK(f.column(id, "probe_deadline") == deadline);
    CHECK(f.near(id, "probe_next_at", 60) == "true");
    // A check is not held past its deadline.
    const auto again = f.claim_check(id);
    hold.delay = std::chrono::hours{24};
    REQUIRE(f.store->release_unsent(id, *again.attempt_token, hold, fence()).value());
    CHECK(f.column(id, "probe_next_at = probe_deadline") == "true");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.attempt WHERE request_id = '" + id +
                  "'") == "1"); // a given-back claim made no attempt row
}

TEST_CASE("request store[pg]: a check given back with probe_end closes the check with its own "
          "reason",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    const auto rec = f.claim_check(id);
    ReleaseSpec end;
    end.to = S::NeedsResolution;
    end.reason = "probe_not_permitted";
    end.audit_owed = true;
    end.probe_end = true;
    REQUIRE(f.store->release_unsent(id, *rec.attempt_token, end, fence()).value());
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "outcome_reason") == "probe_not_permitted");
    CHECK(f.column(id, "audit_owed") == "true");
    CHECK(f.column(id, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
    CHECK(f.column(id, "claim_is_probe") == "false");
    CHECK_FALSE(f.try_claim().has_value());
}

TEST_CASE("request store[pg]: a check is never given back to retry_wait or dead, and a send is "
          "never given back to needs_resolution",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto checked = f.unclear("checked");
    f.enqueue("sent");
    const auto send = f.claim();
    const auto check = f.claim_check(checked);
    for (const S to : {S::RetryWait, S::Dead}) {
        ReleaseSpec spec;
        spec.to = to;
        spec.reason = "paced";
        spec.delay = std::chrono::seconds{1};
        CHECK_FALSE(f.store->release_unsent(checked, *check.attempt_token, spec, fence()).value());
        spec.probe_end = true;
        CHECK_FALSE(f.store->release_unsent(checked, *check.attempt_token, spec, fence()).value());
    }
    CHECK(f.column(checked, "state") == "sending");
    CHECK(f.column(checked, "claim_is_probe") == "true");
    ReleaseSpec to_nr;
    to_nr.to = S::NeedsResolution;
    to_nr.reason = "paced";
    CHECK_FALSE(f.store->release_unsent(send.id, *send.attempt_token, to_nr, fence()).value());
    to_nr.probe_end = true;
    CHECK_FALSE(f.store->release_unsent(send.id, *send.attempt_token, to_nr, fence()).value());
    CHECK(f.column(send.id, "state") == "sending");
    // `probe_end` is read only for a check: a send given back to retry_wait with it set is a
    // plain give-back.
    ReleaseSpec plain;
    plain.to = S::RetryWait;
    plain.reason = "paced";
    plain.delay = std::chrono::seconds{1};
    plain.probe_end = true;
    REQUIRE(f.store->release_unsent(send.id, *send.attempt_token, plain, fence()).value());
    CHECK(f.column(send.id, "state") == "retry_wait");
    CHECK(f.column(send.id, "probe_deadline IS NULL") == "true");
}

// --- reclaim ------------------------------------------------------------------------------------

TEST_CASE("request store[pg]: a check claim lost before its intent goes back to needs_resolution "
          "with its check open",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    const auto deadline = f.column(id, "probe_deadline");
    f.claim_check(id);
    f.lapse_claim(id);
    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->checks == 1);
    CHECK(counts->unsent == 0);
    CHECK(counts->ambiguous == 0);
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "outcome_reason") == "ambiguous_send"); // unchanged
    CHECK(f.column(id, "audit_owed") == "false");
    CHECK(f.column(id, "claim_is_probe") == "false");
    CHECK(f.column(id, "attempt_token IS NULL") == "true");
    CHECK(f.column(id, "probe_deadline") == deadline);
    CHECK(f.column(id, "probe_next_at <= now()") == "true");
    // The check is claimable again at once.
    const auto rec = f.claim();
    CHECK(rec.id == id);
    CHECK(rec.claim_is_probe);
    CHECK(rec.attempt_no == 3);
}

TEST_CASE("request store[pg]: a check claim lost after its intent owes an outcome row and keeps "
          "its check",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    const auto deadline = f.column(id, "probe_deadline");
    f.claim_check_with_intent(id);
    f.lapse_claim(id);
    // A lost fence takes nothing back.
    const auto lost = f.store->reclaim_expired(10, fence(kEpoch + 1));
    REQUIRE(lost.has_value());
    CHECK(lost->checks == 0);
    CHECK(f.column(id, "state") == "sending");
    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->checks == 1);
    CHECK(counts->ambiguous == 0);
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "outcome_reason") == "probe_lost");
    CHECK(f.column(id, "audit_owed") == "true");
    CHECK(f.column(id, "probe_deadline") == deadline);
    CHECK(f.column(id, "claim_is_probe") == "false");
    CHECK(f.attempt(id, "result IS NULL") == "true"); // a late result can still arrive
    // The check waits for its outcome row, then is claimed again.
    CHECK_FALSE(f.try_claim().has_value());
    REQUIRE(f.store->mark_audit_written(id, 2, f.column(id, "outcome_reason")).value());
    const auto rec = f.claim();
    CHECK(rec.id == id);
    CHECK(rec.claim_is_probe);
    CHECK(rec.attempt_no == 3);
}

TEST_CASE("request store[pg]: a send lost after its intent opens its check when a delay was "
          "stored, and waits for an operator when not",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    f.enqueue("with-delay");
    f.enqueue("no-delay");
    f.enqueue("no-intent");
    const auto with = f.claim_with_intent(std::chrono::seconds{120});
    const auto without = f.claim_with_intent();
    const auto before = f.claim();
    for (const auto& id : {with.id, without.id, before.id})
        f.lapse_claim(id);
    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->ambiguous == 2);
    CHECK(counts->unsent == 1);
    CHECK(counts->checks == 0);

    CHECK(f.column(with.id, "state") == "needs_resolution");
    CHECK(f.column(with.id, "outcome_reason") == "claim_lost_after_intent");
    CHECK(f.column(with.id, "audit_owed") == "true");
    CHECK(f.near(with.id, "probe_next_at", 120) == "true");
    CHECK(f.near(with.id, "probe_deadline", 120 + kProbeLimit.count()) == "true");
    CHECK(f.column(with.id, "probe_checks") == "0");
    CHECK(f.column(with.id, "probe_delay_s") == "");
    CHECK(f.column(with.id, "claim_is_probe") == "false");

    CHECK(f.column(without.id, "state") == "needs_resolution");
    CHECK(f.column(without.id, "outcome_reason") == "claim_lost_after_intent");
    CHECK(f.column(without.id, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");

    // A send that was lost before its intent is given back as always, with no check.
    CHECK(f.column(before.id, "state") == "retry_wait");
    CHECK(f.column(before.id, "outcome_reason") == "claim_lost_before_intent");
    CHECK(f.column(before.id, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
}

// --- the overdue sweep --------------------------------------------------------------------------

TEST_CASE("request store[pg]: an overdue check ends, whatever the request owes",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto plain = f.unclear("plain");
    const auto owing = f.unclear("owing");
    const auto early = f.unclear("early");
    // `owing` still owes the outcome row of the unclear send (the sender could not store it).
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true WHERE id = '" + owing + "'");
    for (const auto& id : {plain, owing})
        f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() - interval '1 "
              "second', probe_next_at = now() - interval '2 seconds' WHERE id = '" +
              id + "'");
    const auto ended = f.store->end_overdue_probes(10, fence());
    REQUIRE(ended.has_value());
    CHECK(*ended == 2);
    CHECK(f.column(plain, "state") == "needs_resolution");
    CHECK(f.column(plain, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
    CHECK(f.column(plain, "outcome_reason") == "probe_timed_out");
    CHECK(f.column(plain, "audit_owed") == "true");
    // A row that owes a row keeps the reason of the unclear send, the one that row is built from.
    CHECK(f.column(owing, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
    CHECK(f.column(owing, "outcome_reason") == "ambiguous_send");
    CHECK(f.column(owing, "audit_owed") == "true");
    // A check not yet at its deadline is left alone.
    CHECK(f.column(early, "probe_deadline IS NOT NULL") == "true");
    CHECK(f.column(early, "outcome_reason") == "ambiguous_send");
    // Nothing more is overdue, and the ended checks are not claimed.
    const auto none = f.store->end_overdue_probes(10, fence());
    REQUIRE(none.has_value());
    CHECK(*none == 0);
    CHECK_FALSE(f.try_claim().has_value());
    const auto head = f.store->head_of(plain, RequestReadScope::all());
    REQUIRE(head.has_value());
    CHECK_FALSE(head->check_open);
}

TEST_CASE("request store[pg]: an overdue check that owes a row keeps the reason of the unclear "
          "send, and the reasons of the check itself end as probe_timed_out",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto retry = f.unclear("retry");
    const auto lost = f.unclear("lost");
    const auto thrown = f.unclear("thrown");
    const auto after_intent = f.unclear("after-intent");
    const auto ambiguous = f.unclear("ambiguous");
    const std::vector<std::pair<std::string, std::string>> owed = {
        {retry, "probe_retry"},
        {lost, "probe_lost"},
        {thrown, "sender_exception"},
        {after_intent, "claim_lost_after_intent"},
        {ambiguous, "ambiguous_send"}};
    for (const auto& [id, why] : owed)
        f.sql("UPDATE outbound_request_store.request SET audit_owed = true, outcome_reason = '" +
              why +
              "', probe_deadline = now() - interval '1 second', probe_next_at = now() - "
              "interval '2 seconds' WHERE id = '" +
              id + "'");
    const auto ended = f.store->end_overdue_probes(10, fence());
    REQUIRE(ended.has_value());
    CHECK(*ended == 5);
    for (const auto& [id, why] : owed) {
        INFO(why);
        const bool own = why == "probe_retry" || why == "probe_lost";
        CHECK(f.column(id, "state") == "needs_resolution");
        CHECK(f.column(id, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
        CHECK(f.column(id, "audit_owed") == "true");
        CHECK(f.column(id, "outcome_reason") == (own ? std::string{"probe_timed_out"} : why));
    }
}

TEST_CASE("request store[pg]: a check lost near its deadline is reclaimed and ended in one pass "
          "as probe_timed_out",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    f.claim_check_with_intent(id);
    f.lapse_claim(id);
    f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() - interval '1 second', "
          "probe_next_at = now() - interval '2 seconds' WHERE id = '" +
          id + "'");
    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->checks == 1);
    CHECK(f.column(id, "outcome_reason") == "probe_lost");
    CHECK(f.column(id, "audit_owed") == "true");
    const auto ended = f.store->end_overdue_probes(10, fence());
    REQUIRE(ended.has_value());
    CHECK(*ended == 1);
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "outcome_reason") == "probe_timed_out");
    CHECK(f.column(id, "audit_owed") == "true");
    CHECK(f.column(id, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
    const auto head = f.store->head_of(id, RequestReadScope::all());
    REQUIRE(head.has_value());
    CHECK_FALSE(head->check_open);
}

TEST_CASE("request store[pg]: the overdue sweep counts, is fenced and bounded, and leaves a check "
          "in flight",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    std::vector<std::string> ids;
    for (int i = 0; i < 3; ++i)
        ids.push_back(f.unclear("k" + std::to_string(i)));
    const auto flying = f.unclear("in-flight");
    // A check in flight at its deadline finishes: it is `sending`, out of the sweep's reach.
    const auto rec = f.claim_check_with_intent(flying);
    f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() - interval '1 second', "
          "probe_next_at = now() - interval '2 seconds'");
    // A lost fence ends nothing.
    const auto lost = f.store->end_overdue_probes(10, fence(kEpoch - 1));
    REQUIRE(lost.has_value());
    CHECK(*lost == 0);
    CHECK(f.count("probe_deadline IS NOT NULL") == "4");
    // The limit bounds one call; the rest follow.
    const auto first = f.store->end_overdue_probes(2, fence());
    REQUIRE(first.has_value());
    CHECK(*first == 2);
    const auto second = f.store->end_overdue_probes(10, fence());
    REQUIRE(second.has_value());
    CHECK(*second == 1);
    const auto third = f.store->end_overdue_probes(10, fence());
    REQUIRE(third.has_value());
    CHECK(*third == 0);
    CHECK(f.column(flying, "state") == "sending");
    CHECK(f.column(flying, "probe_deadline IS NOT NULL") == "true");
    CHECK(f.count("state = 'needs_resolution' AND probe_deadline IS NULL") == "3");
    // The check in flight then ends by its own settle, which clears the deadline as well.
    REQUIRE(f.store
                ->settle(flying, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "probe_retry", ProbeStep::Again,
                                   std::chrono::seconds{30}),
                         fence())
                .value());
    // Its deadline has passed and is kept: the next sweep ends it.
    const auto last = f.store->end_overdue_probes(10, fence());
    REQUIRE(last.has_value());
    CHECK(*last == 1);
}

TEST_CASE("request store: a store that did not open refuses the check's writes",
          "[outbound_request][outbound_probe]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    const std::string id = "11111111-2222-3333-4444-555555555555";
    CHECK(error_of(store.end_overdue_probes(1, fence())) == Err::Unavailable);
    CHECK(error_of(store.record_send_intent(id, id, fence(), std::chrono::seconds{5})) ==
          Err::Unavailable);
    CHECK(error_of(store.settle(id, id, settle_to(S::NeedsResolution, "x", ProbeStep::End),
                                fence())) == Err::Unavailable);
    ReleaseSpec spec;
    spec.to = S::NeedsResolution;
    spec.reason = "x";
    CHECK(error_of(store.release_unsent(id, id, spec, fence())) == Err::Unavailable);
}

// --- operator actions and the other writers -----------------------------------------------------

TEST_CASE("request store[pg]: send again is refused while a check is open and for good after a "
          "duplicate, and allowed after none",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto open = f.unclear("open");
    const auto many = f.unclear("many");
    const auto none = f.unclear("none");

    // A check is open: refused, whether it waits or is being sent, and the row is untouched.
    const auto first = f.store->resolve_send_again(open, 1, std::chrono::hours{1});
    REQUIRE(first.has_value());
    CHECK_FALSE(first->applied);
    CHECK(f.column(open, "state") == "needs_resolution");
    CHECK(f.column(open, "generation") == "1");
    const auto sending = f.claim_check(open);
    const auto while_sending =
        f.store->resolve_send_again(open, sending.attempt_no, std::chrono::hours{1});
    REQUIRE(while_sending.has_value());
    CHECK_FALSE(while_sending->applied);
    CHECK(f.column(open, "state") == "sending");

    // A check that found more than one row: refused after it ended too.
    const auto many_rec = f.claim_check_with_intent(many);
    REQUIRE(f.store
                ->settle(many, *many_rec.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_many", ProbeStep::End,
                                   std::chrono::seconds{0}, true),
                         fence())
                .value());
    REQUIRE(f.store->mark_audit_written(many, many_rec.attempt_no, f.column(many, "outcome_reason"))
                .value());
    const auto dup = f.store->resolve_send_again(many, many_rec.attempt_no, std::chrono::hours{1});
    REQUIRE(dup.has_value());
    CHECK_FALSE(dup->applied);
    CHECK(f.column(many, "state") == "needs_resolution");
    CHECK(f.column(many, "generation") == "1");

    // A check that found none: the request is held for an operator, who may send it again.
    const auto none_rec = f.claim_check_with_intent(none);
    REQUIRE(f.store
                ->settle(none, *none_rec.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End), fence())
                .value());
    REQUIRE(f.store->mark_audit_written(none, none_rec.attempt_no, f.column(none, "outcome_reason"))
                .value());
    const auto again =
        f.store->resolve_send_again(none, none_rec.attempt_no, std::chrono::hours{1});
    REQUIRE(again.has_value());
    CHECK(again->applied);
    CHECK(again->state_after == S::Pending);
    CHECK(again->generation == 2);
    CHECK(f.column(none, "probe_deadline IS NULL") == "true");
}

TEST_CASE("request store[pg]: an operator marks a request delivered or abandoned while its check "
          "waits, and the check is closed",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto delivered = f.unclear("delivered");
    const auto abandoned = f.unclear("abandoned");
    const auto sending = f.unclear("sending");

    const auto done = f.store->resolve_delivered(delivered, 1, "ref-9");
    REQUIRE(done.has_value());
    CHECK(done->applied);
    CHECK(f.column(delivered, "state") == "delivered");
    CHECK(f.column(delivered, "external_ref") == "ref-9");
    CHECK(f.column(delivered, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
    CHECK(f.column(delivered, "outcome_reason") == "operator_delivered");

    const auto gone = f.store->resolve_abandon(abandoned, 1);
    REQUIRE(gone.has_value());
    CHECK(gone->applied);
    CHECK(f.column(abandoned, "state") == "abandoned");
    CHECK(f.column(abandoned, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");

    // A check in flight is `sending`: neither action matches it.
    const auto rec = f.claim_check(sending);
    const auto not_delivered = f.store->resolve_delivered(sending, rec.attempt_no, "");
    REQUIRE(not_delivered.has_value());
    CHECK_FALSE(not_delivered->applied);
    const auto not_abandoned = f.store->resolve_abandon(sending, rec.attempt_no);
    REQUIRE(not_abandoned.has_value());
    CHECK_FALSE(not_abandoned->applied);
    CHECK(f.column(sending, "state") == "sending");
    CHECK(f.column(sending, "probe_deadline IS NOT NULL") == "true");
}

TEST_CASE("request store[pg]: cancel, expiry and replay leave a request with an open check as it "
          "is",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    f.sql("UPDATE outbound_request_store.request SET created_at = now() - interval '2 days', "
          "expires_at = now() - interval '1 second' WHERE id = '" +
          id + "'");
    for (const S from : {S::NeedsResolution, S::Pending, S::RetryWait, S::Dead}) {
        const auto out = f.store->cancel(id, from, 1);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->applied);
    }
    const auto expired = f.store->expire_due(10);
    REQUIRE(expired.has_value());
    CHECK(expired->empty());
    const auto replay = f.store->replay_dead(id, 1, std::chrono::hours{1});
    REQUIRE(replay.has_value());
    CHECK_FALSE(replay->applied);
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "probe_deadline IS NOT NULL") == "true");
    CHECK(f.column(id, "generation") == "1");
    CHECK(f.column(id, "outcome_reason") == "ambiguous_send");
}

// --- views and gauges ---------------------------------------------------------------------------

TEST_CASE("request store[pg]: the request and its head show the check",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    const auto waiting = f.store->get(id, RequestReadScope::all());
    REQUIRE(waiting.has_value());
    CHECK(waiting->state == S::NeedsResolution);
    REQUIRE(waiting->probe_deadline_ms.has_value());
    CHECK(waiting->probe_checks == 0);
    CHECK_FALSE(waiting->duplicate_found);
    CHECK_FALSE(waiting->claim_is_probe);
    const auto head = f.store->head_of(id, RequestReadScope::all());
    REQUIRE(head.has_value());
    CHECK(head->check_open);
    CHECK_FALSE(head->duplicate_found);

    const auto rec = f.claim_check_with_intent(id);
    const auto sending = f.store->get(id, RequestReadScope::all());
    REQUIRE(sending.has_value());
    CHECK(sending->claim_is_probe);
    CHECK(sending->probe_checks == 1);
    CHECK(sending->probe_deadline_ms == waiting->probe_deadline_ms);
    const auto sending_head = f.store->head_of(id, RequestReadScope::all());
    REQUIRE(sending_head.has_value());
    CHECK(sending_head->check_open);

    REQUIRE(f.store
                ->settle(id, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_many", ProbeStep::End,
                                   std::chrono::seconds{0}, true),
                         fence())
                .value());
    const auto ended = f.store->get(id, RequestReadScope::all());
    REQUIRE(ended.has_value());
    CHECK_FALSE(ended->probe_deadline_ms.has_value());
    CHECK(ended->duplicate_found);
    CHECK(ended->probe_checks == 1);
    const auto ended_head = f.store->head_of(id, RequestReadScope::all());
    REQUIRE(ended_head.has_value());
    CHECK_FALSE(ended_head->check_open);
    CHECK(ended_head->duplicate_found);

    const auto listed = f.store->list_by_state(S::NeedsResolution, 10);
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 1);
    CHECK((*listed)[0].duplicate_found);
}

TEST_CASE("request store[pg]: the counts and gauges keep requests with an open check apart from "
          "those waiting for an operator",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto a = f.unclear("a", std::chrono::seconds{3600}, 41);
    const auto b = f.unclear("b", std::chrono::seconds{3600}, 41);
    // One request that waits for an operator (no check), on another connection.
    f.enqueue("held", 42);
    const auto held_rec = f.claim_with_intent();
    REQUIRE(f.store
                ->settle(held_rec.id, *held_rec.attempt_token,
                         settle_to(S::NeedsResolution, "ambiguous_send"), fence())
                .value());
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 day' WHERE "
          "id IN ('" +
          a + "', '" + b + "')");
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '100 seconds' "
          "WHERE id = '" +
          held_rec.id + "'");

    const auto stats = f.store->needs_resolution_stats();
    REQUIRE(stats.has_value());
    CHECK(stats->count == 1);
    CHECK(stats->open_checks == 2);
    CHECK(stats->oldest_age_seconds >= 100);
    CHECK(stats->oldest_age_seconds < 130);

    f.store->refresh_resolution_gauges();
    CHECK(f.metrics.gauge(kNeedsResolutionGauge).value() == 1);
    CHECK(f.metrics.gauge(kProbesOpen).value() == 2);
    CHECK(f.metrics.gauge(kNeedsResolutionAgeGauge).value() >= 100);

    const auto per = f.store->count_by_connection();
    REQUIRE(per.has_value());
    REQUIRE(per->size() == 2);
    const auto& first = (*per)[0];
    const auto& second = (*per)[1];
    CHECK(first.connection_id == 41);
    CHECK(first.depth.needs_resolution == 2);
    CHECK(first.depth.checking == 2);
    CHECK(first.depth.total() == 2); // the part that is checking is counted once
    CHECK(second.connection_id == 42);
    CHECK(second.depth.needs_resolution == 1);
    CHECK(second.depth.checking == 0);

    // A check settled to none is held for an operator: it counts there, and not as checking.
    f.make_due(a);
    const auto rec = f.claim();
    REQUIRE(rec.id == a);
    REQUIRE(f.store->record_send_intent(a, *rec.attempt_token, fence()).value());
    REQUIRE(f.store
                ->settle(a, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End), fence())
                .value());
    const auto after = f.store->needs_resolution_stats();
    REQUIRE(after.has_value());
    CHECK(after->count == 2);
    CHECK(after->open_checks == 1);
    CHECK(f.metrics.gauge(kProbesOpen).value() == 1);
}

// --- statements written for a send alone ---------------------------------------------------------

namespace {

/// The claim, expiry and reclaim statements of the send path with no arm for a check, as text (the
/// parameters filled with the values the sender passes: a claim of 120 seconds, no excluded
/// connection, one named request). They are run against a version 6 store to show that what such
/// a statement does to a request with an open check is nothing, or is refused by the table.
std::string send_only_claim_sql() {
    return "UPDATE outbound_request_store.request SET state = 'sending', "
           "attempt_token = gen_random_uuid(), "
           "claim_expires_at = now() + make_interval(secs => 120::double precision), "
           "attempt_no = attempt_no + 1, updated_at = now() WHERE id = ("
           "SELECT r.id FROM outbound_request_store.request r WHERE r.state IN "
           "('pending','retry_wait') AND r.next_attempt_at <= now() AND r.expires_at > now() "
           "AND r.connection_id <> ALL('{}'::bigint[]) "
           "AND NOT (r.audit_owed AND r.state = 'retry_wait') "
           "AND NOT EXISTS (SELECT 1 FROM outbound_request_store.request s WHERE "
           "s.connection_id = r.connection_id AND s.state = 'sending') "
           "AND (r.ordering_key IS NULL OR NOT EXISTS (SELECT 1 FROM "
           "outbound_request_store.request h WHERE h.connection_id = r.connection_id AND "
           "h.submitter = r.submitter AND h.ordering_key = r.ordering_key AND "
           "h.ordering_seq < r.ordering_seq AND h.state IN "
           "('pending','sending','retry_wait','needs_resolution','dead'))) ORDER BY "
           "r.next_attempt_at, r.created_at LIMIT 1 FOR UPDATE OF r SKIP LOCKED) AND state IN "
           "('pending','retry_wait') AND NOT (audit_owed AND state = 'retry_wait') AND " +
           LeaderElector::epoch_fence_sql(kLock, kEpoch) + " RETURNING id::text";
}

std::string send_only_expire_sql() {
    return "UPDATE outbound_request_store.request SET state = 'expired', "
           "outcome_reason = CASE WHEN audit_owed AND outcome_reason IS NOT NULL THEN "
           "outcome_reason ELSE 'expired_unsent' END, updated_at = now() WHERE id IN ("
           "SELECT id FROM outbound_request_store.request WHERE state IN ('pending','retry_wait') "
           "AND expires_at <= now() ORDER BY expires_at, id LIMIT 100 FOR UPDATE SKIP LOCKED) "
           "AND state IN ('pending','retry_wait') RETURNING id::text";
}

std::string send_only_reclaim_sql(const std::string& id) {
    const std::string had =
        "EXISTS (SELECT 1 FROM outbound_request_store.attempt a WHERE a.request_id = r.id AND "
        "a.attempt_token = r.attempt_token)";
    return "UPDATE outbound_request_store.request r SET state = CASE WHEN " + had +
           " THEN 'needs_resolution' ELSE 'retry_wait' END, outcome_reason = CASE WHEN " + had +
           " THEN 'claim_lost_after_intent' WHEN r.audit_owed THEN r.outcome_reason ELSE "
           "'claim_lost_before_intent' END, next_attempt_at = CASE WHEN " +
           had + " THEN r.next_attempt_at ELSE now() END, audit_owed = r.audit_owed OR " + had +
           ", attempt_token = NULL, claim_expires_at = NULL, updated_at = now() "
           "WHERE r.id = ANY(ARRAY['" +
           id + "']::uuid[]) AND r.state = 'sending' AND r.claim_expires_at <= now() AND " +
           LeaderElector::epoch_fence_sql(kLock, kEpoch) + " RETURNING r.state";
}

} // namespace

TEST_CASE("request store[pg]: claim and expiry statements written for a send alone pick nothing "
          "of a request with an open check",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto id = f.unclear("k1");
    f.make_due(id);
    f.sql("UPDATE outbound_request_store.request SET created_at = now() - interval '2 days', "
          "expires_at = now() - interval '1 second' WHERE id = '" +
          id + "'");
    // The claim and the expiry pick nothing: neither statement reads a needs_resolution row.
    CHECK(f.value(send_only_claim_sql()).empty());
    CHECK(f.value(send_only_expire_sql()).empty());
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "probe_deadline IS NOT NULL") == "true");
    CHECK(f.column(id, "attempt_no") == "1");
    // The statement is a working one: it claims a pending request.
    const auto pending = f.enqueue("pending");
    CHECK(f.value(send_only_claim_sql()) == pending);
}

TEST_CASE("request store[pg]: a reclaim statement written for a send alone cannot move a check "
          "claim to retry_wait",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto lost_before = f.unclear("before");
    const auto lost_after = f.unclear("after");
    f.claim_check(lost_before);
    f.claim_check_with_intent(lost_after);
    const auto plain = f.enqueue("plain");
    const auto sent = f.claim();
    REQUIRE(sent.id == plain);
    for (const auto& id : {lost_before, lost_after, plain})
        f.lapse_claim(id);
    // A check claim, with or without an attempt row: the move leaves the claim mark on a row that
    // is not sending, or a check on a row in retry_wait, and the table refuses it. The row stays
    // a sending row with its check; it never reaches retry_wait.
    CHECK(sql_refused(f.dsn(), send_only_reclaim_sql(lost_before)));
    CHECK(sql_refused(f.dsn(), send_only_reclaim_sql(lost_after)));
    for (const auto& id : {lost_before, lost_after}) {
        CHECK(f.column(id, "state") == "sending");
        CHECK(f.column(id, "claim_is_probe") == "true");
        CHECK(f.column(id, "probe_deadline IS NOT NULL") == "true");
    }
    // The same statement is a working one for a send claim.
    CHECK(f.value(send_only_reclaim_sql(plain)) == "retry_wait");
}

// --- the audit flag, a late finding and the gauges ----------------------------------------------

namespace {

constexpr const char* kOldestDueAgeGauge = "yuzu_server_outbound_oldest_due_age_seconds";

/// Puts the check of `id` at its deadline, so the sweep ends it.
void make_overdue(const Fixture& f, const std::string& id) {
    f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() - interval '1 second', "
          "probe_next_at = now() - interval '2 seconds' WHERE id = '" +
          id + "'");
}

/// A check whose claim was lost after its intent. The check is open again and its outcome row
/// (reason probe_lost) is stored. `token` is the lost claim's: its settle is stale, and a result
/// of its read can only be recorded as a late one.
struct LostCheck {
    std::string id;
    std::string token;
    std::int32_t attempt_no = 0;
};

LostCheck lost_check(Fixture& f, const std::string& key) {
    const auto id = f.unclear(key);
    const auto rec = f.claim_check_with_intent(id);
    f.lapse_claim(id);
    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    REQUIRE(counts->checks == 1);
    REQUIRE(f.column(id, "outcome_reason") == "probe_lost");
    REQUIRE(f.store->mark_audit_written(id, rec.attempt_no, "probe_lost").value());
    // The reclaim made the check due at once; put it back, so a case can hold several of these
    // and claim the one it names (the claim takes the oldest due check).
    f.sql("UPDATE outbound_request_store.request SET probe_next_at = now() + interval '1 hour' "
          "WHERE id = '" +
          id + "'");
    return LostCheck{id, *rec.attempt_token, rec.attempt_no};
}

/// The store's flag clear with a hook that runs once, just before it: the sweep of an overdue
/// check acting after the reconciler stored its row and before it clears the flag.
class HookedReconcilerBackend final : public ReconcilerBackend {
public:
    explicit HookedReconcilerBackend(OutboundRequestStore& store) : inner_(store) {}
    std::function<void()> before_mark;
    [[nodiscard]] bool open() const override { return inner_.open(); }
    RequestResult<AuditOwedPage> list_audit_owed(std::size_t limit,
                                                 std::chrono::seconds min_age) override {
        return inner_.list_audit_owed(limit, min_age);
    }
    RequestResult<bool> mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                           std::string_view outcome_reason) override {
        if (before_mark) {
            const auto hook = std::move(before_mark);
            before_mark = nullptr;
            hook();
        }
        return inner_.mark_audit_written(id, attempt_no, outcome_reason);
    }
    RequestResult<bool> mark_submit_audit_written(std::string_view id) override {
        return inner_.mark_submit_audit_written(id);
    }

private:
    StoreReconcilerBackend inner_;
};

} // namespace

TEST_CASE("request store[pg]: the audit flag clears only for the reason its row was built from",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    {
        // The check asked again and then ran out of time: the sweep changed the reason.
        const auto id = f.unclear("swept");
        const auto rec = f.claim_check_with_intent(id);
        REQUIRE(f.store
                    ->settle(id, *rec.attempt_token,
                             settle_to(S::NeedsResolution, "probe_retry", ProbeStep::Again,
                                       std::chrono::seconds{30}),
                             fence())
                    .value());
        CHECK(f.column(id, "audit_owed") == "true");
        make_overdue(f, id);
        const auto ended = f.store->end_overdue_probes(10, fence());
        REQUIRE(ended.has_value());
        CHECK(*ended == 1);
        CHECK(f.column(id, "outcome_reason") == "probe_timed_out");
        // The row the sender built was for probe_retry: its clear changes nothing.
        CHECK_FALSE(f.store->mark_audit_written(id, rec.attempt_no, "probe_retry").value());
        CHECK(f.column(id, "audit_owed") == "true");
        // Another reason or another attempt's number clears nothing either.
        CHECK_FALSE(f.store->mark_audit_written(id, rec.attempt_no, "ambiguous_send").value());
        CHECK_FALSE(f.store->mark_audit_written(id, rec.attempt_no + 1, "probe_timed_out").value());
        CHECK(f.column(id, "audit_owed") == "true");
        // The matching clear works, once.
        CHECK(f.store->mark_audit_written(id, rec.attempt_no, "probe_timed_out").value());
        CHECK(f.column(id, "audit_owed") == "false");
        CHECK_FALSE(f.store->mark_audit_written(id, rec.attempt_no, "probe_timed_out").value());
    }
    {
        // A claim lost after its intent changes the reason of a request that owes a row: the row
        // built for the earlier reason does not clear the flag.
        const auto id = f.enqueue("reclaimed");
        f.sql("UPDATE outbound_request_store.request SET audit_owed = true, outcome_reason = "
              "'upstream_unavailable' WHERE id = '" +
              id + "'");
        const auto rec = f.claim_with_intent();
        REQUIRE(rec.id == id);
        f.lapse_claim(id);
        const auto counts = f.store->reclaim_expired(10, fence());
        REQUIRE(counts.has_value());
        CHECK(counts->ambiguous == 1);
        CHECK(f.column(id, "outcome_reason") == "claim_lost_after_intent");
        CHECK(f.column(id, "audit_owed") == "true");
        CHECK_FALSE(
            f.store->mark_audit_written(id, rec.attempt_no, "upstream_unavailable").value());
        CHECK(f.column(id, "audit_owed") == "true");
        CHECK(f.store->mark_audit_written(id, rec.attempt_no, "claim_lost_after_intent").value());
        CHECK(f.column(id, "audit_owed") == "false");
    }
    // A reason the column cannot hold is refused before any statement.
    CHECK(error_of(f.store->mark_audit_written(f.enqueue("k3"), 1, "")) == Err::DbError);
    CHECK(error_of(f.store->mark_audit_written(f.enqueue("k4"), 1, std::string(129, 'x'))) ==
          Err::DbError);
}

TEST_CASE("request store[pg]: a late finding of more than one row marks the request and changes "
          "nothing else",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto many = lost_check(f, "many");
    const auto one = lost_check(f, "one");
    const auto second = lost_check(f, "second");
    const std::vector<std::string> kept = {
        "state",        "outcome_reason", "audit_owed",     "generation",    "attempt_no",
        "probe_checks", "updated_at",     "probe_deadline", "probe_next_at", "expires_at"};
    const auto snapshot = [&](const std::string& id) {
        std::string out;
        for (const auto& col : kept)
            out += f.column(id, col) + "|";
        return out;
    };
    const auto before = snapshot(many.id);
    CHECK(f.column(many.id, "duplicate_found") == "false");
    CHECK(f.store->record_late_result(many.id, many.token, "probe_found_many").value());
    CHECK(f.column(many.id, "duplicate_found") == "true");
    // No state, reason, time, generation or audit flag moved, and the check is still open.
    CHECK(snapshot(many.id) == before);
    CHECK(f.column(many.id, "probe_deadline IS NOT NULL") == "true");
    CHECK(f.attempt(many.id, "result") == "probe_found_many");
    CHECK(f.attempt(many.id, "late_result") == "true");

    // A second late result of the attempt is refused whatever it says.
    CHECK_FALSE(f.store->record_late_result(many.id, many.token, "probe_found_none").value());
    CHECK(f.attempt(many.id, "result") == "probe_found_many");

    // A late result that is not a finding of more than one row marks nothing.
    CHECK(f.store->record_late_result(one.id, one.token, "probe_found").value());
    CHECK(f.column(one.id, "duplicate_found") == "false");
    // The first result of an attempt stands: a later finding of many does not mark the request.
    CHECK(f.store->record_late_result(second.id, second.token, "probe_found_none").value());
    CHECK_FALSE(f.store->record_late_result(second.id, second.token, "probe_found_many").value());
    CHECK(f.column(second.id, "duplicate_found") == "false");
    // A token the request never held records nothing and marks nothing.
    CHECK_FALSE(f.store->record_late_result(one.id, kNoToken, "probe_found_many").value());
    CHECK(f.column(one.id, "duplicate_found") == "false");
}

TEST_CASE("request store[pg]: after a late finding of more than one row, send again and its "
          "preview are refused whichever way the check ends",
          "[pg][outbound_request][outbound_probe]") {
    const int ending = GENERATE(0, 1, 2);
    INFO("ending: " << (ending == 0 ? "the sweep" : ending == 1 ? "a denial" : "none found"));
    Fixture f;
    const auto lost = lost_check(f, "k1");
    REQUIRE(f.store->record_late_result(lost.id, lost.token, "probe_found_many").value());
    std::int32_t attempt = lost.attempt_no;
    if (ending == 0) {
        make_overdue(f, lost.id);
        const auto ended = f.store->end_overdue_probes(10, fence());
        REQUIRE(ended.has_value());
        CHECK(*ended == 1);
    } else if (ending == 1) {
        const auto rec = f.claim_check(lost.id);
        attempt = rec.attempt_no;
        ReleaseSpec denied;
        denied.to = S::NeedsResolution;
        denied.probe_end = true;
        denied.reason = "probe_submitter_not_permitted";
        denied.audit_owed = true;
        REQUIRE(f.store->release_unsent(lost.id, *rec.attempt_token, denied, fence()).value());
    } else {
        const auto rec = f.claim_check_with_intent(lost.id);
        attempt = rec.attempt_no;
        REQUIRE(f.store
                    ->settle(lost.id, *rec.attempt_token,
                             settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End),
                             fence())
                    .value());
    }
    // The ended check owes its row; store it, so the refusal below is by duplicate_found and not
    // by the owed flag.
    REQUIRE(f.column(lost.id, "audit_owed") == "true");
    REQUIRE(
        f.store->mark_audit_written(lost.id, attempt, f.column(lost.id, "outcome_reason")).value());
    CHECK(f.column(lost.id, "probe_deadline IS NULL") == "true");
    CHECK(f.column(lost.id, "duplicate_found") == "true");

    const auto head = f.store->head_of(lost.id, RequestReadScope::all());
    REQUIRE(head.has_value());
    CHECK(head->duplicate_found);
    CHECK_FALSE(head->check_open);
    const auto again = f.store->resolve_send_again(lost.id, attempt, std::chrono::hours{1});
    REQUIRE(again.has_value());
    CHECK_FALSE(again->applied);

    // The service refuses it first, as duplicate_found, and so does the preview.
    StoreResolutionBackend backend{*f.store};
    std::vector<SubmitAuditRow> rows;
    ResolutionService service{backend, [&](const SubmitAuditRow& row) {
                                  rows.push_back(row);
                                  return true;
                              }};
    Actor actor;
    actor.principal = "operator-1";
    actor.correlation_id = "corr-1";
    ResolveCommand command;
    command.id = lost.id;
    command.action = ResolveAction::SendAgain;
    command.expected_attempt_no = attempt;
    command.confirm_duplicate_risk = true;
    const auto refused = service.resolve(actor, command);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().error == ResolutionError::DuplicateFound);
    const auto previewed = service.preview(actor, lost.id, RequestReadScope::own("alice"));
    REQUIRE_FALSE(previewed.has_value());
    CHECK(previewed.error().error == ResolutionError::DuplicateFound);
    CHECK(f.column(lost.id, "state") == "needs_resolution");
    CHECK(f.column(lost.id, "generation") == "1");
}

TEST_CASE("request store[pg]: send again is allowed after a late result that found none",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto lost = lost_check(f, "k1");
    REQUIRE(f.store->record_late_result(lost.id, lost.token, "probe_found_none").value());
    make_overdue(f, lost.id);
    const auto ended = f.store->end_overdue_probes(10, fence());
    REQUIRE(ended.has_value());
    CHECK(*ended == 1);
    REQUIRE(f.store->mark_audit_written(lost.id, lost.attempt_no, "probe_timed_out").value());
    CHECK(f.column(lost.id, "duplicate_found") == "false");
    const auto again = f.store->resolve_send_again(lost.id, lost.attempt_no, std::chrono::hours{1});
    REQUIRE(again.has_value());
    CHECK(again->applied);
    CHECK(f.column(lost.id, "state") == "pending");
    CHECK(f.column(lost.id, "generation") == "2");
}

TEST_CASE("request store[pg]: a late finding of more than one row after send again marks the "
          "request and changes nothing else",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto lost = lost_check(f, "k1");
    // The check is claimed again and finds none; the operator sends the request again.
    const auto rec = f.claim_check_with_intent(lost.id);
    REQUIRE(f.store
                ->settle(lost.id, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End), fence())
                .value());
    REQUIRE(f.store->mark_audit_written(lost.id, rec.attempt_no, "probe_found_none").value());
    const auto again = f.store->resolve_send_again(lost.id, rec.attempt_no, std::chrono::hours{1});
    REQUIRE(again.has_value());
    REQUIRE(again->applied);
    const std::vector<std::string> kept = {"state",           "outcome_reason", "audit_owed",
                                           "generation",      "attempt_no",     "updated_at",
                                           "next_attempt_at", "expires_at"};
    const auto snapshot = [&] {
        std::string out;
        for (const auto& col : kept)
            out += f.column(lost.id, col) + "|";
        return out;
    };
    const auto before = snapshot();
    CHECK(f.column(lost.id, "state") == "pending");
    CHECK(f.column(lost.id, "duplicate_found") == "false");
    // The lost first check's finding arrives now.
    CHECK(f.store->record_late_result(lost.id, lost.token, "probe_found_many").value());
    CHECK(f.column(lost.id, "duplicate_found") == "true");
    CHECK(snapshot() == before);
    CHECK(f.column(lost.id, "state") == "pending"); // the queued resend is not withdrawn
    CHECK(f.column(lost.id, "generation") == "2");
}

/// The real sequence to a `dead` request that an operator sent again: a check is lost, the next
/// check finds none, the operator sends the request again, and the resend is rejected and ends
/// `dead` (its outcome row stored). `lost` is the first check's claim, whose late answer can still
/// arrive; `attempt_no` is the attempt of the resend.
struct DeadResend {
    LostCheck lost;
    std::int32_t attempt_no = 0;
};

DeadResend dead_after_resend(Fixture& f, const std::string& key) {
    const auto lost = lost_check(f, key);
    const auto check = f.claim_check_with_intent(lost.id);
    REQUIRE(f.store
                ->settle(lost.id, *check.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End), fence())
                .value());
    REQUIRE(f.store->mark_audit_written(lost.id, check.attempt_no, "probe_found_none").value());
    const auto again =
        f.store->resolve_send_again(lost.id, check.attempt_no, std::chrono::hours{1});
    REQUIRE(again.has_value());
    REQUIRE(again->applied);
    const auto resend = f.claim_with_intent();
    REQUIRE(resend.id == lost.id);
    REQUIRE(f.store
                ->settle(lost.id, *resend.attempt_token, settle_to(S::Dead, "rejected_by_vendor"),
                         fence())
                .value());
    REQUIRE(f.store->mark_audit_written(lost.id, resend.attempt_no, "rejected_by_vendor").value());
    REQUIRE(f.column(lost.id, "state") == "dead");
    REQUIRE(f.column(lost.id, "audit_owed") == "false");
    return DeadResend{lost, resend.attempt_no};
}

TEST_CASE("request store[pg]: a replay is refused once a late finding of more than one row marked "
          "a request that ended dead after send again, and a replay without that finding goes on",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto flagged = dead_after_resend(f, "flagged");
    REQUIRE(f.column(flagged.lost.id, "duplicate_found") == "false");
    // The first check's answer arrives after the resend ended dead.
    REQUIRE(f.store->record_late_result(flagged.lost.id, flagged.lost.token, "probe_found_many")
                .value());
    CHECK(f.column(flagged.lost.id, "duplicate_found") == "true");
    const std::vector<std::string> kept = {"state",      "outcome_reason", "audit_owed",
                                           "generation", "attempt_no",     "updated_at",
                                           "expires_at", "next_attempt_at"};
    const auto snapshot = [&] {
        std::string out;
        for (const auto& col : kept)
            out += f.column(flagged.lost.id, col) + "|";
        return out;
    };
    const auto before = snapshot();
    const auto refused =
        f.store->replay_dead(flagged.lost.id, flagged.attempt_no, std::chrono::hours{1});
    REQUIRE(refused.has_value());
    CHECK_FALSE(refused->applied);
    CHECK(snapshot() == before);
    CHECK(f.column(flagged.lost.id, "state") == "dead");
    CHECK(f.column(flagged.lost.id, "generation") == "2");
    const auto head = f.store->head_of(flagged.lost.id, RequestReadScope::all());
    REQUIRE(head.has_value());
    CHECK(head->duplicate_found);

    // Control: the same sequence with no late finding is replayed.
    const auto clean = dead_after_resend(f, "clean");
    const auto replayed =
        f.store->replay_dead(clean.lost.id, clean.attempt_no, std::chrono::hours{1});
    REQUIRE(replayed.has_value());
    CHECK(replayed->applied);
    CHECK(f.column(clean.lost.id, "state") == "pending");
    CHECK(f.column(clean.lost.id, "generation") == "3");
}

TEST_CASE("request store[pg]: the due age counts a check that is due and before its deadline, "
          "and a check past its deadline is held, not due",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto age = [&] {
        f.store->refresh_liveness_gauges();
        return f.metrics.gauge(kOldestDueAgeGauge).value();
    };
    CHECK(age() == 0);                   // nothing waits
    const auto held = f.unclear("held"); // its check is due in an hour: not due
    CHECK(age() == 0);
    const auto due = f.unclear("due");
    f.sql("UPDATE outbound_request_store.request SET probe_next_at = now() - interval '120 "
          "seconds' WHERE id = '" +
          due + "'");
    CHECK(age() >= 120); // only a check is due
    CHECK(age() < 150);
    // An owed row counts, as a retry_wait request that owes its row does.
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true WHERE id = '" + due + "'");
    CHECK(age() >= 120);
    // Past its deadline the check is no longer due: it is held, and the sweep ends it.
    f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() - interval '1 second', "
          "probe_next_at = now() - interval '400 seconds' WHERE id = '" +
          due + "'");
    CHECK(age() == 0);
    CHECK(f.column(held, "probe_deadline IS NOT NULL") == "true");
}

TEST_CASE("request store[pg]: a check past its deadline counts as held, from its deadline, and "
          "every request is in exactly one of held and checking",
          "[pg][outbound_request][outbound_probe]") {
    Fixture f;
    const auto past = f.unclear("past", std::chrono::seconds{3600}, 61);
    const auto open = f.unclear("open", std::chrono::seconds{3600}, 61);
    // The sweep has not ended `past` yet: its deadline is 300 seconds behind, and the request
    // itself changed just now, so only the deadline gives the age.
    f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() - interval '300 "
          "seconds', probe_next_at = now() - interval '400 seconds', updated_at = now() WHERE id = "
          "'" +
          past + "'");
    const auto stats = f.store->needs_resolution_stats();
    REQUIRE(stats.has_value());
    CHECK(stats->count == 1);
    CHECK(stats->open_checks == 1);
    CHECK(stats->oldest_age_seconds >= 300);
    CHECK(stats->oldest_age_seconds < 330);

    f.store->refresh_resolution_gauges();
    CHECK(f.metrics.gauge(kNeedsResolutionGauge).value() == 1);
    CHECK(f.metrics.gauge(kProbesOpen).value() == 1);
    CHECK(f.metrics.gauge(kNeedsResolutionAgeGauge).value() >= 300);

    // The panel's split reads the same rows: held is needs_resolution without `checking`.
    const auto per = f.store->count_by_connection();
    REQUIRE(per.has_value());
    REQUIRE(per->size() == 1);
    CHECK((*per)[0].depth.needs_resolution == 2);
    CHECK((*per)[0].depth.checking == 1);
    CHECK((*per)[0].depth.needs_resolution - (*per)[0].depth.checking == stats->count);
    CHECK((*per)[0].depth.checking == stats->open_checks);
    static_cast<void>(open);

    // The sweep then ends it: held stays one, with its reason, and nothing is in neither group.
    const auto ended = f.store->end_overdue_probes(10, fence());
    REQUIRE(ended.has_value());
    CHECK(*ended == 1);
    const auto after = f.store->needs_resolution_stats();
    REQUIRE(after.has_value());
    CHECK(after->count == 1);
    CHECK(after->open_checks == 1);
}

TEST_CASE("reconciler over the store[pg]: a sweep between the row and the flag clear keeps the "
          "flag, and the next pass writes one row for the timeout",
          "[pg][outbound_request][outbound_probe][outbound_reconciler]") {
    const bool sweep = GENERATE(true, false);
    INFO("the sweep runs between the row and the flag clear: " << sweep);
    Fixture f;
    const auto id = f.unclear("k1");
    const auto rec = f.claim_check_with_intent(id);
    REQUIRE(f.store
                ->settle(id, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "probe_retry", ProbeStep::Again,
                                   std::chrono::seconds{30}),
                         fence())
                .value());
    REQUIRE(f.store->mark_submit_audit_written(id).value()); // the enqueue's own debt
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute' "
          "WHERE id = '" +
          id + "'");
    HookedReconcilerBackend backend{*f.store};
    if (sweep) {
        backend.before_mark = [&] {
            make_overdue(f, id);
            const auto ended = f.store->end_overdue_probes(10, fence());
            REQUIRE(ended.has_value());
            CHECK(*ended == 1);
        };
    }
    std::vector<SubmitAuditRow> rows;
    OutboundAuditReconciler reconciler{ReconcilerDeps{backend,
                                                      [&](const SubmitAuditRow& row) {
                                                          rows.push_back(row);
                                                          return true;
                                                      },
                                                      [] { return false; }, [] { return true; },
                                                      nullptr}};
    CHECK(reconciler.pass().written == 1);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("reason=probe_retry") != std::string::npos);
    if (!sweep) {
        CHECK(f.column(id, "audit_owed") == "false");
        CHECK(reconciler.pass().written == 0);
        CHECK(rows.size() == 1);
        return;
    }
    // The row was for probe_retry; the request holds probe_timed_out, so the flag stays.
    CHECK(f.column(id, "outcome_reason") == "probe_timed_out");
    CHECK(f.column(id, "audit_owed") == "true");
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute' "
          "WHERE id = '" +
          id + "'");
    CHECK(reconciler.pass().written == 1);
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].detail.find("reason=probe_timed_out") != std::string::npos);
    CHECK(f.column(id, "audit_owed") == "false");
    // Exactly one row for the timeout.
    CHECK(reconciler.pass().written == 0);
    CHECK(rows.size() == 2);
}

TEST_CASE("reconciler over the store[pg]: a sweep that keeps the reason of the unclear send "
          "leaves one row, for that reason",
          "[pg][outbound_request][outbound_probe][outbound_reconciler]") {
    Fixture f;
    const auto id = f.unclear("k1");
    // The row of the unclear send is still owed when the check runs out.
    REQUIRE(f.store->mark_submit_audit_written(id).value()); // the enqueue's own debt
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true, updated_at = now() - "
          "interval '1 minute' WHERE id = '" +
          id + "'");
    HookedReconcilerBackend backend{*f.store};
    backend.before_mark = [&] {
        make_overdue(f, id);
        const auto ended = f.store->end_overdue_probes(10, fence());
        REQUIRE(ended.has_value());
        CHECK(*ended == 1);
    };
    std::vector<SubmitAuditRow> rows;
    OutboundAuditReconciler reconciler{ReconcilerDeps{backend,
                                                      [&](const SubmitAuditRow& row) {
                                                          rows.push_back(row);
                                                          return true;
                                                      },
                                                      [] { return false; }, [] { return true; },
                                                      nullptr}};
    CHECK(reconciler.pass().written == 1);
    CHECK(f.column(id, "outcome_reason") == "ambiguous_send"); // kept by the sweep
    CHECK(f.column(id, "probe_deadline IS NULL") == "true");
    CHECK(f.column(id, "audit_owed") == "false");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("reason=ambiguous_send") != std::string::npos);
    // Nothing records the timeout: no row and no flag are left for it.
    CHECK(reconciler.pass().written == 0);
    CHECK(rows.size() == 1);
}
