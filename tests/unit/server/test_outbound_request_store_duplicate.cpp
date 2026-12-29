/**
 * test_outbound_request_store_duplicate.cpp -- the duplicate look on the Postgres request store
 * (outbound_request_store.hpp, migration 7). A delivered request of a class C definition that was
 * sent more than once (`effect_sends`) is read once more, an hour after its last change, for every
 * generation; `next_duplicate_look` gives the look that is due and `record_duplicate_step` stores
 * one step of it. These cases are the store's side: the migration, the send count of the intent
 * and the settle, which requests are given and in which order, the three kinds of step and every
 * guard of the one write, the epoch fence, and the rule under all of them: a step changes the
 * look's own columns and `duplicate_found` and no others, `updated_at` included, so the retention
 * windows are unmoved.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md step 7). The case without that tag needs no database.
 */
#include "outbound_request_store.hpp"

#include "leader_elector.hpp"
#include "outbound_request_support.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using Err = RequestError;
using S = RequestState;
using Kind = DuplicateStep::Kind;
using yuzu::test::error_of;

namespace {

constexpr const char* kLock = "server_background_leader";
constexpr std::int64_t kEpoch = 100;
const std::chrono::seconds kHour{3600};

/// SHA-256 of the whole text of migration 6, pinned here as a literal. The runner refuses to start
/// on a database whose recorded hash for a version differs from the text it holds, so the text of
/// migration 6 must not change when migration 7 is added.
constexpr const char* kMigration6Sha256 =
    "d622029398dff34ada67505850d8a242b86b844a6df368c8a8ab1da4ba804fe7";

/// SHA-256 of the whole text of migration 7, pinned the same way: once it is released its text
/// must not change.
constexpr const char* kMigration7Sha256 =
    "99fe32b3563f7ae907626125ab3cacfe61e290242e42c9203b2b1d4df9faefa8";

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

/// The plan text of `sql` with sequential scans switched off, so an index that can serve the
/// statement is the one the plan names.
std::string plan_without_seqscan(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult off{PQexec(conn.get(), "SET enable_seqscan = off")};
    REQUIRE(off.ok());
    PgResult plan{PQexec(conn.get(), ("EXPLAIN " + sql).c_str())};
    INFO(sql << " -> " << PQerrorMessage(conn.get()));
    REQUIRE(plan.ok());
    std::string out;
    for (int i = 0; i < PQntuples(plan.get()); ++i)
        out += std::string{PQgetvalue(plan.get(), i, 0)} + "\n";
    return out;
}

void setup_template(const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    OutboundRequestStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("outboundduplicate template: store failed to migrate");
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
        throw std::runtime_error("outboundduplicate template: leader_state not made");
}

yuzu::test::PgTestTemplate duplicate_tpl{"outboundduplicate", &setup_template};

/// A settle of a send (`ProbeStep::None`, `Open`) or of a check (`Again`, `End`).
SettleSpec settle_to(S to, std::string reason, ProbeStep step = ProbeStep::None,
                     std::chrono::seconds probe_delay = std::chrono::seconds{0}) {
    SettleSpec s;
    s.to = to;
    s.result = reason;
    s.reason = std::move(reason);
    s.probe = step;
    s.probe_delay = probe_delay;
    return s;
}

DuplicateStep defer_step(std::int32_t generation = 1,
                         std::chrono::seconds delay = std::chrono::seconds{0}) {
    DuplicateStep s;
    s.kind = Kind::Defer;
    s.generation = generation;
    s.delay = delay;
    return s;
}

DuplicateStep advance_step(std::int32_t generation, std::int32_t rows) {
    DuplicateStep s;
    s.kind = Kind::Advance;
    s.generation = generation;
    s.rows = rows;
    return s;
}

DuplicateStep finish_step(std::int32_t generation, DuplicateResult result) {
    DuplicateStep s;
    s.kind = Kind::Finish;
    s.generation = generation;
    s.result = result;
    return s;
}

struct Fixture {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundRequestStore> store;
    std::int64_t next_connection = 0;

    explicit Fixture(std::size_t pool_size = 8) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(duplicate_tpl);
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
    /// Is `col` within a minute of `seconds` from the database's now()?
    [[nodiscard]] std::string near(const std::string& id, const std::string& col,
                                   std::int64_t seconds) const {
        return column(id, "abs(extract(epoch FROM (" + col + " - now())) - " +
                              std::to_string(seconds) + ") < 60");
    }
    /// Every column of the request but the look's own, as one text: what a step must not change.
    [[nodiscard]] std::string outside_look(const std::string& id) const {
        return value("SELECT (to_jsonb(r) - ARRAY['dup_next_at', 'dup_generation', 'dup_rows', "
                     "'dup_result', 'duplicate_found'])::text FROM "
                     "outbound_request_store.request r WHERE r.id = '" +
                     id + "'");
    }
    /// The whole row as one text.
    [[nodiscard]] std::string whole(const std::string& id) const {
        return value("SELECT to_jsonb(r)::text FROM outbound_request_store.request r WHERE r.id = "
                     "'" +
                     id + "'");
    }

    /// `connection` 0 gives each request a connection of its own.
    std::string enqueue(const std::string& key, std::int64_t connection = 0) {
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
        r.payload_digest = *payload_digest("example_api", 1, r.pack_digest, "create_record",
                                           connection, 4, "payload-" + key, std::nullopt);
        r.variables = std::string{"\0\0\0\1x", 5} + key;
        r.body_bytes = 10;
        const auto out = store->enqueue(r);
        REQUIRE(out.has_value());
        return out->id;
    }
    RequestRecord claim() const {
        const auto got = store->claim_next(fence(), kClaimTtl, {});
        REQUIRE(got.has_value());
        REQUIRE(got->has_value());
        return **got;
    }
    /// A request that ended `delivered` after `sends` sends and `generation` generations, last
    /// changed `age` ago (an SQL interval text such as "2 hours"), as the look finds it. Built by
    /// SQL, so a case can set up what it needs without a send; the cases that must use the real
    /// writes use two_sends.
    std::string delivered(const std::string& key, int sends = 2, std::int64_t connection = 0,
                          int generation = 1, const std::string& age = "2 hours") {
        const auto id = enqueue(key, connection);
        sql("UPDATE outbound_request_store.request SET state = 'delivered', outcome = "
            "'delivered', outcome_reason = 'delivered', effect_sends = " +
            std::to_string(sends) + ", generation = " + std::to_string(generation) +
            ", updated_at = date_trunc('second', now()) - interval '" + age + "' WHERE id = '" +
            id + "'");
        return id;
    }
    /// The one request the look would give next, or nullopt. `epoch` is the leader epoch the
    /// caller holds.
    std::optional<DuplicateLook> pick(const std::vector<std::int64_t>& excluded = {},
                                      std::int64_t epoch = kEpoch) const {
        const auto got = store->next_duplicate_look(fence(epoch), excluded);
        REQUIRE(got.has_value());
        return *got;
    }
    /// The answer of one step; the call itself must succeed.
    bool stepped(const std::string& id, const DuplicateStep& step,
                 std::int64_t epoch = kEpoch) const {
        const auto got = store->record_duplicate_step(fence(epoch), id, step);
        REQUIRE(got.has_value());
        return *got;
    }

    /// A send claim with its intent recorded and a check delay: a class C send.
    RequestRecord claim_with_delay(std::chrono::seconds delay = std::chrono::seconds{3600}) const {
        const auto rec = claim();
        REQUIRE(store->record_send_intent(rec.id, *rec.attempt_token, fence(), delay).value());
        return rec;
    }
    /// Makes the next check of `id` due (its deadline is not moved).
    void make_due(const std::string& id) const {
        sql("UPDATE outbound_request_store.request SET probe_next_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    }
    /// Makes the claim of `id` lapse, the way a crashed sender leaves it.
    void lapse_claim(const std::string& id) const {
        sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    }
    /// A class C request whose first send was unclear: its intent recorded with a delay, settled
    /// `Open`, its row stored. Its check is open and due after an hour.
    std::string unclear(const std::string& key, std::int64_t connection = 0) {
        const auto id = enqueue(key, connection);
        const auto rec = claim();
        REQUIRE(rec.id == id);
        REQUIRE(store->record_send_intent(id, *rec.attempt_token, fence(), kHour).value());
        REQUIRE(
            store
                ->settle(id, *rec.attempt_token,
                         settle_to(S::NeedsResolution, "ambiguous_send", ProbeStep::Open, kHour),
                         fence())
                .value());
        REQUIRE(store->mark_audit_written(id, rec.attempt_no, "ambiguous_send").value());
        return id;
    }
    /// A class C request sent twice through the real writes: an unclear send, a check that found
    /// none, an operator's send again, and a second send that was delivered. `effect_sends` is 2
    /// and the generation is 2.
    std::string two_sends(const std::string& key, std::int64_t connection = 0) {
        const auto id = unclear(key, connection);
        make_due(id);
        const auto check = claim();
        REQUIRE(check.id == id);
        REQUIRE(check.claim_is_probe);
        REQUIRE(store->record_send_intent(id, *check.attempt_token, fence()).value());
        REQUIRE(store
                    ->settle(id, *check.attempt_token,
                             settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End),
                             fence())
                    .value());
        REQUIRE(store->mark_audit_written(id, check.attempt_no, "probe_found_none").value());
        const auto again = store->resolve_send_again(id, check.attempt_no, std::chrono::hours{1});
        REQUIRE(again.has_value());
        REQUIRE(again->applied);
        const auto second = claim();
        REQUIRE(second.id == id);
        REQUIRE(store->record_send_intent(id, *second.attempt_token, fence(), kHour).value());
        REQUIRE(
            store->settle(id, *second.attempt_token, settle_to(S::Delivered, "delivered"), fence())
                .value());
        return id;
    }
};

} // namespace

// --- the schema ---------------------------------------------------------------------------------

TEST_CASE("request store[pg]: migration v7 adds the duplicate look columns, their checks and the "
          "partial index",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_request_store'") == "7");
    CHECK(f.value("SELECT sha256 FROM public.yuzu_schema_migrations WHERE store = "
                  "'outbound_request_store' AND version = 7") == kMigration7Sha256);
    // The text of migration 6 is the one its hash was recorded for.
    CHECK(f.value("SELECT sha256 FROM public.yuzu_schema_migrations WHERE store = "
                  "'outbound_request_store' AND version = 6") == kMigration6Sha256);
    const std::vector<std::pair<std::string, std::string>> columns = {
        {"effect_sends", "integer:true"},   {"dup_next_at", "timestamp with time zone:false"},
        {"dup_generation", "integer:true"}, {"dup_rows", "integer:true"},
        {"dup_result", "text:false"},
    };
    for (const auto& [name, type] : columns) {
        INFO(name);
        CHECK(f.value("SELECT format_type(a.atttypid, a.atttypmod) || ':' || a.attnotnull::text "
                      "FROM pg_attribute a WHERE a.attrelid = "
                      "'outbound_request_store.request'::regclass AND a.attname = '" +
                      name + "' AND NOT a.attisdropped") == type);
    }
    // No send, no look, the first generation to read and no rows by default.
    CHECK(f.value("SELECT string_agg(column_name || '=' || coalesce(column_default, 'null'), ',' "
                  "ORDER BY column_name) FROM information_schema.columns WHERE table_schema = "
                  "'outbound_request_store' AND table_name = 'request' AND column_name IN "
                  "('effect_sends', 'dup_next_at', 'dup_generation', 'dup_rows', "
                  "'dup_result')") ==
          "dup_generation=1,dup_next_at=null,dup_result=null,dup_rows=0,effect_sends=0");
    CHECK(f.value("SELECT count(*) FROM pg_constraint WHERE conrelid = "
                  "'outbound_request_store.request'::regclass AND convalidated AND contype = 'c' "
                  "AND conname IN ('request_effect_sends_nonneg', "
                  "'request_dup_generation_positive', 'request_dup_rows_nonneg', "
                  "'request_dup_result_known')") == "4");
    CHECK(f.value("SELECT indexdef LIKE '%(updated_at) WHERE%' AND indexdef LIKE "
                  "'%effect_sends >= 2%' AND indexdef LIKE '%dup_result IS NULL%' AND indexdef "
                  "LIKE '%NOT duplicate_found%' AND indexdef LIKE '%''delivered''%' FROM "
                  "pg_indexes WHERE schemaname = 'outbound_request_store' AND indexname = "
                  "'request_duplicate_look_idx'") == "t");
}

TEST_CASE("request store[pg]: the table refuses a send count below zero, a generation below one, "
          "rows below zero and a result outside the three",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.enqueue("checks");
    const std::string head = "UPDATE outbound_request_store.request SET ";
    const std::string tail = " WHERE id = '" + id + "'";
    CHECK(sql_refused(f.dsn(), head + "effect_sends = -1" + tail));
    CHECK(sql_refused(f.dsn(), head + "dup_generation = 0" + tail));
    CHECK(sql_refused(f.dsn(), head + "dup_rows = -1" + tail));
    CHECK(sql_refused(f.dsn(), head + "dup_result = 'other'" + tail));
    CHECK(sql_refused(f.dsn(), head + "dup_result = ''" + tail));
    for (const char* result : {"clear", "duplicate", "not_checked"})
        CHECK_FALSE(
            sql_refused(f.dsn(), head + "dup_result = '" + std::string{result} + "'" + tail));
    CHECK_FALSE(
        sql_refused(f.dsn(), head + "effect_sends = 0, dup_generation = 1, dup_rows = 0" + tail));
}

TEST_CASE("request store[pg]: migration 7 on a table with rows keeps them, with no send count, and "
          "the look gives none of them",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    // Take migration 7 out (its columns, with the checks and the index that name them) and its
    // recorded version and hash, so the next open applies it to a table that has rows.
    f.sql("ALTER TABLE outbound_request_store.request DROP COLUMN effect_sends, DROP COLUMN "
          "dup_next_at, DROP COLUMN dup_generation, DROP COLUMN dup_rows, DROP COLUMN dup_result;"
          "UPDATE public.schema_meta SET version = 6 WHERE store = 'outbound_request_store';"
          "DELETE FROM public.yuzu_schema_migrations WHERE store = 'outbound_request_store' AND "
          "version = 7");
    CHECK(f.value("SELECT count(*) FROM pg_indexes WHERE schemaname = 'outbound_request_store' "
                  "AND indexname = 'request_duplicate_look_idx'") == "0");
    // Requests delivered three hours ago.
    f.sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
          "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
          "body_bytes, state, outcome_reason, expires_at, caller_key, updated_at) SELECT 1, 'p', "
          "1, decode(repeat('00', 32), 'hex'), 'd', 'alice', decode(repeat('01', 32), 'hex'), "
          "decode(repeat('02', 32), 'hex'), ''::bytea, 0, 'delivered', 'delivered', now() + "
          "interval '1 day', 'old-' || g, now() - interval '3 hours' FROM generate_series(1, 3) "
          "g");
    const std::string hash6 = f.value("SELECT sha256 FROM public.yuzu_schema_migrations WHERE "
                                      "store = 'outbound_request_store' AND version = 6");
    CHECK(hash6 == kMigration6Sha256);
    {
        OutboundRequestStore reopened{*f.pool};
        REQUIRE(reopened.is_open());
        // A request with no send count is not looked at.
        const auto look = reopened.next_duplicate_look(fence(), {});
        REQUIRE(look.has_value());
        CHECK_FALSE(look->has_value());
    }
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_request_store'") == "7");
    CHECK(f.value("SELECT sha256 FROM public.yuzu_schema_migrations WHERE store = "
                  "'outbound_request_store' AND version = 6") == hash6);
    CHECK(f.value("SELECT sha256 FROM public.yuzu_schema_migrations WHERE store = "
                  "'outbound_request_store' AND version = 7") == kMigration7Sha256);
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE effect_sends = 0 AND "
                  "dup_next_at IS NULL AND dup_generation = 1 AND dup_rows = 0 AND dup_result IS "
                  "NULL AND state = 'delivered'") == "3");
}

TEST_CASE("request store[pg]: a store that lost the look's index or one of its checks stays closed",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    f.sql("DROP INDEX outbound_request_store.request_duplicate_look_idx");
    {
        OutboundRequestStore broken{*f.pool};
        CHECK_FALSE(broken.is_open());
    }
    f.sql("CREATE INDEX request_duplicate_look_idx ON outbound_request_store.request "
          "(updated_at) WHERE state = 'delivered' AND effect_sends >= 2 AND dup_result IS NULL "
          "AND NOT duplicate_found");
    {
        OutboundRequestStore whole{*f.pool};
        CHECK(whole.is_open());
    }
    f.sql("ALTER TABLE outbound_request_store.request DROP CONSTRAINT request_dup_result_known");
    {
        OutboundRequestStore broken{*f.pool};
        CHECK_FALSE(broken.is_open());
    }
    f.sql("ALTER TABLE outbound_request_store.request ADD CONSTRAINT request_dup_result_known "
          "CHECK (dup_result IN ('clear','duplicate','not_checked'))");
    {
        OutboundRequestStore whole{*f.pool};
        CHECK(whole.is_open());
    }
    f.sql("ALTER TABLE outbound_request_store.request DROP COLUMN dup_rows");
    {
        OutboundRequestStore broken{*f.pool};
        CHECK_FALSE(broken.is_open());
    }
}

TEST_CASE("request store[pg]: a store that lost the column of the next step stays closed",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    // The column is in no check and no index of migration 7, so only the column probe can refuse
    // it.
    f.sql("ALTER TABLE outbound_request_store.request DROP COLUMN dup_next_at");
    OutboundRequestStore broken{*f.pool};
    CHECK_FALSE(broken.is_open());
}

// --- the send count -----------------------------------------------------------------------------

TEST_CASE("request store[pg]: a send claim that stores a check delay counts one send, once, and a "
          "send that ended as not sent gives it back",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.enqueue("count-1");
    const auto rec = f.claim();
    CHECK(f.column(id, "effect_sends") == "0");
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence(), kHour).value());
    CHECK(f.column(id, "effect_sends") == "1");
    CHECK(f.column(id, "probe_delay_s") == "3600");
    // A second intent of the same claim does nothing, and the count stays.
    CHECK_FALSE(f.store->record_send_intent(id, *rec.attempt_token, fence(), kHour).value());
    CHECK(f.column(id, "effect_sends") == "1");

    // The send did not reach the vendor: the count goes back.
    REQUIRE(f.store->settle(id, *rec.attempt_token, settle_to(S::RetryWait, "not_sent"), fence())
                .value());
    CHECK(f.column(id, "state") == "retry_wait");
    CHECK(f.column(id, "effect_sends") == "0");
    CHECK(f.column(id, "probe_delay_s IS NULL") == "true");
    REQUIRE(f.store->mark_audit_written(id, rec.attempt_no, "not_sent").value());

    // The next send is unclear: the count stays at one, whatever settles it after that.
    const auto again = f.claim();
    REQUIRE(again.id == id);
    REQUIRE(f.store->record_send_intent(id, *again.attempt_token, fence(), kHour).value());
    CHECK(f.column(id, "effect_sends") == "1");
    REQUIRE(f.store
                ->settle(id, *again.attempt_token,
                         settle_to(S::NeedsResolution, "ambiguous_send", ProbeStep::Open, kHour),
                         fence())
                .value());
    CHECK(f.column(id, "effect_sends") == "1");
    REQUIRE(f.store->mark_audit_written(id, again.attempt_no, "ambiguous_send").value());

    // The claim of a check counts no send, and neither does the end of the check.
    f.make_due(id);
    const auto check = f.claim();
    REQUIRE(check.id == id);
    REQUIRE(check.claim_is_probe);
    REQUIRE(f.store->record_send_intent(id, *check.attempt_token, fence(), kHour).value());
    CHECK(f.column(id, "effect_sends") == "1");
    CHECK(f.column(id, "probe_checks") == "1");
    REQUIRE(f.store
                ->settle(id, *check.attempt_token,
                         settle_to(S::NeedsResolution, "probe_found_none", ProbeStep::End), fence())
                .value());
    CHECK(f.column(id, "effect_sends") == "1");
}

TEST_CASE("request store[pg]: a send with no check delay counts nothing, and a not-sent settle "
          "gives back only what a send with a delay took",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.enqueue("count-2");
    // A send of any class but C stores no delay: no count, delivered or not.
    auto rec = f.claim();
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence()).value());
    CHECK(f.column(id, "effect_sends") == "0");
    CHECK(f.column(id, "probe_delay_s IS NULL") == "true");
    REQUIRE(f.store->settle(id, *rec.attempt_token, settle_to(S::RetryWait, "not_sent"), fence())
                .value());
    CHECK(f.column(id, "effect_sends") == "0");
    REQUIRE(f.store->mark_audit_written(id, rec.attempt_no, "not_sent").value());

    // A count held with no delay is not touched by a not-sent settle (the send did not take it).
    rec = f.claim();
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence()).value());
    f.sql("UPDATE outbound_request_store.request SET effect_sends = 1 WHERE id = '" + id + "'");
    REQUIRE(f.store->settle(id, *rec.attempt_token, settle_to(S::RetryWait, "not_sent"), fence())
                .value());
    CHECK(f.column(id, "effect_sends") == "1");
    REQUIRE(f.store->mark_audit_written(id, rec.attempt_no, "not_sent").value());

    // A count already at zero stays there: it never goes below, which the table would refuse.
    rec = f.claim();
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence(), kHour).value());
    CHECK(f.column(id, "effect_sends") == "2");
    f.sql("UPDATE outbound_request_store.request SET effect_sends = 0 WHERE id = '" + id + "'");
    REQUIRE(f.store->settle(id, *rec.attempt_token, settle_to(S::RetryWait, "not_sent"), fence())
                .value());
    CHECK(f.column(id, "effect_sends") == "0");
    REQUIRE(f.store->mark_audit_written(id, rec.attempt_no, "not_sent").value());

    // Another result of a send with a delay gives nothing back: a retry or a delivery.
    rec = f.claim();
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence(), kHour).value());
    REQUIRE(f.store->settle(id, *rec.attempt_token, settle_to(S::RetryWait, "no_effect"), fence())
                .value());
    CHECK(f.column(id, "effect_sends") == "1");
    REQUIRE(f.store->mark_audit_written(id, rec.attempt_no, "no_effect").value());
    rec = f.claim();
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence(), kHour).value());
    REQUIRE(f.store->settle(id, *rec.attempt_token, settle_to(S::Delivered, "delivered"), fence())
                .value());
    CHECK(f.column(id, "effect_sends") == "2");
}

TEST_CASE("request store[pg]: a send claim that is reclaimed keeps its count",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.enqueue("count-3");
    const auto rec = f.claim();
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence(), kHour).value());
    CHECK(f.column(id, "effect_sends") == "1");
    f.lapse_claim(id);
    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->ambiguous == 1);
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "effect_sends") == "1");
    REQUIRE(f.store->mark_audit_written(id, rec.attempt_no, "claim_lost_after_intent").value());

    // A check claim that is reclaimed does not count either.
    f.make_due(id);
    const auto check = f.claim();
    REQUIRE(check.id == id);
    REQUIRE(check.claim_is_probe);
    REQUIRE(f.store->record_send_intent(id, *check.attempt_token, fence()).value());
    f.lapse_claim(id);
    const auto lost = f.store->reclaim_expired(10, fence());
    REQUIRE(lost.has_value());
    CHECK(lost->checks == 1);
    CHECK(f.column(id, "effect_sends") == "1");
}

// --- which requests the look gives, and in which order ------------------------------------------

TEST_CASE("request store[pg]: a request sent twice through the real writes is given an hour after "
          "its delivery, for its first generation",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.two_sends("flow-1");
    CHECK(f.column(id, "state") == "delivered");
    CHECK(f.column(id, "generation") == "2");
    CHECK(f.column(id, "effect_sends") == "2");
    // Just delivered: not due.
    CHECK_FALSE(f.pick().has_value());
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '61 minutes' "
          "WHERE id = '" +
          id + "'");
    const auto look = f.pick();
    REQUIRE(look.has_value());
    CHECK(look->request.id == id);
    CHECK(look->request.state == S::Delivered);
    CHECK(look->request.generation == 2);
    CHECK(look->generation == 1);
    CHECK(look->rows == 0);
    CHECK_FALSE(look->overdue);
    // The steps of the look leave the send count where it was.
    CHECK(f.stepped(id, advance_step(1, 0)));
    const auto next = f.pick();
    REQUIRE(next.has_value());
    CHECK(next->generation == 2);
    CHECK(f.stepped(id, finish_step(2, DuplicateResult::Clear)));
    CHECK_FALSE(f.pick().has_value());
    CHECK(f.column(id, "effect_sends") == "2");
    CHECK(f.column(id, "dup_result") == "clear");
}

TEST_CASE("request store[pg]: only a delivered request sent at least twice, with no result, no "
          "duplicate and an hour behind it, is given",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    // Every one of these is left out for the one thing it lacks.
    f.delivered("one-send", 1);
    f.delivered("no-send", 0);
    f.delivered("flagged");
    f.delivered("finished");
    f.delivered("young", 2, 0, 1, "30 minutes");
    f.delivered("waits");
    f.delivered("sooner");
    f.sql("UPDATE outbound_request_store.request SET duplicate_found = true WHERE caller_key = "
          "'flagged'");
    f.sql("UPDATE outbound_request_store.request SET dup_result = 'clear' WHERE caller_key = "
          "'finished'");
    f.sql("UPDATE outbound_request_store.request SET dup_next_at = now() + interval '1 day' WHERE "
          "caller_key = 'waits'");
    // The hour has passed, but the time a step set has not.
    f.sql("UPDATE outbound_request_store.request SET dup_next_at = now() + interval '1 minute' "
          "WHERE caller_key = 'sooner'");
    int n = 0;
    for (const char* state : {"pending", "retry_wait", "needs_resolution", "dead", "cancelled",
                              "expired", "abandoned"}) {
        const auto id = f.delivered(std::string{"state-"} + state);
        f.sql("UPDATE outbound_request_store.request SET state = '" + std::string{state} +
              "' WHERE id = '" + id + "'");
        ++n;
    }
    REQUIRE(n == 7);
    CHECK_FALSE(f.pick().has_value());
    // The one that lacks nothing is given, whatever else is there.
    const auto due = f.delivered("due");
    const auto look = f.pick();
    REQUIRE(look.has_value());
    CHECK(look->request.id == due);
    CHECK(f.stepped(due, finish_step(1, DuplicateResult::Clear)));
    CHECK_FALSE(f.pick().has_value());
}

TEST_CASE("request store[pg]: the looks come in the order they fall due, and `dup_next_at` "
          "replaces the hour",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto a = f.delivered("order-a", 2, 0, 1, "3 hours");
    const auto b = f.delivered("order-b", 2, 0, 1, "5 hours");
    const auto c = f.delivered("order-c", 2, 0, 1, "3 hours");
    f.sql("UPDATE outbound_request_store.request SET dup_next_at = now() - interval '10 minutes' "
          "WHERE id = '" +
          c + "'");
    // Due at 4 hours ago, 2 hours ago and 10 minutes ago.
    for (const auto& expected : {b, a, c}) {
        const auto look = f.pick();
        REQUIRE(look.has_value());
        CHECK(look->request.id == expected);
        CHECK(f.stepped(expected, finish_step(1, DuplicateResult::Clear)));
    }
    CHECK_FALSE(f.pick().has_value());

    // Just under an hour: not yet. Just over: given.
    const auto early = f.delivered("early", 2, 0, 1, "59 minutes");
    CHECK_FALSE(f.pick().has_value());
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '61 minutes' "
          "WHERE id = '" +
          early + "'");
    CHECK(f.pick().has_value());
}

TEST_CASE("request store[pg]: the look carries the request without its variables, the generation "
          "to read, the rows so far and the end time",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("fields", 3, 0, 3);
    f.sql(
        "UPDATE outbound_request_store.request SET dup_generation = 2, dup_rows = 1 WHERE id = '" +
        id + "'");
    const std::string before = f.whole(id);
    const std::string xmin = f.column(id, "xmin");
    const auto look = f.pick();
    REQUIRE(look.has_value());
    CHECK(look->request.id == id);
    CHECK(look->request.connection_id >= 1000);
    CHECK(look->request.generation == 3);
    CHECK_FALSE(look->request.variables.has_value());
    CHECK(look->generation == 2);
    CHECK(look->rows == 1);
    CHECK_FALSE(look->overdue);
    // The end is seven days after the last change.
    CHECK(look->ends_at_ms == look->request.updated_at_ms + 7 * 24 * 60 * 60 * 1000);
    // A read: nothing is written or locked for it.
    CHECK(f.whole(id) == before);
    CHECK(f.column(id, "xmin") == xmin);
}

TEST_CASE("request store[pg]: a connection that is excluded or has a request in sending is not "
          "given, except for a look that is past its limit",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    constexpr std::int64_t kExcluded = 7101;
    constexpr std::int64_t kBusy = 7201;
    // Just short of seven days: due, but not past its limit.
    const std::string short_of_limit = "167 hours 59 minutes";
    const std::string past_limit = "192 hours";
    const auto make_overdue = [&](const std::string& key, std::int64_t connection) {
        const auto id = f.delivered(key, 2, connection, 1, past_limit);
        // A time a step set, far ahead: it does not matter once the limit has passed.
        f.sql("UPDATE outbound_request_store.request SET dup_next_at = now() + interval '1 day' "
              "WHERE id = '" +
              id + "'");
        return id;
    };

    // Excluded connection only (no request of it is sending).
    const auto short_excluded = f.delivered("short-excluded", 2, kExcluded, 1, short_of_limit);
    CHECK_FALSE(f.pick({kExcluded}).has_value());
    const auto not_excluded = f.pick({7999});
    REQUIRE(not_excluded.has_value());
    CHECK(not_excluded->request.id == short_excluded);
    CHECK_FALSE(not_excluded->overdue);
    CHECK(f.stepped(short_excluded, finish_step(1, DuplicateResult::Clear)));
    const auto over_excluded = make_overdue("over-excluded", kExcluded);
    const auto given_excluded = f.pick({kExcluded});
    REQUIRE(given_excluded.has_value());
    CHECK(given_excluded->request.id == over_excluded);
    CHECK(given_excluded->overdue);
    CHECK(given_excluded->ends_at_ms ==
          given_excluded->request.updated_at_ms + 7 * 24 * 60 * 60 * 1000);
    CHECK(f.stepped(over_excluded, finish_step(1, DuplicateResult::NotChecked)));
    CHECK(f.column(over_excluded, "dup_result") == "not_checked");

    // A request of the connection is sending, and the connection is not excluded.
    f.enqueue("blocker", kBusy);
    const auto blocker = f.claim();
    CHECK(f.column(blocker.id, "state") == "sending");
    const auto short_busy = f.delivered("short-busy", 2, kBusy, 1, short_of_limit);
    CHECK_FALSE(f.pick().has_value());
    CHECK_FALSE(f.pick({7999}).has_value());
    const auto over_busy = make_overdue("over-busy", kBusy);
    const auto given_busy = f.pick();
    REQUIRE(given_busy.has_value());
    CHECK(given_busy->request.id == over_busy);
    CHECK(given_busy->overdue);
    CHECK(f.stepped(over_busy, finish_step(1, DuplicateResult::NotChecked)));
    // The one that was not past its limit stays left out and unfinished.
    CHECK_FALSE(f.pick().has_value());
    CHECK(f.column(short_busy, "dup_result IS NULL") == "true");
}

TEST_CASE("request store[pg]: an overdue look comes before a look that is due and not overdue, "
          "even when a step set the overdue one's time far ahead",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    // Due since two hours, not past its limit.
    const auto due = f.delivered("order-due", 2, 0, 1, "3 hours");
    // Past its limit since a day, but a step set its time a day ahead: by that time alone it would
    // come after the one above; by the end of its limit it comes first.
    const auto overdue = f.delivered("order-overdue", 2, 0, 1, "192 hours");
    f.sql("UPDATE outbound_request_store.request SET dup_next_at = now() + interval '1 day' WHERE "
          "id = '" +
          overdue + "'");
    const auto first = f.pick();
    REQUIRE(first.has_value());
    CHECK(first->request.id == overdue);
    CHECK(first->overdue);
    CHECK(f.stepped(overdue, finish_step(1, DuplicateResult::NotChecked)));
    const auto second = f.pick();
    REQUIRE(second.has_value());
    CHECK(second->request.id == due);
    CHECK_FALSE(second->overdue);
}

TEST_CASE("request store[pg]: a request with a look row the schema does not allow is an error, "
          "as an unreadable claim is",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("bad-row", 2, 0, 1);
    // A generation the request never reached, and rows beyond one: neither is what a step writes.
    f.sql("UPDATE outbound_request_store.request SET dup_generation = 2 WHERE id = '" + id + "'");
    CHECK(error_of(f.store->next_duplicate_look(fence(), {})) == Err::DbError);
    f.sql(
        "UPDATE outbound_request_store.request SET dup_generation = 1, dup_rows = 2 WHERE id = '" +
        id + "'");
    CHECK(error_of(f.store->next_duplicate_look(fence(), {})) == Err::DbError);
    f.sql("UPDATE outbound_request_store.request SET dup_rows = 1 WHERE id = '" + id + "'");
    REQUIRE(f.pick().has_value());
}

// --- the step -----------------------------------------------------------------------------------

TEST_CASE("request store[pg]: a deferred look waits the longer of the delay, a quarter of the "
          "request's age and fifteen minutes, and never past the end",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    // Two hours old: a quarter is 30 minutes, which is more than the least wait and no delay.
    const auto two_hours = f.delivered("defer-1", 2, 0, 1, "2 hours");
    CHECK(f.stepped(two_hours, defer_step()));
    CHECK(f.near(two_hours, "dup_next_at", 1800) == "true");
    CHECK_FALSE(f.pick().has_value());
    // A longer delay of the caller wins.
    CHECK(f.stepped(two_hours, defer_step(1, kHour)));
    CHECK(f.near(two_hours, "dup_next_at", 3600) == "true");
    // An hour old: a quarter is 15 minutes, the same as the least wait.
    const auto hour = f.delivered("defer-2", 2, 0, 1, "1 hour");
    CHECK(f.stepped(hour, defer_step(1, std::chrono::seconds{100})));
    CHECK(f.near(hour, "dup_next_at", 900) == "true");
    // The least wait is a floor: ten minutes old, a quarter is 150 seconds and no delay is given.
    const auto ten_minutes = f.delivered("defer-floor", 2, 0, 1, "10 minutes");
    CHECK(f.stepped(ten_minutes, defer_step()));
    CHECK(f.near(ten_minutes, "dup_next_at", 900) == "true");
    // The wait grows with the age: 96 hours old, a quarter is a day.
    const auto four_days = f.delivered("defer-3", 2, 0, 1, "96 hours");
    CHECK(f.stepped(four_days, defer_step()));
    CHECK(f.near(four_days, "dup_next_at", 86400) == "true");
    // Past what is left of the seven days: held at the end, not beyond it.
    const auto late = f.delivered("defer-4", 2, 0, 1, "156 hours");
    CHECK(f.stepped(late, defer_step(1, std::chrono::seconds{604800})));
    CHECK(f.near(late, "dup_next_at", 12 * 3600) == "true");
    CHECK(f.column(late, "dup_next_at = updated_at + interval '604800 seconds'") == "true");
    // None of them is due again soon.
    CHECK_FALSE(f.pick().has_value());
    // A deferred look comes due at its time.
    f.sql("UPDATE outbound_request_store.request SET dup_next_at = now() - interval '1 second' "
          "WHERE id = '" +
          hour + "'");
    const auto again = f.pick();
    REQUIRE(again.has_value());
    CHECK(again->request.id == hour);
    CHECK(again->generation == 1);
}

TEST_CASE("request store[pg]: an advance moves to the next generation, never past the request's, "
          "with the rows so far, due at once",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("advance", 3, 0, 3);
    auto look = f.pick();
    REQUIRE(look.has_value());
    CHECK(look->generation == 1);
    CHECK(look->rows == 0);
    CHECK(f.stepped(id, advance_step(1, 0)));
    CHECK(f.column(id, "dup_generation") == "2");
    CHECK(f.column(id, "dup_rows") == "0");
    CHECK(f.near(id, "dup_next_at", 0) == "true");
    look = f.pick();
    REQUIRE(look.has_value());
    CHECK(look->generation == 2);
    CHECK(look->rows == 0);
    CHECK(f.stepped(id, advance_step(2, 1)));
    look = f.pick();
    REQUIRE(look.has_value());
    CHECK(look->generation == 3);
    CHECK(look->rows == 1);
    // The last generation: the number stays at the request's own.
    CHECK(f.stepped(id, advance_step(3, 1)));
    CHECK(f.column(id, "dup_generation") == "3");
    // A step for a generation that is not the one to read changes nothing.
    const std::string before = f.whole(id);
    CHECK_FALSE(f.stepped(id, advance_step(1, 0)));
    CHECK_FALSE(f.stepped(id, defer_step(2)));
    CHECK_FALSE(f.stepped(id, finish_step(2, DuplicateResult::Clear)));
    CHECK(f.whole(id) == before);
}

TEST_CASE("request store[pg]: a defer or a finish keeps the row seen in the earlier generations",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto deferred = f.delivered("rows-defer", 2, 0, 2);
    const auto finished = f.delivered("rows-finish", 2, 0, 2);
    for (const auto& id : {deferred, finished}) {
        CHECK(f.stepped(id, advance_step(1, 1)));
        CHECK(f.column(id, "dup_rows") == "1");
        CHECK(f.column(id, "dup_generation") == "2");
    }
    CHECK(f.stepped(deferred, defer_step(2)));
    CHECK(f.column(deferred, "dup_rows") == "1");
    CHECK(f.column(deferred, "dup_generation") == "2");
    CHECK(f.stepped(finished, finish_step(2, DuplicateResult::Clear)));
    CHECK(f.column(finished, "dup_rows") == "1");
    CHECK(f.column(finished, "dup_result") == "clear");
}

TEST_CASE("request store[pg]: a finish stores the result once, and a duplicate also sets "
          "duplicate_found",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    for (const auto result :
         {DuplicateResult::Clear, DuplicateResult::Duplicate, DuplicateResult::NotChecked}) {
        const std::string name{duplicate_result_name(result)};
        INFO(name);
        const auto id = f.delivered("finish-" + name);
        CHECK(f.stepped(id, finish_step(1, result)));
        CHECK(f.column(id, "dup_result") == name);
        CHECK(f.column(id, "duplicate_found") ==
              (result == DuplicateResult::Duplicate ? "true" : "false"));
        const auto head = f.store->head_of(id, RequestReadScope::all());
        REQUIRE(head.has_value());
        CHECK(head->duplicate_found == (result == DuplicateResult::Duplicate));
        // Once: every later step of that request is refused, and the row is as it was.
        const std::string whole = f.whole(id);
        CHECK_FALSE(f.stepped(id, finish_step(1, DuplicateResult::Clear)));
        CHECK_FALSE(f.stepped(id, finish_step(1, DuplicateResult::Duplicate)));
        CHECK_FALSE(f.stepped(id, advance_step(1, 0)));
        CHECK_FALSE(f.stepped(id, defer_step()));
        CHECK(f.whole(id) == whole);
    }
    CHECK_FALSE(f.pick().has_value());
}

TEST_CASE("request store[pg]: a step changes the look's own columns and the flag only, and the "
          "last change time stays the delivery",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("unmoved", 3, 0, 3);
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true, external_ref = 'ref-1', "
          "attempt_no = 4 WHERE id = '" +
          id + "'");
    const std::string outside = f.outside_look(id);
    const auto updated = f.store->get(id, RequestReadScope::all(), true);
    REQUIRE(updated.has_value());
    const auto steps = {defer_step(1, kHour), advance_step(1, 0), advance_step(2, 1),
                        finish_step(3, DuplicateResult::Duplicate)};
    for (const auto& step : steps) {
        CHECK(f.stepped(id, step));
        CHECK(f.outside_look(id) == outside);
    }
    const auto after = f.store->get(id, RequestReadScope::all(), true);
    REQUIRE(after.has_value());
    CHECK(after->updated_at_ms == updated->updated_at_ms);
    CHECK(after->state == S::Delivered);
    CHECK(after->outcome_reason == updated->outcome_reason);
    CHECK(after->external_ref == updated->external_ref);
    CHECK(after->audit_owed);
    CHECK(after->attempt_no == updated->attempt_no);
    CHECK(after->variables == updated->variables);
    CHECK(after->duplicate_found);
    // The retention clock is the one of the delivery.
    CHECK(f.column(id, "(EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint") ==
          std::to_string(updated->updated_at_ms));
}

TEST_CASE("request store[pg]: a finish leaves the store's own prune and payload-drop times as they "
          "were",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    // No owed row, so both retention expressions have a value for a delivered request.
    const auto id = f.delivered("retention", 2, 0, 2, "40 days");
    f.sql("UPDATE outbound_request_store.request SET submit_audit_owed = false WHERE id = '" + id +
          "'");
    const std::string prune = "(" + std::string{kPrunableAtSql} + ")";
    const std::string drop = "(" + std::string{kPayloadDroppableAtSql} + ")";
    const std::string prune_before = f.column(id, prune);
    const std::string drop_before = f.column(id, drop);
    REQUIRE_FALSE(prune_before.empty());
    REQUIRE_FALSE(drop_before.empty());
    // Past its limit, so the look is given as it ends.
    const auto look = f.pick();
    REQUIRE(look.has_value());
    CHECK(look->request.id == id);
    CHECK(f.stepped(id, defer_step()));
    CHECK(f.stepped(id, advance_step(1, 0)));
    CHECK(f.column(id, prune) == prune_before);
    CHECK(f.column(id, drop) == drop_before);
    CHECK(f.stepped(id, finish_step(2, DuplicateResult::Duplicate)));
    CHECK(f.column(id, "dup_result") == "duplicate");
    CHECK(f.column(id, prune) == prune_before);
    CHECK(f.column(id, drop) == drop_before);
}

TEST_CASE("request store[pg]: a step is refused, and changes nothing, once the request is not "
          "delivered, has a result or a duplicate, or is for another generation",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto not_delivered = f.delivered("g-state");
    const auto finished = f.delivered("g-result");
    const auto flagged = f.delivered("g-flag");
    const auto other = f.delivered("g-generation", 2, 0, 2);
    f.sql("UPDATE outbound_request_store.request SET state = 'dead' WHERE id = '" + not_delivered +
          "'");
    f.sql("UPDATE outbound_request_store.request SET dup_result = 'not_checked' WHERE id = '" +
          finished + "'");
    f.sql("UPDATE outbound_request_store.request SET duplicate_found = true WHERE id = '" +
          flagged + "'");
    f.sql("UPDATE outbound_request_store.request SET dup_generation = 2 WHERE id = '" + other +
          "'");
    for (const auto& id : {not_delivered, finished, flagged, other}) {
        const std::string before = f.whole(id);
        for (const auto& step :
             {defer_step(1), advance_step(1, 0), finish_step(1, DuplicateResult::Clear),
              finish_step(1, DuplicateResult::Duplicate)}) {
            INFO(id);
            CHECK_FALSE(f.stepped(id, step));
        }
        CHECK(f.whole(id) == before);
    }
    // The generation guard is the generation to read next: a step for it is stored.
    CHECK(f.stepped(other, defer_step(2)));
    // A request that does not exist is refused the same way.
    CHECK_FALSE(f.stepped("00000000-0000-0000-0000-000000000000", defer_step()));
}

TEST_CASE("request store[pg]: a step with fields that do not fit its kind, an id that is not an "
          "id or a number out of range is refused",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("shapes");
    const std::string before = f.whole(id);
    const auto refused = [&](const DuplicateStep& step) {
        return error_of(f.store->record_duplicate_step(fence(), id, step));
    };
    auto with = [](DuplicateStep step, auto&& change) {
        change(step);
        return step;
    };
    // A defer carries a delay only.
    CHECK(refused(with(defer_step(), [](auto& s) { s.rows = 1; })) == Err::DbError);
    CHECK(refused(with(defer_step(), [](auto& s) { s.result = DuplicateResult::Clear; })) ==
          Err::DbError);
    CHECK(refused(defer_step(1, std::chrono::seconds{-1})) == Err::DbError);
    CHECK(refused(defer_step(1, kDuplicateLookLimit + std::chrono::seconds{1})) == Err::DbError);
    // An advance carries rows (0 or 1) only.
    CHECK(refused(with(advance_step(1, 0), [](auto& s) { s.delay = std::chrono::seconds{1}; })) ==
          Err::DbError);
    CHECK(refused(with(advance_step(1, 0), [](auto& s) { s.result = DuplicateResult::Clear; })) ==
          Err::DbError);
    CHECK(refused(advance_step(1, 2)) == Err::DbError);
    CHECK(refused(advance_step(1, -1)) == Err::DbError);
    // A finish carries a result only, and needs one.
    CHECK(refused(with(finish_step(1, DuplicateResult::Clear),
                       [](auto& s) { s.result.reset(); })) == Err::DbError);
    CHECK(refused(with(finish_step(1, DuplicateResult::Clear), [](auto& s) { s.rows = 1; })) ==
          Err::DbError);
    CHECK(refused(with(finish_step(1, DuplicateResult::Clear),
                       [](auto& s) { s.delay = std::chrono::seconds{1}; })) == Err::DbError);
    // A generation below one, and a kind that is none of the three.
    CHECK(refused(defer_step(0)) == Err::DbError);
    CHECK(refused(advance_step(-3, 0)) == Err::DbError);
    CHECK(refused(with(defer_step(), [](auto& s) { s.kind = static_cast<Kind>(9); })) ==
          Err::DbError);
    // An id that is not a request id.
    CHECK(error_of(f.store->record_duplicate_step(fence(), "not-an-id", defer_step())) ==
          Err::BadId);
    CHECK(error_of(f.store->record_duplicate_step(fence(), "", defer_step())) == Err::BadId);
    CHECK(f.whole(id) == before);
    // The edges that are allowed: no delay, the longest delay, 0 and 1 rows.
    CHECK(f.stepped(id, defer_step(1, kDuplicateLookLimit)));
    CHECK(f.stepped(id, advance_step(1, 1)));
}

// --- the fence ----------------------------------------------------------------------------------

TEST_CASE("request store[pg]: both calls are under the epoch fence, and a new leader replaces the "
          "old one",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("fenced", 2, 0, 2);
    // A caller that is not the leader reads nothing and writes nothing.
    CHECK_FALSE(f.pick({}, 99).has_value());
    CHECK_FALSE(f.pick({}, 101).has_value());
    const std::string before = f.whole(id);
    CHECK_FALSE(f.stepped(id, advance_step(1, 0), 99));
    CHECK_FALSE(f.stepped(id, finish_step(1, DuplicateResult::Clear), 101));
    CHECK(f.whole(id) == before);
    REQUIRE(f.pick().has_value());
    // A wrong lock name is no leader either.
    const auto other_lock = f.store->next_duplicate_look(LeaderFence{"another_lock", kEpoch},
                                                         std::vector<std::int64_t>{});
    REQUIRE(other_lock.has_value());
    CHECK_FALSE(other_lock->has_value());

    // The leader changes: the old epoch is fenced out and the new one is not.
    f.sql("UPDATE leader_elector.leader_state SET current_leader_epoch = 101 WHERE lock_key = "
          "'server_background_leader'");
    CHECK_FALSE(f.pick({}, kEpoch).has_value());
    CHECK_FALSE(f.stepped(id, advance_step(1, 0), kEpoch));
    CHECK(f.whole(id) == before);
    const auto look = f.pick({}, 101);
    REQUIRE(look.has_value());
    CHECK(look->request.id == id);
    CHECK(f.stepped(id, advance_step(1, 0), 101));
    CHECK(f.column(id, "dup_generation") == "2");
}

TEST_CASE("request store[pg]: callers making the same step at once store it once",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("race", 2, 0, 2);
    std::atomic<int> stored{0};
    std::atomic<int> refused{0};
    std::atomic<int> failed{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i)
        threads.emplace_back([&] {
            const auto got = f.store->record_duplicate_step(fence(), id, advance_step(1, 1));
            if (!got)
                ++failed;
            else if (*got)
                ++stored;
            else
                ++refused;
        });
    for (auto& t : threads)
        t.join();
    CHECK(failed == 0);
    CHECK(stored == 1);
    CHECK(refused == 3);
    CHECK(f.column(id, "dup_generation") == "2");
    CHECK(f.column(id, "dup_rows") == "1");
}

TEST_CASE("request store[pg]: a step of the old leader and one of the new, made at once, leave "
          "only the new leader's",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("epochs", 2, 0, 2);
    // The leader row is already at the new epoch.
    f.sql("UPDATE leader_elector.leader_state SET current_leader_epoch = 101 WHERE lock_key = "
          "'server_background_leader'");
    constexpr int kThreads = 6;             // even: the old epoch, odd: the new one
    std::vector<int> outcome(kThreads, -1); // 1 stored, 0 refused, -1 an error
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; ++i)
        threads.emplace_back([&, i] {
            while (!go.load())
                std::this_thread::yield();
            const auto got = f.store->record_duplicate_step(fence(i % 2 == 0 ? 100 : 101), id,
                                                            advance_step(1, 1));
            outcome[static_cast<std::size_t>(i)] = !got ? -1 : (*got ? 1 : 0);
        });
    go = true;
    for (auto& t : threads)
        t.join();
    int stored_by_new = 0;
    for (int i = 0; i < kThreads; ++i) {
        INFO("thread " << i);
        CHECK(outcome[static_cast<std::size_t>(i)] >= 0);
        if (i % 2 == 0)
            CHECK(outcome[static_cast<std::size_t>(i)] == 0);
        else
            stored_by_new += outcome[static_cast<std::size_t>(i)] == 1 ? 1 : 0;
    }
    // Of the new leader's three equal steps one lands, and none of the old leader's does.
    CHECK(stored_by_new == 1);
    CHECK(f.column(id, "dup_generation") == "2");
    CHECK(f.column(id, "dup_rows") == "1");
}

// --- the index and the closed store -------------------------------------------------------------

TEST_CASE("request store[pg]: the partial index serves the requests the look reads",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    // Many delivered requests that are never looked at, and a few that are.
    f.sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
          "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
          "body_bytes, state, outcome_reason, expires_at, caller_key, effect_sends, updated_at) "
          "SELECT 1, 'p', 1, decode(repeat('00', 32), 'hex'), 'd', 'bulk', decode(repeat('01', "
          "32), 'hex'), decode(repeat('02', 32), 'hex'), ''::bytea, 0, 'delivered', 'delivered', "
          "now() + interval '1 day', 'b-' || g, CASE WHEN g <= 10 THEN 2 ELSE 0 END, now() - "
          "interval '2 hours' - g * interval '1 second' FROM generate_series(1, 2000) g");
    f.sql("ANALYZE outbound_request_store.request");
    // The WHERE and ORDER BY of next_duplicate_look, as the store writes them (a copy: it must be
    // kept as the store's), with no excluded connection and the fence of the current leader.
    const std::string due = "COALESCE(r.dup_next_at, r.updated_at + make_interval(secs => " +
                            std::to_string(kDuplicateLookDelay.count()) + "))";
    const std::string ends = "(r.updated_at + make_interval(secs => " +
                             std::to_string(kDuplicateLookLimit.count()) + "))";
    const std::string pick_sql =
        "SELECT r.id FROM outbound_request_store.request r WHERE r.state = 'delivered' AND "
        "r.effect_sends >= 2 AND r.dup_result IS NULL AND NOT r.duplicate_found AND (" +
        due + " <= now() OR " + ends + " <= now()) AND (" + ends +
        " <= now() OR (r.connection_id <> ALL('{}'::bigint[]) AND NOT EXISTS (SELECT 1 FROM "
        "outbound_request_store.request s WHERE s.connection_id = r.connection_id AND s.state = "
        "'sending'))) AND " +
        yuzu::server::LeaderElector::epoch_fence_sql(kLock, kEpoch) + " ORDER BY LEAST(" + due +
        ", " + ends + "), r.id LIMIT 1";
    const std::string plan = plan_without_seqscan(f.dsn(), pick_sql);
    INFO(plan);
    CHECK(plan.find("request_duplicate_look_idx") != std::string::npos);
}

TEST_CASE("request store[pg]: both look calls answer a database error as one, and the read counts "
          "it",
          "[pg][outbound_request][outbound_duplicate]") {
    Fixture f;
    const auto id = f.delivered("failing");
    const auto degrades = [&](const char* reason) {
        return f.metrics
            .counter("yuzu_server_outbound_request_read_degrade_total", {{"reason", reason}})
            .value();
    };
    CHECK(degrades("query_error") == 0);
    f.sql("DROP TABLE outbound_request_store.attempt;"
          "DROP TABLE outbound_request_store.request");
    // The read counts its failure as a query error. The step is a write: it answers the error and
    // the read counter is not where a write is counted.
    CHECK(error_of(f.store->next_duplicate_look(fence(), {})) == Err::DbError);
    CHECK(degrades("query_error") == 1);
    CHECK(error_of(f.store->record_duplicate_step(fence(), id, defer_step())) == Err::DbError);
    CHECK(degrades("query_error") == 1);
    CHECK(degrades("store_not_open") == 0);
    CHECK(degrades("pool_acquire_timeout") == 0);
}

TEST_CASE("request store: a closed store answers both look calls as unavailable",
          "[outbound_request][outbound_duplicate]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    CHECK(error_of(store.next_duplicate_look(fence(), {})) == Err::Unavailable);
    CHECK(metrics
              .counter("yuzu_server_outbound_request_read_degrade_total",
                       {{"reason", "store_not_open"}})
              .value() == 1);
    CHECK(error_of(store.record_duplicate_step(fence(), "00000000-0000-0000-0000-000000000000",
                                               defer_step())) == Err::Unavailable);
}
