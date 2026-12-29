/**
 * test_outbound_request_store_ordering.cpp -- PR 2.3 (outbound REST engine): the ordering key on
 * the Postgres request store (outbound_request_store.hpp, migration 5). Yuzu does not start
 * sending a keyed request until every earlier request of its key (same connection, same
 * submitter) has ended: the claim skips a keyed request while an earlier one of its scope is
 * pending, sending, retry_wait, needs_resolution or dead. The position is the sequence number the
 * enqueue transaction takes while it holds the enqueue lock. The operator's cancel releases a
 * keyed dead request. These cases are the store's side; the surfaces are tested with the services
 * and routes, and the property test runs the same rule under random schedules.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md section 7). The case without that tag needs no database.
 */
#include "outbound_request_store.hpp"

#include "outbound_request_support.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using Err = RequestError;
using S = RequestState;
using yuzu::test::cancel_now;
using yuzu::test::error_of;

namespace {

constexpr const char* kLock = "server_background_leader";
constexpr std::int64_t kEpoch = 100;

LeaderFence fence() {
    return LeaderFence{kLock, kEpoch};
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
        throw std::runtime_error("outboundordering template: store failed to migrate");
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
        throw std::runtime_error("outboundordering template: leader_state not made");
}

yuzu::test::PgTestTemplate ordering_tpl{"outboundordering", &setup_template};

SettleSpec settle_to(S to, std::string reason) {
    SettleSpec s;
    s.to = to;
    s.result = reason;
    s.reason = std::move(reason);
    return s;
}

struct Fixture {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundRequestStore> store;

    explicit Fixture(std::size_t pool_size = 8) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(ordering_tpl);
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
    [[nodiscard]] std::string count(const std::string& where = "true") const {
        return value("SELECT count(*) FROM outbound_request_store.request WHERE " + where);
    }

    /// One request. `key` is its caller key (distinct per request); `ordering` its ordering key, or
    /// none for an unkeyed request.
    std::string enqueue(const std::string& key, const std::optional<std::string>& ordering,
                        std::int64_t connection = 7, const std::string& submitter = "alice") {
        NewRequest r;
        r.connection_id = connection;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest = *sha256_bytes("pack-bytes");
        r.definition_id = "create_record";
        r.submitter = submitter;
        r.namespace_key = *namespace_key(submitter, connection, "create_record");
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

    /// The claim of the oldest claimable request: its record, or nullopt when nothing is.
    std::optional<RequestRecord> claim(const std::vector<std::int64_t>& excluded = {}) const {
        const auto got = store->claim_next(fence(), kClaimTtl, excluded);
        REQUIRE(got.has_value());
        return *got;
    }
    /// The claim, which must be request `want`.
    RequestRecord claim_exactly(const std::string& want) const {
        const auto got = claim();
        REQUIRE(got.has_value());
        REQUIRE(got->id == want);
        return *got;
    }

    /// Ends a request the way a delivery would, by SQL, and releases its connection.
    void end_by_sql(const std::string& id) const {
        sql("UPDATE outbound_request_store.request SET state = 'delivered', outcome_reason = "
            "'ended', attempt_token = NULL, claim_expires_at = NULL, updated_at = now() WHERE id "
            "= '" +
            id + "'");
    }

    /// A claimed request `id`, its send intent recorded.
    RequestRecord claim_with_intent(const std::string& id) const {
        const auto rec = claim_exactly(id);
        REQUIRE(store->record_send_intent(rec.id, *rec.attempt_token, fence()).value());
        return rec;
    }

    /// Takes request `id`, which is the one next in line, to `state` by the store's own writes.
    /// `pending` is a request that is not yet due; `expired` is one that outlived its lifetime.
    void bring_to(const std::string& id, const std::string& state) const {
        if (state == "pending") {
            sql("UPDATE outbound_request_store.request SET next_attempt_at = now() + interval "
                "'1 hour' WHERE id = '" +
                id + "'");
        } else if (state == "sending") {
            claim_exactly(id);
        } else if (state == "retry_wait") {
            const auto rec = claim_exactly(id);
            ReleaseSpec give_back;
            give_back.to = S::RetryWait;
            give_back.reason = "connection_paused";
            give_back.delay = std::chrono::seconds{3600};
            REQUIRE(store->release_unsent(rec.id, *rec.attempt_token, give_back, fence()).value());
        } else if (state == "needs_resolution" || state == "abandoned") {
            const auto rec = claim_with_intent(id);
            REQUIRE(store
                        ->settle(rec.id, *rec.attempt_token,
                                 settle_to(S::NeedsResolution, "ambiguous_send"), fence())
                        .value());
            if (state == "abandoned") {
                // The settle left the sender's outcome row owed, and the store's resolve does not
                // match a request that owes it: store it (clear the flag) first.
                REQUIRE(store->mark_audit_written(id, 1, "ambiguous_send").value());
                REQUIRE(store->resolve_abandon(id, 1).value().applied);
            }
        } else if (state == "dead") {
            const auto rec = claim_with_intent(id);
            REQUIRE(store
                        ->settle(rec.id, *rec.attempt_token,
                                 settle_to(S::Dead, "rejected_by_vendor"), fence())
                        .value());
        } else if (state == "delivered") {
            const auto rec = claim_with_intent(id);
            REQUIRE(store
                        ->settle(rec.id, *rec.attempt_token, settle_to(S::Delivered, "delivered"),
                                 fence())
                        .value());
        } else if (state == "cancelled") {
            REQUIRE(cancel_now(*store, id).value().applied);
        } else if (state == "expired") {
            sql("UPDATE outbound_request_store.request SET created_at = now() - interval '1 "
                "hour', expires_at = now() - interval '1 second' WHERE id = '" +
                id + "'");
            const auto expired = store->expire_due(10);
            REQUIRE(expired.has_value());
            REQUIRE(std::find(expired->begin(), expired->end(), id) != expired->end());
        } else {
            FAIL("no way to bring a request to " << state);
        }
        REQUIRE(column(id, "state") == state);
    }
};

/// The state names a keyed request can hold the key in.
constexpr const char* kBlocking[] = {"pending", "sending", "retry_wait", "needs_resolution",
                                     "dead"};
constexpr const char* kEnded[] = {"delivered", "cancelled", "expired", "abandoned"};

/// Joins every thread it holds on every exit path, including the exception a failed REQUIRE
/// throws: a std::thread destroyed while joinable calls std::terminate, which would abort the whole
/// test binary and hide every other result. Declare it after every local the threads use, so the
/// joins run before those locals are destroyed. (std::jthread is not used: it is not available in
/// every supported libc++.) When a case's workers wait on a start flag, the guard is given that
/// flag and sets it before the joins, so that an exit before the case sets it itself (a throw
/// while the threads are being started) ends the workers that did start instead of hanging the
/// join.
struct ThreadJoinGuard {
    std::vector<std::thread>& threads;
    std::atomic<bool>* release;
    ThreadJoinGuard(const ThreadJoinGuard&) = delete;
    ThreadJoinGuard& operator=(const ThreadJoinGuard&) = delete;
    explicit ThreadJoinGuard(std::vector<std::thread>& t, std::atomic<bool>* start_flag = nullptr)
        : threads(t), release(start_flag) {}
    ~ThreadJoinGuard() {
        if (release != nullptr)
            release->store(true);
        for (auto& t : threads)
            if (t.joinable())
                t.join();
    }
};

} // namespace

// --- the schema
// -----------------------------------------------------------------------------------

TEST_CASE("request store[pg]: migration v5 adds the ordering key, its position and their checks",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_request_store'") == "6");
    CHECK(f.value("SELECT string_agg(column_name || ':' || data_type || ':' || is_nullable, ',' "
                  "ORDER BY column_name) FROM information_schema.columns WHERE table_schema = "
                  "'outbound_request_store' AND table_name = 'request' AND column_name IN "
                  "('ordering_key', 'ordering_seq')") ==
          "ordering_key:text:YES,ordering_seq:bigint:YES");
    CHECK(f.value("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                  "WHERE n.nspname = 'outbound_request_store' AND c.relname = "
                  "'request_ordering_seq' AND c.relkind = 'S'") == "1");
    // The sequence belongs to the column, so a dump of the table can carry it.
    CHECK(f.value("SELECT pg_get_serial_sequence('outbound_request_store.request', "
                  "'ordering_seq')") == "outbound_request_store.request_ordering_seq");
    // The position is unique, and the claim's probe has its own partial index on the states that
    // hold a key.
    CHECK(f.value("SELECT indexdef LIKE 'CREATE UNIQUE INDEX%' AND indexdef LIKE '% WHERE %' FROM "
                  "pg_indexes WHERE schemaname = 'outbound_request_store' AND indexname = "
                  "'request_ordering_seq_idx'") == "t");
    CHECK(f.value("SELECT indexdef LIKE '% WHERE %' AND indexdef LIKE '%ordering_key IS NOT "
                  "NULL%' FROM pg_indexes WHERE schemaname = 'outbound_request_store' AND "
                  "indexname = 'request_ordering_block_idx'") == "t");
    // The retention indexes and the per-submitter count index were recreated for the new
    // predicates.
    CHECK(f.value("SELECT count(*) FROM pg_indexes WHERE schemaname = 'outbound_request_store' "
                  "AND indexname IN ('request_prune_idx', 'request_payload_drop_idx', "
                  "'request_submitter_queue_idx') AND indexdef LIKE '%ordering_key%'") == "3");
}

TEST_CASE("request store[pg]: migration v5's frozen texts equal the live constants today",
          "[pg][outbound_request][outbound_ordering]") {
    // Migration 5 builds its claim index and its per-submitter queue index from frozen copies of
    // kOrderingBlockingStatesSql and kCountsTowardCapSql, so a later edit of a constant cannot
    // change the text it recorded. Until a new migration recreates an index, the copy and the
    // constant stay equal: an index built here from the constant has the predicate the migration's
    // index has.
    Fixture f;
    f.sql("CREATE INDEX scratch_block_idx ON outbound_request_store.request "
          "(connection_id, submitter, ordering_key, ordering_seq) "
          "WHERE ordering_key IS NOT NULL AND state IN (" +
          std::string{kOrderingBlockingStatesSql} + ")");
    f.sql("CREATE INDEX scratch_queue_idx ON outbound_request_store.request (submitter) WHERE " +
          std::string{kCountsTowardCapSql});
    const auto predicate = [&](const std::string& index) {
        return f.value("SELECT pg_get_expr(i.indpred, i.indrelid) FROM pg_index i JOIN pg_class x "
                       "ON x.oid = i.indexrelid JOIN pg_namespace n ON n.oid = x.relnamespace "
                       "WHERE n.nspname = 'outbound_request_store' AND x.relname = '" +
                       index + "'");
    };
    const std::string block = predicate("request_ordering_block_idx");
    const std::string queue = predicate("request_submitter_queue_idx");
    REQUIRE_FALSE(block.empty());
    REQUIRE_FALSE(queue.empty());
    CHECK(block == predicate("scratch_block_idx"));
    CHECK(queue == predicate("scratch_queue_idx"));
    // The two predicates differ from each other, so the equalities above are not vacuous.
    CHECK(block != queue);
}

TEST_CASE("request store[pg]: the table refuses a bad ordering key and a key without its position",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto insert = [](const std::string& key, const std::string& seq) {
        return "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
               "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
               "body_bytes, state, expires_at, ordering_key, ordering_seq) VALUES (1, 'p', 1, "
               "decode(repeat('00', 32), 'hex'), 'd', 'alice', decode(repeat('01', 32), 'hex'), "
               "decode(repeat('02', 32), 'hex'), ''::bytea, 0, 'pending', now() + interval '1 "
               "day', " +
               key + ", " + seq + ")";
    };
    CHECK_FALSE(sql_refused(f.dsn(), insert("'k.1_a:b-C'", "1")));
    CHECK_FALSE(sql_refused(f.dsn(), insert("NULL", "NULL")));
    // The charset and length of a caller key, and no other.
    CHECK(sql_refused(f.dsn(), insert("''", "2")));
    CHECK(sql_refused(f.dsn(), insert("'has space'", "2")));
    CHECK(sql_refused(f.dsn(), insert("'new\nline'", "2")));
    CHECK(sql_refused(f.dsn(), insert("repeat('a', 129)", "2")));
    CHECK_FALSE(sql_refused(f.dsn(), insert("repeat('a', 128)", "3")));
    // A key and its position come together, and a position is held by one request.
    CHECK(sql_refused(f.dsn(), insert("'k2'", "NULL")));
    CHECK(sql_refused(f.dsn(), insert("NULL", "9")));
    CHECK(sql_refused(f.dsn(), insert("'k3'", "1")));
}

TEST_CASE("request store[pg]: a store whose ordering objects are damaged does not open",
          "[pg][outbound_request][outbound_ordering]") {
    const std::string sabotage = GENERATE(
        as<std::string>{}, "DROP INDEX outbound_request_store.request_ordering_seq_idx",
        "DROP INDEX outbound_request_store.request_ordering_block_idx",
        "ALTER TABLE outbound_request_store.request DROP CONSTRAINT request_ordering_seq_with_key",
        "DROP SEQUENCE outbound_request_store.request_ordering_seq",
        // A cached sequence hands numbers out of commit order.
        "ALTER SEQUENCE outbound_request_store.request_ordering_seq CACHE 2",
        // The retention and count indexes as they were before migration 5.
        "DROP INDEX outbound_request_store.request_prune_idx;"
        "CREATE INDEX request_prune_idx ON outbound_request_store.request ((CASE WHEN state IN "
        "('delivered','dead','cancelled','expired','abandoned') AND NOT audit_owed AND NOT "
        "submit_audit_owed THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * "
        "1000)::bigint END)) WHERE (CASE WHEN state IN "
        "('delivered','dead','cancelled','expired','abandoned') AND NOT audit_owed AND NOT "
        "submit_audit_owed THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * "
        "1000)::bigint END) IS NOT NULL",
        "DROP INDEX outbound_request_store.request_submitter_queue_idx;"
        "CREATE INDEX request_submitter_queue_idx ON outbound_request_store.request (submitter) "
        "WHERE state IN ('pending','sending','retry_wait','needs_resolution')");
    Fixture f;
    INFO(sabotage);
    f.sql(sabotage);
    OutboundRequestStore damaged{*f.pool};
    CHECK_FALSE(damaged.is_open());
}

// --- the sequence at start
// ---------------------------------------------------------------------------

namespace {
constexpr const char* kOrderingSeq = "outbound_request_store.request_ordering_seq";
} // namespace

TEST_CASE("request store[pg]: starting the store moves a sequence that is behind the stored "
          "positions past them",
          "[pg][outbound_request][outbound_ordering]") {
    const std::string seq = kOrderingSeq;
    const std::string highest = "(SELECT max(ordering_seq) FROM outbound_request_store.request)";
    // What a table-only restore or a manual change can leave: the sequence at its start, so that
    // the next number is one a request holds; the next number equal to the highest stored one;
    // and positions all above a sequence that is far behind them (no collision, but a new request
    // would take a place before every queued one).
    const std::string behind = GENERATE_COPY(
        as<std::string>{}, "SELECT setval('" + seq + "', 1, false)",
        "SELECT setval('" + seq + "', " + highest + ", false)",
        "SELECT setval('" + seq + "', " + highest + " - 1)",
        "UPDATE outbound_request_store.request SET ordering_seq = ordering_seq + 100");
    Fixture f;
    INFO(behind);
    std::vector<std::string> queued;
    for (const char* key : {"k1", "k2", "k3"})
        queued.push_back(f.enqueue(key, "order-a"));
    f.sql(behind);
    const std::string stored_highest = f.value("SELECT max(ordering_seq) FROM "
                                               "outbound_request_store.request");

    // The store starts again, as the server does after a restore.
    f.store = std::make_unique<OutboundRequestStore>(*f.pool);
    REQUIRE(f.store->is_open());
    f.store->set_metrics(&f.metrics);
    // Starting moved the sequence itself: before any submit, its next number is already greater
    // than every stored position (a keyed submit's own guard would hide a start that did not).
    CHECK(std::stoll(f.value("SELECT CASE WHEN is_called THEN last_value + 1 ELSE last_value END "
                             "FROM " +
                             seq)) > std::stoll(stored_highest));

    // The next position is greater than every stored one, so the new request is ordered last and
    // is claimed only after the earlier requests of its key have ended, in the order submitted.
    const auto later = f.enqueue("k4", "order-a");
    CHECK(std::stoll(f.column(later, "ordering_seq")) > std::stoll(stored_highest));
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE ordering_seq >= " +
                  f.column(later, "ordering_seq")) == "1");
    queued.push_back(later);
    for (const auto& id : queued) {
        f.claim_exactly(id);
        f.end_by_sql(id);
    }
}

TEST_CASE("request store[pg]: starting the store leaves a sequence that is ahead, or has nothing "
          "to stay ahead of, where it is",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const std::string state =
        "SELECT last_value || ':' || is_called FROM " + std::string{kOrderingSeq};
    // No keyed request: the sequence is at its start and stays there.
    CHECK(f.value(state) == "1:false");
    f.store = std::make_unique<OutboundRequestStore>(*f.pool);
    REQUIRE(f.store->is_open());
    CHECK(f.value(state) == "1:false");

    f.enqueue("k1", "order-a");
    f.enqueue("k2", "order-a");
    // A sequence far ahead of the stored positions is not pulled back.
    f.sql("SELECT setval('" + std::string{kOrderingSeq} + "', 500)");
    f.store = std::make_unique<OutboundRequestStore>(*f.pool);
    REQUIRE(f.store->is_open());
    CHECK(f.value(state) == "500:true");
    const auto next = f.enqueue("k3", "order-a");
    CHECK(f.column(next, "ordering_seq") == "501");

    // A sequence whose next number is the one after the highest stored number is also left alone.
    f.sql("SELECT setval('" + std::string{kOrderingSeq} +
          "', (SELECT max(ordering_seq) FROM outbound_request_store.request))");
    const std::string at_highest = f.value(state);
    f.store = std::make_unique<OutboundRequestStore>(*f.pool);
    REQUIRE(f.store->is_open());
    CHECK(f.value(state) == at_highest);
}

TEST_CASE("request store[pg]: starting the store refuses a sequence or a stored position at the "
          "largest number, and opens once it is moved off it",
          "[pg][outbound_request][outbound_ordering]") {
    const std::string seq = kOrderingSeq;
    const std::string largest = "9223372036854775807";
    Fixture f;
    const auto id = f.enqueue("k1", "order-a");

    // The sequence has handed out the largest number it holds: it has no next number.
    f.sql("SELECT setval('" + seq + "', " + largest + ")");
    {
        OutboundRequestStore refused{*f.pool};
        CHECK_FALSE(refused.is_open());
    }
    f.sql("SELECT setval('" + seq + "', 500)");
    {
        OutboundRequestStore reopened{*f.pool};
        CHECK(reopened.is_open());
    }

    // A stored request holds the largest position: the sequence cannot be moved past it.
    f.sql("SELECT setval('" + seq + "', 1, false)");
    f.sql("UPDATE outbound_request_store.request SET ordering_seq = " + largest + " WHERE id = '" +
          id + "'");
    {
        OutboundRequestStore refused{*f.pool};
        CHECK_FALSE(refused.is_open());
    }
    f.sql("UPDATE outbound_request_store.request SET ordering_seq = 2 WHERE id = '" + id + "'");
    {
        OutboundRequestStore reopened{*f.pool};
        CHECK(reopened.is_open());
    }
}

TEST_CASE("request store[pg]: a keyed enqueue while serving takes a position above every stored "
          "one, however the sequence was left behind, and moves the sequence forward",
          "[pg][outbound_request][outbound_ordering]") {
    const std::string seq = kOrderingSeq;
    const std::string highest = "(SELECT max(ordering_seq) FROM outbound_request_store.request)";
    // What a table-only restore or a manual change can leave while the store is open and serving:
    // the sequence's next number equal to the highest stored position (a collision); the stored
    // positions all far above the sequence; and gaps below the stored positions, with the
    // sequence back at its start, so that free numbers lie below queued requests.
    const std::string behind =
        GENERATE_COPY(as<std::string>{}, "SELECT setval('" + seq + "', " + highest + " - 1)",
                      "UPDATE outbound_request_store.request SET ordering_seq = ordering_seq + 100",
                      "UPDATE outbound_request_store.request SET ordering_seq = ordering_seq * 10; "
                      "SELECT setval('" +
                          seq + "', 1, false)");
    Fixture f;
    INFO(behind);
    std::vector<std::string> queued;
    for (const char* key : {"k1", "k2", "k3"})
        queued.push_back(f.enqueue(key, "order-a"));
    f.sql(behind);
    const std::string state = "SELECT last_value || ':' || is_called FROM " + seq;
    const auto stored_highest = std::stoll(f.value("SELECT max(ordering_seq) FROM "
                                                   "outbound_request_store.request"));

    // The store is not started again: the same open store takes the next keyed request.
    const auto later = f.enqueue("k4", "order-a");
    const auto later_position = std::stoll(f.column(later, "ordering_seq"));
    CHECK(later_position > stored_highest);
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE ordering_seq >= " +
                  std::to_string(later_position)) == "1");
    // The sequence was moved to that position, so the next request takes the one after it.
    CHECK(f.value(state) == std::to_string(later_position) + ":true");
    const auto after = f.enqueue("k5", "order-a");
    CHECK(std::stoll(f.column(after, "ordering_seq")) == later_position + 1);

    // An unkeyed request takes no position and leaves the sequence where it is.
    const std::string before_plain = f.value(state);
    const auto plain = f.enqueue("k6", std::nullopt);
    CHECK(f.column(plain, "ordering_seq").empty());
    CHECK(f.value(state) == before_plain);

    // The requests of the key are claimed in the order they were submitted.
    queued.push_back(later);
    queued.push_back(after);
    for (const auto& id : queued) {
        f.claim_exactly(id);
        f.end_by_sql(id);
    }
}

TEST_CASE("request store[pg]: a keyed enqueue leaves a sequence that is ahead of the stored "
          "positions where it is",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    f.enqueue("k1", "order-a");
    f.sql("SELECT setval('" + std::string{kOrderingSeq} + "', 500)");
    const auto next = f.enqueue("k2", "order-a");
    CHECK(f.column(next, "ordering_seq") == "501");
    CHECK(f.value("SELECT last_value || ':' || is_called FROM " + std::string{kOrderingSeq}) ==
          "501:true");
}

TEST_CASE("request store[pg]: starting the store waits for the enqueue lock longer than an "
          "enqueue does",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    // A session holds the enqueue lock for longer than an enqueue's own lock wait (2 s) and
    // statement bound (5 s), and for less than the start's. The store that starts meanwhile
    // waits for it and opens.
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    REQUIRE(PgResult{PQexec(holder.get(), "BEGIN")}.ok());
    REQUIRE(PgResult{PQexec(holder.get(), "SELECT pg_advisory_xact_lock(hashtextextended("
                                          "'outbound_request_store:enqueue', 0))")}
                .ok());
    std::unique_ptr<OutboundRequestStore> started;
    std::vector<std::thread> threads;
    ThreadJoinGuard join_guard{threads};
    threads.emplace_back([&] { started = std::make_unique<OutboundRequestStore>(*f.pool); });
    std::this_thread::sleep_for(std::chrono::seconds{6});
    PgResult commit{PQexec(holder.get(), "COMMIT")};
    threads.front().join();
    REQUIRE(commit.ok());
    REQUIRE(started != nullptr);
    CHECK(started->is_open());
}

// --- the position
// ---------------------------------------------------------------------------------

TEST_CASE(
    "request store[pg]: a keyed request takes the next position and an unkeyed one takes none",
    "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto first = f.enqueue("k1", "order-a");
    const auto plain = f.enqueue("k2", std::nullopt);
    const auto second = f.enqueue("k3", "order-a");
    const auto other = f.enqueue("k4", "order-b");
    const auto a = f.store->get(first, RequestReadScope::all()).value();
    const auto p = f.store->get(plain, RequestReadScope::all()).value();
    const auto b = f.store->get(second, RequestReadScope::all()).value();
    const auto c = f.store->get(other, RequestReadScope::all()).value();
    REQUIRE(a.ordering_seq.has_value());
    REQUIRE(b.ordering_seq.has_value());
    REQUIRE(c.ordering_seq.has_value());
    CHECK(a.ordering_key == "order-a");
    CHECK(c.ordering_key == "order-b");
    CHECK(*a.ordering_seq < *b.ordering_seq);
    CHECK(*b.ordering_seq < *c.ordering_seq);
    CHECK_FALSE(p.ordering_key.has_value());
    CHECK_FALSE(p.ordering_seq.has_value());
    // A key that is not a key is refused before any statement; nothing is stored.
    NewRequest bad;
    bad.connection_id = 7;
    bad.pack = "example_api";
    bad.pack_version = 1;
    bad.pack_digest = *sha256_bytes("pack-bytes");
    bad.definition_id = "create_record";
    bad.submitter = "alice";
    bad.namespace_key = *namespace_key("alice", 7, "create_record");
    bad.caller_key = "bad";
    bad.ordering_key = "has space";
    bad.payload_digest =
        *payload_digest("example_api", 1, bad.pack_digest, "create_record", 7, 4, "x");
    bad.body_bytes = 10;
    CHECK(error_of(f.store->enqueue(bad)) == Err::BadOrderingKey);
    bad.ordering_key = "";
    CHECK(error_of(f.store->enqueue(bad)) == Err::BadOrderingKey);
    CHECK(f.count() == "4");
}

TEST_CASE("request store[pg]: the position is taken while the enqueue lock is held",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    // A session holds the enqueue lock. An enqueue starts and waits for it; while it waits, the
    // holder takes a position itself. The waiting request's position must come after that one, so
    // it was taken after the lock was granted, not before the wait.
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    REQUIRE(PgResult{PQexec(holder.get(), "BEGIN")}.ok());
    REQUIRE(PgResult{PQexec(holder.get(), "SELECT pg_advisory_xact_lock(hashtextextended("
                                          "'outbound_request_store:enqueue', 0))")}
                .ok());
    std::string late_id;
    std::vector<std::thread> threads;
    ThreadJoinGuard join_guard{threads};
    threads.emplace_back([&] {
        NewRequest r;
        r.connection_id = 7;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest = *sha256_bytes("pack-bytes");
        r.definition_id = "create_record";
        r.submitter = "alice";
        r.namespace_key = *namespace_key("alice", 7, "create_record");
        r.caller_key = "late";
        r.ordering_key = "order-a";
        r.payload_digest =
            *payload_digest("example_api", 1, r.pack_digest, "create_record", 7, 4, "late");
        r.body_bytes = 10;
        const auto out = f.store->enqueue(r);
        if (out)
            late_id = out->id;
    });
    // Wait until the enqueue is queued on the lock.
    bool waiting = false;
    for (int i = 0; i < 150 && !waiting; ++i) {
        // Scoped to this database and to the enqueue lock's own key (a bigint advisory key is
        // split into classid, the high 32 bits, and objid, the low 32 bits), so a lock wait of
        // another session or database is not counted.
        waiting = f.value("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT "
                          "granted AND database = (SELECT oid FROM pg_database WHERE datname = "
                          "current_database()) AND objid = (hashtextextended("
                          "'outbound_request_store:enqueue', 0) & 4294967295)::oid") == "1";
        if (!waiting)
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    PgResult taken{
        PQexec(holder.get(), "SELECT nextval('outbound_request_store.request_ordering_seq')")};
    const bool took = waiting && taken.ok() && PQntuples(taken.get()) == 1;
    const std::string held_position = took ? PQgetvalue(taken.get(), 0, 0) : "0";
    PgResult commit{PQexec(holder.get(), "COMMIT")};
    threads.front().join();
    REQUIRE(waiting);
    REQUIRE(took);
    REQUIRE(commit.ok());
    REQUIRE_FALSE(late_id.empty());
    CHECK(std::stoll(f.column(late_id, "ordering_seq")) > std::stoll(held_position));
}

TEST_CASE("request store[pg]: concurrent enqueues get positions in the order their transactions "
          "ran",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    constexpr int kThreads = 4;
    constexpr int kEach = 8;
    std::atomic<bool> go{false};
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    ThreadJoinGuard join_guard{threads, &go};
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            while (!go.load())
                std::this_thread::yield();
            for (int i = 0; i < kEach; ++i) {
                NewRequest r;
                r.connection_id = 7 + (t % 2);
                r.pack = "example_api";
                r.pack_version = 1;
                r.pack_digest = *sha256_bytes("pack-bytes");
                r.definition_id = "create_record";
                r.submitter = "alice";
                r.namespace_key = *namespace_key("alice", r.connection_id, "create_record");
                r.caller_key = "t" + std::to_string(t) + "-" + std::to_string(i);
                r.ordering_key = "order-" + std::to_string(t % 2);
                r.payload_digest = *payload_digest("example_api", 1, r.pack_digest, "create_record",
                                                   r.connection_id, 4, *r.caller_key);
                r.body_bytes = 10;
                if (!f.store->enqueue(r))
                    ++failures;
            }
        });
    }
    go = true;
    for (auto& th : threads)
        th.join();
    REQUIRE(failures.load() == 0);
    REQUIRE(f.count("ordering_seq IS NOT NULL") == std::to_string(kThreads * kEach));
    // Every position is held by one request, and the order of the positions is the order of the
    // transactions that stored them (by design a transaction gets its id at its first write, the
    // insert, which comes after the lock is granted, so the id order is the lock order).
    CHECK(f.value("SELECT count(DISTINCT ordering_seq) FROM outbound_request_store.request") ==
          std::to_string(kThreads * kEach));
    CHECK(f.value("SELECT string_agg(id::text, ',' ORDER BY ordering_seq) FROM "
                  "outbound_request_store.request") ==
          f.value("SELECT string_agg(id::text, ',' ORDER BY xmin::text::bigint) FROM "
                  "outbound_request_store.request"));
}

// --- the claim rule
// -------------------------------------------------------------------------------

TEST_CASE("request store[pg]: a keyed request waits while an earlier request of its key holds it, "
          "and is claimed once that one has ended",
          "[pg][outbound_request][outbound_ordering]") {
    const std::string state =
        GENERATE(as<std::string>{}, "pending", "sending", "retry_wait", "needs_resolution", "dead",
                 "delivered", "cancelled", "expired", "abandoned");
    INFO("the earlier request is " << state);
    Fixture f;
    const auto head = f.enqueue("head", "order-a");
    const auto next = f.enqueue("next", "order-a");
    f.bring_to(head, state);

    const bool holds =
        std::find(std::begin(kBlocking), std::end(kBlocking), state) != std::end(kBlocking);
    if (holds) {
        const auto none = f.claim();
        CHECK_FALSE(none.has_value());
        CHECK(f.column(next, "state") == "pending");
        CHECK(f.column(next, "attempt_no") == "0");
        // The key is held by the state and by nothing else: end the earlier request, and the next
        // one is claimed.
        f.end_by_sql(head);
        const auto rec = f.claim_exactly(next);
        CHECK(rec.state == S::Sending);
    } else {
        CHECK(std::find(std::begin(kEnded), std::end(kEnded), state) != std::end(kEnded));
        const auto rec = f.claim_exactly(next);
        CHECK(rec.state == S::Sending);
        CHECK(rec.attempt_no == 1);
    }
}

TEST_CASE("request store[pg]: a key is held by the earlier request of its own connection, "
          "submitter and key only",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    // The earlier request of ("alice", connection 7, "order-a"), not due for an hour.
    const auto head = f.enqueue("head", "order-a", 7, "alice");
    const auto blocked = f.enqueue("blocked", "order-a", 7, "alice");
    f.bring_to(head, "pending");
    // Each of these differs from it in one part of the scope, or has no key.
    const auto other_key = f.enqueue("other-key", "order-b", 7, "alice");
    const auto other_submitter = f.enqueue("other-submitter", "order-a", 7, "bob");
    const auto other_connection = f.enqueue("other-connection", "order-a", 8, "alice");
    const auto unkeyed = f.enqueue("unkeyed", std::nullopt, 7, "alice");
    const std::set<std::string> expected{other_key, other_submitter, other_connection, unkeyed};
    std::set<std::string> claimed;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const auto rec = f.claim();
        REQUIRE(rec.has_value());
        claimed.insert(rec->id);
        f.end_by_sql(rec->id); // the connection is free again for the next one
    }
    CHECK(claimed == expected);
    // Nothing else is claimable: the earlier request is not due and the one behind it waits.
    CHECK_FALSE(f.claim().has_value());
    CHECK(f.column(blocked, "state") == "pending");
    CHECK(f.column(blocked, "attempt_no") == "0");
}

TEST_CASE("request store[pg]: unkeyed requests are claimed as before, one at a time in order",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto a = f.enqueue("u1", std::nullopt);
    const auto b = f.enqueue("u2", std::nullopt);
    const auto c = f.enqueue("u3", std::nullopt);
    f.claim_exactly(a);
    // One request of a connection is sending, so the next waits, keyed or not.
    CHECK_FALSE(f.claim().has_value());
    f.end_by_sql(a);
    f.claim_exactly(b);
    f.end_by_sql(b);
    f.claim_exactly(c);
}

TEST_CASE("request store[pg]: a dead keyed request holds its key and no one else's request",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto head = f.enqueue("head", "order-a");
    f.bring_to(head, "dead");
    const auto unkeyed = f.enqueue("unkeyed", std::nullopt);
    const auto other_key = f.enqueue("other", "order-b");
    f.claim_exactly(unkeyed);
    f.end_by_sql(unkeyed);
    f.claim_exactly(other_key);
}

TEST_CASE("request store[pg]: a connection held back by the sender does not let a later request "
          "jump its head",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto head = f.enqueue("head", "order-a", 7);
    const auto later = f.enqueue("later", "order-a", 7);
    const auto elsewhere = f.enqueue("elsewhere", std::nullopt, 8);
    // The breaker or a quota group names connection 7: nothing of it is claimed, and the request
    // of another connection is.
    const std::vector<std::int64_t> excluded{7};
    const auto got = f.claim(excluded);
    REQUIRE(got.has_value());
    CHECK(got->id == elsewhere);
    CHECK_FALSE(f.claim(excluded).has_value());
    CHECK(f.column(head, "attempt_no") == "0");
    CHECK(f.column(later, "attempt_no") == "0");
    // Released, the head is the one claimed, and the later request still waits for it.
    f.end_by_sql(elsewhere);
    f.claim_exactly(head);
    CHECK_FALSE(f.claim().has_value());
    CHECK(f.column(later, "state") == "pending");
}

TEST_CASE("request store[pg]: a keyed retry_wait head that owes its outcome row holds its key, "
          "and is not claimed itself, until the flag is cleared",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto head = f.enqueue("head", "order-a");
    const auto next = f.enqueue("next", "order-a");
    const auto rec = f.claim_with_intent(head);
    // Due again at once (no delay), with the attempt's outcome row owed.
    REQUIRE(
        f.store->settle(rec.id, *rec.attempt_token, settle_to(S::RetryWait, "no_effect"), fence())
            .value());
    REQUIRE(f.column(head, "audit_owed") == "true");
    REQUIRE(f.column(head, "next_attempt_at <= now()") == "true");

    CHECK_FALSE(f.claim().has_value());
    CHECK(f.column(head, "attempt_no") == "1");
    CHECK(f.column(next, "attempt_no") == "0");
    CHECK(f.column(next, "state") == "pending");
    // The head is what the later request waits on.
    const auto waiting = f.store->get(next, RequestReadScope::all()).value();
    REQUIRE(waiting.blocked_by.has_value());
    CHECK(*waiting.blocked_by == head);
    CHECK(f.store->get(head, RequestReadScope::all()).value().audit_owed);

    // The row is stored: the head is claimed again, and the later request still waits for it.
    REQUIRE(f.store->mark_audit_written(head, 1, f.column(head, "outcome_reason")).value());
    const auto again = f.claim_exactly(head);
    CHECK(again.attempt_no == 2);
    CHECK_FALSE(f.claim().has_value());
    CHECK(f.column(next, "attempt_no") == "0");
    f.end_by_sql(head);
    f.claim_exactly(next);
}

TEST_CASE("request store[pg]: a request that waits on its key reaches its lifetime and ends "
          "expired; the one behind it waits on the head, not on it",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto head = f.enqueue("head", "order-a");
    const auto middle = f.enqueue("middle", "order-a");
    const auto last = f.enqueue("last", "order-a");
    f.bring_to(head, "pending");
    CHECK_FALSE(f.claim().has_value());
    f.bring_to(middle, "expired");
    CHECK(f.column(middle, "outcome_reason") == "expired_unsent");
    // The expired request holds nothing: the one behind it names the head.
    const auto waiting = f.store->get(last, RequestReadScope::all()).value();
    REQUIRE(waiting.blocked_by.has_value());
    CHECK(*waiting.blocked_by == head);
    CHECK_FALSE(f.claim().has_value());
    f.end_by_sql(head);
    f.claim_exactly(last);
}

// --- release of a dead head
// -----------------------------------------------------------------------

TEST_CASE("request store[pg]: cancelling a keyed dead head ends it, keeps its outcome and unblocks "
          "the next request",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto head = f.enqueue("head", "order-a");
    const auto next = f.enqueue("next", "order-a");
    f.bring_to(head, "dead");
    REQUIRE(f.column(head, "outcome") == "rejected_by_vendor");
    CHECK_FALSE(f.claim().has_value());
    const auto attempts = f.value("SELECT count(*) FROM outbound_request_store.attempt WHERE "
                                  "request_id = '" +
                                  head + "'");
    const auto before = f.column(head, "updated_at");

    // The sender's own outcome row of the attempt is still owed: nothing is released until it is
    // stored and its flag cleared.
    REQUIRE(f.column(head, "audit_owed") == "true");
    const auto owed = f.store->cancel(head, S::Dead, 1);
    REQUIRE(owed.has_value());
    CHECK_FALSE(owed->applied);
    CHECK(f.column(head, "state") == "dead");
    CHECK(f.column(head, "outcome_reason") == "rejected_by_vendor");
    CHECK(f.column(head, "updated_at") == before);
    REQUIRE(f.store->mark_audit_written(head, 1, f.column(head, "outcome_reason")).value());

    const auto out = cancel_now(*f.store, head);
    REQUIRE(out.has_value());
    CHECK(out->applied);
    CHECK(out->state_after == S::Cancelled);
    CHECK(f.column(head, "state") == "cancelled");
    // The reason of the release, and the vendor's answer as it was.
    CHECK(f.column(head, "outcome_reason") == "operator_cancelled");
    CHECK(f.column(head, "outcome") == "rejected_by_vendor");
    CHECK(f.column(head, "updated_at") != before);
    CHECK(f.column(head, "attempt_token IS NULL") == "true");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.attempt WHERE request_id = '" +
                  head + "'") == attempts);
    CHECK(f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "cancelled"}})
              .value() == 1);
    // The same cancel again finds a request that has ended: nothing to do.
    CHECK_FALSE(cancel_now(*f.store, head).value().applied);
    f.claim_exactly(next);
}

TEST_CASE("request store[pg]: a cancel releases a keyed dead request and nothing else that holds a "
          "key",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    // The sender's own outcome row of each attempt below is stored and its flag cleared first, so
    // that a refusal comes from the state or the missing key, not from the flag.
    // An unkeyed dead request blocks nothing and stays as it is.
    const auto unkeyed = f.enqueue("unkeyed", std::nullopt, 8);
    f.bring_to(unkeyed, "dead");
    REQUIRE(f.store->mark_audit_written(unkeyed, 1, f.column(unkeyed, "outcome_reason")).value());
    const auto refused = cancel_now(*f.store, unkeyed);
    REQUIRE(refused.has_value());
    CHECK_FALSE(refused->applied);
    CHECK(f.column(unkeyed, "state") == "dead");
    CHECK(f.column(unkeyed, "outcome_reason") == "rejected_by_vendor");
    // A keyed request that waits for an operator to resolve it is released by the resolution
    // verbs, not by cancel.
    const auto resolve = f.enqueue("resolve", "order-r", 9);
    f.bring_to(resolve, "needs_resolution");
    REQUIRE(f.store->mark_audit_written(resolve, 1, f.column(resolve, "outcome_reason")).value());
    CHECK_FALSE(cancel_now(*f.store, resolve).value().applied);
    CHECK(f.column(resolve, "state") == "needs_resolution");
    // A keyed request that was delivered has nothing to release.
    const auto delivered = f.enqueue("delivered", "order-d", 10);
    f.bring_to(delivered, "delivered");
    REQUIRE(
        f.store->mark_audit_written(delivered, 1, f.column(delivered, "outcome_reason")).value());
    CHECK_FALSE(cancel_now(*f.store, delivered).value().applied);
    CHECK(f.column(delivered, "state") == "delivered");
}

TEST_CASE("request store[pg]: sending a needs_resolution head again keeps its position, so it is "
          "still the head",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto head = f.enqueue("head", "order-a");
    const auto next = f.enqueue("next", "order-a");
    f.bring_to(head, "needs_resolution");
    const auto position = f.column(head, "ordering_seq");
    REQUIRE_FALSE(position.empty());
    CHECK_FALSE(f.claim().has_value()); // ambiguous: the key is held

    // The sender's outcome row of the ambiguous attempt is stored (flag cleared) first: the
    // store's resolve does not match a request that still owes it.
    REQUIRE(f.store->mark_audit_written(head, 1, f.column(head, "outcome_reason")).value());
    const auto again = f.store->resolve_send_again(head, 1, std::chrono::seconds{3600});
    REQUIRE(again.has_value());
    REQUIRE(again->applied);
    CHECK(f.column(head, "ordering_seq") == position);
    CHECK(f.column(head, "state") == "pending");
    // The head is due again and is claimed before its successor, which still waits behind it.
    f.claim_exactly(head);
    CHECK_FALSE(f.claim().has_value());
    CHECK(f.column(next, "state") == "pending");
    CHECK(f.column(next, "attempt_no") == "0");
}

// --- the read
// -------------------------------------------------------------------------------------

TEST_CASE("request store[pg]: get names the earliest request that holds the key of a waiting one, "
          "and no other read does",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    const auto head = f.enqueue("head", "order-a");
    const auto middle = f.enqueue("middle", "order-a");
    const auto last = f.enqueue("last", "order-a");
    const auto plain = f.enqueue("plain", std::nullopt);
    const auto other = f.enqueue("other", "order-b");
    f.bring_to(head, "dead");

    const auto h = f.store->get(head, RequestReadScope::all()).value();
    const auto m = f.store->get(middle, RequestReadScope::all()).value();
    const auto l = f.store->get(last, RequestReadScope::all()).value();
    // The head holds nothing against itself; both waiting requests name the head, the earliest
    // request that holds the key, and not the one between them.
    CHECK(h.ordering_key == "order-a");
    CHECK_FALSE(h.blocked_by.has_value());
    CHECK(m.blocked_by == head);
    CHECK(l.blocked_by == head);
    // A request with no key, and one that is first of its own key, are not blocked.
    CHECK_FALSE(f.store->get(plain, RequestReadScope::all()).value().blocked_by.has_value());
    CHECK_FALSE(f.store->get(other, RequestReadScope::all()).value().blocked_by.has_value());
    // The listing reads fill the key and the position, and never the blocking request.
    const auto listed = f.store->list_by_state(S::Pending, 10).value();
    REQUIRE(listed.size() == 4);
    for (const auto& rec : listed)
        CHECK_FALSE(rec.blocked_by.has_value());
    const auto page =
        f.store->list(RequestReadScope::all(), ListFilter{}, std::nullopt, 10).value();
    for (const auto& rec : page.rows)
        CHECK_FALSE(rec.blocked_by.has_value());

    // Released (once the sender's own outcome row is stored and its flag cleared, which the cancel
    // requires), the next one waits on nothing, and the one behind it names the next.
    REQUIRE(f.store->mark_audit_written(head, 1, f.column(head, "outcome_reason")).value());
    REQUIRE(cancel_now(*f.store, head).value().applied);
    CHECK_FALSE(f.store->get(middle, RequestReadScope::all()).value().blocked_by.has_value());
    CHECK(f.store->get(last, RequestReadScope::all()).value().blocked_by == middle);
    // A request that is not waiting names no one, whatever stands before it.
    f.sql("UPDATE outbound_request_store.request SET state = 'retry_wait' WHERE id = '" + last +
          "'");
    CHECK(f.store->get(last, RequestReadScope::all()).value().blocked_by == middle);
    f.sql("UPDATE outbound_request_store.request SET state = 'expired', outcome_reason = 'x' WHERE "
          "id = '" +
          last + "'");
    CHECK_FALSE(f.store->get(last, RequestReadScope::all()).value().blocked_by.has_value());
}

// --- the cost at the caps
// -------------------------------------------------------------------------

TEST_CASE("request store[pg]: a claim over a long wait behind one head stays well under the "
          "statement bound",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    // One dead head and 9,000 older requests of its key behind it, all due, all on one connection;
    // the one claimable request is unkeyed, on another connection, and the youngest.
    const std::string columns =
        "(connection_id, pack, pack_version, pack_digest, definition_id, submitter, namespace_key, "
        "payload_digest, variables, body_bytes, state, outcome_reason, expires_at, created_at, "
        "next_attempt_at, ordering_key, ordering_seq)";
    const std::string fixed = "7, 'p', 1, decode(repeat('00', 32), 'hex'), 'd', 'alice', "
                              "decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), "
                              "'\\x00', 1, ";
    f.sql("INSERT INTO outbound_request_store.request " + columns + " VALUES (" + fixed +
          "'dead', 'seeded', now() + interval '2 days', now() - interval '2 days', now() - "
          "interval '2 days', 'hot', nextval('outbound_request_store.request_ordering_seq'))");
    f.sql("INSERT INTO outbound_request_store.request " + columns + " SELECT " + fixed +
          "'pending', NULL, now() + interval '2 days', now() - interval '1 day' + g * interval "
          "'1 millisecond', now() - interval '1 day' + g * interval '1 millisecond', 'hot', "
          "nextval('outbound_request_store.request_ordering_seq') FROM (SELECT g FROM "
          "generate_series(1, 9000) g ORDER BY g) s");
    f.sql("INSERT INTO outbound_request_store.request " + columns +
          " VALUES (8, 'p', 1, decode(repeat('00', 32), 'hex'), 'd', 'alice', decode(repeat('01', "
          "32), 'hex'), decode(repeat('02', 32), 'hex'), '\\x00', 1, 'pending', NULL, now() + "
          "interval '2 days', now() - interval '1 hour', now() - interval '1 hour', NULL, NULL)");
    REQUIRE(f.count() == "9002");

    const auto start = std::chrono::steady_clock::now();
    const auto got = f.claim();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    REQUIRE(got.has_value());
    CHECK(got->connection_id == 8);
    CHECK(elapsed < std::chrono::seconds{2});
}

TEST_CASE("request store: a store that did not open refuses the ordering key",
          "[outbound_request][outbound_ordering]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    NewRequest r;
    r.ordering_key = "order-a";
    CHECK(error_of(store.enqueue(r)) == Err::Unavailable);
    CHECK(error_of(store.cancel("11111111-2222-3333-4444-555555555555", S::Pending, 0)) ==
          Err::Unavailable);
    CHECK(error_of(store.claim_next(fence())) == Err::Unavailable);
}
