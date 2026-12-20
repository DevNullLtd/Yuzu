/**
 * test_outbound_request_store.cpp -- PR 1.5 (outbound REST engine): the Postgres request store
 * (outbound_request_store.hpp): schema and its constraints, the schema probe, enqueue (dedup, the
 * global cap under concurrency, bounded waits), expire_due, reads, metrics and a scan for leaked
 * request values in the log.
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

#include <libpq-fe.h>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using Err = RequestError;
using yuzu::test::error_of;
using S = RequestState;

namespace {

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
        throw std::runtime_error("outboundreq template: store failed to migrate");
}

yuzu::test::PgTestTemplate request_tpl{"outboundreq", &setup_template};

/// An ephemeral database cloned from the template, with its own pool and store.
struct Fixture {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundRequestStore> store;

    explicit Fixture(std::size_t pool_size = 8) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(request_tpl);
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
    [[nodiscard]] std::string count(const std::string& where = "true") const {
        return value("SELECT count(*) FROM outbound_request_store.request WHERE " + where);
    }
};

constexpr const char* kDegrade = "yuzu_server_outbound_request_read_degrade_total";

/// A request with the digests filled in as the service does. `payload` stands for the variables.
NewRequest make(std::optional<std::string> key, const std::string& submitter = "alice",
                const std::string& payload = "payload-1", std::int32_t body_bytes = 10) {
    NewRequest r;
    r.connection_id = 7;
    r.pack = "example_api";
    r.pack_version = 1;
    r.pack_digest = *sha256_bytes("pack-bytes");
    r.definition_id = "create_record";
    r.submitter = submitter;
    r.namespace_key = *namespace_key(submitter, 7, "create_record");
    r.caller_key = std::move(key);
    r.payload_digest =
        *payload_digest("example_api", 1, r.pack_digest, "create_record", 7, 4, payload);
    r.variables = std::string{"\0\0\0\1x", 5} + payload;
    r.body_bytes = body_bytes;
    return r;
}

/// `n` rows in `state`, inserted by SQL (a request each, no caller key), with `body_bytes` each.
std::string bulk_insert(std::int64_t n, const std::string& state, std::int64_t body_bytes,
                        const std::string& tag = "bulk") {
    const std::string reason =
        state == "pending" ? "NULL" : (state == "sending" ? "NULL" : "'seeded'");
    const std::string token = state == "sending" ? "gen_random_uuid()" : "NULL";
    const std::string claim = state == "sending" ? "now() + interval '1 hour'" : "NULL";
    return "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
           "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
           "body_bytes, state, outcome_reason, attempt_token, claim_expires_at, expires_at) "
           "SELECT 1, 'p', 1, decode(repeat('00', 32), 'hex'), 'd', '" +
           tag + "', decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), '\\x00', " +
           std::to_string(body_bytes) + ", '" + state + "', " + reason + ", " + token + ", " +
           claim + ", now() + interval '1 day' FROM generate_series(1, " + std::to_string(n) + ")";
}

} // namespace

TEST_CASE("request store: a store that did not open refuses everything", "[outbound_request]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    CHECK(error_of(store.enqueue(make("k"))) == Err::Unavailable);
    CHECK(error_of(store.get("11111111-2222-3333-4444-555555555555")) == Err::Unavailable);
    CHECK(error_of(store.list_by_state(S::Pending, 10)) == Err::Unavailable);
    CHECK(error_of(store.count_queue()) == Err::Unavailable);
    CHECK(error_of(store.expire_due(10)) == Err::Unavailable);
    // The closed label sets are pre-seeded, one series per state, at zero.
    const std::string text = metrics.serialize();
    for (std::size_t i = 0; i < kRequestStateCount; ++i)
        CHECK(text.find("yuzu_server_outbound_requests_total{state=\"" +
                        std::string{state_name(static_cast<S>(i))} + "\"} 0") != std::string::npos);
    // The read-degrade series are pre-seeded at zero too; the three reads above each counted a
    // closed store (enqueue and expire_due are writes and do not count).
    for (const char* reason : {"pool_acquire_timeout", "query_error"})
        CHECK(metrics.counter(kDegrade, {{"reason", reason}}).value() == 0);
    CHECK(metrics.counter(kDegrade, {{"reason", "store_not_open"}}).value() == 3);
}

TEST_CASE("request store[pg]: a fresh database is migrated", "[pg][outbound_request]") {
    Fixture f;
    CHECK(f.value("SELECT count(*) FROM information_schema.tables WHERE table_schema = "
                  "'outbound_request_store' AND table_type = 'BASE TABLE' AND table_name IN "
                  "('request','attempt')") == "2");
    CHECK(f.value("SELECT count(*) FROM pg_indexes WHERE schemaname = 'outbound_request_store' "
                  "AND tablename = 'request' AND indexname IN ('request_claim_idx',"
                  "'request_expiry_idx','request_connection_idx','request_audit_owed_idx')") ==
          "4");
    CHECK(f.count() == "0");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.attempt") == "0");
    // No tombstone table: nothing writes one before retention.
    CHECK(f.value("SELECT count(*) FROM information_schema.tables WHERE table_schema = "
                  "'outbound_request_store' AND table_name = 'dedup_tombstone'") == "0");
}

TEST_CASE("request store[pg]: enqueue stores one pending request the database timestamps",
          "[pg][outbound_request]") {
    Fixture f;
    auto req = make("order-1");
    req.ttl = std::chrono::seconds{3600};
    const auto out = f.store->enqueue(req);
    REQUIRE(out.has_value());
    CHECK_FALSE(out->existing);
    CHECK(out->state == S::Pending);
    const auto rec = f.store->get(out->id);
    REQUIRE(rec.has_value());
    CHECK(rec->id == out->id);
    CHECK(rec->state == S::Pending);
    CHECK(rec->connection_id == 7);
    CHECK(rec->pack == "example_api");
    CHECK(rec->pack_version == 1);
    CHECK(rec->pack_digest_hex == to_hex(req.pack_digest));
    CHECK(rec->definition_id == "create_record");
    CHECK(rec->submitter == "alice");
    CHECK(rec->namespace_key_hex == to_hex(req.namespace_key));
    CHECK(rec->payload_digest_hex == to_hex(req.payload_digest));
    CHECK(rec->caller_key == "order-1");
    CHECK(rec->body_bytes == 10);
    CHECK(rec->generation == 1);
    CHECK(rec->attempt_no == 0);
    CHECK_FALSE(rec->attempt_token.has_value());
    CHECK_FALSE(rec->claim_expires_at_ms.has_value());
    CHECK_FALSE(rec->audit_owed);
    CHECK_FALSE(rec->outcome_reason.has_value());
    CHECK_FALSE(rec->variables.has_value());
    CHECK(rec->expires_at_ms - rec->created_at_ms == 3600 * 1000);
    CHECK(rec->next_attempt_at_ms == rec->created_at_ms);
    // The times are the database's: within a few seconds of its own clock.
    CHECK(f.value("SELECT abs(extract(epoch from now() - created_at)) < 5 FROM "
                  "outbound_request_store.request") == "t");
    const auto with_vars = f.store->get(out->id, true);
    REQUIRE(with_vars.has_value());
    CHECK(with_vars->variables == req.variables); // exact bytes, NUL included
}

TEST_CASE("request store[pg]: the default lifetime is applied", "[pg][outbound_request]") {
    Fixture f;
    const auto out = f.store->enqueue(make(std::nullopt));
    REQUIRE(out.has_value());
    const auto rec = f.store->get(out->id);
    REQUIRE(rec.has_value());
    CHECK(rec->expires_at_ms - rec->created_at_ms == 24 * 3600 * 1000);
    CHECK_FALSE(rec->caller_key.has_value());
    auto bad = make("x");
    bad.ttl = std::chrono::seconds{0};
    CHECK(error_of(f.store->enqueue(bad)) == Err::BadTtl);
    bad.ttl = kMaxTtl + std::chrono::seconds{1};
    CHECK(error_of(f.store->enqueue(bad)) == Err::BadTtl);
    CHECK(f.count() == "1");
}

TEST_CASE("request store[pg]: the same key and payload returns the first request",
          "[pg][outbound_request]") {
    Fixture f;
    const auto first = f.store->enqueue(make("k1"));
    REQUIRE(first.has_value());
    const auto again = f.store->enqueue(make("k1"));
    REQUIRE(again.has_value());
    CHECK(again->existing);
    CHECK(again->id == first->id);
    CHECK(f.count() == "1");
    // Whatever its state: an expired first request still answers.
    f.sql("UPDATE outbound_request_store.request SET state = 'expired', outcome_reason = 'x'");
    const auto late = f.store->enqueue(make("k1"));
    REQUIRE(late.has_value());
    CHECK(late->existing);
    CHECK(late->state == S::Expired);
    CHECK(f.count() == "1");
}

TEST_CASE("request store[pg]: the same key with another payload is a conflict",
          "[pg][outbound_request]") {
    Fixture f;
    REQUIRE(f.store->enqueue(make("k1", "alice", "one")).has_value());
    CHECK(error_of(f.store->enqueue(make("k1", "alice", "two"))) == Err::KeyConflict);
    CHECK(f.count() == "1");
}

TEST_CASE("request store[pg]: two submitters may use the same key", "[pg][outbound_request]") {
    Fixture f;
    const auto a = f.store->enqueue(make("k1", "alice"));
    const auto b = f.store->enqueue(make("k1", "bob"));
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK_FALSE(b->existing);
    CHECK(a->id != b->id);
    CHECK(f.count() == "2");
}

TEST_CASE("request store[pg]: requests with no caller key never collide",
          "[pg][outbound_request]") {
    Fixture f;
    const auto a = f.store->enqueue(make(std::nullopt));
    const auto b = f.store->enqueue(make(std::nullopt));
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK_FALSE(b->existing);
    CHECK(f.count() == "2");
}

TEST_CASE("request store[pg]: concurrent enqueues of one key make one row",
          "[pg][outbound_request]") {
    Fixture f(16);
    constexpr int kThreads = 12;
    std::atomic<int> fresh{0};
    std::atomic<int> existing{0};
    std::atomic<int> other{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; ++i) {
        threads.emplace_back([&] {
            const auto out = f.store->enqueue(make("race"));
            if (!out)
                ++other;
            else if (out->existing)
                ++existing;
            else
                ++fresh;
        });
    }
    for (auto& t : threads)
        t.join();
    CHECK(fresh == 1);
    CHECK(existing == kThreads - 1);
    CHECK(other == 0);
    CHECK(f.count() == "1");
}

TEST_CASE("request store[pg]: the queue cap by count holds under concurrency",
          "[pg][outbound_request]") {
    Fixture f(16);
    f.sql(bulk_insert(kMaxQueuedRequests - 5, "pending", 1));
    constexpr int kThreads = 16;
    std::atomic<int> accepted{0};
    std::atomic<int> full{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; ++i) {
        threads.emplace_back([&, i] {
            const auto out = f.store->enqueue(make("cap-" + std::to_string(i)));
            if (out)
                ++accepted;
            else if (out.error() == Err::QueueFull)
                ++full;
        });
    }
    for (auto& t : threads)
        t.join();
    CHECK(accepted == 5);
    CHECK(full == kThreads - 5);
    CHECK(f.count("state = 'pending'") == std::to_string(kMaxQueuedRequests));
}

TEST_CASE("request store[pg]: the queue cap by bytes holds under concurrency",
          "[pg][outbound_request]") {
    Fixture f(16);
    f.sql(bulk_insert(1, "pending", kMaxQueuedBytes - 100));
    constexpr int kThreads = 8;
    std::atomic<int> accepted{0};
    std::atomic<int> full{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; ++i) {
        threads.emplace_back([&, i] {
            const auto out = f.store->enqueue(make("b-" + std::to_string(i), "alice", "p", 60));
            if (out)
                ++accepted;
            else if (out.error() == Err::QueueFull)
                ++full;
        });
    }
    for (auto& t : threads)
        t.join();
    CHECK(accepted == 1); // 60 fits in the 100 left, a second 60 does not
    CHECK(full == kThreads - 1);
    CHECK(f.value("SELECT sum(body_bytes) FROM outbound_request_store.request") ==
          std::to_string(kMaxQueuedBytes - 100 + 60));
}

TEST_CASE("request store[pg]: the cap counts the four queued states and no other",
          "[pg][outbound_request]") {
    Fixture f;
    for (const char* state : {"delivered", "dead", "cancelled", "expired", "abandoned"})
        f.sql(bulk_insert(2000, state, 1, state));
    // 10,000 finished requests do not fill the queue.
    REQUIRE(f.count() == "10000");
    CHECK(f.store->enqueue(make("fits")).has_value());
    for (const char* state : {"sending", "retry_wait", "needs_resolution"}) {
        Fixture g;
        g.sql(bulk_insert(kMaxQueuedRequests, state, 1, state));
        CHECK(error_of(g.store->enqueue(make("full"))) == Err::QueueFull);
    }
}

TEST_CASE("request store[pg]: an idempotent retry is answered even when the queue is full",
          "[pg][outbound_request]") {
    Fixture f;
    const auto first = f.store->enqueue(make("again"));
    REQUIRE(first.has_value());
    f.sql(bulk_insert(kMaxQueuedRequests, "pending", 1));
    const auto retry = f.store->enqueue(make("again"));
    REQUIRE(retry.has_value());
    CHECK(retry->existing);
    CHECK(retry->id == first->id);
    CHECK(error_of(f.store->enqueue(make("new-key"))) == Err::QueueFull);
    CHECK(error_of(f.store->enqueue(make("again", "alice", "different"))) == Err::KeyConflict);
}

TEST_CASE("request store[pg]: expire_due expires only unsent due requests",
          "[pg][outbound_request]") {
    Fixture f;
    std::vector<std::string> ids;
    for (int i = 0; i < 6; ++i)
        ids.push_back(f.store->enqueue(make("e" + std::to_string(i))).value().id);
    const auto set = [&](const std::string& id, const std::string& assign) {
        f.sql("UPDATE outbound_request_store.request SET " + assign + " WHERE id = '" + id + "'");
    };
    const std::string past =
        "created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'";
    set(ids[0], past);                            // pending, due
    set(ids[1], past + ", state = 'retry_wait'"); // retry_wait, due
    set(ids[2], past + ", state = 'sending', attempt_token = gen_random_uuid(), "
                       "claim_expires_at = now() + interval '1 minute'"); // claimed, due
    set(ids[3], past + ", state = 'needs_resolution'");                   // waiting for an operator
    set(ids[4], past + ", state = 'delivered', outcome_reason = 'delivered'");
    // ids[5] stays pending and not due.
    auto expired = f.store->expire_due(100);
    REQUIRE(expired.has_value());
    std::sort(expired->begin(), expired->end());
    std::vector<std::string> want{ids[0], ids[1]};
    std::sort(want.begin(), want.end());
    CHECK(*expired == want);
    CHECK(f.store->get(ids[0]).value().state == S::Expired);
    CHECK(f.store->get(ids[0]).value().outcome_reason == "expired_unsent");
    CHECK(f.store->get(ids[1]).value().state == S::Expired);
    CHECK(f.store->get(ids[2]).value().state == S::Sending);
    CHECK(f.store->get(ids[3]).value().state == S::NeedsResolution);
    CHECK(f.store->get(ids[4]).value().state == S::Delivered);
    CHECK(f.store->get(ids[5]).value().state == S::Pending);
    // Nothing left to do, and no attempt row was written.
    CHECK(f.store->expire_due(100).value().empty());
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.attempt") == "0");
}

TEST_CASE("request store[pg]: expire_due keeps the reason of an owed audit row",
          "[pg][outbound_request]") {
    Fixture f;
    std::vector<std::string> ids;
    for (int i = 0; i < 3; ++i)
        ids.push_back(f.store->enqueue(make("o" + std::to_string(i))).value().id);
    const std::string past =
        "created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'";
    const auto set = [&](const std::string& id, const std::string& assign) {
        f.sql("UPDATE outbound_request_store.request SET " + assign + " WHERE id = '" + id + "'");
    };
    set(ids[0], past + ", state = 'retry_wait', outcome_reason = 'http_503', audit_owed = true");
    set(ids[1], past + ", state = 'retry_wait', outcome_reason = 'http_503'");
    set(ids[2], past + ", audit_owed = true"); // pending: no stored reason
    REQUIRE(f.store->expire_due(100).value().size() == 3);
    const auto owed = f.store->get(ids[0]).value();
    CHECK(owed.state == S::Expired);
    CHECK(owed.outcome_reason == "http_503"); // kept: the flag is set
    CHECK(owed.audit_owed);
    CHECK(f.store->get(ids[1]).value().state == S::Expired);
    CHECK(f.store->get(ids[1]).value().outcome_reason == "expired_unsent"); // replaced
    CHECK(f.store->get(ids[2]).value().state == S::Expired);
    CHECK(f.store->get(ids[2]).value().outcome_reason == "expired_unsent");
}

TEST_CASE("request store[pg]: expire_due honours its limit and runs again",
          "[pg][outbound_request]") {
    Fixture f;
    f.sql(bulk_insert(5, "pending", 1));
    f.sql("UPDATE outbound_request_store.request SET created_at = now() - interval '2 hours', "
          "expires_at = now() - interval '1 hour'");
    CHECK(f.store->expire_due(2).value().size() == 2);
    CHECK(f.store->expire_due(2).value().size() == 2);
    CHECK(f.store->expire_due(2).value().size() == 1);
    CHECK(f.store->expire_due(2).value().empty());
    CHECK(f.count("state = 'expired'") == "5");
}

TEST_CASE("request store[pg]: reads", "[pg][outbound_request]") {
    Fixture f;
    const auto a = f.store->enqueue(make("r1"));
    const auto b = f.store->enqueue(make("r2"));
    const auto c = f.store->enqueue(make("r3"));
    REQUIRE((a && b && c));
    CHECK(error_of(f.store->get("not-a-uuid")) == Err::BadId);
    CHECK(error_of(f.store->get("00000000-0000-0000-0000-000000000000")) == Err::NotFound);
    const auto list = f.store->list_by_state(S::Pending, 2);
    REQUIRE(list.has_value());
    REQUIRE(list->size() == 2);
    CHECK(list->at(0).id == a->id);
    CHECK(list->at(1).id == b->id);
    CHECK_FALSE(list->at(0).variables.has_value());
    CHECK(f.store->list_by_state(S::Delivered, 10).value().empty());
    CHECK(error_of(f.store->list_by_state(S::kCount, 10)) == Err::DbError);
    f.sql("UPDATE outbound_request_store.request SET body_bytes = 40");
    const auto counts = f.store->count_queue();
    REQUIRE(counts.has_value());
    CHECK(counts->by_state[static_cast<std::size_t>(S::Pending)] == 3);
    CHECK(counts->queued_requests() == 3);
    CHECK(counts->queued_bytes == 120);
}

TEST_CASE("request store[pg]: a read that fails on a database error is counted",
          "[pg][outbound_request]") {
    Fixture f;
    const auto a = f.store->enqueue(make("d1"));
    REQUIRE(a.has_value());
    const auto degrades = [&](const char* reason) {
        return f.metrics.counter(kDegrade, {{"reason", reason}}).value();
    };
    CHECK(degrades("query_error") == 0);
    f.sql("DROP TABLE outbound_request_store.attempt;"
          "DROP TABLE outbound_request_store.request");
    CHECK(error_of(f.store->get(a->id)) == Err::DbError);
    CHECK(degrades("query_error") == 1);
    CHECK(error_of(f.store->list_by_state(S::Pending, 10)) == Err::DbError);
    CHECK(degrades("query_error") == 2);
    CHECK(error_of(f.store->count_queue()) == Err::DbError);
    CHECK(degrades("query_error") == 3);
    CHECK(degrades("store_not_open") == 0);
    CHECK(degrades("pool_acquire_timeout") == 0);
}

TEST_CASE("request store[pg]: metrics follow the queue", "[pg][outbound_request]") {
    Fixture f;
    REQUIRE(f.store->enqueue(make("m1", "alice", "p", 25)).has_value());
    REQUIRE(f.store->enqueue(make("m1", "alice", "p", 25)).has_value()); // existing: not counted
    CHECK(
        f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "pending"}}).value() ==
        1);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", "pending"}}).value() == 1);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_bytes").value() == 25);
    f.sql("UPDATE outbound_request_store.request SET created_at = now() - interval '2 hours', "
          "expires_at = now() - interval '1 hour'");
    REQUIRE(f.store->expire_due(10).value().size() == 1);
    CHECK(
        f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "expired"}}).value() ==
        1);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", "pending"}}).value() == 0);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", "expired"}}).value() == 1);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_bytes").value() == 0);
    const std::string text = f.metrics.serialize();
    CHECK(text.find("connection") == std::string::npos);
    CHECK(text.find("definition") == std::string::npos);
}

TEST_CASE("request store[pg]: the constraints refuse an impossible row", "[pg][outbound_request]") {
    Fixture f;
    // A row that is valid but for what `cols` and `vals` add; state is `pending` unless they set
    // it, so a refusal is the named constraint's and not a missing state.
    const auto insert = [&](std::string cols, std::string vals) {
        if (cols.find("state") == std::string::npos) {
            cols += ", state";
            vals += ", 'pending'";
        }
        return "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
               "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
               "body_bytes, expires_at" +
               cols +
               ") VALUES (1, 'p', 1, decode(repeat('00', 32), "
               "'hex'), 'd', 's', decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), "
               "'hex'), '\\x00', 1, now() + interval '1 day'" +
               vals + ")";
    };
    // The control: a plain pending row is accepted.
    CHECK_FALSE(sql_refused(f.dsn(), insert("", "")));
    // sending needs both a token and a claim time, and only sending has them.
    CHECK(sql_refused(f.dsn(), insert(", state", ", 'sending'")));
    CHECK(sql_refused(f.dsn(), insert(", state, attempt_token", ", 'sending', gen_random_uuid()")));
    CHECK(sql_refused(f.dsn(), insert(", state, attempt_token, claim_expires_at",
                                      ", 'pending', gen_random_uuid(), now()")));
    CHECK_FALSE(sql_refused(f.dsn(), insert(", state, attempt_token, claim_expires_at",
                                            ", 'sending', gen_random_uuid(), now()")));
    // A finished request says why.
    for (const char* s : {"delivered", "dead", "cancelled", "expired", "abandoned"}) {
        CHECK(sql_refused(f.dsn(), insert(", state", std::string{", '"} + s + "'")));
        CHECK_FALSE(sql_refused(
            f.dsn(), insert(", state, outcome_reason", std::string{", '"} + s + "', 'why'")));
    }
    // An unknown state, a bad key, a short digest, an oversized variable block, a request that
    // expires before it was made.
    CHECK(sql_refused(f.dsn(), insert(", state", ", 'weird'")));
    CHECK(sql_refused(f.dsn(), insert(", caller_key", ", 'has space'")));
    CHECK(sql_refused(f.dsn(), insert(", caller_key", ", ''")));
    CHECK(sql_refused(f.dsn(), insert(", caller_key", ", '" + std::string(129, 'k') + "'")));
    CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET payload_digest = "
                               "decode('00', 'hex')"));
    // Both updates reach rows: the control row above is in the table, so 262145 octets are
    // refused by the CHECK and 262144 are accepted.
    CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET variables = "
                               "decode(repeat('00', 262145), 'hex')"));
    CHECK_FALSE(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET variables = "
                                     "decode(repeat('00', 262144), 'hex')"));
    CHECK(sql_refused(f.dsn(), insert(", created_at", ", now() + interval '2 days'")));
    // The unique anchor: one first request per namespace and key.
    CHECK_FALSE(sql_refused(f.dsn(), insert(", caller_key", ", 'dup'")));
    CHECK(sql_refused(f.dsn(), insert(", caller_key", ", 'dup'")));
}

TEST_CASE("request store[pg]: the attempt table is evidence of one attempt",
          "[pg][outbound_request]") {
    Fixture f;
    const auto out = f.store->enqueue(make("a1"));
    REQUIRE(out.has_value());
    const std::string id = out->id;
    // No row without a request.
    CHECK(sql_refused(f.dsn(), "INSERT INTO outbound_request_store.attempt (request_id, "
                               "attempt_token, attempt_no) VALUES (gen_random_uuid(), "
                               "gen_random_uuid(), 1)"));
    f.sql("INSERT INTO outbound_request_store.attempt (request_id, attempt_token, attempt_no) "
          "VALUES ('" +
          id + "', '00000000-0000-0000-0000-000000000001', 1)");
    // One row per (request, token).
    CHECK(sql_refused(f.dsn(), "INSERT INTO outbound_request_store.attempt (request_id, "
                               "attempt_token, attempt_no) VALUES ('" +
                                   id + "', '00000000-0000-0000-0000-000000000001', 2)"));
    // A result comes with its time, and only with it.
    CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.attempt SET result = 'x'"));
    CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.attempt SET settled_at = now()"));
    CHECK_FALSE(sql_refused(f.dsn(), "UPDATE outbound_request_store.attempt SET result = 'x', "
                                     "settled_at = now()"));
    CHECK(f.value("SELECT late_result FROM outbound_request_store.attempt") == "f");
    CHECK(f.value("SELECT audit_owed FROM outbound_request_store.request") == "f");
    // The partial index answers the reconciler's question without a scan of finished rows.
    CHECK(f.value("SELECT indexdef LIKE '%WHERE audit_owed%' FROM pg_indexes WHERE indexname = "
                  "'request_audit_owed_idx'") == "t");
}

TEST_CASE("request store[pg]: a damaged schema leaves the store closed", "[pg][outbound_request]") {
    struct Damage {
        const char* name;
        const char* sql;
    };
    const std::vector<Damage> damages = {
        {"a dropped column", "ALTER TABLE outbound_request_store.request DROP COLUMN audit_owed"},
        {"a column of another type",
         "ALTER TABLE outbound_request_store.request ALTER COLUMN body_bytes TYPE bigint"},
        {"a dropped unique anchor",
         "ALTER TABLE outbound_request_store.request DROP CONSTRAINT request_caller_key_unique"},
        {"a dropped id default",
         "ALTER TABLE outbound_request_store.request ALTER COLUMN id DROP DEFAULT"},
        {"a dropped partial index", "DROP INDEX outbound_request_store.request_audit_owed_idx"},
        {"a dropped attempt column",
         "ALTER TABLE outbound_request_store.attempt DROP COLUMN late_result"},
        {"a view in place of the table",
         "ALTER TABLE outbound_request_store.attempt RENAME TO attempt_t;"
         "CREATE VIEW outbound_request_store.attempt AS SELECT * FROM "
         "outbound_request_store.attempt_t"},
        {"a missing table", "DROP TABLE outbound_request_store.attempt"},
    };
    for (const auto& damage : damages) {
        INFO(damage.name);
        Fixture f;
        f.sql(damage.sql);
        OutboundRequestStore reopened{*f.pool};
        CHECK_FALSE(reopened.is_open());
        CHECK(error_of(reopened.enqueue(make("x"))) == Err::Unavailable);
    }
}

TEST_CASE("request store[pg]: enqueue gives up when the enqueue lock is held",
          "[pg][outbound_request]") {
    Fixture f;
    // Another session holds the lock the way a slow enqueue would.
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult lock{
        PQexec(holder.get(),
               "SELECT pg_advisory_lock(hashtextextended('outbound_request_store:enqueue', 0))")};
    REQUIRE(lock.ok());
    const auto begun = std::chrono::steady_clock::now();
    const auto out = f.store->enqueue(make("busy"));
    const auto waited = std::chrono::steady_clock::now() - begun;
    REQUIRE_FALSE(out.has_value());
    CHECK(error_of(out) == Err::Busy);
    CHECK(waited >= std::chrono::milliseconds{1500});
    CHECK(waited < std::chrono::seconds{4});
    CHECK(f.count() == "0");
    PgResult unlock{
        PQexec(holder.get(),
               "SELECT pg_advisory_unlock(hashtextextended('outbound_request_store:enqueue', 0))")};
    REQUIRE(unlock.ok());
    CHECK(f.store->enqueue(make("busy")).has_value());
    // The lock is a transaction lock of the enqueue only: reads and expiry never take it.
    PgResult relock{
        PQexec(holder.get(),
               "SELECT pg_advisory_lock(hashtextextended('outbound_request_store:enqueue', 0))")};
    REQUIRE(relock.ok());
    CHECK(f.store->count_queue().has_value());
    CHECK(f.store->expire_due(10).has_value());
}

TEST_CASE("request store[pg]: no request value reaches the log", "[pg][outbound_request]") {
    Fixture f;
    std::ostringstream captured;
    auto sink = std::make_shared<spdlog::sinks::ostream_sink_mt>(captured);
    auto logger = std::make_shared<spdlog::logger>("outbound_request_leak", sink);
    logger->set_level(spdlog::level::trace);
    auto previous = spdlog::default_logger();
    spdlog::set_default_logger(logger);
    // Break the schema under the open store so every statement fails.
    f.sql("DROP TABLE outbound_request_store.attempt; DROP TABLE outbound_request_store.request");
    auto req = make("secret-caller-key", "secret-submitter", "secret-payload-text");
    CHECK(error_of(f.store->enqueue(req)) == Err::DbError);
    CHECK(error_of(f.store->get("11111111-2222-3333-4444-555555555555")) == Err::DbError);
    CHECK(error_of(f.store->list_by_state(S::Pending, 5)) == Err::DbError);
    CHECK(error_of(f.store->expire_due(5)) == Err::DbError);
    spdlog::set_default_logger(previous);
    const std::string log = captured.str();
    CHECK_FALSE(log.empty());
    CHECK(log.find("secret-caller-key") == std::string::npos);
    CHECK(log.find("secret-submitter") == std::string::npos);
    CHECK(log.find("secret-payload-text") == std::string::npos);
    CHECK(log.find(to_hex(req.payload_digest)) == std::string::npos);
}
