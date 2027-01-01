/**
 * test_outbound_request_store.cpp -- PR 1.5 (outbound REST engine): the Postgres request store
 * (outbound_request_store.hpp): schema and its constraints, the schema probe, enqueue (dedup, the
 * global cap under concurrency, bounded waits), expire_due, reads, metrics and a scan for leaked
 * request values in the log. PR 1.10 adds migration 3 (the dedup tombstone, the trigger that
 * writes it inside a delete, the cascade of attempts, the prune index), the key answer from a
 * tombstone and the schema probe's refusals for each of those. It also covers migration 4 (the
 * payload-drop marker, its CHECK and its partial index), the pinned text of migration 3 and the
 * split of the gauge refresh: a write re-reads only the queued states. PR 2.3 adds migration 5 (the
 * ordering key); its cases are in test_outbound_request_store_ordering.cpp, and this file holds the
 * queue-cap cases for a keyed `dead` request and the upgrade of a store from before it.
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
#include <format>
#include <limits>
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
using yuzu::test::cancel_now;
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
constexpr const char* kOldestDue = "yuzu_server_outbound_oldest_due_age_seconds";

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
    CHECK(error_of(store.get("11111111-2222-3333-4444-555555555555", RequestReadScope::all())) ==
          Err::Unavailable);
    CHECK(error_of(store.list_by_state(S::Pending, 10)) == Err::Unavailable);
    CHECK(error_of(store.count_queue()) == Err::Unavailable);
    CHECK(error_of(store.expire_due(10)) == Err::Unavailable);
    // The closed label sets are pre-seeded, one series per state, at zero.
    const std::string text = metrics.serialize();
    for (std::size_t i = 0; i < kRequestStateCount; ++i)
        CHECK(text.find("yuzu_server_outbound_requests_total{state=\"" +
                        std::string{state_name(static_cast<S>(i))} + "\"} 0") != std::string::npos);
    // The oldest-due-age gauge is registered and described at zero before anything is read.
    CHECK(text.find(std::string{"# TYPE "} + kOldestDue + " gauge") != std::string::npos);
    CHECK(metrics.gauge(kOldestDue).value() == 0);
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
    // The retention tables exist and are empty.
    CHECK(f.value("SELECT count(*) FROM information_schema.tables WHERE table_schema = "
                  "'outbound_request_store' AND table_type = 'BASE TABLE' AND table_name IN "
                  "('dedup_tombstone','retention_meta')") == "2");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.dedup_tombstone") == "0");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.retention_meta") == "0");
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
    const auto rec = f.store->get(out->id, RequestReadScope::all());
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
    const auto with_vars = f.store->get(out->id, RequestReadScope::all(), true);
    REQUIRE(with_vars.has_value());
    CHECK(with_vars->variables == req.variables); // exact bytes, NUL included
}

TEST_CASE("request store[pg]: the default lifetime is applied", "[pg][outbound_request]") {
    Fixture f;
    const auto out = f.store->enqueue(make(std::nullopt));
    REQUIRE(out.has_value());
    const auto rec = f.store->get(out->id, RequestReadScope::all());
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
    CHECK(f.store->get(ids[0], RequestReadScope::all()).value().state == S::Expired);
    CHECK(f.store->get(ids[0], RequestReadScope::all()).value().outcome_reason == "expired_unsent");
    CHECK(f.store->get(ids[1], RequestReadScope::all()).value().state == S::Expired);
    CHECK(f.store->get(ids[2], RequestReadScope::all()).value().state == S::Sending);
    CHECK(f.store->get(ids[3], RequestReadScope::all()).value().state == S::NeedsResolution);
    CHECK(f.store->get(ids[4], RequestReadScope::all()).value().state == S::Delivered);
    CHECK(f.store->get(ids[5], RequestReadScope::all()).value().state == S::Pending);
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
    const auto owed = f.store->get(ids[0], RequestReadScope::all()).value();
    CHECK(owed.state == S::Expired);
    CHECK(owed.outcome_reason == "http_503"); // kept: the flag is set
    CHECK(owed.audit_owed);
    CHECK(f.store->get(ids[1], RequestReadScope::all()).value().state == S::Expired);
    CHECK(f.store->get(ids[1], RequestReadScope::all()).value().outcome_reason ==
          "expired_unsent"); // replaced
    CHECK(f.store->get(ids[2], RequestReadScope::all()).value().state == S::Expired);
    CHECK(f.store->get(ids[2], RequestReadScope::all()).value().outcome_reason == "expired_unsent");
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
    CHECK(error_of(f.store->get("not-a-uuid", RequestReadScope::all())) == Err::BadId);
    CHECK(error_of(f.store->get("00000000-0000-0000-0000-000000000000", RequestReadScope::all())) ==
          Err::NotFound);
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
    CHECK(error_of(f.store->get(a->id, RequestReadScope::all())) == Err::DbError);
    CHECK(degrades("query_error") == 1);
    CHECK(error_of(f.store->list_by_state(S::Pending, 10)) == Err::DbError);
    CHECK(degrades("query_error") == 2);
    CHECK(error_of(f.store->count_queue()) == Err::DbError);
    CHECK(degrades("query_error") == 3);
    CHECK(error_of(f.store->oldest_audit_owed_age_seconds()) == Err::DbError);
    CHECK(degrades("query_error") == 4);
    CHECK(degrades("store_not_open") == 0);
    CHECK(degrades("pool_acquire_timeout") == 0);
}

TEST_CASE("request store: a closed store answers the per-connection count as unavailable",
          "[outbound_request]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    CHECK(error_of(store.count_by_connection()) == Err::Unavailable);
    CHECK(metrics.counter(kDegrade, {{"reason", "store_not_open"}}).value() == 1);
    CHECK(error_of(store.count_by_connection()) == Err::Unavailable);
    CHECK(metrics.counter(kDegrade, {{"reason", "store_not_open"}}).value() == 2);
}

TEST_CASE("request store: a closed store answers the oldest-owed read as unavailable and counts it",
          "[outbound_request]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    CHECK(error_of(store.oldest_audit_owed_age_seconds()) == Err::Unavailable);
    CHECK(metrics.counter(kDegrade, {{"reason", "store_not_open"}}).value() == 1);
}

TEST_CASE("request store[pg]: the per-connection count of an empty table is empty",
          "[pg][outbound_request]") {
    Fixture f;
    const auto counts = f.store->count_by_connection();
    REQUIRE(counts.has_value());
    CHECK(counts->empty());
    // Ended requests alone leave it empty too.
    f.sql(bulk_insert(3, "delivered", 1, "ended-only"));
    const auto still = f.store->count_by_connection();
    REQUIRE(still.has_value());
    CHECK(still->empty());
}

TEST_CASE("request store[pg]: the per-connection count has each queued state and no ended one",
          "[pg][outbound_request]") {
    Fixture f;
    // Connection 12 is seeded before connection 11, so the order of the answer is the store's.
    f.sql(bulk_insert(1, "pending", 1, "c12-pending"));
    f.sql(bulk_insert(6, "dead", 1, "c12-dead"));
    f.sql("UPDATE outbound_request_store.request SET connection_id = 12 "
          "WHERE submitter LIKE 'c12-%'");
    struct Seed {
        const char* state;
        int n;
    };
    for (const Seed& seed : {Seed{"pending", 3}, Seed{"sending", 2}, Seed{"retry_wait", 4},
                             Seed{"needs_resolution", 5}, Seed{"delivered", 7}, Seed{"dead", 1},
                             Seed{"cancelled", 2}, Seed{"expired", 3}, Seed{"abandoned", 4}})
        f.sql(bulk_insert(seed.n, seed.state, 1, std::string{"c11-"} + seed.state));
    f.sql("UPDATE outbound_request_store.request SET connection_id = 11 "
          "WHERE submitter LIKE 'c11-%'");
    // A connection with ended requests only has no row.
    f.sql(bulk_insert(4, "delivered", 1, "c13-delivered"));
    f.sql("UPDATE outbound_request_store.request SET connection_id = 13 "
          "WHERE submitter LIKE 'c13-%'");
    // Two requests through the real enqueue path, on connection 7.
    REQUIRE(f.store->enqueue(make("pc1")).has_value());
    REQUIRE(f.store->enqueue(make("pc2")).has_value());

    const auto counts = f.store->count_by_connection();
    REQUIRE(counts.has_value());
    REQUIRE(counts->size() == 3);
    CHECK(counts->at(0).connection_id == 7);
    CHECK(counts->at(0).depth.pending == 2);
    CHECK(counts->at(0).depth.total() == 2);
    CHECK(counts->at(1).connection_id == 11);
    CHECK(counts->at(1).depth.pending == 3);
    CHECK(counts->at(1).depth.sending == 2);
    CHECK(counts->at(1).depth.retry_wait == 4);
    CHECK(counts->at(1).depth.needs_resolution == 5);
    CHECK(counts->at(1).depth.total() == 14);
    CHECK(counts->at(2).connection_id == 12);
    CHECK(counts->at(2).depth.pending == 1);
    CHECK(counts->at(2).depth.sending == 0);
    CHECK(counts->at(2).depth.retry_wait == 0);
    CHECK(counts->at(2).depth.needs_resolution == 0);
    // The read changed nothing and agrees with the global count.
    CHECK(f.store->count_queue().value().queued_requests() == 2 + 14 + 1);
}

TEST_CASE("request store[pg]: a failed per-connection count is a counted database error",
          "[pg][outbound_request]") {
    Fixture f;
    REQUIRE(f.store->enqueue(make("pf1")).has_value());
    const auto degrades = [&](const char* reason) {
        return f.metrics.counter(kDegrade, {{"reason", reason}}).value();
    };
    CHECK(f.store->count_by_connection().has_value());
    CHECK(degrades("query_error") == 0);
    f.sql("DROP TABLE outbound_request_store.attempt;"
          "DROP TABLE outbound_request_store.request");
    CHECK(error_of(f.store->count_by_connection()) == Err::DbError);
    CHECK(degrades("query_error") == 1);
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
    // The write re-reads the queued states only: the queued gauges follow it at once and the
    // gauge of the ended state follows the periodic refresh.
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", "pending"}}).value() == 0);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", "expired"}}).value() == 0);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_bytes").value() == 0);
    f.store->refresh_depth_gauges();
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", "expired"}}).value() == 1);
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
        {"a dropped list index", "DROP INDEX outbound_request_store.request_list_idx"},
        {"a dropped token id column",
         "ALTER TABLE outbound_request_store.request DROP COLUMN token_id"},
        {"a dropped attempt column",
         "ALTER TABLE outbound_request_store.attempt DROP COLUMN late_result"},
        {"a view in place of the table",
         "ALTER TABLE outbound_request_store.attempt RENAME TO attempt_t;"
         "CREATE VIEW outbound_request_store.attempt AS SELECT * FROM "
         "outbound_request_store.attempt_t"},
        {"a missing table", "DROP TABLE outbound_request_store.attempt"},
        {"a dropped tombstone column",
         "ALTER TABLE outbound_request_store.dedup_tombstone DROP COLUMN pruned_at_ms"},
        {"a tombstone column of another type",
         "ALTER TABLE outbound_request_store.dedup_tombstone ALTER COLUMN request_id TYPE text"},
        {"a missing retention_meta table", "DROP TABLE outbound_request_store.retention_meta"},
        {"a dropped tombstone primary key",
         "ALTER TABLE outbound_request_store.dedup_tombstone DROP CONSTRAINT "
         "dedup_tombstone_pkey"},
        {"a dropped prune index", "DROP INDEX outbound_request_store.request_prune_idx"},
        {"a dropped payload drop column",
         "ALTER TABLE outbound_request_store.request DROP COLUMN payload_dropped_at"},
        {"a payload drop column of another type",
         "ALTER TABLE outbound_request_store.request DROP COLUMN payload_dropped_at CASCADE;"
         "ALTER TABLE outbound_request_store.request ADD COLUMN payload_dropped_at BIGINT"},
        {"a dropped payload drop index",
         "DROP INDEX outbound_request_store.request_payload_drop_idx"},
        {"a dropped payload drop check",
         "ALTER TABLE outbound_request_store.request DROP CONSTRAINT "
         "request_payload_drop_needs_end"},
        {"a payload drop check that was never validated",
         "ALTER TABLE outbound_request_store.request DROP CONSTRAINT "
         "request_payload_drop_needs_end;"
         "ALTER TABLE outbound_request_store.request ADD CONSTRAINT "
         "request_payload_drop_needs_end CHECK (payload_dropped_at IS NULL OR state IN "
         "('delivered','dead','cancelled','expired','abandoned')) NOT VALID"},
        {"an attempt foreign key that does not cascade",
         "ALTER TABLE outbound_request_store.attempt DROP CONSTRAINT attempt_request_id_fkey;"
         "ALTER TABLE outbound_request_store.attempt ADD CONSTRAINT attempt_request_id_fkey "
         "FOREIGN KEY (request_id) REFERENCES outbound_request_store.request(id)"},
        {"a dropped tombstone trigger",
         "DROP TRIGGER request_keep_tombstone ON outbound_request_store.request"},
        {"a disabled tombstone trigger",
         "ALTER TABLE outbound_request_store.request DISABLE TRIGGER request_keep_tombstone"},
        {"a tombstone trigger that runs after the delete",
         "DROP TRIGGER request_keep_tombstone ON outbound_request_store.request;"
         "CREATE TRIGGER request_keep_tombstone AFTER DELETE ON outbound_request_store.request "
         "FOR EACH ROW EXECUTE FUNCTION outbound_request_store.request_keep_tombstone()"},
        {"a tombstone trigger that skips rows by a WHEN clause",
         "DROP TRIGGER request_keep_tombstone ON outbound_request_store.request;"
         "CREATE TRIGGER request_keep_tombstone BEFORE DELETE ON outbound_request_store.request "
         "FOR EACH ROW WHEN (OLD.state = 'delivered') EXECUTE FUNCTION "
         "outbound_request_store.request_keep_tombstone()"},
        {"a tombstone trigger that fires once for the statement",
         "DROP TRIGGER request_keep_tombstone ON outbound_request_store.request;"
         "CREATE TRIGGER request_keep_tombstone BEFORE DELETE ON outbound_request_store.request "
         "FOR EACH STATEMENT EXECUTE FUNCTION outbound_request_store.request_keep_tombstone()"},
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
    CHECK(error_of(f.store->get("11111111-2222-3333-4444-555555555555", RequestReadScope::all())) ==
          Err::DbError);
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

// --- PR 1.8: list, key lookup, caps, token id, repair flag ---------------------------------------

TEST_CASE("request store: the 1.8 reads and writes refuse on a store that did not open",
          "[outbound_request][outbound_submit]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    const std::string id = "11111111-2222-3333-4444-555555555555";
    CHECK(error_of(store.list(RequestReadScope::all(), {}, std::nullopt, 10)) == Err::Unavailable);
    CHECK(error_of(store.find_by_key(*sha256_bytes("ns"), "key")) == Err::Unavailable);
    CHECK(error_of(store.has_room("alice", 1)) == Err::Unavailable);
    CHECK(error_of(store.mark_audit_owed(id)) == Err::Unavailable);
    CHECK(error_of(store.mark_submit_audit_written(id)) == Err::Unavailable);
}

TEST_CASE("list cursor: the text form round trips and anything else is refused",
          "[outbound_request][outbound_submit]") {
    const ListCursor c{1766230000123, "0a1b2c3d-0000-4000-8000-00000000abcd"};
    const std::string text = encode_list_cursor(c);
    CHECK(text == "1766230000123.0a1b2c3d-0000-4000-8000-00000000abcd");
    const auto back = parse_list_cursor(text);
    REQUIRE(back.has_value());
    CHECK(back->created_at_ms == c.created_at_ms);
    CHECK(back->id == c.id);
    CHECK(parse_list_cursor("0.0a1b2c3d-0000-4000-8000-00000000abcd").has_value());
    for (const char* bad :
         {"", ".", "1766230000123", "1766230000123.", ".0a1b2c3d-0000-4000-8000-00000000abcd",
          "-5.0a1b2c3d-0000-4000-8000-00000000abcd", "+5.0a1b2c3d-0000-4000-8000-00000000abcd",
          "05.0a1b2c3d-0000-4000-8000-00000000abcd", "1x.0a1b2c3d-0000-4000-8000-00000000abcd",
          "5.0A1B2C3D-0000-4000-8000-00000000ABCD", "5.0a1b2c3d-0000-4000-8000-00000000abcd ",
          "5.not-a-uuid", "1234567890123456.0a1b2c3d-0000-4000-8000-00000000abcd"}) {
        INFO(bad);
        CHECK_FALSE(parse_list_cursor(bad).has_value());
    }
}

TEST_CASE("request store[pg]: migration v2 adds the token id column and the two indexes",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    CHECK(f.value("SELECT count(*) FROM information_schema.columns WHERE table_schema = "
                  "'outbound_request_store' AND table_name = 'request' AND column_name = "
                  "'token_id' AND is_nullable = 'YES' AND data_type = 'text'") == "1");
    CHECK(f.value("SELECT count(*) FROM pg_indexes WHERE schemaname = 'outbound_request_store' "
                  "AND indexname IN ('request_list_idx','request_submitter_queue_idx')") == "2");
}

TEST_CASE("request store[pg]: the token id is stored and read back, NULL when there is none",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    auto with = make("tok-1");
    with.token_id = "tok_abc123";
    const auto a = f.store->enqueue(with);
    const auto b = f.store->enqueue(make("tok-2"));
    REQUIRE((a && b));
    CHECK(f.store->get(a->id, RequestReadScope::all()).value().token_id == "tok_abc123");
    CHECK_FALSE(f.store->get(b->id, RequestReadScope::all()).value().token_id.has_value());
    // Listed rows carry it too.
    const auto page = f.store->list(RequestReadScope::all(), {}, std::nullopt, 10);
    REQUIRE(page.has_value());
    int with_token = 0;
    for (const auto& r : page->rows)
        with_token += r.token_id.has_value() ? 1 : 0;
    CHECK(with_token == 1);
    // A token id the column cannot hold is refused before any statement.
    auto empty = make("tok-3");
    empty.token_id = std::string{};
    CHECK(error_of(f.store->enqueue(empty)) == Err::BadSubmitter);
    auto huge = make("tok-4");
    huge.token_id = std::string(kMaxTokenIdBytes + 1, 't');
    CHECK(error_of(f.store->enqueue(huge)) == Err::BadSubmitter);
    CHECK(f.count() == "2");
}

TEST_CASE("request store[pg]: list is newest first, pages by cursor and never repeats or skips",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    std::vector<std::string> ids;
    for (int i = 0; i < 6; ++i) {
        const auto out = f.store->enqueue(make("page-" + std::to_string(i)));
        REQUIRE(out.has_value());
        ids.push_back(out->id);
    }
    // Controlled creation times: two rows in one millisecond (different microseconds), the rest
    // a second apart. The order is the millisecond, then the id.
    const std::vector<std::string> times = {
        "2026-12-01 10:00:05.000100+00", "2026-12-01 10:00:05.000900+00",
        "2026-12-01 10:00:04.000000+00", "2026-12-01 10:00:03.000000+00",
        "2026-12-01 10:00:02.000000+00", "2026-12-01 10:00:01.000000+00"};
    for (std::size_t i = 0; i < ids.size(); ++i)
        f.sql("UPDATE outbound_request_store.request SET created_at = '" + times[i] +
              "', expires_at = '2027-01-01 00:00:00+00' WHERE id = '" + ids[i] + "'");
    const auto all = f.store->list(RequestReadScope::all(), {}, std::nullopt, 100);
    REQUIRE(all.has_value());
    REQUIRE(all->rows.size() == 6);
    CHECK_FALSE(all->next.has_value());
    // Newest first; the two rows of one millisecond are ordered by id, descending.
    CHECK(all->rows[0].created_at_ms == all->rows[1].created_at_ms);
    CHECK(all->rows[0].id > all->rows[1].id);
    for (std::size_t i = 1; i < all->rows.size(); ++i)
        CHECK(all->rows[i - 1].created_at_ms >= all->rows[i].created_at_ms);
    CHECK(all->rows[2].id == ids[2]);
    CHECK(all->rows[5].id == ids[5]);
    CHECK(all->rows[0].created_at_ms == 1796119205000); // 2026-12-01 10:00:05.000 UTC, truncated
    for (const auto& r : all->rows)
        CHECK_FALSE(r.variables.has_value());
    // Pages of one and of two walk the same sequence.
    for (const std::size_t size : {std::size_t{1}, std::size_t{2}, std::size_t{4}}) {
        INFO("page size " << size);
        std::vector<std::string> seen;
        std::optional<ListCursor> cursor;
        for (int guard = 0; guard < 10; ++guard) {
            const auto page = f.store->list(RequestReadScope::all(), {}, cursor, size);
            REQUIRE(page.has_value());
            CHECK(page->rows.size() <= size);
            for (const auto& r : page->rows)
                seen.push_back(r.id);
            if (!page->next)
                break;
            // The cursor is the last row of the page.
            CHECK(page->next->id == page->rows.back().id);
            CHECK(page->next->created_at_ms == page->rows.back().created_at_ms);
            cursor = page->next;
        }
        REQUIRE(seen.size() == 6);
        for (std::size_t i = 0; i < 6; ++i)
            CHECK(seen[i] == all->rows[i].id);
    }
    // A cursor that went through the text form pages the same way.
    const auto first = f.store->list(RequestReadScope::all(), {}, std::nullopt, 2);
    REQUIRE((first.has_value() && first->next.has_value()));
    const auto parsed = parse_list_cursor(encode_list_cursor(*first->next));
    REQUIRE(parsed.has_value());
    const auto second = f.store->list(RequestReadScope::all(), {}, parsed, 2);
    REQUIRE(second.has_value());
    CHECK(second->rows.at(0).id == all->rows[2].id);
}

TEST_CASE("request store[pg]: list filters on state and connection and caps its page",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    const auto a = f.store->enqueue(make("f-1"));
    const auto b = f.store->enqueue(make("f-2"));
    REQUIRE((a && b));
    f.sql("UPDATE outbound_request_store.request SET state = 'dead', outcome_reason = 'x' "
          "WHERE id = '" +
          a->id + "'");
    f.sql("UPDATE outbound_request_store.request SET connection_id = 9 WHERE id = '" + b->id + "'");
    ListFilter dead;
    dead.state = S::Dead;
    const auto only_dead = f.store->list(RequestReadScope::all(), dead, std::nullopt, 10);
    REQUIRE(only_dead.has_value());
    REQUIRE(only_dead->rows.size() == 1);
    CHECK(only_dead->rows[0].id == a->id);
    ListFilter conn9;
    conn9.connection_id = 9;
    const auto only_9 = f.store->list(RequestReadScope::all(), conn9, std::nullopt, 10);
    REQUIRE(only_9.has_value());
    REQUIRE(only_9->rows.size() == 1);
    CHECK(only_9->rows[0].id == b->id);
    ListFilter both;
    both.state = S::Pending;
    both.connection_id = 7;
    CHECK(f.store->list(RequestReadScope::all(), both, std::nullopt, 10).value().rows.empty());
    // A page is at most kMaxListPage, and a limit of zero still returns one row.
    f.sql(bulk_insert(kMaxListPage + 20, "delivered", 1, "many"));
    const auto big = f.store->list(RequestReadScope::all(), {}, std::nullopt, 5000);
    REQUIRE(big.has_value());
    CHECK(big->rows.size() == kMaxListPage);
    CHECK(big->next.has_value());
    CHECK(f.store->list(RequestReadScope::all(), {}, std::nullopt, 0).value().rows.size() == 1);
    // The rows of one statement share one timestamp: paging still visits every row once.
    std::size_t total = 0;
    std::optional<ListCursor> cursor;
    for (int guard = 0; guard < 10; ++guard) {
        const auto page = f.store->list(RequestReadScope::all(), {}, cursor, 50);
        REQUIRE(page.has_value());
        total += page->rows.size();
        if (!page->next)
            break;
        cursor = page->next;
    }
    CHECK(total == kMaxListPage + 22);
    // A cursor with an id that is not a uuid, or a negative time, is refused, not read as page one.
    CHECK(error_of(f.store->list(RequestReadScope::all(), {}, ListCursor{5, "not-a-uuid"}, 10)) ==
          Err::BadId);
    CHECK(error_of(f.store->list(RequestReadScope::all(), {},
                                 ListCursor{-1, "11111111-2222-3333-4444-555555555555"}, 10)) ==
          Err::BadId);
}

TEST_CASE("request store[pg]: list answers a database error as an error, never an empty page",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    REQUIRE(f.store->enqueue(make("e-1")).has_value());
    f.sql("ALTER TABLE outbound_request_store.request RENAME COLUMN body_bytes TO body_bytes_x");
    CHECK(error_of(f.store->list(RequestReadScope::all(), {}, std::nullopt, 10)) == Err::DbError);
}

TEST_CASE("request store[pg]: find_by_key reads one key and writes nothing",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    const auto req = make("lookup-1");
    const auto out = f.store->enqueue(req);
    REQUIRE(out.has_value());
    const auto hit = f.store->find_by_key(req.namespace_key, "lookup-1");
    REQUIRE(hit.has_value());
    REQUIRE(hit->has_value());
    CHECK((*hit)->id == out->id);
    CHECK((*hit)->state == S::Pending);
    CHECK((*hit)->payload_digest_hex == to_hex(req.payload_digest));
    CHECK_FALSE(f.store->find_by_key(req.namespace_key, "other-key").value().has_value());
    // Another submitter's namespace does not see the key.
    CHECK_FALSE(f.store->find_by_key(*namespace_key("bob", 7, "create_record"), "lookup-1")
                    .value()
                    .has_value());
    CHECK(error_of(f.store->find_by_key(req.namespace_key, "bad key")) == Err::BadCallerKey);
    CHECK(f.count() == "1");
}

TEST_CASE("request store[pg]: one submitter cannot fill the queue, and others still can",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    f.sql(bulk_insert(kMaxQueuedPerSubmitter, "pending", 1, "alice"));
    CHECK(error_of(f.store->enqueue(make("mine"))) == Err::QueueFull);
    CHECK(error_of(f.store->has_room("alice", 1)) == Err::QueueFull);
    CHECK(f.store->has_room("bob", 1).value());
    const auto bob = f.store->enqueue(make("bobs", "bob"));
    REQUIRE(bob.has_value());
    // An idempotent retry is still answered at her bound.
    f.sql("DELETE FROM outbound_request_store.request WHERE submitter = 'alice'");
    const auto first = f.store->enqueue(make("again-1"));
    REQUIRE(first.has_value());
    f.sql(bulk_insert(kMaxQueuedPerSubmitter - 1, "pending", 1, "alice"));
    const auto retry = f.store->enqueue(make("again-1"));
    REQUIRE(retry.has_value());
    CHECK(retry->existing);
    CHECK(error_of(f.store->enqueue(make("again-2"))) == Err::QueueFull);
}

TEST_CASE("request store[pg]: the per-submitter bound counts the four queued states only",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    for (const char* state : {"delivered", "dead", "cancelled", "expired", "abandoned"})
        f.sql(bulk_insert(kMaxQueuedPerSubmitter, state, 1, "alice"));
    CHECK(f.store->enqueue(make("fits")).has_value());
    for (const char* state : {"sending", "retry_wait", "needs_resolution"}) {
        Fixture g;
        g.sql(bulk_insert(kMaxQueuedPerSubmitter, state, 1, "alice"));
        CHECK(error_of(g.store->enqueue(make("full"))) == Err::QueueFull);
    }
}

TEST_CASE("request store[pg]: has_room follows the global count and byte caps",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    CHECK(f.store->has_room("alice", 10).value());
    CHECK(error_of(f.store->has_room("alice", -1)) == Err::BadVariables);
    f.sql(bulk_insert(1, "pending", kMaxQueuedBytes - 100, "other"));
    CHECK(f.store->has_room("alice", 100).value());
    CHECK(error_of(f.store->has_room("alice", 101)) == Err::QueueFull);
    Fixture g;
    for (int i = 0; i < 5; ++i)
        g.sql(bulk_insert(kMaxQueuedRequests / 5, "pending", 1, "s" + std::to_string(i)));
    CHECK(error_of(g.store->has_room("alice", 1)) == Err::QueueFull);
    CHECK(g.count() == std::to_string(kMaxQueuedRequests));
}

TEST_CASE("request store[pg]: has_room for several requests asks the three caps together",
          "[pg][outbound_request][outbound_submit][outbound_batch]") {
    // The submitter's own cap: room for three more.
    Fixture f;
    f.sql(bulk_insert(kMaxQueuedPerSubmitter - 3, "pending", 1, "alice"));
    CHECK(f.store->has_room("alice", 3, 3).value());
    CHECK(error_of(f.store->has_room("alice", 4, 4)) == Err::QueueFull);
    CHECK(error_of(f.store->has_room("alice", 5, 5)) == Err::QueueFull);
    CHECK(f.store->has_room("alice", 0, 0).value());
    // Another submitter has all of its own room.
    CHECK(f.store->has_room("bob", 5, 5).value());
    // The global request cap.
    Fixture g;
    for (int i = 0; i < 5; ++i)
        g.sql(bulk_insert((kMaxQueuedRequests - 3) / 5, "pending", 1, "s" + std::to_string(i)));
    g.sql(bulk_insert((kMaxQueuedRequests - 3) % 5, "pending", 1, "rest"));
    CHECK(g.store->has_room("alice", 3, 3).value());
    CHECK(error_of(g.store->has_room("alice", 4, 4)) == Err::QueueFull);
    // The byte cap counts the bytes of all of them together.
    Fixture h;
    h.sql(bulk_insert(1, "pending", kMaxQueuedBytes - 100, "other"));
    CHECK(h.store->has_room("alice", 100, 5).value());
    CHECK(error_of(h.store->has_room("alice", 101, 5)) == Err::QueueFull);
    // A request count or a byte count past the figure the cap is stored in cannot wrap round.
    constexpr auto kHuge = std::numeric_limits<std::int64_t>::max();
    CHECK(error_of(h.store->has_room("alice", 1, kHuge)) == Err::QueueFull);
    CHECK(error_of(h.store->has_room("alice", kHuge, 1)) == Err::QueueFull);
    CHECK(error_of(f.store->has_room("alice", 1, kHuge)) == Err::QueueFull);
    CHECK(error_of(f.store->has_room("alice", 1, -1)) == Err::BadVariables);
    CHECK(error_of(f.store->has_room("alice", -1, 1)) == Err::BadVariables);
}

TEST_CASE("request store[pg]: a commit that fails after the insert is outcome_unknown",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    // A deferred constraint trigger fails at COMMIT, after the INSERT has answered.
    f.sql("CREATE FUNCTION outbound_request_store.fail_commit() RETURNS trigger AS $$ BEGIN "
          "RAISE EXCEPTION 'commit refused'; END $$ LANGUAGE plpgsql");
    f.sql("CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON outbound_request_store.request "
          "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION "
          "outbound_request_store.fail_commit()");
    CHECK(error_of(f.store->enqueue(make("lost-commit"))) == Err::OutcomeUnknown);
    CHECK(f.count() == "0");
    // Other faults keep their own names: a refused key is a conflict, not unknown.
    f.sql("DROP TRIGGER fail_commit ON outbound_request_store.request");
    REQUIRE(f.store->enqueue(make("kc")).has_value());
    CHECK(error_of(f.store->enqueue(make("kc", "alice", "different"))) == Err::KeyConflict);
}

TEST_CASE("request store[pg]: enqueue sets submit_audit_owed, mark_audit_owed raises it in any "
          "state, and only mark_submit_audit_written clears it",
          "[pg][outbound_request][outbound_submit]") {
    Fixture f;
    const auto col = [&](const std::string& id, const char* name) {
        return f.value(std::string{"SELECT "} + name +
                       "::text FROM outbound_request_store.request WHERE id = '" + id + "'");
    };
    // The insert itself sets the flag (one statement, so no gap after the commit); the sender's
    // flag is a different column and is not set.
    const auto a = f.store->enqueue(make("owed-1"));
    REQUIRE(a.has_value());
    CHECK(col(a->id, "submit_audit_owed") == "true");
    CHECK(col(a->id, "audit_owed") == "false");
    CHECK(f.store->count_audit_owed().value() == 0); // the gauge counts the sender's flag only
    // Already raised: nothing to do.
    CHECK_FALSE(f.store->mark_audit_owed(a->id).value());
    // Unknown id, not an id.
    CHECK_FALSE(f.store->mark_audit_owed("00000000-0000-0000-0000-000000000000").value());
    CHECK(error_of(f.store->mark_audit_owed("nope")) == Err::BadId);
    // The new clear lowers that column once and touches no other.
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true WHERE id = '" + a->id + "'");
    CHECK(f.store->mark_submit_audit_written(a->id).value());
    CHECK(col(a->id, "submit_audit_owed") == "false");
    CHECK(col(a->id, "audit_owed") == "true");
    CHECK_FALSE(f.store->mark_submit_audit_written(a->id).value());
    CHECK(error_of(f.store->mark_submit_audit_written("nope")) == Err::BadId);
    // Raised again in any state, with no state or attempt guard: dead, or already attempted.
    f.sql("UPDATE outbound_request_store.request SET state = 'dead', outcome_reason = 'x', "
          "attempt_no = 1 WHERE id = '" +
          a->id + "'");
    CHECK(f.store->mark_audit_owed(a->id).value());
    CHECK(col(a->id, "submit_audit_owed") == "true");
    // The sender's attempt-guarded clear does not touch it, whatever the attempt number.
    CHECK(f.store->mark_audit_written(a->id, 1, col(a->id, "outcome_reason")).value());
    CHECK(col(a->id, "audit_owed") == "false");
    CHECK(col(a->id, "submit_audit_owed") == "true");
    // A re-post of an existing request inserts nothing and so sets nothing.
    CHECK(f.store->mark_submit_audit_written(a->id).value());
    const auto again = f.store->enqueue(make("owed-1"));
    REQUIRE(again.has_value());
    CHECK(again->existing);
    CHECK(col(a->id, "submit_audit_owed") == "false");
}

// --- PR 1.10: retention support in the store (migration 3, the tombstone, the key answer) --------

namespace {

constexpr const char* kEndedStates[] = {"delivered", "dead", "cancelled", "expired", "abandoned"};

/// Ends request `id` as the sender or the expiry would: `state` and the reason a finished request
/// needs, plus an outcome and a reference so a tombstone has a value in every field to copy.
void end_request(const Fixture& f, const std::string& id, const std::string& state) {
    f.sql("UPDATE outbound_request_store.request SET state = '" + state + "', outcome = 'out-" +
          state + "', outcome_reason = 'why-" + state + "', external_ref = 'ref-" + state +
          "' WHERE id = '" + id + "'");
}

void delete_request(const Fixture& f, const std::string& id) {
    f.sql("DELETE FROM outbound_request_store.request WHERE id = '" + id + "'");
}

std::string tombstone_count(const Fixture& f, const std::string& where = "true") {
    return f.value("SELECT count(*) FROM outbound_request_store.dedup_tombstone WHERE " + where);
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

} // namespace

TEST_CASE("request store[pg]: migration v3 adds the tombstone, the trigger, the cascade and the "
          "prune index",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // The store is at its latest version (migrations 4 to 7 follow migration 3).
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_request_store'") == "7");
    CHECK(f.value("SELECT count(*) FROM pg_indexes WHERE schemaname = 'outbound_request_store' "
                  "AND indexname IN ('request_prune_idx','dedup_tombstone_pruned_idx')") == "2");
    // The prune index is partial: a request that has not ended has no entry in it.
    CHECK(f.value("SELECT indexdef LIKE '% WHERE %' FROM pg_indexes WHERE schemaname = "
                  "'outbound_request_store' AND indexname = 'request_prune_idx'") == "t");
    // Before delete, once per row, enabled for ordinary sessions, on `request`.
    CHECK(f.value("SELECT g.tgenabled::text || ':' || (g.tgtype & 127)::text FROM pg_trigger g "
                  "WHERE g.tgrelid = 'outbound_request_store.request'::regclass AND g.tgname = "
                  "'request_keep_tombstone' AND NOT g.tgisinternal") == "O:11");
    // The function's names resolve in pg_catalog and never in the caller's schemas.
    CHECK(f.value("SELECT array_to_string(p.proconfig, ',') FROM pg_proc p JOIN pg_namespace n ON "
                  "n.oid = p.pronamespace WHERE n.nspname = 'outbound_request_store' AND "
                  "p.proname = 'request_keep_tombstone'") == "search_path=pg_catalog, pg_temp");
    CHECK(f.value("SELECT confdeltype FROM pg_constraint WHERE conname = "
                  "'attempt_request_id_fkey' AND conrelid = "
                  "'outbound_request_store.attempt'::regclass") == "c");
    // The tombstone holds the key, the digest and the answer, and nothing about who asked.
    CHECK(f.value("SELECT string_agg(column_name, ',' ORDER BY column_name) FROM "
                  "information_schema.columns WHERE table_schema = 'outbound_request_store' AND "
                  "table_name = 'dedup_tombstone'") ==
          "caller_key,external_ref,namespace_key,outcome,outcome_reason,payload_digest,"
          "pruned_at_ms,request_id,state");
    // Its constraints refuse a row that could not have come from an ended keyed request.
    const auto tombstone = [](const std::string& cols, const std::string& vals) {
        return "INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, caller_key, "
               "payload_digest, request_id, state" +
               cols +
               ") VALUES (decode(repeat('01', 32), 'hex'), 'k', decode(repeat('02', 32), "
               "'hex'), gen_random_uuid(), 'delivered'" +
               vals + ")";
    };
    CHECK_FALSE(sql_refused(f.dsn(), tombstone("", "")));
    CHECK(sql_refused(f.dsn(), tombstone("", ""))); // one tombstone per (namespace, key)
    f.sql("DELETE FROM outbound_request_store.dedup_tombstone");
    CHECK(sql_refused(f.dsn(), "INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, "
                               "caller_key, payload_digest, request_id, state) VALUES "
                               "(decode(repeat('01', 32), 'hex'), 'k', decode(repeat('02', 32), "
                               "'hex'), gen_random_uuid(), 'pending')"));
    CHECK(sql_refused(f.dsn(), "INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, "
                               "caller_key, payload_digest, request_id, state) VALUES "
                               "(decode(repeat('01', 32), 'hex'), 'has space', "
                               "decode(repeat('02', 32), 'hex'), gen_random_uuid(), 'dead')"));
    CHECK(sql_refused(f.dsn(), "INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, "
                               "caller_key, payload_digest, request_id, state) VALUES "
                               "(decode('01', 'hex'), 'k', decode(repeat('02', 32), 'hex'), "
                               "gen_random_uuid(), 'dead')"));
}

TEST_CASE("request store[pg]: the prune expression selects exactly the ended requests that owe no "
          "audit row",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string expr = kPrunableAtSql;
    for (const char* state : {"pending", "sending", "retry_wait", "needs_resolution"})
        f.sql(bulk_insert(1, state, 1, state));
    for (const char* state : kEndedStates)
        f.sql(bulk_insert(1, state, 1, state));
    f.sql(bulk_insert(1, "delivered", 1, "owed-sender"));
    f.sql(bulk_insert(1, "dead", 1, "owed-submit"));
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true WHERE submitter = "
          "'owed-sender'");
    f.sql("UPDATE outbound_request_store.request SET submit_audit_owed = true WHERE submitter = "
          "'owed-submit'");
    // Long past, so only the state and the two flags decide.
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '400 days'");
    REQUIRE(f.count() == "11");
    // The five ended states, and nothing in a queued state and no row with an audit row owed.
    CHECK(f.count("(" + expr + ") IS NOT NULL") == "5");
    for (const char* state :
         {"pending", "sending", "retry_wait", "needs_resolution", "owed-sender", "owed-submit"})
        CHECK(f.count("(" + expr + ") IS NOT NULL AND submitter = '" + state + "'") == "0");
    // The value is the last change in whole milliseconds since the epoch, on the database's clock.
    f.sql("UPDATE outbound_request_store.request SET updated_at = '2026-12-01 10:00:05.250+00' "
          "WHERE submitter = 'delivered'");
    CHECK(f.value("SELECT " + expr +
                  " FROM outbound_request_store.request WHERE submitter = "
                  "'delivered'") == "1796119205250");
    // Clearing the flags makes the two held rows eligible, and nothing else changes.
    f.sql("UPDATE outbound_request_store.request SET audit_owed = false, "
          "submit_audit_owed = false");
    CHECK(f.count("(" + expr + ") IS NOT NULL") == "7");
}

TEST_CASE("request store[pg]: the prune index serves a range on the prune expression",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string expr = kPrunableAtSql;
    const std::string plan =
        plan_without_seqscan(f.dsn(), "SELECT id FROM outbound_request_store.request WHERE (" +
                                          expr + ") IS NOT NULL AND (" + expr + ") < 1000");
    INFO(plan);
    CHECK(plan.find("request_prune_idx") != std::string::npos);
    const std::string tombstone_plan = plan_without_seqscan(
        f.dsn(), "SELECT 1 FROM outbound_request_store.dedup_tombstone WHERE pruned_at_ms < 1000");
    INFO(tombstone_plan);
    CHECK(tombstone_plan.find("dedup_tombstone_pruned_idx") != std::string::npos);
}

TEST_CASE("request store[pg]: deleting an ended keyed request writes one tombstone with every "
          "field",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    for (const char* state : kEndedStates) {
        INFO(state);
        const std::string key = std::string{"t-"} + state;
        const auto req = make(key);
        const auto out = f.store->enqueue(req);
        REQUIRE(out.has_value());
        end_request(f, out->id, state);
        delete_request(f, out->id);
        const std::string s = state;
        CHECK(f.value("SELECT encode(namespace_key, 'hex') || '|' || caller_key || '|' || "
                      "encode(payload_digest, 'hex') || '|' || request_id::text || '|' || state || "
                      "'|' || coalesce(outcome, '-') || '|' || coalesce(outcome_reason, '-') || "
                      "'|' || coalesce(external_ref, '-') FROM "
                      "outbound_request_store.dedup_tombstone WHERE caller_key = '" +
                      key + "'") == to_hex(req.namespace_key) + "|" + key + "|" +
                                        to_hex(req.payload_digest) + "|" + out->id + "|" + s +
                                        "|out-" + s + "|why-" + s + "|ref-" + s);
        // The time is the database's own, in milliseconds.
        CHECK(f.value("SELECT abs(pruned_at_ms - (EXTRACT(EPOCH FROM now()) * 1000)::bigint) < "
                      "10000 FROM outbound_request_store.dedup_tombstone WHERE caller_key = '" +
                      key + "'") == "t");
    }
    CHECK(f.count() == "0");
    CHECK(tombstone_count(f) == "5");
    // A request with no outcome or reference leaves NULLs, never a default.
    const auto bare = make("t-bare");
    const auto out = f.store->enqueue(bare);
    REQUIRE(out.has_value());
    f.sql("UPDATE outbound_request_store.request SET state = 'expired', outcome_reason = 'x' "
          "WHERE id = '" +
          out->id + "'");
    delete_request(f, out->id);
    CHECK(f.value("SELECT (outcome IS NULL)::text || (external_ref IS NULL)::text FROM "
                  "outbound_request_store.dedup_tombstone WHERE caller_key = 't-bare'") ==
          "truetrue");
}

TEST_CASE("request store[pg]: a delete that writes no tombstone is not refused",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // A request with no caller key can never be deduplicated against: no tombstone.
    const auto keyless = f.store->enqueue(make(std::nullopt));
    REQUIRE(keyless.has_value());
    end_request(f, keyless->id, "delivered");
    delete_request(f, keyless->id);
    // A request that has not ended, deleted by hand: no tombstone, and the delete goes through.
    for (const char* state : {"pending", "retry_wait", "needs_resolution", "sending"}) {
        INFO(state);
        const std::string key = std::string{"live-"} + state;
        const auto out = f.store->enqueue(make(key));
        REQUIRE(out.has_value());
        if (std::string{state} != "pending") {
            std::string assign = std::string{"state = '"} + state + "'";
            if (std::string{state} == "sending")
                assign += ", attempt_token = gen_random_uuid(), claim_expires_at = now() + "
                          "interval '1 minute'";
            f.sql("UPDATE outbound_request_store.request SET " + assign + " WHERE id = '" +
                  out->id + "'");
        }
        delete_request(f, out->id);
    }
    CHECK(f.count() == "0");
    CHECK(tombstone_count(f) == "0");
    // A tombstone already there for the same key stays as it is and does not fail the delete.
    const auto req = make("twice");
    const auto out = f.store->enqueue(req);
    REQUIRE(out.has_value());
    end_request(f, out->id, "delivered");
    f.sql("INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, caller_key, "
          "payload_digest, request_id, state) SELECT namespace_key, caller_key, payload_digest, "
          "'00000000-0000-0000-0000-0000000000aa'::uuid, 'dead' FROM "
          "outbound_request_store.request WHERE id = '" +
          out->id + "'");
    delete_request(f, out->id);
    CHECK(f.count() == "0");
    CHECK(tombstone_count(f) == "1");
    CHECK(f.value("SELECT request_id::text || state FROM "
                  "outbound_request_store.dedup_tombstone") ==
          "00000000-0000-0000-0000-0000000000aadead");
}

TEST_CASE("request store[pg]: a tombstone insert that fails fails the delete and keeps the "
          "request",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto out = f.store->enqueue(make("kept"));
    REQUIRE(out.has_value());
    end_request(f, out->id, "delivered");
    f.sql("INSERT INTO outbound_request_store.attempt (request_id, attempt_token, attempt_no) "
          "VALUES ('" +
          out->id + "', '00000000-0000-0000-0000-000000000001', 1)");
    // Every new tombstone row is refused, as a broken table would refuse it.
    f.sql("ALTER TABLE outbound_request_store.dedup_tombstone ADD CONSTRAINT refuse_all "
          "CHECK (false) NOT VALID");
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult refused{PQexec(
        conn.get(),
        ("DELETE FROM outbound_request_store.request WHERE id = '" + out->id + "'").c_str())};
    REQUIRE_FALSE(refused.ok());
    // The error is the trigger's own fixed one: it quotes no value of the row (the database's
    // error for a failed insert would name the failing row), in any field a log line may carry.
    std::string text = PQresultErrorMessage(refused.get());
    for (const int field :
         {PG_DIAG_MESSAGE_PRIMARY, PG_DIAG_MESSAGE_DETAIL, PG_DIAG_MESSAGE_HINT, PG_DIAG_CONTEXT}) {
        if (const char* part = PQresultErrorField(refused.get(), field))
            text += std::string{"\n"} + part;
    }
    INFO(text);
    CHECK(text.find("outbound request tombstone write failed") != std::string::npos);
    CHECK(text.find("kept") == std::string::npos);  // the caller key
    CHECK(text.find(out->id) == std::string::npos); // the request id
    CHECK(text.find(to_hex(make("kept").payload_digest)) == std::string::npos);
    CHECK(text.find("Failing row") == std::string::npos);
    // Nothing is half done: the request and its attempt are still there, and no tombstone exists.
    CHECK(f.count() == "1");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.attempt") == "1");
    CHECK(tombstone_count(f) == "0");
}

TEST_CASE("request store[pg]: the attempts of a deleted request go with it",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto a = f.store->enqueue(make("with-attempts"));
    const auto b = f.store->enqueue(make("other"));
    REQUIRE((a && b));
    for (const std::string& id : {a->id, b->id})
        for (int n = 1; n <= 2; ++n)
            f.sql("INSERT INTO outbound_request_store.attempt (request_id, attempt_token, "
                  "attempt_no) VALUES ('" +
                  id + "', gen_random_uuid(), " + std::to_string(n) + ")");
    end_request(f, a->id, "delivered");
    delete_request(f, a->id);
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.attempt WHERE request_id = '" +
                  a->id + "'") == "0");
    // Another request's attempts are not touched.
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.attempt WHERE request_id = '" +
                  b->id + "'") == "2");
}

TEST_CASE("request store[pg]: a deleted request's key answers from its tombstone in every ended "
          "state",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    for (const char* state : kEndedStates) {
        INFO(state);
        const std::string key = std::string{"gone-"} + state;
        const auto req = make(key);
        const auto first = f.store->enqueue(req);
        REQUIRE(first.has_value());
        end_request(f, first->id, state);
        delete_request(f, first->id);
        REQUIRE(f.count("caller_key = '" + key + "'") == "0");
        // Same key, same payload: the first request's id and final state, and nothing is stored.
        const auto again = f.store->enqueue(req);
        REQUIRE(again.has_value());
        CHECK(again->existing);
        CHECK(again->id == first->id);
        CHECK(again->state == state_from_name(state));
        CHECK(f.count() == "0");
        // Same key, another payload: a conflict, as for a live request.
        CHECK(error_of(f.store->enqueue(make(key, "alice", "another payload"))) ==
              Err::KeyConflict);
        CHECK(f.count() == "0");
        // The read-only lookup answers the same.
        const auto hit = f.store->find_by_key(req.namespace_key, key);
        REQUIRE(hit.has_value());
        REQUIRE(hit->has_value());
        CHECK((*hit)->id == first->id);
        CHECK((*hit)->state == state_from_name(state));
        CHECK((*hit)->payload_digest_hex == to_hex(req.payload_digest));
        CHECK(f.count() == "0");
    }
    // Another submitter's namespace does not see the key, and an unknown key is still unknown.
    const auto bob = f.store->enqueue(make("gone-delivered", "bob"));
    REQUIRE(bob.has_value());
    CHECK_FALSE(bob->existing);
    CHECK_FALSE(f.store->find_by_key(*namespace_key("alice", 7, "create_record"), "never-used")
                    .value()
                    .has_value());
    CHECK(tombstone_count(f) == "5");
}

TEST_CASE("request store[pg]: a tombstone answers even when the queue is full",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto req = make("full-queue");
    const auto first = f.store->enqueue(req);
    REQUIRE(first.has_value());
    end_request(f, first->id, "delivered");
    delete_request(f, first->id);
    f.sql(bulk_insert(kMaxQueuedRequests, "pending", 1));
    const auto again = f.store->enqueue(req);
    REQUIRE(again.has_value());
    CHECK(again->existing);
    CHECK(again->id == first->id);
    CHECK(error_of(f.store->enqueue(make("a-new-key"))) == Err::QueueFull);
}

TEST_CASE("request store[pg]: once its tombstone is gone the key makes a new request",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto req = make("reused");
    const auto first = f.store->enqueue(req);
    REQUIRE(first.has_value());
    end_request(f, first->id, "delivered");
    delete_request(f, first->id);
    REQUIRE(f.store->enqueue(req).value().existing);
    f.sql("DELETE FROM outbound_request_store.dedup_tombstone");
    CHECK_FALSE(f.store->find_by_key(req.namespace_key, "reused").value().has_value());
    const auto second = f.store->enqueue(req);
    REQUIRE(second.has_value());
    CHECK_FALSE(second->existing);
    CHECK(second->id != first->id);
    CHECK(second->state == S::Pending);
    CHECK(f.count() == "1");
}

TEST_CASE("request store[pg]: a live request answers before a tombstone of the same key",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto req = make("both");
    const auto first = f.store->enqueue(req);
    REQUIRE(first.has_value());
    f.sql("INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, caller_key, "
          "payload_digest, request_id, state) SELECT namespace_key, caller_key, payload_digest, "
          "'00000000-0000-0000-0000-0000000000bb'::uuid, 'dead' FROM "
          "outbound_request_store.request");
    const auto again = f.store->enqueue(req);
    REQUIRE(again.has_value());
    CHECK(again->existing);
    CHECK(again->id == first->id);
    CHECK(again->state == S::Pending);
    const auto hit = f.store->find_by_key(req.namespace_key, "both");
    REQUIRE((hit.has_value() && hit->has_value()));
    CHECK((*hit)->id == first->id);
}

TEST_CASE("request store[pg]: a key lookup never misses a request while it is being deleted",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto req = make("race");
    const auto first = f.store->enqueue(req);
    REQUIRE(first.has_value());
    end_request(f, first->id, "delivered");
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    const auto held = [&](const std::string& sql) {
        PgResult res{PQexec(holder.get(), sql.c_str())};
        INFO(sql << " -> " << PQerrorMessage(holder.get()));
        REQUIRE(res.ok());
    };
    // The delete, as the prune makes it, is open and uncommitted: the request is still the answer.
    held("BEGIN");
    held("DELETE FROM outbound_request_store.request WHERE id = '" + first->id + "'");
    const auto before = f.store->enqueue(req);
    REQUIRE(before.has_value());
    CHECK(before->existing);
    CHECK(before->id == first->id);
    CHECK(f.count() == "1"); // the delete is not visible to other sessions yet
    // Committed: the tombstone is the answer, and nothing was inserted in between.
    held("COMMIT");
    const auto after = f.store->enqueue(req);
    REQUIRE(after.has_value());
    CHECK(after->existing);
    CHECK(after->id == first->id);
    CHECK(f.count() == "0");
    CHECK(tombstone_count(f) == "1");
}

TEST_CASE("request store[pg]: a key lookup that waits across the commit of a delete still finds "
          "the request",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto req = make("race-wait");
    const auto first = f.store->enqueue(req);
    REQUIRE(first.has_value());
    end_request(f, first->id, "delivered");
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    const auto held = [&](const std::string& sql) {
        PgResult res{PQexec(holder.get(), sql.c_str())};
        INFO(sql << " -> " << PQerrorMessage(holder.get()));
        REQUIRE(res.ok());
    };
    // The delete and its tombstone are uncommitted, and the tombstone table is locked against
    // readers, so the lookup's read of it waits. The enqueue bounds a wait at two seconds.
    held("BEGIN");
    held("DELETE FROM outbound_request_store.request WHERE id = '" + first->id + "'");
    held("LOCK TABLE outbound_request_store.dedup_tombstone IN ACCESS EXCLUSIVE MODE");
    std::optional<OutboundRequestStore::Result<EnqueueOutcome>> answer;
    std::thread asker([&] { answer = f.store->enqueue(req); });
    std::this_thread::sleep_for(std::chrono::milliseconds{300});
    held("COMMIT");
    asker.join();
    // One statement reads both tables in one snapshot: the answer is the first request, whichever
    // side of the commit the snapshot fell on. Two reads could each miss it and queue a second.
    REQUIRE(answer.has_value());
    REQUIRE(answer->has_value());
    CHECK((*answer)->existing);
    CHECK((*answer)->id == first->id);
    CHECK(f.count() == "0");
    CHECK(tombstone_count(f) == "1");
}

TEST_CASE("request store[pg]: refresh_depth_gauges sets the depth gauges from the table",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto a = f.store->enqueue(make("g1", "alice", "p", 25));
    const auto b = f.store->enqueue(make("g2", "alice", "p", 25));
    REQUIRE((a && b));
    const auto depth = [&](const char* state) {
        return f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", state}}).value();
    };
    CHECK(depth("pending") == 2);
    // Two requests end behind the store's back; the gauges follow when asked.
    end_request(f, a->id, "delivered");
    end_request(f, b->id, "dead");
    CHECK(depth("pending") == 2);
    f.store->refresh_depth_gauges();
    CHECK(depth("pending") == 0);
    CHECK(depth("delivered") == 1);
    CHECK(depth("dead") == 1);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_bytes").value() == 0);
    // Deleted rows leave the gauges.
    delete_request(f, a->id);
    delete_request(f, b->id);
    f.store->refresh_depth_gauges();
    CHECK(depth("delivered") == 0);
    CHECK(depth("dead") == 0);
}

// --- PR 1.12: the periodic refresh and the oldest-due-age gauge ---------------------------------

TEST_CASE("request store[pg]: the oldest due age counts only due, unexpired, unsent work",
          "[pg][outbound_request]") {
    Fixture f;
    const auto age = [&] {
        f.store->refresh_liveness_gauges();
        return f.metrics.gauge(kOldestDue).value();
    };
    CHECK(age() == 0); // an empty queue
    std::vector<std::string> ids;
    for (int i = 0; i < 7; ++i)
        ids.push_back(f.store->enqueue(make("due" + std::to_string(i))).value().id);
    const auto set = [&](const std::string& id, const std::string& assign) {
        f.sql("UPDATE outbound_request_store.request SET " + assign + " WHERE id = '" + id + "'");
    };
    set(ids[0], "next_attempt_at = now() - interval '100 seconds'");
    set(ids[1], "state = 'retry_wait', next_attempt_at = now() - interval '300 seconds'");
    // Not work that is due: dated ahead (a held or paused connection), or not waiting to be sent.
    set(ids[2], "next_attempt_at = now() + interval '1 hour'");
    set(ids[3],
        "created_at = now() - interval '2 hours', expires_at = now() - interval '1 second', "
        "next_attempt_at = now() - interval '1000 seconds'"); // past its life, not yet swept
    set(ids[4], "state = 'sending', attempt_token = gen_random_uuid(), "
                "claim_expires_at = now() + interval '1 minute', "
                "next_attempt_at = now() - interval '2000 seconds'");
    set(ids[5], "state = 'needs_resolution', next_attempt_at = now() - interval '3000 seconds'");
    set(ids[6], "state = 'delivered', outcome_reason = 'delivered', "
                "next_attempt_at = now() - interval '4000 seconds'");
    // The oldest due row is the retry_wait one, 300 seconds late.
    const double oldest = age();
    CHECK(oldest >= 300);
    CHECK(oldest < 330);
    // It leaves the queue: the next oldest due row, 100 seconds late, is the age.
    set(ids[1], "state = 'delivered', outcome_reason = 'delivered'");
    const double next = age();
    CHECK(next >= 100);
    CHECK(next < 130);
    // Nothing due is left: the gauge falls back to 0 rather than keeping the last age.
    set(ids[0], "next_attempt_at = now() + interval '1 hour'");
    CHECK(age() == 0);
}

TEST_CASE("request store[pg]: refresh_liveness_gauges needs no write on the replica that reads",
          "[pg][outbound_request]") {
    Fixture f;
    // A second store on the same database stands for a replica that has written nothing.
    yuzu::MetricsRegistry quiet_metrics;
    OutboundRequestStore quiet{*f.pool};
    REQUIRE(quiet.is_open());
    quiet.set_metrics(&quiet_metrics);
    f.sql(bulk_insert(3, "pending", 10));
    f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now() - interval '60 "
          "seconds'");
    const auto pending = [&] {
        return quiet_metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", "pending"}})
            .value();
    };
    CHECK(pending() == 0);
    CHECK(quiet_metrics.gauge(kOldestDue).value() == 0);
    quiet.refresh_liveness_gauges();
    CHECK(pending() == 3);
    CHECK(quiet_metrics.gauge("yuzu_server_outbound_queue_bytes").value() == 30);
    CHECK(quiet_metrics.gauge(kOldestDue).value() >= 60);
    CHECK(quiet_metrics.gauge(kOldestDue).value() < 90);
}

TEST_CASE("request store[pg]: an unreadable store keeps the oldest due age and counts the read",
          "[pg][outbound_request]") {
    Fixture f;
    f.sql(bulk_insert(1, "pending", 10));
    f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now() - interval '500 "
          "seconds'");
    f.store->refresh_liveness_gauges();
    const double before = f.metrics.gauge(kOldestDue).value();
    REQUIRE(before >= 500);
    const auto degrades = [&] {
        return f.metrics.counter(kDegrade, {{"reason", "query_error"}}).value();
    };
    f.sql("DROP TABLE outbound_request_store.attempt;"
          "DROP TABLE outbound_request_store.request");
    // The depth read fails and counts once; the liveness refresh adds the due-age read's own
    // failure on top of that.
    const double start = degrades();
    f.store->refresh_depth_gauges();
    const double depth_only = degrades() - start;
    CHECK(depth_only > 0);
    const double mid = degrades();
    f.store->refresh_liveness_gauges();
    CHECK(degrades() - mid == depth_only + 1);
    CHECK(f.metrics.gauge(kOldestDue).value() == before);
}

// --- migration 4, the payload drop marker and the split gauge refresh ----------------------------

namespace {

/// SHA-256 of the whole text of migration 3, pinned here as a literal. The migration runner
/// refuses to start on a database whose recorded hash for a version differs from the text it
/// holds, so the text of migration 3 must never change.
constexpr const char* kMigration3Sha256 =
    "af373a4d1d1d81f687762112f2a33fbe59bcc60eebaf1bcb52bbbebd7d54b520";

std::string recorded_hash(const Fixture& f, int version) {
    return f.value("SELECT sha256 FROM public.yuzu_schema_migrations WHERE store = "
                   "'outbound_request_store' AND version = " +
                   std::to_string(version));
}

/// The text of the prune and payload-drop expressions as migrations 3 and 4 applied them (the
/// states list had `dead` in it, with no ordering key): what a store from before migration 5 holds
/// in its indexes.
constexpr const char* kPrunableAtSqlBeforeV5 =
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND NOT audit_owed AND NOT submit_audit_owed "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
constexpr const char* kPayloadDroppableAtSqlBeforeV5 =
    "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
    "AND payload_dropped_at IS NULL "
    "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";

/// Sets the database to schema version 4: none of the check columns of migration 6 and none of the
/// duplicate look columns of migration 7 (dropping a column takes with it every constraint and
/// index that names it), no ordering key, sequence number, sequence or ordering index, the three
/// indexes migration 5 creates in their version 4 form, the recorded version 4 and no recorded
/// hash for version 5, 6 or 7. Dropping the columns takes with it every index that names them.
void rewind_to_version_4(const Fixture& f) {
    const std::string prunable = kPrunableAtSqlBeforeV5;
    const std::string droppable = kPayloadDroppableAtSqlBeforeV5;
    f.sql("ALTER TABLE outbound_request_store.request DROP COLUMN probe_deadline, DROP COLUMN "
          "probe_next_at, DROP COLUMN probe_checks, DROP COLUMN probe_delay_s, DROP COLUMN "
          "duplicate_found, DROP COLUMN claim_is_probe;"
          "ALTER TABLE outbound_request_store.request DROP COLUMN effect_sends, DROP COLUMN "
          "dup_next_at, DROP COLUMN dup_generation, DROP COLUMN dup_rows, DROP COLUMN "
          "dup_result;"
          "ALTER TABLE outbound_request_store.request DROP COLUMN ordering_key;"
          "ALTER TABLE outbound_request_store.request DROP COLUMN ordering_seq;"
          "DROP SEQUENCE IF EXISTS outbound_request_store.request_ordering_seq;"
          "CREATE INDEX request_prune_idx ON outbound_request_store.request ((" +
          prunable + ")) WHERE (" + prunable +
          ") IS NOT NULL;"
          "CREATE INDEX request_payload_drop_idx ON outbound_request_store.request ((" +
          droppable + ")) WHERE (" + droppable +
          ") IS NOT NULL;"
          "CREATE INDEX request_submitter_queue_idx ON outbound_request_store.request "
          "(submitter) WHERE state IN ('pending','sending','retry_wait','needs_resolution');"
          "UPDATE public.schema_meta SET version = 4 WHERE store = 'outbound_request_store';"
          "DELETE FROM public.yuzu_schema_migrations WHERE store = 'outbound_request_store' AND "
          "version IN (5, 6, 7)");
}

/// The text of one `request` insert that sets `payload_dropped_at`, in `state`.
std::string insert_with_drop_marker(const std::string& state) {
    return "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
           "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
           "body_bytes, state, outcome_reason, expires_at, payload_dropped_at) VALUES (1, 'p', 1, "
           "decode(repeat('00', 32), 'hex'), 'd', 'marker', decode(repeat('01', 32), 'hex'), "
           "decode(repeat('02', 32), 'hex'), ''::bytea, 0, '" +
           state + "', 'seeded', now() + interval '1 day', now())";
}

/// Drops the payload of request `id` the way the retention pass does: empties `variables` and
/// sets `payload_dropped_at`, and leaves every other column, `updated_at` included.
void drop_payload(const Fixture& f, const std::string& id) {
    f.sql("UPDATE outbound_request_store.request SET variables = ''::bytea, payload_dropped_at = "
          "now() WHERE id = '" +
          id + "'");
}

} // namespace

TEST_CASE("request store[pg]: migration 3 is applied with the text its hash was recorded for",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    CHECK(recorded_hash(f, 3) == kMigration3Sha256);
    // Migrations 4 to 7 have their own recorded hashes, and they are other ones.
    CHECK(recorded_hash(f, 4).size() == 64);
    CHECK(recorded_hash(f, 4) != kMigration3Sha256);
    CHECK(recorded_hash(f, 5).size() == 64);
    CHECK(recorded_hash(f, 5) != recorded_hash(f, 4));
    CHECK(recorded_hash(f, 6).size() == 64);
    CHECK(recorded_hash(f, 6) != recorded_hash(f, 5));
    CHECK(recorded_hash(f, 7).size() == 64);
    CHECK(recorded_hash(f, 7) != recorded_hash(f, 6));
}

TEST_CASE("request store[pg]: migration v4 adds the payload drop marker, its check and its index",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    CHECK(f.value("SELECT format_type(a.atttypid, a.atttypmod) || ':' || a.attnotnull::text "
                  "FROM pg_attribute a WHERE a.attrelid = "
                  "'outbound_request_store.request'::regclass AND a.attname = "
                  "'payload_dropped_at' AND NOT a.attisdropped") ==
          "timestamp with time zone:false");
    CHECK(f.value("SELECT count(*) FROM pg_constraint WHERE conrelid = "
                  "'outbound_request_store.request'::regclass AND conname = "
                  "'request_payload_drop_needs_end' AND contype = 'c' AND convalidated") == "1");
    // The index is partial: a request that has not ended, and one already dropped, has no entry.
    CHECK(f.value("SELECT indexdef LIKE '% WHERE %' FROM pg_indexes WHERE schemaname = "
                  "'outbound_request_store' AND indexname = 'request_payload_drop_idx'") == "t");
    // A request enqueued now has its payload.
    const auto first = f.store->enqueue(make("v4-new"));
    REQUIRE(first.has_value());
    CHECK(f.value("SELECT payload_dropped_at IS NULL FROM outbound_request_store.request WHERE id "
                  "= '" +
                  first->id + "'") == "t");
}

TEST_CASE("request store[pg]: the payload drop expression selects exactly the ended requests "
          "whose payload is held",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string expr = kPayloadDroppableAtSql;
    for (const char* state : {"pending", "sending", "retry_wait", "needs_resolution"})
        f.sql(bulk_insert(1, state, 1, state));
    for (const char* state : kEndedStates)
        f.sql(bulk_insert(1, state, 1, state));
    // An owed audit row does not hold a payload back, whichever flag it is.
    f.sql(bulk_insert(1, "delivered", 1, "owed-sender"));
    f.sql(bulk_insert(1, "dead", 1, "owed-submit"));
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true WHERE submitter = "
          "'owed-sender'");
    f.sql("UPDATE outbound_request_store.request SET submit_audit_owed = true WHERE submitter = "
          "'owed-submit'");
    // Long past, so only the state, the marker and nothing else decide.
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '400 days'");
    REQUIRE(f.count() == "11");
    CHECK(f.count("(" + expr + ") IS NOT NULL") == "7");
    for (const char* state : {"pending", "sending", "retry_wait", "needs_resolution"})
        CHECK(f.count("(" + expr + ") IS NOT NULL AND submitter = '" + state + "'") == "0");
    for (const char* state :
         {"delivered", "dead", "cancelled", "expired", "abandoned", "owed-sender", "owed-submit"})
        CHECK(f.count("(" + expr + ") IS NOT NULL AND submitter = '" + state + "'") == "1");
    // The value is the last change in whole milliseconds since the epoch, on the database's clock
    // (the same form as the prune expression).
    f.sql("UPDATE outbound_request_store.request SET updated_at = '2026-12-01 10:00:05.250+00' "
          "WHERE submitter = 'delivered'");
    CHECK(f.value("SELECT " + expr +
                  " FROM outbound_request_store.request WHERE submitter = "
                  "'delivered'") == "1796119205250");
    // A request whose payload was dropped is not selected, so the drop pass ends.
    f.sql("UPDATE outbound_request_store.request SET variables = ''::bytea, payload_dropped_at = "
          "now() WHERE submitter IN ('delivered', 'dead')");
    CHECK(f.count("(" + expr + ") IS NOT NULL") == "5");
    CHECK(f.count("(" + expr + ") IS NOT NULL AND payload_dropped_at IS NOT NULL") == "0");
}

TEST_CASE("request store[pg]: the payload drop index serves a range on the payload drop "
          "expression",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string expr = kPayloadDroppableAtSql;
    const std::string plan =
        plan_without_seqscan(f.dsn(), "SELECT id FROM outbound_request_store.request WHERE (" +
                                          expr + ") IS NOT NULL AND (" + expr + ") < 1000");
    INFO(plan);
    CHECK(plan.find("request_payload_drop_idx") != std::string::npos);
    CHECK(plan.find("request_prune_idx") == std::string::npos);
}

TEST_CASE("request store[pg]: a dropped payload is held to an ended state by the database",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // By insert: the marker is accepted in each ended state and refused in each queued one.
    for (const char* state : kEndedStates)
        CHECK_FALSE(sql_refused(f.dsn(), insert_with_drop_marker(state)));
    for (const char* state : {"pending", "retry_wait", "needs_resolution"})
        CHECK(sql_refused(f.dsn(), insert_with_drop_marker(state)));
    CHECK(f.count("payload_dropped_at IS NOT NULL") == "5");
    // By update: a request that has not ended cannot take the marker.
    const auto queued = f.store->enqueue(make("check-queued"));
    REQUIRE(queued.has_value());
    CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET payload_dropped_at = "
                               "now() WHERE id = '" +
                                   queued->id + "'"));
    // A dead request whose payload is held can be put back in the queue (the transition table
    // allows it); one whose payload was dropped cannot, and stays dead.
    const auto held = f.store->enqueue(make("check-held"));
    const auto gone = f.store->enqueue(make("check-gone"));
    REQUIRE((held && gone));
    end_request(f, held->id, "dead");
    end_request(f, gone->id, "dead");
    drop_payload(f, gone->id);
    CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET state = 'pending' "
                               "WHERE id = '" +
                                   gone->id + "'"));
    CHECK(f.value("SELECT state FROM outbound_request_store.request WHERE id = '" + gone->id +
                  "'") == "dead");
    CHECK_FALSE(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET state = "
                                     "'pending' WHERE id = '" +
                                         held->id + "'"));
    // Every other queued state is refused the same way.
    for (const char* state : {"retry_wait", "needs_resolution"})
        CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET state = '" +
                                       std::string{state} + "' WHERE id = '" + gone->id + "'"));
}

TEST_CASE("request store[pg]: a request whose payload was dropped answers by id and by key with "
          "its identity fields, outcome and digest",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const auto req = make("dropped-1");
    const auto first = f.store->enqueue(req);
    REQUIRE(first.has_value());
    end_request(f, first->id, "delivered");
    const auto before = f.store->get(first->id, RequestReadScope::all(), true);
    REQUIRE(before.has_value());
    REQUIRE(before->variables.has_value());
    CHECK_FALSE(before->variables->empty());
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '40 days' "
          "WHERE id = '" +
          first->id + "'");
    const auto aged = f.store->get(first->id, RequestReadScope::all(), false);
    REQUIRE(aged.has_value());
    drop_payload(f, first->id);

    const auto after = f.store->get(first->id, RequestReadScope::all(), true);
    REQUIRE(after.has_value());
    // The variables are empty and nothing else changed, the last change time included.
    REQUIRE(after->variables.has_value());
    CHECK(after->variables->empty());
    CHECK(after->id == before->id);
    CHECK(after->state == S::Delivered);
    CHECK(after->payload_digest_hex == before->payload_digest_hex);
    CHECK(after->caller_key == before->caller_key);
    CHECK(after->outcome == before->outcome);
    CHECK(after->outcome_reason == before->outcome_reason);
    CHECK(after->external_ref == before->external_ref);
    CHECK(after->body_bytes == before->body_bytes);
    CHECK(after->updated_at_ms == aged->updated_at_ms);
    // The key still answers from the live row: the same id, state and digest, and no new request.
    const auto hit = f.store->find_by_key(req.namespace_key, "dropped-1");
    REQUIRE(hit.has_value());
    REQUIRE(hit->has_value());
    CHECK((*hit)->id == first->id);
    CHECK((*hit)->state == S::Delivered);
    CHECK((*hit)->payload_digest_hex == to_hex(req.payload_digest));
    const auto again = f.store->enqueue(req);
    REQUIRE(again.has_value());
    CHECK(again->existing);
    CHECK(again->id == first->id);
    CHECK(error_of(f.store->enqueue(make("dropped-1", "alice", "another payload"))) ==
          Err::KeyConflict);
    CHECK(f.count() == "1");
    // The drop leaves no tombstone: only a delete does.
    CHECK(tombstone_count(f) == "0");
    // The request is listed and counted like any ended request.
    const auto ended = f.store->list_by_state(S::Delivered, 10);
    REQUIRE(ended.has_value());
    CHECK(ended->size() == 1);
}

TEST_CASE("request store[pg]: migrations 4 to 7 applied to a store that holds rows keep them",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // Remove what migrations 4 to 7 add (their columns, checks, sequence and indexes) and their
    // recorded versions and hashes, so the next open applies all four to a store that holds rows.
    rewind_to_version_4(f);
    f.sql("DROP INDEX outbound_request_store.request_payload_drop_idx;"
          "ALTER TABLE outbound_request_store.request DROP CONSTRAINT "
          "request_payload_drop_needs_end;"
          "ALTER TABLE outbound_request_store.request DROP COLUMN payload_dropped_at;"
          "UPDATE public.schema_meta SET version = 3 WHERE store = 'outbound_request_store';"
          "DELETE FROM public.yuzu_schema_migrations WHERE store = 'outbound_request_store' AND "
          "version = 4");
    // Ended requests of 40 days and a queued one, held at schema version 3.
    f.sql(bulk_insert(2, "delivered", 4, "old-ended"));
    f.sql(bulk_insert(1, "dead", 4, "old-dead"));
    f.sql(bulk_insert(1, "pending", 4, "queued"));
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '40 days' "
          "WHERE state IN ('delivered', 'dead')");
    {
        // Opening the store applies migrations 4 to 7, and the probe then finds their objects.
        OutboundRequestStore upgraded{*f.pool};
        REQUIRE(upgraded.is_open());
    }
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_request_store'") == "7");
    CHECK(recorded_hash(f, 3) == kMigration3Sha256);
    CHECK(recorded_hash(f, 4).size() == 64);
    CHECK(recorded_hash(f, 5).size() == 64);
    CHECK(recorded_hash(f, 6).size() == 64);
    CHECK(recorded_hash(f, 7).size() == 64);
    // The rows that migration 6 was applied to hold no check: no times, no delay, no checks sent,
    // and the flags false.
    CHECK(f.count("probe_deadline IS NULL AND probe_next_at IS NULL AND probe_delay_s IS NULL AND "
                  "probe_checks = 0 AND NOT duplicate_found AND NOT claim_is_probe") == "4");
    // And the rows that migration 7 was applied to hold no send count and no look: they are never
    // looked at.
    CHECK(f.count("effect_sends = 0 AND dup_next_at IS NULL AND dup_generation = 1 AND "
                  "dup_rows = 0 AND dup_result IS NULL") == "4");
    // Every existing row has its payload, and the aged ended ones are the drop pass's candidates.
    CHECK(f.count("payload_dropped_at IS NULL") == "4");
    CHECK(f.count("(" + std::string{kPayloadDroppableAtSql} + ") IS NOT NULL") == "3");
    CHECK(f.count("(" + std::string{kPrunableAtSql} + ") IS NOT NULL") == "3");
    CHECK(f.count("octet_length(variables) = 1") == "4");
}

TEST_CASE("request store[pg]: a write refreshes the queued gauges and leaves the ended ones to "
          "the periodic refresh",
          "[pg][outbound_request]") {
    Fixture f;
    const auto depth = [&](const char* state) {
        return f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", state}}).value();
    };
    // Values a write must not touch: the five ended-state gauges, set to a figure the table does
    // not hold.
    for (const char* state : kEndedStates)
        f.metrics.gauge("yuzu_server_outbound_queue_depth", {{"state", state}}).set(42);
    f.sql(bulk_insert(1, "retry_wait", 5, "rw"));
    f.sql(bulk_insert(1, "needs_resolution", 5, "nr"));
    f.sql(bulk_insert(1, "sending", 5, "sn"));
    f.sql(bulk_insert(3, "delivered", 100, "ended"));
    REQUIRE(f.store->enqueue(make("gauge-1", "alice", "p", 25)).has_value());
    // The four queued gauges and the byte gauge come from the table; the ended ones are as set.
    CHECK(depth("pending") == 1);
    CHECK(depth("retry_wait") == 1);
    CHECK(depth("needs_resolution") == 1);
    CHECK(depth("sending") == 1);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_bytes").value() == 40);
    for (const char* state : kEndedStates)
        CHECK(depth(state) == 42);
    // The resolution gauges are refreshed by the same write.
    CHECK(f.metrics.gauge("yuzu_server_outbound_needs_resolution").value() == 1);
    // The full refresh sets all nine states from the table, and the ended bytes stay out of the
    // byte gauge.
    f.store->refresh_depth_gauges();
    CHECK(depth("delivered") == 3);
    CHECK(depth("dead") == 0);
    CHECK(depth("abandoned") == 0);
    CHECK(depth("pending") == 1);
    CHECK(f.metrics.gauge("yuzu_server_outbound_queue_bytes").value() == 40);
}

// --- PR 2.3: a keyed dead request counts toward its own submitter's queue cap only
// ------------------------------------

namespace {

/// `n` keyed `dead` requests of `submitter`, each with its own ordering key and the next sequence
/// number, `body_bytes` each: what an unreleased head that was rejected leaves in the table.
std::string bulk_insert_keyed_dead(std::int64_t n, std::int64_t body_bytes,
                                   const std::string& submitter) {
    return "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
           "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
           "body_bytes, state, outcome_reason, expires_at, ordering_key, ordering_seq) "
           "SELECT 1, 'p', 1, decode(repeat('00', 32), 'hex'), 'd', '" +
           submitter +
           "', decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), '\\x00', " +
           std::to_string(body_bytes) +
           ", 'dead', 'seeded', now() + interval '1 day', 'cap-' || g, "
           "nextval('outbound_request_store.request_ordering_seq') FROM generate_series(1, " +
           std::to_string(n) + ") g";
}

} // namespace

TEST_CASE("request store[pg]: a keyed dead request does not count toward the global request cap",
          "[pg][outbound_request][outbound_ordering]") {
    // Four submitters, each at its own cap with unreleased keyed dead requests: as many rows as the
    // global request cap, none of them queued work.
    const std::vector<std::string> submitters{"alice", "carol", "frank", "erin"};
    static_assert(4 * kMaxQueuedPerSubmitter >= kMaxQueuedRequests);
    Fixture f;
    for (const auto& who : submitters)
        f.sql(bulk_insert_keyed_dead(kMaxQueuedPerSubmitter, 1, who));
    // Each of them is refused for its own cap, and another submitter still fits.
    for (const auto& who : submitters)
        CHECK(error_of(f.store->has_room(who, 1)) == Err::QueueFull);
    CHECK(f.store->has_room("bob", 1).value());
    CHECK(f.store->enqueue(make("fits", "bob")).has_value());
    // The control: the same number of queued requests does fill the global cap.
    Fixture g;
    for (const auto& who : submitters)
        g.sql(bulk_insert(kMaxQueuedPerSubmitter, "pending", 1, who));
    CHECK(error_of(g.store->has_room("bob", 1)) == Err::QueueFull);
    CHECK(error_of(g.store->enqueue(make("full", "bob"))) == Err::QueueFull);
}

TEST_CASE("request store[pg]: a keyed dead request counts toward its own submitter's cap, and only "
          "that submitter's, until released",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    f.sql(bulk_insert_keyed_dead(kMaxQueuedPerSubmitter, 1, "alice"));
    CHECK(error_of(f.store->enqueue(make("mine"))) == Err::QueueFull);
    CHECK(error_of(f.store->has_room("alice", 1)) == Err::QueueFull);
    // Another submitter is not affected and still fits.
    CHECK(f.store->has_room("bob", 1).value());
    CHECK(f.store->enqueue(make("bobs", "bob")).has_value());
    // Releasing one of her heads makes room for one more request of hers.
    const std::string head =
        f.value("SELECT id::text FROM outbound_request_store.request WHERE ordering_key = 'cap-1'");
    REQUIRE(cancel_now(*f.store, head).value().applied);
    CHECK(f.store->enqueue(make("mine-now")).has_value());
}

TEST_CASE("request store[pg]: the per-submitter figure counts that submitter's own held rows "
          "only, and the global figure counts queued rows only",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    // Bob holds one row fewer than his cap; Alice holds a full cap of unreleased keyed dead
    // requests; Dave's queued requests stand one below the global cap.
    f.sql(bulk_insert_keyed_dead(kMaxQueuedPerSubmitter - 1, 1, "bob"));
    f.sql(bulk_insert_keyed_dead(kMaxQueuedPerSubmitter, 1, "alice"));
    f.sql(bulk_insert(kMaxQueuedRequests - 1, "pending", 1, "dave"));
    // Neither Alice's held rows nor Dave's queue move Bob's own figure, and the held rows add
    // nothing to the global one.
    CHECK(f.store->has_room("bob", 1).value());
    CHECK(error_of(f.store->has_room("alice", 1)) == Err::QueueFull);
    // One more held row of Bob's fills his own cap, and nothing else changes.
    f.sql(bulk_insert_keyed_dead(1, 1, "bob"));
    CHECK(error_of(f.store->has_room("bob", 1)) == Err::QueueFull);
    CHECK(f.store->has_room("carol", 1).value());
    // One more queued request fills the global cap for everyone.
    f.sql(bulk_insert(1, "pending", 1, "dave"));
    CHECK(error_of(f.store->has_room("carol", 1)) == Err::QueueFull);
}

TEST_CASE("request store[pg]: a keyed dead request's bytes do not count toward the byte cap",
          "[pg][outbound_request][outbound_ordering]") {
    // Bytes of a keyed dead request that would fill the byte cap if they counted.
    Fixture f;
    f.sql(bulk_insert_keyed_dead(1, kMaxQueuedBytes - 100, "other"));
    CHECK(f.store->has_room("alice", 101).value());
    CHECK(f.store->has_room("alice", static_cast<std::int32_t>(kMaxQueuedBytes / 2)).value());
    // The control: the same bytes in a queued request are counted.
    Fixture g;
    g.sql(bulk_insert(1, "pending", kMaxQueuedBytes - 100, "other"));
    CHECK(g.store->has_room("alice", 100).value());
    CHECK(error_of(g.store->has_room("alice", 101)) == Err::QueueFull);
    // The same bytes in an unkeyed dead request are not counted either.
    Fixture h;
    h.sql(bulk_insert(1, "dead", kMaxQueuedBytes - 100, "other"));
    CHECK(h.store->has_room("alice", 101).value());
}

TEST_CASE("request store[pg]: an ended request that never blocked a key does not count toward "
          "the caps",
          "[pg][outbound_request][outbound_ordering]") {
    Fixture f;
    // The unkeyed dead request, and the keyed ones that ended in any other ended state.
    f.sql(bulk_insert(kMaxQueuedRequests, "dead", 1, "alice"));
    for (const char* state : {"delivered", "cancelled", "expired", "abandoned"})
        f.sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
              "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
              "body_bytes, state, outcome_reason, expires_at, ordering_key, ordering_seq) SELECT "
              "1, 'p', 1, decode(repeat('00', 32), 'hex'), 'd', 'alice', decode(repeat('01', 32), "
              "'hex'), decode(repeat('02', 32), 'hex'), '\\x00', 1, '" +
              std::string{state} +
              "', 'seeded', now() + interval '1 day', 'ended-' || g, "
              "nextval('outbound_request_store.request_ordering_seq') FROM generate_series(1, 500) "
              "g");
    CHECK(f.store->has_room("alice", 1).value());
    CHECK(f.store->enqueue(make("fits")).has_value());
}

// --- read scope: a read sees the requests of one submitter, or all of them
// -------------------------

namespace {

/// A request of `submitter` with creation time `second` seconds past a fixed minute, so the order
/// of rows is set by the test. Returns its id.
std::string enqueue_at(Fixture& f, const std::string& submitter, const std::string& key,
                       int second) {
    const auto out = f.store->enqueue(make(key, submitter));
    REQUIRE(out.has_value());
    const std::string stamp = std::format("2026-12-01 10:00:{:02d}+00", second);
    f.sql("UPDATE outbound_request_store.request SET created_at = '" + stamp +
          "', expires_at = '2027-01-01 00:00:00+00' WHERE id = '" + out->id + "'");
    return out->id;
}

/// Makes the checked read of one row fail: it keeps an ordering key but has no position, which the
/// table's own constraint forbids and the row parser refuses.
void make_unreadable(Fixture& f, const std::string& id) {
    f.sql("ALTER TABLE outbound_request_store.request DROP CONSTRAINT "
          "request_ordering_seq_with_key");
    f.sql("UPDATE outbound_request_store.request SET ordering_key = 'broken' WHERE id = '" + id +
          "'");
}

/// The ids of every page of one scope, walked with `size` rows a page. Each page but the last holds
/// exactly `size` rows and names the next cursor; the last names none.
std::vector<std::string> walk_pages(Fixture& f, const RequestReadScope& scope,
                                    const ListFilter& filter, std::size_t size,
                                    std::size_t expected_total) {
    std::vector<std::string> seen;
    std::optional<ListCursor> cursor;
    const std::size_t expected_pages = (expected_total + size - 1) / size;
    std::size_t pages = 0;
    for (std::size_t guard = 0; guard < expected_pages + 2; ++guard) {
        const auto page = f.store->list(scope, filter, cursor, size);
        REQUIRE(page.has_value());
        ++pages;
        for (const auto& r : page->rows)
            seen.push_back(r.id);
        if (!page->next) {
            CHECK(page->rows.size() == expected_total - size * (expected_pages - 1));
            break;
        }
        CHECK(page->rows.size() == size);
        CHECK(page->next->id == page->rows.back().id);
        CHECK(page->next->created_at_ms == page->rows.back().created_at_ms);
        cursor = page->next;
    }
    CHECK(pages == expected_pages);
    return seen;
}

} // namespace

TEST_CASE("request store[pg]: an own scope pages only that submitter's rows, in full pages",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    // Alice and bob interleave, then bob has the newest rows: a page of alice's rows cannot be
    // made from the newest rows of the table.
    for (int i = 0; i < 6; ++i) {
        enqueue_at(f, "alice", "a-" + std::to_string(i), 1 + 2 * i);
        enqueue_at(f, "bob", "b-" + std::to_string(i), 2 + 2 * i);
    }
    for (int i = 0; i < 4; ++i)
        enqueue_at(f, "bob", "b-new-" + std::to_string(i), 20 + i);

    const auto everything = f.store->list(RequestReadScope::all(), {}, std::nullopt, 100);
    REQUIRE(everything.has_value());
    REQUIRE(everything->rows.size() == 16);
    CHECK_FALSE(everything->next.has_value());
    std::vector<std::string> alice_ids;
    std::vector<std::string> bob_ids;
    for (const auto& r : everything->rows)
        (r.submitter == "alice" ? alice_ids : bob_ids).push_back(r.id);
    REQUIRE(alice_ids.size() == 6);
    REQUIRE(bob_ids.size() == 10);

    // Every page size, including one that divides the rows exactly and one that holds them all.
    for (const std::size_t size :
         {std::size_t{1}, std::size_t{2}, std::size_t{4}, std::size_t{6}, std::size_t{7}}) {
        INFO("page size " << size);
        CHECK(walk_pages(f, RequestReadScope::own("alice"), {}, size, alice_ids.size()) ==
              alice_ids);
        CHECK(walk_pages(f, RequestReadScope::own("bob"), {}, size, bob_ids.size()) == bob_ids);
    }
    // The newest rows of the table are bob's, and a page of three of alice's rows is still full.
    const auto first = f.store->list(RequestReadScope::own("alice"), {}, std::nullopt, 3);
    REQUIRE(first.has_value());
    REQUIRE(first->rows.size() == 3);
    CHECK(first->next.has_value());
    for (const auto& r : first->rows)
        CHECK(r.submitter == "alice");
    // The all scope walks both, in the same order as the one-page read.
    std::vector<std::string> walked;
    std::optional<ListCursor> cursor;
    for (int guard = 0; guard < 20; ++guard) {
        const auto page = f.store->list(RequestReadScope::all(), {}, cursor, 5);
        REQUIRE(page.has_value());
        for (const auto& r : page->rows)
            walked.push_back(r.id);
        if (!page->next)
            break;
        cursor = page->next;
    }
    REQUIRE(walked.size() == 16);
    for (std::size_t i = 0; i < walked.size(); ++i)
        CHECK(walked[i] == everything->rows[i].id);
}

TEST_CASE("request store[pg]: rows of two submitters with the same creation time page without a "
          "gap or a repeat",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    // Each second holds one request of each submitter, so the order inside a second is the id's.
    for (int i = 0; i < 5; ++i) {
        enqueue_at(f, "alice", "t-a-" + std::to_string(i), 1 + i);
        enqueue_at(f, "bob", "t-b-" + std::to_string(i), 1 + i);
    }
    const auto everything = f.store->list(RequestReadScope::all(), {}, std::nullopt, 100);
    REQUIRE(everything.has_value());
    REQUIRE(everything->rows.size() == 10);
    std::vector<std::string> alice_ids;
    std::vector<std::string> bob_ids;
    for (const auto& r : everything->rows)
        (r.submitter == "alice" ? alice_ids : bob_ids).push_back(r.id);
    REQUIRE(alice_ids.size() == 5);
    REQUIRE(bob_ids.size() == 5);
    for (const std::size_t size : {std::size_t{1}, std::size_t{2}, std::size_t{3}}) {
        INFO("page size " << size);
        CHECK(walk_pages(f, RequestReadScope::own("alice"), {}, size, 5) == alice_ids);
        CHECK(walk_pages(f, RequestReadScope::own("bob"), {}, size, 5) == bob_ids);
    }
}

TEST_CASE("request store[pg]: list filters on state and connection inside one submitter's rows",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    const auto alice_dead = enqueue_at(f, "alice", "f-a-dead", 1);
    const auto alice_pending_9 = enqueue_at(f, "alice", "f-a-9", 2);
    const auto bob_dead = enqueue_at(f, "bob", "f-b-dead", 3);
    const auto bob_dead_9 = enqueue_at(f, "bob", "f-b-dead-9", 4);
    for (const auto& id : {alice_dead, bob_dead, bob_dead_9})
        f.sql("UPDATE outbound_request_store.request SET state = 'dead', outcome_reason = 'x' "
              "WHERE id = '" +
              id + "'");
    for (const auto& id : {alice_pending_9, bob_dead_9})
        f.sql("UPDATE outbound_request_store.request SET connection_id = 9 WHERE id = '" + id +
              "'");

    const auto ids_of = [&](const RequestReadScope& scope, const ListFilter& filter) {
        const auto page = f.store->list(scope, filter, std::nullopt, 10);
        REQUIRE(page.has_value());
        std::vector<std::string> ids;
        for (const auto& r : page->rows)
            ids.push_back(r.id);
        return ids;
    };
    ListFilter dead;
    dead.state = S::Dead;
    ListFilter conn9;
    conn9.connection_id = 9;
    ListFilter dead_on_9;
    dead_on_9.state = S::Dead;
    dead_on_9.connection_id = 9;

    const auto own = RequestReadScope::own("alice");
    CHECK(ids_of(own, dead) == std::vector<std::string>{alice_dead});
    CHECK(ids_of(own, conn9) == std::vector<std::string>{alice_pending_9});
    CHECK(ids_of(own, dead_on_9).empty());
    const auto all = RequestReadScope::all();
    CHECK(ids_of(all, dead) == std::vector<std::string>{bob_dead_9, bob_dead, alice_dead});
    CHECK(ids_of(all, dead_on_9) == std::vector<std::string>{bob_dead_9});
}

TEST_CASE("request store[pg]: a cursor taken from another submitter's row pages only own rows",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    std::vector<std::string> alice_ids;
    for (int i = 0; i < 4; ++i) {
        alice_ids.push_back(enqueue_at(f, "alice", "c-a-" + std::to_string(i), 1 + 2 * i));
        enqueue_at(f, "bob", "c-b-" + std::to_string(i), 2 + 2 * i);
    }
    std::reverse(alice_ids.begin(), alice_ids.end()); // newest first
    // Bob's first page, newest first: its cursor names a row of bob's (second 6).
    const auto bob_page = f.store->list(RequestReadScope::own("bob"), {}, std::nullopt, 2);
    REQUIRE(bob_page.has_value());
    REQUIRE(bob_page->next.has_value());
    REQUIRE(bob_page->rows.size() == 2);
    CHECK(bob_page->next->id == bob_page->rows.back().id);

    const auto page = f.store->list(RequestReadScope::own("alice"), {}, bob_page->next, 10);
    REQUIRE(page.has_value());
    CHECK_FALSE(page->next.has_value());
    // Alice's rows older than that cursor (seconds 1, 3, 5), and none of bob's.
    REQUIRE(page->rows.size() == 3);
    CHECK(page->rows[0].id == alice_ids[1]);
    CHECK(page->rows[1].id == alice_ids[2]);
    CHECK(page->rows[2].id == alice_ids[3]);
    for (const auto& r : page->rows)
        CHECK(r.submitter == "alice");
}

TEST_CASE("request store[pg]: another submitter's id reads exactly as an unknown id",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    const auto alice_id = enqueue_at(f, "alice", "g-a", 1);
    const auto bob_id = enqueue_at(f, "bob", "g-b", 2);
    const std::string unknown = "00000000-0000-0000-0000-000000000000";
    const auto own = RequestReadScope::own("alice");

    CHECK(f.store->get(alice_id, own).has_value());
    CHECK(f.store->get(alice_id, own, true).has_value());
    CHECK(f.store->head_of(alice_id, own).has_value());
    CHECK(error_of(f.store->get(unknown, own)) == Err::NotFound);
    CHECK(error_of(f.store->get(bob_id, own)) == error_of(f.store->get(unknown, own)));
    CHECK(error_of(f.store->get(bob_id, own, true)) == Err::NotFound);
    CHECK(error_of(f.store->head_of(unknown, own)) == Err::NotFound);
    CHECK(error_of(f.store->head_of(bob_id, own)) == error_of(f.store->head_of(unknown, own)));
    // An id that is not a uuid is the same refusal under every scope.
    CHECK(error_of(f.store->get("not-a-uuid", own)) == Err::BadId);
    CHECK(error_of(f.store->get("not-a-uuid", RequestReadScope::all())) == Err::BadId);
    CHECK(error_of(f.store->head_of("not-a-uuid", own)) == Err::BadId);
    // A hidden row is a miss, not a database fault.
    CHECK(f.metrics.counter(kDegrade, {{"reason", "query_error"}}).value() == 0);

    // The same ids under the other scopes.
    const auto bob_own = f.store->get(bob_id, RequestReadScope::own("bob"), true);
    REQUIRE(bob_own.has_value());
    CHECK(bob_own->submitter == "bob");
    CHECK(bob_own->variables.has_value());
    const auto bob_all = f.store->get(bob_id, RequestReadScope::all());
    REQUIRE(bob_all.has_value());
    CHECK(bob_all->id == bob_id);
    CHECK(f.store->head_of(bob_id, RequestReadScope::all()).has_value());
    CHECK(f.store->get(alice_id, RequestReadScope::all()).has_value());
}

TEST_CASE("request store[pg]: a row another submitter owns is not parsed; the owner's keeps its "
          "answer",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    const auto alice_bad = enqueue_at(f, "alice", "u-a-bad", 1);
    const auto alice_ok = enqueue_at(f, "alice", "u-a-ok", 2);
    const auto bob_bad = enqueue_at(f, "bob", "u-b-bad", 3);
    make_unreadable(f, alice_bad);
    f.sql("UPDATE outbound_request_store.request SET ordering_key = 'broken' WHERE id = '" +
          bob_bad + "'");
    const auto own = RequestReadScope::own("alice");

    // The unreadable row of its owner is UnreadableRow (the query worked and the row fails the
    // checked parse), and its columns still read.
    CHECK(error_of(f.store->get(alice_bad, own)) == Err::UnreadableRow);
    CHECK(error_of(f.store->get(alice_bad, RequestReadScope::all())) == Err::UnreadableRow);
    const auto head = f.store->head_of(alice_bad, own);
    REQUIRE(head.has_value());
    CHECK(head->state == S::Pending);
    // Another submitter's unreadable row is the unknown-id answer, for the read and the columns.
    CHECK(error_of(f.store->get(bob_bad, own)) == Err::NotFound);
    CHECK(error_of(f.store->head_of(bob_bad, own)) == Err::NotFound);
    CHECK(error_of(f.store->get(bob_bad, RequestReadScope::all())) == Err::UnreadableRow);
    CHECK(f.store->get(alice_ok, own).has_value());

    // A list fails on a row it would return and not on one it never reads. Alice's own list holds
    // her unreadable row, so it fails; bob's holds his own, so it fails; with it made readable, a
    // list of one submitter does not meet the other's unreadable row.
    CHECK(error_of(f.store->list(own, {}, std::nullopt, 10)) == Err::DbError);
    CHECK(error_of(f.store->list(RequestReadScope::own("bob"), {}, std::nullopt, 10)) ==
          Err::DbError);
    CHECK(error_of(f.store->list(RequestReadScope::all(), {}, std::nullopt, 10)) == Err::DbError);
    f.sql("UPDATE outbound_request_store.request SET ordering_key = NULL WHERE id = '" + alice_bad +
          "'");
    const auto page = f.store->list(own, {}, std::nullopt, 10);
    REQUIRE(page.has_value());
    CHECK(page->rows.size() == 2);
    for (const auto& r : page->rows)
        CHECK(r.submitter == "alice");
}

TEST_CASE("request store[pg]: get answers a failed query as DbError and a fetched row it cannot "
          "parse as UnreadableRow",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    const auto id = enqueue_at(f, "alice", "s1-a", 1);
    const auto own = RequestReadScope::own("alice");
    // A column the checked read selects and the columns read does not: the get's query fails.
    f.sql("ALTER TABLE outbound_request_store.request RENAME COLUMN body_bytes TO body_bytes_x");
    CHECK(error_of(f.store->get(id, own)) == Err::DbError);
    CHECK(error_of(f.store->get(id, RequestReadScope::all())) == Err::DbError);
    CHECK(f.store->head_of(id, own).has_value());
    f.sql("ALTER TABLE outbound_request_store.request RENAME COLUMN body_bytes_x TO body_bytes");
    CHECK(f.store->get(id, own).has_value());
    // A row the query returns and the parser refuses.
    make_unreadable(f, id);
    CHECK(error_of(f.store->get(id, own)) == Err::UnreadableRow);
    CHECK(f.store->head_of(id, own).has_value());
    // The submitter's row stays NotFound to another reader, whatever its state.
    CHECK(error_of(f.store->get(id, RequestReadScope::own("bob"))) == Err::NotFound);
}

TEST_CASE("request store[pg]: an empty username matches no row and never reads as all",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    const auto id = enqueue_at(f, "alice", "e-a", 1);
    enqueue_at(f, "bob", "e-b", 2);
    const auto none = RequestReadScope::own("");
    REQUIRE(none.submitter().has_value());
    CHECK(none.submitter()->empty());
    const auto page = f.store->list(none, {}, std::nullopt, 10);
    REQUIRE(page.has_value());
    CHECK(page->rows.empty());
    CHECK_FALSE(page->next.has_value());
    CHECK(error_of(f.store->get(id, none)) == Err::NotFound);
    CHECK(error_of(f.store->head_of(id, none)) == Err::NotFound);
    CHECK(f.store->list(RequestReadScope::all(), {}, std::nullopt, 10).value().rows.size() == 2);
}

TEST_CASE("request store[pg]: the submitter is matched exactly, by case, space and no pattern",
          "[pg][outbound_request][outbound_scope]") {
    Fixture f;
    const auto id = enqueue_at(f, "alice", "x-a", 1);
    for (const char* name : {"Alice", "ALICE", "alice ", " alice", "alic", "alic%", "%", "a%",
                             "alic_", "_", "alice\\", "alice%"}) {
        INFO("username " << name);
        const auto scope = RequestReadScope::own(name);
        const auto page = f.store->list(scope, {}, std::nullopt, 10);
        REQUIRE(page.has_value());
        CHECK(page->rows.empty());
        CHECK(error_of(f.store->get(id, scope)) == Err::NotFound);
        CHECK(error_of(f.store->head_of(id, scope)) == Err::NotFound);
    }
    CHECK(f.store->get(id, RequestReadScope::own("alice")).has_value());
}
