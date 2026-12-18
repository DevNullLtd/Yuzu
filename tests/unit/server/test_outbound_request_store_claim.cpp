/**
 * test_outbound_request_store_claim.cpp -- PR 1.6 (outbound REST engine): the sender's writes on
 * the Postgres request store (outbound_request_store.hpp): claim, send intent, settle, release,
 * late result, reclaim and the audit_owed flag, each under the leader epoch fence.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md section 7).
 */
#include "outbound_request_store.hpp"

#include "outbound_request_support.hpp"
#include "outbound_sender.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using Err = RequestError;
using S = RequestState;
using yuzu::test::error_of;

namespace {

constexpr const char* kLock = "server_background_leader";
constexpr std::int64_t kEpoch = 100;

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
        throw std::runtime_error("outboundclaim template: store failed to migrate");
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
        throw std::runtime_error("outboundclaim template: leader_state not made");
}

yuzu::test::PgTestTemplate claim_tpl{"outboundclaim", &setup_template};

struct Fixture {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    std::unique_ptr<OutboundRequestStore> store;

    explicit Fixture(std::size_t pool_size = 8) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(claim_tpl);
        INFO("fixture status (blank == database came up OK): " << db->error());
        REQUIRE(db->available());
        pool.emplace(PgPool::Options{.conninfo = db->dsn(), .size = pool_size});
        REQUIRE(pool->valid());
        store = std::make_unique<OutboundRequestStore>(*pool);
        REQUIRE(store->is_open());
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
                     ")::text FROM outbound_request_store.attempt WHERE "
                     "request_id = '" +
                     id + "'");
    }

    std::string enqueue(const std::string& key) {
        NewRequest r;
        r.connection_id = 7;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest = *sha256_bytes("pack-bytes");
        r.definition_id = "create_record";
        r.submitter = "alice";
        r.namespace_key = *namespace_key("alice", 7, "create_record");
        r.caller_key = key;
        r.payload_digest = *payload_digest("example_api", 1, r.pack_digest, "create_record", 7, 4,
                                           "payload-" + key);
        r.variables = std::string{"\0\0\0\1x", 5} + key;
        r.body_bytes = 10;
        const auto out = store->enqueue(r);
        REQUIRE(out.has_value());
        return out->id;
    }
    /// A claimed request: its record (with variables) and token.
    RequestRecord claim() {
        const auto got = store->claim_next(fence());
        REQUIRE(got.has_value());
        REQUIRE(got->has_value());
        return **got;
    }
    std::string attempts() const {
        return value("SELECT count(*) FROM outbound_request_store.attempt");
    }
};

SettleSpec settle_to(S to, std::string reason, std::chrono::seconds delay = {}) {
    SettleSpec s;
    s.to = to;
    s.result = reason;
    s.reason = std::move(reason);
    s.delay = delay;
    return s;
}

} // namespace

TEST_CASE("request store[pg]: claim takes the oldest due request, with its variables and a token",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto first = f.enqueue("k1");
    f.enqueue("k2");
    const auto rec = f.claim();
    CHECK(rec.id == first);
    CHECK(rec.state == S::Sending);
    CHECK(rec.attempt_no == 1);
    REQUIRE(rec.attempt_token.has_value());
    CHECK(rec.attempt_token->size() == 36);
    REQUIRE(rec.variables.has_value());
    CHECK(rec.variables->substr(5) == "k1");
    CHECK(f.column(first, "state") == "sending");
    // the claim ends kClaimTtl after the database's own now(): no process clock was bound
    CHECK(f.value("SELECT (abs(extract(epoch FROM (claim_expires_at - now())) - " +
                  std::to_string(kClaimTtl.count()) +
                  ") < 5)::int FROM outbound_request_store.request WHERE id = '" + first + "'") ==
          "1");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'pending'") ==
          "1");
}

TEST_CASE("request store[pg]: a claim is exclusive under concurrent claimers",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f(16);
    for (int i = 0; i < 6; ++i)
        f.enqueue("k" + std::to_string(i));
    std::mutex mu;
    std::multiset<std::string> claimed;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 4; ++i) {
                const auto got = f.store->claim_next(fence());
                if (got && got->has_value()) {
                    const std::lock_guard<std::mutex> lock{mu};
                    claimed.insert((*got)->id);
                }
            }
        });
    }
    for (auto& t : threads)
        t.join();
    CHECK(claimed.size() == 6);
    CHECK(std::set<std::string>(claimed.begin(), claimed.end()).size() == 6);
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'sending'") ==
          "6");
}

TEST_CASE("request store[pg]: a fenced-out claim returns nothing and changes nothing",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto id = f.enqueue("k1");
    const auto lost = f.store->claim_next(fence(kEpoch - 1));
    REQUIRE(lost.has_value());
    CHECK_FALSE(lost->has_value());
    CHECK(f.column(id, "state") == "pending");
    const auto other_lock = f.store->claim_next(LeaderFence{"another_lock", kEpoch});
    REQUIRE(other_lock.has_value());
    CHECK_FALSE(other_lock->has_value());
    CHECK(f.column(id, "attempt_no") == "0");
}

TEST_CASE("request store[pg]: expired, future-due and already claimed requests are not claimed",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto expired = f.enqueue("expired");
    const auto future = f.enqueue("future");
    const auto good = f.enqueue("good");
    f.sql("UPDATE outbound_request_store.request SET expires_at = now() - interval '1 second', "
          "created_at = now() - interval '1 hour' WHERE id = '" +
          expired + "'");
    f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now() + interval '1 hour' "
          "WHERE id = '" +
          future + "'");
    CHECK(f.claim().id == good);
    const auto none = f.store->claim_next(fence());
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(f.column(expired, "state") == "pending");
    CHECK(f.column(future, "state") == "pending");
}

TEST_CASE("request store[pg]: the send intent is the authoritative token, expiry and epoch check",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim();
    const std::string token = *rec.attempt_token;
    const std::string other = "00000000-0000-0000-0000-000000000000";

    CHECK(f.store->record_send_intent(rec.id, other, fence()).value() == false);
    CHECK(f.store->record_send_intent(rec.id, token, fence(kEpoch + 1)).value() == false);
    CHECK(f.attempts() == "0");

    CHECK(f.store->record_send_intent(rec.id, token, fence()).value() == true);
    CHECK(f.attempts() == "1");
    CHECK(f.attempt(rec.id, "attempt_no") == "1");
    CHECK(f.attempt(rec.id, "attempt_token") == token);
    CHECK(f.attempt(rec.id, "result IS NULL") == "true");
    // a token has one intent: a second insert is refused, never a second row
    CHECK(f.store->record_send_intent(rec.id, token, fence()).value() == false);
    CHECK(f.attempts() == "1");

    // an expired claim refuses its intent
    f.enqueue("k2");
    const auto late = f.claim();
    f.sql(
        "UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 second' "
        "WHERE id = '" +
        late.id + "'");
    CHECK(f.store->record_send_intent(late.id, *late.attempt_token, fence()).value() == false);
    CHECK(f.attempts() == "1");
}

TEST_CASE("request store[pg]: settle refuses a stale token and a request that is not sending",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim();
    const std::string token = *rec.attempt_token;
    REQUIRE(f.store->record_send_intent(rec.id, token, fence()).value());

    CHECK(f.store
              ->settle(rec.id, "00000000-0000-0000-0000-000000000000",
                       settle_to(S::Delivered, "delivered"), fence())
              .value() == false);
    CHECK(f.store->settle(rec.id, token, settle_to(S::Delivered, "delivered"), fence(kEpoch + 1))
              .value() == false);
    CHECK(f.column(rec.id, "state") == "sending");
    CHECK(f.attempt(rec.id, "result IS NULL") == "true");

    CHECK(f.store->settle(rec.id, token, settle_to(S::Delivered, "delivered"), fence()).value());
    CHECK(f.column(rec.id, "state") == "delivered");
    CHECK(f.column(rec.id, "attempt_token IS NULL") == "true");
    CHECK(f.column(rec.id, "claim_expires_at IS NULL") == "true");
    CHECK(f.column(rec.id, "outcome_reason") == "delivered");
    CHECK(f.attempt(rec.id, "result") == "delivered");
    CHECK(f.attempt(rec.id, "settled_at IS NOT NULL") == "true");
    // a second settle of the same token is stale: the request is no longer sending
    CHECK(f.store->settle(rec.id, token, settle_to(S::Dead, "x"), fence()).value() == false);
    CHECK(f.column(rec.id, "state") == "delivered");
}

TEST_CASE("request store[pg]: settle sets audit_owed in the same statement; mark clears it once",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim();
    REQUIRE(f.store->record_send_intent(rec.id, *rec.attempt_token, fence()).value());
    CHECK(f.column(rec.id, "audit_owed") == "false");
    REQUIRE(f.store
                ->settle(rec.id, *rec.attempt_token,
                         settle_to(S::RetryWait, "no_effect", std::chrono::seconds{60}), fence())
                .value());
    CHECK(f.column(rec.id, "audit_owed") == "true");
    CHECK(f.column(rec.id, "state") == "retry_wait");
    // the delay is the database's now() plus the duration
    CHECK(f.value("SELECT (abs(extract(epoch FROM (next_attempt_at - now())) - 60) < 5)::int FROM "
                  "outbound_request_store.request WHERE id = '" +
                  rec.id + "'") == "1");

    CHECK(f.store->mark_audit_written(rec.id, 2).value() == false); // another attempt's number
    CHECK(f.column(rec.id, "audit_owed") == "true");
    CHECK(f.store->mark_audit_written(rec.id, 1).value() == true);
    CHECK(f.column(rec.id, "audit_owed") == "false");
    CHECK(f.store->mark_audit_written(rec.id, 1).value() == false); // once
}

TEST_CASE("request store[pg]: a late result is insert-only evidence and changes no request",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim();
    const std::string token = *rec.attempt_token;
    REQUIRE(f.store->record_send_intent(rec.id, token, fence()).value());
    // another leader took over: the request is now needs_resolution by reclaim
    f.sql(
        "UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 second' "
        "WHERE id = '" +
        rec.id + "'");
    REQUIRE(f.store->reclaim_expired(10, fence()).has_value());
    REQUIRE(f.column(rec.id, "state") == "needs_resolution");
    const auto updated = f.column(rec.id, "updated_at");

    CHECK(f.store->record_late_result(rec.id, token, "delivered").value() == true);
    CHECK(f.attempt(rec.id, "result") == "delivered");
    CHECK(f.attempt(rec.id, "late_result") == "true");
    CHECK(f.column(rec.id, "state") == "needs_resolution"); // evidence only
    CHECK(f.column(rec.id, "updated_at") == updated);
    // never overwritten, never for an unknown token
    CHECK(f.store->record_late_result(rec.id, token, "rejected").value() == false);
    CHECK(f.attempt(rec.id, "result") == "delivered");
    CHECK(
        f.store->record_late_result(rec.id, "00000000-0000-0000-0000-000000000000", "x").value() ==
        false);
}

TEST_CASE("request store[pg]: reclaim ends a lost claim by whether an attempt row exists, "
          "never as pending",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("before");
    f.enqueue("after");
    f.enqueue("live");
    const auto before = f.claim();
    const auto after = f.claim();
    const auto live = f.claim();
    REQUIRE(f.store->record_send_intent(after.id, *after.attempt_token, fence()).value());
    for (const auto& id : {before.id, after.id})
        f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval "
              "'1 second' WHERE id = '" +
              id + "'");

    const auto lost = f.store->reclaim_expired(10, fence(kEpoch + 1));
    REQUIRE(lost.has_value());
    CHECK(lost->unsent == 0);
    CHECK(lost->ambiguous == 0);
    CHECK(f.column(before.id, "state") == "sending");

    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->unsent == 1);
    CHECK(counts->ambiguous == 1);

    CHECK(f.column(before.id, "state") == "retry_wait");
    CHECK(f.column(before.id, "outcome_reason") == "claim_lost_before_intent");
    CHECK(f.column(before.id, "next_attempt_at <= now()") == "true");
    CHECK(f.column(before.id, "attempt_token IS NULL") == "true");
    CHECK(f.column(before.id, "audit_owed") == "false"); // owner ruling 2026-12-18: not set here

    CHECK(f.column(after.id, "state") == "needs_resolution");
    CHECK(f.column(after.id, "outcome_reason") == "claim_lost_after_intent");
    CHECK(f.column(after.id, "audit_owed") == "true");      // owner ruling 2026-12-18: set here
    CHECK(f.attempt(after.id, "result IS NULL") == "true"); // a late result can still arrive

    CHECK(f.column(live.id, "state") == "sending");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'pending'") ==
          "0");
    // the reclaimed unsent request is claimable again at once
    CHECK(f.claim().id == before.id);
}

TEST_CASE("request store[pg]: release_unsent returns an unsent claim, or ends it dead",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("hold");
    f.enqueue("deny");
    const auto hold = f.claim();
    const auto deny = f.claim();
    ReleaseSpec to_hold;
    to_hold.to = S::RetryWait;
    to_hold.reason = "connection_paused";
    to_hold.delay = std::chrono::seconds{60};
    CHECK(f.store->release_unsent(hold.id, "00000000-0000-0000-0000-000000000000", to_hold, fence())
              .value() == false);
    CHECK(
        f.store->release_unsent(hold.id, *hold.attempt_token, to_hold, fence(kEpoch + 1)).value() ==
        false);
    CHECK(f.store->release_unsent(hold.id, *hold.attempt_token, to_hold, fence()).value());
    CHECK(f.column(hold.id, "state") == "retry_wait");
    CHECK(f.column(hold.id, "audit_owed") == "false");
    CHECK(f.column(hold.id, "attempt_token IS NULL") == "true");

    ReleaseSpec to_dead;
    to_dead.to = S::Dead;
    to_dead.reason = "connection_removed";
    to_dead.audit_owed = true;
    CHECK(f.store->release_unsent(deny.id, *deny.attempt_token, to_dead, fence()).value());
    CHECK(f.column(deny.id, "state") == "dead");
    CHECK(f.column(deny.id, "outcome_reason") == "connection_removed");
    CHECK(f.column(deny.id, "audit_owed") == "true");
    CHECK(f.attempts() == "0"); // no attempt row for a request that sent nothing

    // a move the table does not allow is refused before the statement
    ReleaseSpec bad;
    bad.to = S::Delivered;
    bad.reason = "x";
    f.enqueue("other");
    const auto other = f.claim();
    CHECK(error_of(f.store->release_unsent(other.id, *other.attempt_token, bad, fence())) ==
          Err::DbError);
    CHECK(error_of(f.store->settle(other.id, *other.attempt_token, settle_to(S::Pending, "x"),
                                   fence())) == Err::DbError);
    CHECK(f.column(other.id, "state") == "sending");
}

TEST_CASE("request store[pg]: the table refuses an impossible sending row",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto id = f.enqueue("k1");
    CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET state = 'sending' "
                               "WHERE id = '" +
                                   id + "'"));
    CHECK(sql_refused(f.dsn(), "UPDATE outbound_request_store.request SET state = 'dead' "
                               "WHERE id = '" +
                                   id + "'"));
    CHECK(sql_refused(f.dsn(),
                      "INSERT INTO outbound_request_store.attempt (request_id, attempt_token, "
                      "attempt_no, result) VALUES ('" +
                          id + "', gen_random_uuid(), 1, 'x')"));
}

TEST_CASE("request store[pg]: a write that waits on a held row lock answers Busy",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim();
    REQUIRE(f.store->record_send_intent(rec.id, *rec.attempt_token, fence()).value());
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult begin{PQexec(holder.get(), "BEGIN")};
    PgResult lock{PQexec(
        holder.get(),
        ("SELECT 1 FROM outbound_request_store.request WHERE id = '" + rec.id + "' FOR UPDATE")
            .c_str())};
    REQUIRE(lock.ok());
    CHECK(error_of(f.store->settle(rec.id, *rec.attempt_token, settle_to(S::Delivered, "delivered"),
                                   fence())) == Err::Busy);
    PgResult rollback{PQexec(holder.get(), "ROLLBACK")};
    CHECK(f.store->settle(rec.id, *rec.attempt_token, settle_to(S::Delivered, "delivered"), fence())
              .value());
}

TEST_CASE("request store: a store that did not open refuses the sender's writes",
          "[outbound_request][outbound_claim]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    const std::string id = "11111111-2222-3333-4444-555555555555";
    CHECK(error_of(store.claim_next(fence())) == Err::Unavailable);
    CHECK(error_of(store.record_send_intent(id, id, fence())) == Err::Unavailable);
    CHECK(error_of(store.settle(id, id, settle_to(S::Delivered, "d"), fence())) ==
          Err::Unavailable);
    CHECK(error_of(store.release_unsent(id, id, ReleaseSpec{}, fence())) == Err::Unavailable);
    CHECK(error_of(store.record_late_result(id, id, "x")) == Err::Unavailable);
    CHECK(error_of(store.reclaim_expired(1, fence())) == Err::Unavailable);
    CHECK(error_of(store.mark_audit_written(id, 1)) == Err::Unavailable);
}

// --- the sender over the real request store (fake transport, fake connection reads) ------------
// Class D for the MVP: every ambiguous send waits for an operator. The cases below are the
// recovery cases of the delivery contract: a clean send, a lost answer, a kill after the claim, a
// kill after the intent, and a leader handover in the middle of a send. The network is not used.

namespace {

class HybridBackend final : public SenderBackend {
public:
    OutboundRequestStore& store;
    Connection conn;
    explicit HybridBackend(OutboundRequestStore& s) : store(s) {
        conn.id = 7;
        conn.revision = 1;
        conn.spec.slug = "records";
        conn.spec.host = "records.example.com";
        conn.spec.path_prefix = "/a/b";
        conn.spec.auth = AuthScheme::None;
        conn.spec.allowed = {{"example_api", "create_record"}, {"example_api", "ping"}};
    }
    bool open() const override { return store.is_open(); }
    RequestResult<std::vector<std::string>> expire_due(std::size_t n) override {
        return store.expire_due(n);
    }
    RequestResult<ReclaimCounts> reclaim_expired(std::size_t n, const LeaderFence& f) override {
        return store.reclaim_expired(n, f);
    }
    RequestResult<std::optional<RequestRecord>> claim_next(const LeaderFence& f,
                                                           std::chrono::seconds ttl) override {
        return store.claim_next(f, ttl);
    }
    RequestResult<bool> record_send_intent(std::string_view id, std::string_view t,
                                           const LeaderFence& f) override {
        return store.record_send_intent(id, t, f);
    }
    RequestResult<bool> settle(std::string_view id, std::string_view t, const SettleSpec& s,
                               const LeaderFence& f) override {
        if (before_settle)
            before_settle();
        return store.settle(id, t, s, f);
    }
    RequestResult<bool> release_unsent(std::string_view id, std::string_view t,
                                       const ReleaseSpec& s, const LeaderFence& f) override {
        return store.release_unsent(id, t, s, f);
    }
    RequestResult<bool> record_late_result(std::string_view id, std::string_view t,
                                           std::string_view r) override {
        return store.record_late_result(id, t, r);
    }
    RequestResult<bool> mark_audit_written(std::string_view id, std::int32_t n) override {
        return store.mark_audit_written(id, n);
    }
    RequestResult<std::int64_t> count_audit_owed() const override {
        return store.count_audit_owed();
    }
    std::expected<Connection, ConnectionError> connection(std::int64_t) const override {
        return conn;
    }
    std::expected<OpenedCredential, ConnectionError>
    open_credential(const Connection&) const override {
        return std::unexpected(ConnectionError::CredentialMissing);
    }
    std::function<void()> before_settle;
};

class ScriptedTransport final : public OutboundTransport {
public:
    SendResult result;
    int sends = 0;
    std::function<void()> during_send;
    SendResult send(const PreparedRequest&, Deadline) override {
        ++sends;
        if (during_send)
            during_send();
        return result;
    }
};

class AllowAll final : public SubmitterAuthority {
public:
    AuthorityVerdict check(std::string_view) const override { return AuthorityVerdict::Permitted; }
};

const char* kE2ePack = R"json({
  "pack_format": 1, "registry_version": 4, "name": "example_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "ping", "effect": "read", "method": "get"}]
})json";

struct E2e {
    Fixture f;
    DefinitionCatalogue catalogue;
    HybridBackend backend;
    ScriptedTransport transport;
    AllowAll authority;
    std::int64_t epoch = kEpoch;
    std::vector<std::string> audits;
    OutboundSender sender;

    static DefinitionCatalogue make_catalogue() {
        std::vector<Pack> packs;
        packs.push_back(std::move(*parse_pack(kE2ePack)));
        return DefinitionCatalogue{std::move(packs)};
    }
    E2e()
        : catalogue(make_catalogue()), backend(*f.store),
          sender(SenderDeps{backend,
                            catalogue,
                            transport,
                            authority,
                            [this](const SubmitAuditRow& row) {
                                audits.push_back(row.action);
                                return true;
                            },
                            [this]() -> std::optional<LeaderFence> {
                                return LeaderFence{kLock, epoch};
                            },
                            [] { return true; },
                            [] { return false; },
                            {},
                            {},
                            nullptr}) {
        transport.result.core.outcome = SendOutcome::Definite;
        transport.result.core.reason = OutcomeReason::Complete;
        transport.result.core.status = 201;
        transport.result.core.response_body = R"({"id":"r1"})";
    }
    /// A request the way the service queues it: the pack's digest and the canonical variables.
    std::string enqueue(const std::string& key) {
        const auto* def = catalogue.find("example_api", "create_record");
        const auto* pack = catalogue.find_pack("example_api");
        NewRequest r;
        r.connection_id = 7;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest = pack->digest();
        r.definition_id = "create_record";
        r.submitter = "alice";
        r.namespace_key = *namespace_key("alice", 7, "create_record");
        r.caller_key = key;
        r.variables = *canonical_variable_bytes(*def, {{"title", "t-" + key}});
        r.payload_digest =
            *payload_digest("example_api", 1, r.pack_digest, "create_record", 7, 4, r.variables);
        r.body_bytes = 10;
        const auto out = f.store->enqueue(r);
        REQUIRE(out.has_value());
        return out->id;
    }
};

} // namespace

TEST_CASE("sender over the store[pg]: a clean send ends delivered, audited once, nothing owed",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    CHECK(e.sender.tick() == 1);
    CHECK(e.transport.sends == 1);
    CHECK(e.f.column(id, "state") == "delivered");
    CHECK(e.f.column(id, "outcome_reason") == "delivered");
    CHECK(e.f.column(id, "audit_owed") == "false");
    CHECK(e.f.attempt(id, "result") == "delivered");
    CHECK(e.audits ==
          std::vector<std::string>{"outbound.request.send_intent", "outbound.request.outcome"});
    CHECK(e.sender.tick() == 0);
    CHECK(e.transport.sends == 1); // a delivered request is never sent again
}

TEST_CASE("sender over the store[pg]: a lost answer waits for an operator and is never re-sent",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::Ambiguous;
    e.transport.result.core.reason = OutcomeReason::DeadlineExceeded;
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "needs_resolution");
    CHECK(e.f.column(id, "outcome_reason") == "ambiguous_send");
    for (int i = 0; i < 3; ++i)
        CHECK(e.sender.tick() == 0);
    CHECK(e.transport.sends == 1);
}

TEST_CASE("sender over the store[pg]: nothing sent holds the request and it is tried again",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::NotSent;
    e.transport.result.core.reason = OutcomeReason::DestinationRefused;
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "retry_wait");
    CHECK(e.f.column(id, "outcome_reason") == "not_sent");
    CHECK(e.sender.tick() == 0); // held for kRetryHold
    e.f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now() WHERE id = '" + id +
            "'");
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::Definite;
    e.transport.result.core.reason = OutcomeReason::Complete;
    e.transport.result.core.status = 201;
    e.transport.result.core.response_body = R"({"id":"r1"})";
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "delivered");
    CHECK(e.f.column(id, "attempt_no") == "2");
}

TEST_CASE("sender over the store[pg]: a kill after the claim returns the request unsent",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    const auto rec = e.f.claim(); // the sender process died here
    e.f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    CHECK(e.sender.tick() == 1); // reclaimed, claimed again and sent once
    CHECK(e.transport.sends == 1);
    CHECK(e.f.column(id, "state") == "delivered");
    CHECK(e.f.column(id, "attempt_no") == "2");
    CHECK(e.f.attempts() == "1");
    static_cast<void>(rec);
}

TEST_CASE("sender over the store[pg]: a kill after the intent is ambiguous and is never re-sent",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    const auto rec = e.f.claim();
    REQUIRE(e.f.store->record_send_intent(id, *rec.attempt_token, fence()).value()); // died here
    e.f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    CHECK(e.sender.tick() == 0);
    CHECK(e.transport.sends == 0);
    CHECK(e.f.column(id, "state") == "needs_resolution");
    CHECK(e.f.column(id, "outcome_reason") == "claim_lost_after_intent");
    CHECK(e.f.column(id, "audit_owed") == "true");
    CHECK(e.sender.tick() == 0);
    CHECK(e.transport.sends == 0);
}

TEST_CASE("sender over the store[pg]: a leader handover mid-send changes nothing by the former "
          "leader, counts the stale settle and keeps the late result",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    // the new leader's epoch takes over while the former leader's send is in flight
    e.transport.during_send = [&] {
        e.f.sql("UPDATE leader_elector.leader_state SET current_leader_epoch = " +
                std::to_string(kEpoch + 1));
    };
    CHECK(e.sender.tick() == 1);
    CHECK(e.transport.sends == 1);
    CHECK(e.f.column(id, "state") == "sending");     // the former leader changed no request state
    CHECK(e.f.attempt(id, "result") == "delivered"); // only the late evidence
    CHECK(e.f.attempt(id, "late_result") == "true");
    // the new leader recovers the claim as ambiguous, and nothing is sent twice
    e.epoch = kEpoch + 1;
    e.f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    CHECK(e.sender.tick() == 0);
    CHECK(e.f.column(id, "state") == "needs_resolution");
    CHECK(e.transport.sends == 1);
}
