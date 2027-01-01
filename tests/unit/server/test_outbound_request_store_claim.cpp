/**
 * test_outbound_request_store_claim.cpp -- PR 1.6 (outbound REST engine): the sender's writes on
 * the Postgres request store (outbound_request_store.hpp): claim, send intent, settle, release,
 * late result, reclaim and the audit_owed flag, each under the leader epoch fence.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md section 7).
 */
#include "outbound_request_store.hpp"

#include "outbound_audit_reconciler.hpp"
#include "outbound_request_support.hpp"
#include "outbound_sender.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <map>
#include <chrono>
#include <cstdint>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <span>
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
    std::int64_t next_connection = 0;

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

    /// `connection` 0 gives each request a connection of its own, so the one-in-flight rule does
    /// not hold back a case that claims several requests; a case about that rule names one.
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
                                           connection, 4, "payload-" + key);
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

TEST_CASE("request store[pg]: a claim never takes a request of an excluded connection",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto held = f.enqueue("held", 41);
    const auto other = f.enqueue("other", 42);
    // The held connection's request is the older one: without the exclusion it would be next.
    f.sql("UPDATE outbound_request_store.request SET created_at = now() - interval '1 hour', "
          "next_attempt_at = now() - interval '1 hour' WHERE id = '" +
          held + "'");
    const std::vector<std::int64_t> excluded{41};
    const auto got = f.store->claim_next(fence(), kClaimTtl, excluded);
    REQUIRE(got.has_value());
    REQUIRE(got->has_value());
    CHECK((*got)->id == other);
    CHECK((*got)->attempt_no == 1);
    // The held request kept its state, its attempt count and no claim token.
    CHECK(f.column(held, "state") == "pending");
    CHECK(f.column(held, "attempt_no") == "0");
    CHECK(f.column(held, "attempt_token") == "");
    // Nothing else is due: the held connection stays unclaimed, however often it is asked.
    for (int i = 0; i < 3; ++i) {
        const auto none = f.store->claim_next(fence(), kClaimTtl, excluded);
        REQUIRE(none.has_value());
        CHECK_FALSE(none->has_value());
    }
    CHECK(f.column(held, "attempt_no") == "0");
    // Without the exclusion the same request is claimed, first claim, attempt 1.
    const auto later = f.claim();
    CHECK(later.id == held);
    CHECK(later.attempt_no == 1);
}

TEST_CASE("request store[pg]: an empty exclusion set claims as a claim with no set",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto first = f.enqueue("k1");
    const auto second = f.enqueue("k2");
    const auto a = f.store->claim_next(fence(), kClaimTtl, std::span<const std::int64_t>{});
    REQUIRE(a.has_value());
    REQUIRE(a->has_value());
    CHECK((*a)->id == first);
    const auto b = f.store->claim_next(fence(), kClaimTtl);
    REQUIRE(b.has_value());
    REQUIRE(b->has_value());
    CHECK((*b)->id == second);
}

TEST_CASE("request store[pg]: excluding every connection claims nothing and changes nothing",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto a = f.enqueue("a", 51);
    const auto b = f.enqueue("b", 52);
    const std::vector<std::int64_t> excluded{51, 52, 53};
    const auto none = f.store->claim_next(fence(), kClaimTtl, excluded);
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(f.column(a, "state") == "pending");
    CHECK(f.column(b, "state") == "pending");
    CHECK(f.column(a, "attempt_no") == "0");
    CHECK(f.column(b, "attempt_no") == "0");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'sending'") ==
          "0");
}

TEST_CASE("request store[pg]: a list of 1,000 ids and the extreme ids are bound and compared",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto held = f.enqueue("held", 7);
    const auto open = f.enqueue("open", 8);
    std::vector<std::int64_t> excluded;
    for (std::int64_t id = 10'000; id < 10'997; ++id)
        excluded.push_back(id);
    excluded.push_back(std::numeric_limits<std::int64_t>::min());
    excluded.push_back(std::numeric_limits<std::int64_t>::max());
    excluded.push_back(-1);
    excluded.push_back(7);
    REQUIRE(excluded.size() == 1'001);
    f.sql("UPDATE outbound_request_store.request SET created_at = now() - interval '1 hour', "
          "next_attempt_at = now() - interval '1 hour' WHERE id = '" +
          held + "'");
    const auto got = f.store->claim_next(fence(), kClaimTtl, excluded);
    REQUIRE(got.has_value());
    REQUIRE(got->has_value());
    CHECK((*got)->id == open);
    CHECK(f.column(held, "state") == "pending");
}

TEST_CASE("request store[pg]: an exclusion set does not change the fence or the one-sending rule",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    // A fenced-out claim with a set claims nothing, as one without a set.
    const auto id = f.enqueue("k1", 61);
    const std::vector<std::int64_t> excluded{999};
    const auto lost = f.store->claim_next(fence(kEpoch - 1), kClaimTtl, excluded);
    REQUIRE(lost.has_value());
    CHECK_FALSE(lost->has_value());
    CHECK(f.column(id, "state") == "pending");
    CHECK(f.column(id, "attempt_no") == "0");
    // A connection with a request sending gets no second one, whether or not another is excluded.
    const auto second = f.enqueue("k2", 61);
    const auto first = f.store->claim_next(fence(), kClaimTtl, excluded);
    REQUIRE(first.has_value());
    REQUIRE(first->has_value());
    CHECK((*first)->id == id);
    const auto none = f.store->claim_next(fence(), kClaimTtl, excluded);
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(f.column(second, "state") == "pending");
}

TEST_CASE("request store[pg]: concurrent claimers with an exclusion set never take an excluded row",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f(16);
    std::set<std::string> allowed_ids;
    std::set<std::string> held_ids;
    for (int i = 0; i < 6; ++i) {
        allowed_ids.insert(f.enqueue("open" + std::to_string(i), 71 + i));
        held_ids.insert(f.enqueue("held" + std::to_string(i), 81 + i));
    }
    std::vector<std::int64_t> excluded;
    for (std::int64_t c = 81; c < 87; ++c)
        excluded.push_back(c);
    std::mutex mu;
    std::multiset<std::string> claimed;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 4; ++i) {
                const auto got = f.store->claim_next(fence(), kClaimTtl, excluded);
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
    CHECK(std::set<std::string>(claimed.begin(), claimed.end()) == allowed_ids);
    for (const auto& id : held_ids)
        CHECK(f.column(id, "state") == "pending");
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

    CHECK(f.store->mark_audit_written(rec.id, 2, f.column(rec.id, "outcome_reason")).value() ==
          false); // another attempt's number
    CHECK(f.column(rec.id, "audit_owed") == "true");
    CHECK(f.store->mark_audit_written(rec.id, 1, f.column(rec.id, "outcome_reason")).value() ==
          true);
    CHECK(f.column(rec.id, "audit_owed") == "false");
    CHECK(f.store->mark_audit_written(rec.id, 1, f.column(rec.id, "outcome_reason")).value() ==
          false); // once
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
    CHECK(f.column(before.id, "audit_owed") == "false"); // by design: not set here

    CHECK(f.column(after.id, "state") == "needs_resolution");
    CHECK(f.column(after.id, "outcome_reason") == "claim_lost_after_intent");
    CHECK(f.column(after.id, "audit_owed") == "true");      // by design: set here
    CHECK(f.attempt(after.id, "result IS NULL") == "true"); // a late result can still arrive

    CHECK(f.column(live.id, "state") == "sending");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'pending'") ==
          "0");
    // the reclaimed unsent request is claimable again at once
    CHECK(f.claim().id == before.id);
}

TEST_CASE(
    "request store[pg]: reclaim keeps the reason of an owed audit row only for an unsent claim",
    "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("owed");
    f.enqueue("plain");
    f.enqueue("owed_after");
    const auto owed = f.claim();
    const auto plain = f.claim();
    const auto owed_after = f.claim();
    REQUIRE(f.store->record_send_intent(owed_after.id, *owed_after.attempt_token, fence()).value());
    for (const auto* id : {&owed.id, &owed_after.id})
        f.sql("UPDATE outbound_request_store.request SET audit_owed = true, outcome_reason = "
              "'earlier_reason' WHERE id = '" +
              *id + "'");
    f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
          "second'");

    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->unsent == 2);
    CHECK(counts->ambiguous == 1);
    CHECK(f.column(owed.id, "state") == "retry_wait");
    CHECK(f.column(owed.id, "outcome_reason") == "earlier_reason"); // kept: the flag is set
    CHECK(f.column(owed.id, "audit_owed") == "true");
    CHECK(f.column(plain.id, "state") == "retry_wait");
    CHECK(f.column(plain.id, "outcome_reason") == "claim_lost_before_intent"); // replaced
    CHECK(f.column(plain.id, "audit_owed") == "false");
    CHECK(f.column(owed_after.id, "state") == "needs_resolution");
    CHECK(f.column(owed_after.id, "outcome_reason") == "claim_lost_after_intent"); // its own
    CHECK(f.column(owed_after.id, "audit_owed") == "true");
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

TEST_CASE("request store[pg]: a give-back keeps the reason of an owed audit row, else replaces it",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("owed");
    f.enqueue("plain");
    f.enqueue("owed_dead");
    const auto owed = f.claim();
    const auto plain = f.claim();
    const auto owed_dead = f.claim();
    // A flag left by an earlier attempt that ended retry_wait with a reason of its own.
    for (const auto* id : {&owed.id, &owed_dead.id})
        f.sql("UPDATE outbound_request_store.request SET audit_owed = true, outcome_reason = "
              "'earlier_reason' WHERE id = '" +
              *id + "'");

    ReleaseSpec paced;
    paced.to = S::RetryWait;
    paced.reason = "paced";
    paced.delay = std::chrono::seconds{1};
    CHECK(f.store->release_unsent(owed.id, *owed.attempt_token, paced, fence()).value());
    CHECK(f.column(owed.id, "state") == "retry_wait");
    CHECK(f.column(owed.id, "outcome_reason") == "earlier_reason"); // kept: the flag is set
    CHECK(f.column(owed.id, "audit_owed") == "true");

    CHECK(f.store->release_unsent(plain.id, *plain.attempt_token, paced, fence()).value());
    CHECK(f.column(plain.id, "outcome_reason") == "paced"); // replaced: no flag set
    CHECK(f.column(plain.id, "audit_owed") == "false");

    ReleaseSpec to_dead;
    to_dead.to = S::Dead;
    to_dead.reason = "connection_removed";
    CHECK(
        f.store->release_unsent(owed_dead.id, *owed_dead.attempt_token, to_dead, fence()).value());
    CHECK(f.column(owed_dead.id, "state") == "dead");
    CHECK(f.column(owed_dead.id, "outcome_reason") == "connection_removed"); // dead keeps its own
    CHECK(f.column(owed_dead.id, "audit_owed") == "true");
}

TEST_CASE("request store[pg]: a request still owed its submit row is claimed and settled or held, "
          "and the flag stays until its own clear",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("flagged_settle");
    f.enqueue("flagged_hold");
    // The enqueue set the flag; the sender never reads or changes it.
    const auto settled = f.claim();
    const auto held = f.claim();
    CHECK(f.column(settled.id, "submit_audit_owed") == "true");
    REQUIRE(f.store->record_send_intent(settled.id, *settled.attempt_token, fence()).value());
    REQUIRE(f.store
                ->settle(settled.id, *settled.attempt_token, settle_to(S::Delivered, "delivered"),
                         fence())
                .value());
    CHECK(f.column(settled.id, "audit_owed") == "true");
    CHECK(
        f.store->mark_audit_written(settled.id, 1, f.column(settled.id, "outcome_reason")).value());
    CHECK(f.column(settled.id, "audit_owed") == "false");
    CHECK(f.column(settled.id, "submit_audit_owed") == "true");

    // A hold: the request goes back to retry_wait with its own reason and no sender flag.
    ReleaseSpec paced;
    paced.to = S::RetryWait;
    paced.reason = "paced";
    paced.delay = std::chrono::seconds{1};
    REQUIRE(f.store->release_unsent(held.id, *held.attempt_token, paced, fence()).value());
    CHECK(f.column(held.id, "state") == "retry_wait");
    CHECK(f.column(held.id, "outcome_reason") == "paced");
    CHECK(f.column(held.id, "audit_owed") == "false");
    CHECK(f.column(held.id, "submit_audit_owed") == "true");

    // Both are listed for the reconciler on the submit flag alone; the new clear lowers only its
    // own column.
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute'");
    const auto page = f.store->list_audit_owed(100, std::chrono::seconds{10});
    REQUIRE(page.has_value());
    REQUIRE(page->rows.size() == 2);
    for (const auto& r : page->rows) {
        CHECK(r.submit_audit_owed);
        CHECK_FALSE(r.audit_owed);
    }
    REQUIRE(f.store->mark_submit_audit_written(settled.id).value());
    CHECK(f.column(settled.id, "submit_audit_owed") == "false");
    CHECK(f.column(settled.id, "state") == "delivered");
    const auto after = f.store->list_audit_owed(100, std::chrono::seconds{10});
    REQUIRE(after.has_value());
    CHECK(after->rows.size() == 1);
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
    CHECK(error_of(store.mark_audit_written(id, 1, "r")) == Err::Unavailable);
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
    RequestResult<std::optional<RequestRecord>>
    claim_next(const LeaderFence& f, std::chrono::seconds ttl,
               std::span<const std::int64_t> excluded) override {
        return store.claim_next(f, ttl, excluded);
    }
    RequestResult<bool>
    record_send_intent(std::string_view id, std::string_view t, const LeaderFence& f,
                       std::optional<std::chrono::seconds> probe_delay) override {
        return store.record_send_intent(id, t, f, probe_delay);
    }
    RequestResult<std::size_t> end_overdue_probes(std::size_t limit,
                                                  const LeaderFence& f) override {
        return store.end_overdue_probes(limit, f);
    }
    RequestResult<std::optional<DuplicateLook>>
    next_duplicate_look(const LeaderFence& f, std::span<const std::int64_t> excluded) override {
        return store.next_duplicate_look(f, excluded);
    }
    RequestResult<bool> record_duplicate_step(const LeaderFence& f, std::string_view id,
                                              const DuplicateStep& step) override {
        return store.record_duplicate_step(f, id, step);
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
    RequestResult<bool> mark_audit_written(std::string_view id, std::int32_t n,
                                           std::string_view reason) override {
        return store.mark_audit_written(id, n, reason);
    }
    RequestResult<std::int64_t> count_audit_owed() const override {
        return store.count_audit_owed();
    }
    RequestResult<std::int64_t> oldest_audit_owed_age_seconds() const override {
        return store.oldest_audit_owed_age_seconds();
    }
    std::expected<Connection, ConnectionError> connection(std::int64_t id) const override {
        Connection c = conn;
        c.id = id;
        c.spec.host = "c" + std::to_string(id) + ".example.com"; // a host per connection
        return c;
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
    std::atomic<int> sends{0};
    std::function<void()> during_send;
    std::function<void(const PreparedRequest&)> on_request; ///< must be thread-safe
    SendResult send(const PreparedRequest& request, Deadline) override {
        ++sends;
        if (on_request)
            on_request(request);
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
  "pack_format": 1, "registry_version": 6, "name": "example_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 400, "status_hi": 400, "outcome": "rejected"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "ping", "effect": "read", "method": "get"}]
})json";

/// The same pack with the mutation as a class C one: its check is the read `find_record`, which
/// finds the record by the wire key the mutation carries in its body.
const char* kE2eProbePack = R"json({
  "pack_format": 1, "registry_version": 6, "name": "example_api", "version": 1,
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}, "ref": {"$wire_key": true}},
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "probe_reconcile", "body_pointer": "/ref", "probe": "find_record",
                  "settle_delay_seconds": 30, "on_absent": "hold"}},
   {"id": "find_record", "effect": "read", "method": "get", "path_segments": ["api", "records"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}},
              {"name": "limit", "value": "2"}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref"}}]
})json";

struct E2e {
    Fixture f;
    DefinitionCatalogue catalogue;
    HybridBackend backend;
    ScriptedTransport transport;
    AllowAll authority;
    std::int64_t epoch = kEpoch;
    std::vector<std::string> audits;
    bool audit_up = true;
    /// The detail of every outcome row the sender stored, in order.
    std::vector<std::string> outcome_details;
    /// Runs when the sender is about to store an outcome row: stands for another actor (the sweep
    /// of an overdue check) acting between the sender's settle and its flag clear.
    std::function<void()> on_outcome_audit;
    std::chrono::steady_clock::time_point clock = std::chrono::steady_clock::now();
    OutboundSender sender;

    static DefinitionCatalogue make_catalogue(const char* pack_json) {
        std::vector<Pack> packs;
        packs.push_back(std::move(*parse_pack(pack_json)));
        return DefinitionCatalogue{std::move(packs)};
    }
    explicit E2e(std::size_t workers = 1, const char* pack_json = kE2ePack)
        : catalogue(make_catalogue(pack_json)), backend(*f.store),
          sender(
              SenderDeps{backend,
                         catalogue,
                         transport,
                         authority,
                         [this](const SubmitAuditRow& row) {
                             if (!audit_up && row.action == "outbound.request.outcome")
                                 return false;
                             if (row.action == "outbound.request.outcome") {
                                 outcome_details.push_back(row.detail);
                                 if (on_outcome_audit) {
                                     // Moved out first, so the hook runs once and may be replaced.
                                     const auto hook = std::move(on_outcome_audit);
                                     on_outcome_audit = nullptr;
                                     hook();
                                 }
                             }
                             audits.push_back(row.action);
                             return true;
                         },
                         [this]() -> std::optional<LeaderFence> {
                             return LeaderFence{kLock, epoch};
                         },
                         [] { return true; },
                         [] { return false; },
                         [this] { return clock; },
                         {},
                         nullptr,
                         [](std::int64_t ceiling) { return ceiling; },
                         std::chrono::milliseconds{0}, // no spacing: each case sends again at once
                         workers}) {
        transport.result.core.outcome = SendOutcome::Definite;
        transport.result.core.reason = OutcomeReason::Complete;
        transport.result.core.status = 201;
        transport.result.core.response_body = R"({"id":"r1"})";
    }
    /// A request the way the service queues it: the pack's digest and the canonical variables.
    std::string enqueue(const std::string& key, std::int64_t connection = 7,
                        const std::optional<std::string>& ordering = std::nullopt) {
        const auto* def = catalogue.find("example_api", "create_record");
        const auto* pack = catalogue.find_pack("example_api");
        NewRequest r;
        r.connection_id = connection;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest = pack->digest();
        r.definition_id = "create_record";
        r.submitter = "alice";
        r.namespace_key = *namespace_key("alice", connection, "create_record");
        r.caller_key = key;
        r.variables = *canonical_variable_bytes(*def, {{"title", "t-" + key}});
        r.ordering_key = ordering;
        std::optional<std::string_view> ordering_view;
        if (ordering)
            ordering_view = std::string_view{*ordering};
        r.payload_digest = *payload_digest("example_api", 1, r.pack_digest, "create_record",
                                           connection, 4, r.variables, ordering_view);
        r.body_bytes = 10;
        const auto out = f.store->enqueue(r);
        REQUIRE(out.has_value());
        // The enqueue service clears the submit flag after it writes its own success row;
        // these tests go straight to the store, so model that step here.
        REQUIRE(f.store->mark_submit_audit_written(out->id).value());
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
    CHECK(e.sender.tick() == 0); // waits its backoff (5 s in this rig)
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

// --- PR 1.7: one request in flight per connection ----------------------------------------------

namespace {

/// Delivers `rec` the way the sender would: the intent, then the settle.
void finish(Fixture& f, const RequestRecord& rec, S to = S::Delivered) {
    REQUIRE(f.store->record_send_intent(rec.id, *rec.attempt_token, fence()).value());
    REQUIRE(
        f.store->settle(rec.id, *rec.attempt_token, settle_to(to, "delivered"), fence()).value());
}

} // namespace

TEST_CASE("request store[pg]: a connection with a request sending is not claimed again; another "
          "connection is",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto a1 = f.enqueue("a1", 7);
    const auto a2 = f.enqueue("a2", 7);
    const auto b1 = f.enqueue("b1", 8);
    const auto first = f.claim();
    CHECK(first.id == a1);
    const auto second = f.claim(); // a2 waits behind a1; the oldest claimable is b1
    CHECK(second.id == b1);
    const auto none = f.store->claim_next(fence());
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(f.column(a2, "state") == "pending");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'sending' "
                  "AND connection_id = 7") == "1");
    // When the first request leaves `sending`, the next one of the connection is claimed.
    finish(f, first);
    CHECK(f.claim().id == a2);
}

TEST_CASE("request store[pg]: a retry_wait request waits for its turn like any other",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto a1 = f.enqueue("a1", 7);
    const auto a2 = f.enqueue("a2", 7);
    const auto rec = f.claim();
    REQUIRE(rec.id == a1);
    finish(f, rec, S::RetryWait); // back to retry_wait, due again at once (no delay given)
    // The settle left the attempt's outcome row owed, and the claim does not take a retry_wait
    // request that owes it: the sender's own write stores the row and clears the flag.
    REQUIRE(f.store->mark_audit_written(a1, 1, f.column(a1, "outcome_reason")).value());
    // a2 has waited longer than the retried a1, so it goes next; a1 then waits behind it.
    const auto next = f.claim();
    CHECK(next.id == a2);
    const auto none = f.store->claim_next(fence());
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(f.column(a1, "state") == "retry_wait");
    finish(f, next);
    CHECK(f.claim().id == a1);
}

TEST_CASE("request store[pg]: a request whose claim has expired still holds its connection until "
          "reclaim",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto a1 = f.enqueue("a1", 7);
    const auto a2 = f.enqueue("a2", 7);
    const auto rec = f.claim();
    REQUIRE(rec.id == a1);
    REQUIRE(f.store->record_send_intent(rec.id, *rec.attempt_token, fence()).value());
    f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
          "second' WHERE id = '" +
          a1 + "'");
    // The former sender may still be sending: the connection is not used until reclaim resolves it.
    const auto none = f.store->claim_next(fence());
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(f.column(a2, "state") == "pending");
    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->ambiguous == 1); // an intent existed: needs_resolution, never sent again
    CHECK(f.claim().id == a2);     // now the connection is free
}

TEST_CASE("request store[pg]: concurrent claimers never put two requests of a connection in "
          "flight",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f(16);
    for (int i = 0; i < 6; ++i) {
        f.enqueue("a" + std::to_string(i), 7);
        f.enqueue("b" + std::to_string(i), 8);
    }
    std::mutex mu;
    std::vector<std::int64_t> connections;
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 6; ++i) {
                const auto got = f.store->claim_next(fence());
                if (got && got->has_value()) {
                    const std::lock_guard<std::mutex> lock{mu};
                    connections.push_back((*got)->connection_id);
                }
            }
        });
    }
    for (auto& t : threads)
        t.join();
    // Twelve requests were due, nothing settled in between: exactly one per connection.
    std::ranges::sort(connections);
    CHECK(connections == std::vector<std::int64_t>{7, 8});
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'sending'") ==
          "2");
}

TEST_CASE("request store[pg]: a claim that waits on the claim lock answers Busy",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult begin{PQexec(holder.get(), "BEGIN")};
    PgResult lock{PQexec(holder.get(),
                         "SELECT pg_advisory_xact_lock(hashtextextended('outbound_request_store:"
                         "claim', 0))")};
    REQUIRE(lock.ok());
    CHECK(error_of(f.store->claim_next(fence())) == Err::Busy);
    PgResult rollback{PQexec(holder.get(), "ROLLBACK")};
    CHECK(f.claim().state == S::Sending);
}

TEST_CASE("request store[pg]: the claim lock is not the enqueue lock",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult begin{PQexec(holder.get(), "BEGIN")};
    PgResult lock{PQexec(holder.get(),
                         "SELECT pg_advisory_xact_lock(hashtextextended('outbound_request_store:"
                         "enqueue', 0))")};
    REQUIRE(lock.ok());
    // A claim does not wait for a long enqueue, and an enqueue does not wait for a claim.
    CHECK(f.claim().state == S::Sending);
    PgResult rollback{PQexec(holder.get(), "ROLLBACK")};
}

TEST_CASE("request store[pg]: settle keeps the reference and the reason within their bounds",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim();
    REQUIRE(f.store->record_send_intent(rec.id, *rec.attempt_token, fence()).value());
    // Too long a reference is refused before the statement; nothing changed.
    auto too_long = settle_to(S::Delivered, "delivered");
    too_long.external_ref = std::string(kMaxExternalRefBytes + 1, 'x');
    CHECK(error_of(f.store->settle(rec.id, *rec.attempt_token, too_long, fence())) == Err::DbError);
    CHECK(f.column(rec.id, "state") == "sending");
    // A reference on anything but a delivery is refused too.
    auto wrong_state = settle_to(S::RetryWait, "no_effect", std::chrono::seconds{5});
    wrong_state.external_ref = "ref-1";
    CHECK(error_of(f.store->settle(rec.id, *rec.attempt_token, wrong_state, fence())) ==
          Err::DbError);
    // An empty reference is refused (the column would hold it, but it names nothing).
    auto empty = settle_to(S::Delivered, "delivered");
    empty.external_ref = "";
    CHECK(error_of(f.store->settle(rec.id, *rec.attempt_token, empty, fence())) == Err::DbError);
    // A good one is stored with the reason.
    auto ok = settle_to(S::Delivered, "delivered");
    ok.reason = "delivered";
    ok.external_ref = std::string(kMaxExternalRefBytes, 'r');
    REQUIRE(f.store->settle(rec.id, *rec.attempt_token, ok, fence()).value());
    CHECK(f.column(rec.id, "external_ref") == std::string(kMaxExternalRefBytes, 'r'));
    CHECK(f.column(rec.id, "outcome_reason") == "delivered");
    CHECK(f.column(rec.id, "state") == "delivered");
}

TEST_CASE("request store[pg]: a settle without a reference leaves external_ref empty",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    f.enqueue("k1");
    const auto rec = f.claim();
    finish(f, rec);
    CHECK(f.column(rec.id, "external_ref IS NULL") == "true");
}

TEST_CASE("request store[pg]: list_audit_owed is oldest first, bounded, settled only and aged",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    std::vector<std::string> ids;
    for (int i = 0; i < 5; ++i)
        ids.push_back(f.enqueue("k" + std::to_string(i)));
    for (const auto& id : ids)
        f.sql("UPDATE outbound_request_store.request SET audit_owed = true, state = 'dead', "
              "outcome_reason = 'rejected_by_vendor', attempt_no = 1, updated_at = now() - "
              "interval '1 minute' WHERE id = '" +
              id + "'");
    // Order by age: make k3 the oldest and k0 the newest of the aged ones.
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 hour' "
          "WHERE id = '" +
          ids[3] + "'");
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '2 minutes' "
          "WHERE id = '" +
          ids[0] + "'");
    const auto page = f.store->list_audit_owed(100, std::chrono::seconds{10});
    REQUIRE(page.has_value());
    REQUIRE(page->rows.size() == 5);
    CHECK(page->unreadable == 0);
    CHECK(page->rows[0].id == ids[3]);
    CHECK(page->rows[1].id == ids[0]);
    for (const auto& r : page->rows) {
        CHECK(r.audit_owed);
        CHECK_FALSE(r.variables.has_value()); // never the variables
    }
    // The limit bounds the page.
    const auto two = f.store->list_audit_owed(2, std::chrono::seconds{10});
    REQUIRE(two.has_value());
    CHECK(two->rows.size() == 2);
    // A request settled less than min_age ago is left to the sender's own audit write.
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() WHERE id = '" + ids[1] +
          "'");
    const auto aged = f.store->list_audit_owed(100, std::chrono::seconds{10});
    REQUIRE(aged.has_value());
    CHECK(aged->rows.size() == 4);
    // A request being sent now is not listed, whatever its flag says. The claim does not take a
    // `retry_wait` request that owes its row, so the request is made `pending` with the flag set
    // (a state no statement of this store produces, and which the claim still takes).
    f.sql("UPDATE outbound_request_store.request SET state = 'pending' WHERE id = '" + ids[2] +
          "'");
    f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now() WHERE id = '" +
          ids[2] + "'");
    const auto rec = f.claim(); // claims a due row: ids[2] (pending), now `sending`, flag still set
    CHECK(rec.id == ids[2]);
    // Aged again, so only its state keeps it out of the list: not the min_age.
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute' "
          "WHERE id = '" +
          ids[2] + "'");
    const auto during = f.store->list_audit_owed(100, std::chrono::seconds{10});
    REQUIRE(during.has_value());
    CHECK(
        std::ranges::none_of(during->rows, [&](const RequestRecord& r) { return r.id == ids[2]; }));
    // A cleared flag is gone from the list.
    // Both flags were set (the submit flag at enqueue), so both are cleared.
    REQUIRE(f.store->mark_audit_written(ids[3], 1, f.column(ids[3], "outcome_reason")).value());
    REQUIRE(f.store->mark_submit_audit_written(ids[3]).value());
    const auto after = f.store->list_audit_owed(100, std::chrono::seconds{10});
    REQUIRE(after.has_value());
    CHECK(
        std::ranges::none_of(after->rows, [&](const RequestRecord& r) { return r.id == ids[3]; }));
}

TEST_CASE("request store: list_audit_owed on a store that did not open is refused",
          "[outbound_request][outbound_claim]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    CHECK(error_of(store.list_audit_owed(10, std::chrono::seconds{10})) == Err::Unavailable);
    CHECK(error_of(store.oldest_audit_owed_age_seconds()) == Err::Unavailable);
}

// --- the claim leaves a request that owes its earlier attempt's outcome row ---------------------

TEST_CASE("request store[pg]: an owed retry_wait request is not claimed until its row is stored; "
          "the submit flag does not hold it",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto id = f.enqueue("k1");
    const auto other = f.enqueue("k2"); // another connection, due, behind it in the queue
    // The enqueue set the submit flag and nothing clears it here: it must not hold the request.
    CHECK(f.column(id, "submit_audit_owed") == "true");
    const auto rec = f.claim();
    REQUIRE(rec.id == id);
    REQUIRE(f.store->record_send_intent(rec.id, *rec.attempt_token, fence()).value());
    REQUIRE(
        f.store->settle(rec.id, *rec.attempt_token, settle_to(S::RetryWait, "no_effect"), fence())
            .value());
    REQUIRE(f.column(id, "audit_owed") == "true");
    // Due, and older in the queue than the other request: only the flag holds it back.
    f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now() - interval '1 hour' "
          "WHERE id = '" +
          id + "'");

    // The claim passes over it and takes the next due request, then finds nothing.
    CHECK(f.claim().id == other);
    const auto none = f.store->claim_next(fence());
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(f.column(id, "state") == "retry_wait");
    CHECK(f.column(id, "attempt_no") == "1");
    CHECK(f.column(id, "outcome_reason") == "no_effect"); // the row's reason is still there
    CHECK(f.column(id, "audit_owed") == "true");

    // The earlier attempt's row is stored: the retry is claimed as usual, and the flag now
    // belongs to no attempt.
    REQUIRE(f.store->mark_audit_written(id, 1, f.column(id, "outcome_reason")).value());
    const auto again = f.claim();
    CHECK(again.id == id);
    CHECK(again.attempt_no == 2);
    CHECK(f.column(id, "audit_owed") == "false");
}

TEST_CASE("request store[pg]: a pending request is claimed whatever its audit flag says",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    const auto id = f.enqueue("k1");
    // No statement of this store leaves a pending request owed (see the next case), so the flag
    // is set by SQL: a row from before an upgrade or one edited by hand. Such a row has no
    // outcome row that can be built, so holding it would only hold it until it expires.
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true WHERE id = '" + id + "'");
    const auto rec = f.claim();
    CHECK(rec.id == id);
    CHECK(rec.attempt_no == 1);
    CHECK(f.column(id, "state") == "sending");
}

TEST_CASE("request store[pg]: no statement of the store leaves a pending request owing a row",
          "[pg][outbound_request][outbound_claim][outbound_replay]") {
    Fixture f;
    const auto pending_and_owed = [&] {
        return f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = "
                       "'pending' AND audit_owed");
    };
    // enqueue: a new request is pending and its sender flag is clear (the submit flag is another
    // column).
    const auto id = f.enqueue("k1");
    CHECK(f.column(id, "audit_owed") == "false");
    CHECK(pending_and_owed() == "0");
    // claim, intent, settle to needs_resolution (the flag is set, the state is not pending).
    const auto rec = f.claim();
    REQUIRE(f.store->record_send_intent(rec.id, *rec.attempt_token, fence()).value());
    // The table allows no move from sending to pending.
    CHECK(error_of(f.store->settle(rec.id, *rec.attempt_token, settle_to(S::Pending, "x"),
                                   fence())) == Err::DbError);
    ReleaseSpec to_pending;
    to_pending.to = S::Pending;
    to_pending.reason = "x";
    CHECK(error_of(f.store->release_unsent(rec.id, *rec.attempt_token, to_pending, fence())) ==
          Err::DbError);
    REQUIRE(f.store
                ->settle(rec.id, *rec.attempt_token, settle_to(S::NeedsResolution, "ambiguous"),
                         fence())
                .value());
    CHECK(f.column(id, "audit_owed") == "true");
    CHECK(pending_and_owed() == "0");
    // send again while the row is owed matches nothing; once it is stored the request is pending
    // with the flag clear.
    CHECK_FALSE(f.store->resolve_send_again(id, 1, std::chrono::seconds{3600}).value().applied);
    CHECK(f.column(id, "state") == "needs_resolution");
    REQUIRE(f.store->mark_audit_written(id, 1, f.column(id, "outcome_reason")).value());
    REQUIRE(f.store->resolve_send_again(id, 1, std::chrono::seconds{3600}).value().applied);
    CHECK(f.column(id, "state") == "pending");
    CHECK(f.column(id, "audit_owed") == "false");
    CHECK(pending_and_owed() == "0");
    // A reclaim of a stale claim ends in retry_wait or needs_resolution, never pending.
    REQUIRE(f.claim().id == id);
    f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
          "second' WHERE id = '" +
          id + "'");
    REQUIRE(f.store->reclaim_expired(10, fence()).has_value());
    CHECK(f.column(id, "state") == "retry_wait");
    CHECK(pending_and_owed() == "0");

    // A replay is the other way into pending for a settled request. Take the first request out of
    // the queue so that the next claim can only be the one below.
    f.sql("UPDATE outbound_request_store.request SET state = 'cancelled', audit_owed = false "
          "WHERE id = '" +
          id + "'");
    const auto dead_id = f.enqueue("k2");
    const auto dead_rec = f.claim();
    REQUIRE(dead_rec.id == dead_id);
    REQUIRE(f.store->record_send_intent(dead_rec.id, *dead_rec.attempt_token, fence()).value());
    REQUIRE(
        f.store
            ->settle(dead_rec.id, *dead_rec.attempt_token, settle_to(S::Dead, "rejected"), fence())
            .value());
    CHECK(f.column(dead_id, "state") == "dead");
    CHECK(f.column(dead_id, "audit_owed") == "true");
    CHECK(f.column(dead_id, "submit_audit_owed") == "true");
    // While the sender's row is owed the replay matches nothing: the request stays dead and owed.
    const auto early = f.store->replay_dead(dead_id, 1, std::chrono::seconds{3600});
    REQUIRE(early.has_value());
    CHECK_FALSE(early->applied);
    CHECK(f.column(dead_id, "state") == "dead");
    CHECK(f.column(dead_id, "audit_owed") == "true");
    CHECK(pending_and_owed() == "0");
    // Once the row is stored the replay applies: pending, a new generation, the flag clear.
    REQUIRE(f.store->mark_audit_written(dead_id, 1, f.column(dead_id, "outcome_reason")).value());
    REQUIRE(f.store->replay_dead(dead_id, 1, std::chrono::seconds{3600}).value().applied);
    CHECK(f.column(dead_id, "state") == "pending");
    CHECK(f.column(dead_id, "generation") == "2");
    CHECK(f.column(dead_id, "audit_owed") == "false");
    CHECK(pending_and_owed() == "0");
    // The claim takes it at once, with the next attempt number, while its submit flag is still set
    // (the claim guard reads the sender's flag only).
    CHECK(f.column(dead_id, "submit_audit_owed") == "true");
    const auto again = f.claim();
    CHECK(again.id == dead_id);
    CHECK(again.attempt_no == 2);
    CHECK(again.generation == 2);
    CHECK(f.column(dead_id, "state") == "sending");
    CHECK(f.column(dead_id, "submit_audit_owed") == "true");
}

TEST_CASE("request store[pg]: the oldest owed row is the age of the oldest owed request that is "
          "not sending",
          "[pg][outbound_request][outbound_claim]") {
    Fixture f;
    CHECK(f.store->oldest_audit_owed_age_seconds().value() == 0); // nothing owed
    // One request is sending and owes a row (an owed row on a sending request is never counted).
    const auto sending = f.enqueue("sending");
    REQUIRE(f.claim().id == sending);
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true, updated_at = now() - "
          "interval '10 hours' WHERE id = '" +
          sending + "'");
    CHECK(f.store->oldest_audit_owed_age_seconds().value() == 0);
    // Not owed, however old (the submit flag, set by the enqueue, is not read).
    const auto plain = f.enqueue("plain");
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '9 hours' "
          "WHERE id = '" +
          plain + "'");
    CHECK(f.store->oldest_audit_owed_age_seconds().value() == 0);
    // Owed requests in three other states.
    const auto retry = f.enqueue("retry");
    const auto dead = f.enqueue("dead");
    const auto pending = f.enqueue("pending");
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true, state = 'retry_wait', "
          "outcome_reason = 'no_effect', attempt_no = 1, updated_at = now() - interval '2 hours' "
          "WHERE id = '" +
          retry + "'");
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true, state = 'dead', "
          "outcome_reason = 'rejected_by_vendor', attempt_no = 1, updated_at = now() - interval "
          "'30 minutes' WHERE id = '" +
          dead + "'");
    f.sql("UPDATE outbound_request_store.request SET audit_owed = true, updated_at = now() - "
          "interval '1 minute' WHERE id = '" +
          pending + "'");
    const auto oldest = f.store->oldest_audit_owed_age_seconds().value();
    CHECK(oldest >= 7200);
    CHECK(oldest < 7260);
    // The oldest one's row is stored: the next oldest (a dead request) is the answer.
    REQUIRE(f.store->mark_audit_written(retry, 1, f.column(retry, "outcome_reason")).value());
    const auto next = f.store->oldest_audit_owed_age_seconds().value();
    CHECK(next >= 1800);
    CHECK(next < 1860);
    // A pending request counts: with only it left the answer is its age.
    REQUIRE(f.store->mark_audit_written(dead, 1, f.column(dead, "outcome_reason")).value());
    const auto last = f.store->oldest_audit_owed_age_seconds().value();
    CHECK(last >= 60);
    CHECK(last < 120);
}

// --- PR 1.7: the sender over the store, end to end on class D -----------------------------------

TEST_CASE("sender over the store[pg]: 503 is ambiguous, waits for an operator and is sent once",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result.core.status = 503;
    e.transport.result.core.response_body = "{}";
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "needs_resolution");
    CHECK(e.f.column(id, "outcome_reason") == "ambiguous_send");
    for (int i = 0; i < 3; ++i)
        CHECK(e.sender.tick() == 0);
    CHECK(e.transport.sends == 1);
}

TEST_CASE("sender over the store[pg]: a clean success keeps the vendor's reference",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "delivered");
    CHECK(e.f.column(id, "external_ref") == "r1");
    CHECK(e.f.column(id, "audit_owed") == "false");
}

TEST_CASE("sender over the store[pg]: Retry-After is honoured, never an earlier attempt",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result.core.status = 429;
    e.transport.result.core.response_body = "{}";
    e.transport.result.core.response_headers = {{"Retry-After", "600"}};
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "retry_wait");
    CHECK(e.f.column(id, "outcome_reason") == "throttled");
    // The database's clock plus at least the stated 600 s.
    CHECK(e.f.value("SELECT (extract(epoch FROM (next_attempt_at - now())) > 590)::int FROM "
                    "outbound_request_store.request WHERE id = '" +
                    id + "'") == "1");
    CHECK(e.sender.tick() == 0); // nothing is due
    CHECK(e.transport.sends == 1);
}

TEST_CASE("sender over the store[pg]: a Retry-After beyond the horizon ends the request dead",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result.core.status = 429;
    e.transport.result.core.response_body = "{}";
    e.transport.result.core.response_headers = {{"Retry-After", "400000"}};
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "dead");
    CHECK(e.f.column(id, "outcome_reason") == "throttle_beyond_horizon");
    CHECK(e.f.column(id, "audit_owed") == "false");
}

TEST_CASE("sender over the store[pg]: a refused credential holds the request, and it succeeds "
          "after the hold and a change",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    const auto other = e.enqueue("k2");
    e.transport.result.core.status = 401;
    e.transport.result.core.response_body = "{}";
    CHECK(e.sender.tick() == 2); // k1 is sent; k2 of the same connection is given back unsent
    CHECK(e.transport.sends == 1);
    CHECK(e.f.column(id, "state") == "retry_wait");
    CHECK(e.f.column(id, "outcome_reason") == "auth_failed");
    CHECK(e.f.column(other, "state") == "retry_wait");
    CHECK(e.f.column(other, "outcome_reason") == "paced");
    CHECK(e.f.attempts() == "1"); // the given-back request has no attempt row
    // The operator fixes the credential; the due time and the hold pass.
    e.f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now()");
    e.clock += kAuthHold + std::chrono::seconds{1};
    e.transport.result.core.status = 201;
    e.transport.result.core.response_body = R"({"id":"r1"})";
    CHECK(e.sender.tick() == 2);
    CHECK(e.f.column(id, "state") == "delivered");
    CHECK(e.f.column(other, "state") == "delivered");
}

TEST_CASE("sender over the store[pg]: nothing sent before the first byte retries with backoff",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::NotSent;
    e.transport.result.core.reason = OutcomeReason::DestinationRefused;
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "retry_wait");
    CHECK(e.f.column(id, "outcome_reason") == "not_sent");
    // The jitter answers the ceiling in this rig: 5 s for the first attempt.
    CHECK(e.f.value("SELECT (extract(epoch FROM (next_attempt_at - now())) BETWEEN 1 AND 6)::int "
                    "FROM outbound_request_store.request WHERE id = '" +
                    id + "'") == "1");
}

TEST_CASE("sender over the store[pg]: a success whose body is too large is delivered, flagged",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::EffectAssumed;
    e.transport.result.core.reason = OutcomeReason::SuccessOverCap;
    e.transport.result.core.status = 201;
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "delivered");
    CHECK(e.f.column(id, "outcome_reason") == "delivered_reference_unknown");
    CHECK(e.f.column(id, "external_ref IS NULL") == "true");
}

TEST_CASE("sender over the store[pg]: an audit store that is down after a send is reconciled with "
          "exactly one send",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_reconciler]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.audit_up = false; // the outcome row cannot be stored
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "delivered");
    CHECK(e.f.column(id, "audit_owed") == "true");
    CHECK(e.sender.tick() == 0);

    StoreReconcilerBackend backend{*e.f.store};
    std::vector<SubmitAuditRow> rows;
    bool audit_ok = false;
    OutboundAuditReconciler reconciler{ReconcilerDeps{backend,
                                                      [&](const SubmitAuditRow& row) {
                                                          if (!audit_ok)
                                                              return false;
                                                          rows.push_back(row);
                                                          return true;
                                                      },
                                                      [] { return false; }, [] { return true; },
                                                      nullptr}};
    e.f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute'");
    // Still down: nothing is written and the flag stays.
    CHECK(reconciler.pass().failed == 1);
    CHECK(e.f.column(id, "audit_owed") == "true");
    audit_ok = true;
    CHECK(reconciler.pass().written == 1);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].target_id == id);
    CHECK(rows[0].detail.find("reconciled=true") != std::string::npos);
    CHECK(rows[0].detail.find("has_ref=true") != std::string::npos);
    CHECK(rows[0].detail.find("r1") == std::string::npos); // the value is never written
    CHECK(e.f.column(id, "audit_owed") == "false");
    CHECK(reconciler.pass().written == 0);
    // The request was sent once and nothing in the reconciler could send it again.
    CHECK(e.transport.sends == 1);
    CHECK(e.f.column(id, "state") == "delivered");
}

TEST_CASE("sender over the store[pg]: a request reclaimed as ambiguous gets its audit row from the "
          "reconciler",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_reconciler]") {
    E2e e;
    const auto id = e.enqueue("k1");
    const auto rec = e.f.claim();
    REQUIRE(e.f.store->record_send_intent(id, *rec.attempt_token, fence()).value());
    e.f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    CHECK(e.sender.tick() == 0);
    CHECK(e.f.column(id, "state") == "needs_resolution");
    e.f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute'");
    StoreReconcilerBackend backend{*e.f.store};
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
    CHECK(rows[0].detail.find("reason=claim_lost_after_intent") != std::string::npos);
    CHECK(e.transport.sends == 0);
}

TEST_CASE("sender over the store[pg]: a request that expires while its audit row is owed is "
          "reconciled with the attempt's own reason",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_reconciler]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::NotSent;
    e.transport.result.core.reason = OutcomeReason::DestinationRefused;
    e.audit_up = false; // the outcome row of the attempt cannot be stored
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "retry_wait");
    CHECK(e.f.column(id, "outcome_reason") == "not_sent");
    CHECK(e.f.column(id, "audit_owed") == "true");
    e.f.sql("UPDATE outbound_request_store.request SET created_at = now() - interval '2 hours', "
            "expires_at = now() - interval '1 hour', updated_at = now() - interval '1 minute' "
            "WHERE id = '" +
            id + "'");
    CHECK(e.f.store->expire_due(10).value().size() == 1);
    CHECK(e.f.column(id, "state") == "expired");
    CHECK(e.f.column(id, "outcome_reason") == "not_sent");
    CHECK(e.f.column(id, "audit_owed") == "true");
    e.f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute'");

    StoreReconcilerBackend backend{*e.f.store};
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
    CHECK(rows[0].detail.find("state=expired") != std::string::npos);
    CHECK(rows[0].detail.find("reason=not_sent") != std::string::npos);
    CHECK(rows[0].detail.find("expired_unsent") == std::string::npos);
    CHECK(e.f.column(id, "audit_owed") == "false");
    CHECK(e.transport.sends == 1);
}

TEST_CASE("sender over the store[pg]: a retry whose earlier row is owed waits for the reconciler, "
          "then is sent, and each attempt has its own row",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_reconciler]") {
    E2e e;
    const auto id = e.enqueue("k1");
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::NotSent;
    e.transport.result.core.reason = OutcomeReason::DestinationRefused;
    e.audit_up = false; // the outcome row of attempt 1 cannot be stored
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "retry_wait");
    CHECK(e.f.column(id, "audit_owed") == "true");
    // The backoff has run out and the vendor would now answer, but the earlier row is owed: the
    // retry is not claimed, so it cannot replace the state and reason that row is built from.
    e.f.sql("UPDATE outbound_request_store.request SET next_attempt_at = now() WHERE id = '" + id +
            "'");
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::Definite;
    e.transport.result.core.reason = OutcomeReason::Complete;
    e.transport.result.core.status = 201;
    e.transport.result.core.response_body = R"({"id":"r1"})";
    CHECK(e.sender.tick() == 0);
    CHECK(e.transport.sends == 1);
    CHECK(e.f.column(id, "attempt_no") == "1");
    CHECK(e.f.column(id, "outcome_reason") == "not_sent");

    // The reconciler stores attempt 1's row from the stored columns.
    e.audit_up = true;
    e.f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute'");
    StoreReconcilerBackend backend{*e.f.store};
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
    CHECK(rows[0].detail.find("attempt=1") != std::string::npos);
    CHECK(rows[0].detail.find("reason=not_sent") != std::string::npos);
    CHECK(e.f.column(id, "audit_owed") == "false");

    // Now the retry is claimed and sent, and attempt 2 has its own outcome row.
    CHECK(e.sender.tick() == 1);
    CHECK(e.transport.sends == 2);
    CHECK(e.f.column(id, "state") == "delivered");
    CHECK(e.f.column(id, "attempt_no") == "2");
    CHECK(std::ranges::count(e.audits, "outbound.request.outcome") == 1);
}

TEST_CASE("sender over the store[pg]: with four workers two connections run side by side and one "
          "connection never has two in flight",
          "[pg][outbound_request][outbound_claim][outbound_sender]") {
    E2e e{4};
    std::vector<std::string> ids;
    for (int i = 0; i < 5; ++i) {
        ids.push_back(e.enqueue("a" + std::to_string(i), 7));
        ids.push_back(e.enqueue("b" + std::to_string(i), 8));
    }
    std::mutex mu;
    std::map<std::string, int> running;
    int max_per_host = 0;
    int max_total = 0;
    int total = 0;
    e.transport.on_request = [&](const PreparedRequest& request) {
        const std::string host = request.url.substr(8, request.url.find(':', 8) - 8);
        {
            const std::lock_guard<std::mutex> lock{mu};
            max_per_host = std::max(max_per_host, ++running[host]);
            max_total = std::max(max_total, ++total);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{60});
        const std::lock_guard<std::mutex> lock{mu};
        --running[host];
        --total;
    };
    std::atomic<bool> stop{false};
    // The sender reads its stop flag from the rig's deps; this case runs it with its own.
    SenderDeps deps{e.backend,
                    e.catalogue,
                    e.transport,
                    e.authority,
                    [](const SubmitAuditRow&) { return true; },
                    [&]() -> std::optional<LeaderFence> {
                        return LeaderFence{kLock, e.epoch};
                    },
                    [] { return true; },
                    [&] { return stop.load(); },
                    {},
                    {},
                    nullptr,
                    [](std::int64_t ceiling) { return ceiling; },
                    std::chrono::milliseconds{0},
                    4};
    OutboundSender pool{std::move(deps)};
    std::thread runner{[&] {
        pool.run();
    }};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{90};
    while (std::chrono::steady_clock::now() < deadline &&
           e.f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = "
                     "'delivered'") != "10")
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    stop = true;
    runner.join(); // every worker is joined before run() returns
    CHECK(e.f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = "
                    "'delivered'") == "10");
    CHECK(e.transport.sends == 10);
    CHECK(max_per_host == 1);
    CHECK(max_total >= 2); // the two connections were in flight together
    CHECK(e.f.attempts() == "10");
}

TEST_CASE(
    "sender over the store[pg]: a replayed head on a paused connection sends nothing, expires "
    "at the end of its lifetime and only then lets the request behind it go",
    "[pg][outbound_request][outbound_claim][outbound_sender][outbound_replay]"
    "[outbound_ordering]") {
    E2e e;
    const auto head = e.enqueue("k-head", 7, std::string{"order-paused"});
    const auto follower = e.enqueue("k-follower", 7, std::string{"order-paused"});
    // The vendor rejected the head: it is dead and holds its key.
    e.f.sql("UPDATE outbound_request_store.request SET state = 'dead', outcome = 'rejected', "
            "outcome_reason = 'rejected_by_vendor', attempt_no = 1, audit_owed = false WHERE id = "
            "'" +
            head + "'");
    e.backend.conn.paused = true;
    // Control, no replay: nothing is sent, and the follower waits behind the dead head.
    CHECK(e.sender.tick() == 0);
    CHECK(e.transport.sends == 0);

    // The replay moves the head to pending. The sender claims it and gives it back unsent because
    // the connection is paused: no attempt, no send, and the follower still waits.
    const auto replayed = e.f.store->replay_dead(head, 1, std::chrono::seconds{3600});
    REQUIRE(replayed.has_value());
    CHECK(replayed->applied);
    CHECK(e.sender.tick() == 1);
    CHECK(e.transport.sends == 0);
    CHECK(e.f.column(head, "state") == "retry_wait");
    CHECK(e.f.column(head, "outcome_reason") == "connection_paused");
    CHECK(e.f.column(head, "generation") == "2");
    CHECK(e.f.attempts() == "0");
    CHECK(e.f.column(follower, "state") == "pending");
    // It waits out its hold: nothing is due, and still nothing is sent.
    CHECK(e.sender.tick() == 0);
    CHECK(e.transport.sends == 0);

    // The lifetime the replay gave it ends while the connection is still paused; then the
    // connection resumes. The first tick ends the head as unsent, with no call to the vendor, and
    // sends the follower, which waits until then.
    e.f.sql("UPDATE outbound_request_store.request SET expires_at = now() - interval '1 second', "
            "created_at = now() - interval '1 hour', next_attempt_at = now() WHERE id = '" +
            head + "'");
    e.backend.conn.paused = false;
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(head, "state") == "expired");
    CHECK(e.f.column(head, "outcome_reason") == "expired_unsent");
    CHECK(e.f.value("SELECT count(*) FROM outbound_request_store.attempt WHERE request_id = '" +
                    head + "'") == "0");
    CHECK(e.transport.sends == 1);
    CHECK(e.f.column(follower, "state") == "delivered");
    CHECK(e.f.value("SELECT count(*) FROM outbound_request_store.attempt WHERE request_id = '" +
                    follower + "'") == "1");

    // The ended head is not replayed again.
    const auto again = e.f.store->replay_dead(head, 1, std::chrono::seconds{3600});
    REQUIRE(again.has_value());
    CHECK_FALSE(again->applied);
    CHECK(e.f.column(head, "generation") == "2");
}

TEST_CASE("sender over the store[pg]: a request the vendor keeps rejecting is sent once for each "
          "replay, counts once toward the caps, and a full queue leaves it as it was",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_replay]") {
    E2e e;
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::Definite;
    e.transport.result.core.reason = OutcomeReason::Complete;
    e.transport.result.core.status = 400;
    e.transport.result.core.response_body = "{}";
    const auto id = e.enqueue("k-rejected");
    CHECK(e.sender.tick() == 1);
    REQUIRE(e.f.column(id, "state") == "dead");
    REQUIRE(e.f.column(id, "audit_owed") == "false");
    CHECK(e.transport.sends == 1);

    // What the caps count of the submitter: an unkeyed dead request counts toward none, a queued
    // request counts once.
    const auto counted = [&] {
        return e.f.value("SELECT count(*) FROM outbound_request_store.request WHERE submitter = "
                         "'alice' AND (" +
                         std::string{kCountsTowardCapSql} + ")");
    };
    for (int generation = 2; generation <= 4; ++generation) {
        INFO("generation " << generation);
        CHECK(counted() == "0");
        const auto replayed = e.f.store->replay_dead(id, generation - 1, kDefaultTtl);
        REQUIRE(replayed.has_value());
        REQUIRE(replayed->applied);
        CHECK(replayed->generation == generation);
        CHECK(counted() == "1");
        // One send for the generation, a definite rejection again, and one attempt row more.
        CHECK(e.sender.tick() == 1);
        CHECK(e.transport.sends == generation);
        CHECK(e.f.column(id, "state") == "dead");
        CHECK(e.f.column(id, "attempt_no") == std::to_string(generation));
        CHECK(e.f.attempts() == std::to_string(generation));
    }

    // At the global cap the replay is refused and the request is left as it was: no new
    // generation, no send, no attempt.
    e.f.sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
            "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
            "body_bytes, state, expires_at) SELECT 1, 'p', 1, decode(repeat('00', 32), 'hex'), "
            "'d', 'bulk', decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), "
            "'\\x00', 1, 'pending', now() + interval '1 day' FROM generate_series(1, " +
            std::to_string(kMaxQueuedRequests) + ")");
    const auto sends = e.transport.sends.load();
    CHECK(error_of(e.f.store->replay_dead(id, 4, kDefaultTtl)) == Err::QueueFull);
    CHECK(e.f.column(id, "state") == "dead");
    CHECK(e.f.column(id, "generation") == "4");
    CHECK(e.f.column(id, "attempt_no") == "4");
    CHECK(e.f.column(id, "outcome_reason") == "rejected_by_vendor");
    CHECK(e.f.attempts() == "4");
    CHECK(e.transport.sends == sends);
    CHECK(counted() == "0");

    // Room is made, and the same call applies: one request counted once, at the cap.
    e.f.sql("DELETE FROM outbound_request_store.request WHERE id = (SELECT id FROM "
            "outbound_request_store.request WHERE submitter = 'bulk' LIMIT 1)");
    const auto retried = e.f.store->replay_dead(id, 4, kDefaultTtl);
    REQUIRE(retried.has_value());
    CHECK(retried->applied);
    CHECK(retried->generation == 5);
    CHECK(e.f.column(id, "state") == "pending");
    CHECK(counted() == "1");
    CHECK(e.f.value("SELECT count(*) FROM outbound_request_store.request WHERE state IN "
                    "('pending','sending','retry_wait','needs_resolution')") ==
          std::to_string(kMaxQueuedRequests));
    CHECK(e.transport.sends == sends);
}

// --- the check of an unclear send, over the real request store ----------------------------------
// A class C mutation whose send is unclear waits with an open check; the sender's check reads the
// vendor and ends it. Nothing here sends the mutation again: the transport sees one POST and one
// GET, whatever the check finds.

namespace {

void answer_unclear(E2e& e) {
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::Ambiguous;
    e.transport.result.core.reason = OutcomeReason::DeadlineExceeded;
}

void answer_definite(E2e& e, int status, const std::string& body) {
    e.transport.result = {};
    e.transport.result.core.outcome = SendOutcome::Definite;
    e.transport.result.core.reason = OutcomeReason::Complete;
    e.transport.result.core.status = status;
    e.transport.result.core.response_body = body;
}

/// What the check reads: `n` rows, each holding the request's own wire key.
std::string check_rows(const std::string& id, int n) {
    const std::string key = *derive_wire_key(id, 1);
    std::string out = "{\"result\":[";
    for (int i = 0; i < n; ++i)
        out += std::string{i != 0 ? "," : ""} + "{\"ref\":\"" + key + "\"}";
    return out + "]}";
}

void make_check_due(E2e& e, const std::string& id) {
    e.f.sql("UPDATE outbound_request_store.request SET probe_next_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
}

void make_check_overdue(E2e& e, const std::string& id) {
    e.f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() - interval '1 "
            "second', probe_next_at = now() - interval '2 seconds' WHERE id = '" +
            id + "'");
}

/// The result of attempt `n` of the request ("" when it has none).
std::string result_of_attempt(E2e& e, const std::string& id, int n) {
    return e.f.value("SELECT coalesce(result, '') FROM outbound_request_store.attempt WHERE "
                     "request_id = '" +
                     id + "' AND attempt_no = " + std::to_string(n));
}

/// The sender sends the mutation once and its answer is unclear: the request waits in
/// needs_resolution with an open check, and the sender has stored its outcome row.
std::string unclear_send(E2e& e, const std::string& key) {
    const auto id = e.enqueue(key);
    answer_unclear(e);
    REQUIRE(e.sender.tick() == 1);
    REQUIRE(e.f.column(id, "state") == "needs_resolution");
    REQUIRE(e.f.column(id, "outcome_reason") == "ambiguous_send");
    REQUIRE(e.f.column(id, "probe_deadline IS NOT NULL") == "true");
    REQUIRE(e.f.column(id, "audit_owed") == "false");
    return id;
}

} // namespace

TEST_CASE("sender over the store[pg]: a check of an unclear send ends delivered or held, and send "
          "again follows what it found",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_probe]") {
    const int found = GENERATE(1, 0, 2);
    INFO("rows the check found: " << found);
    E2e e{1, kE2eProbePack};
    std::vector<std::string> methods;
    e.transport.on_request = [&](const PreparedRequest& request) {
        methods.push_back(request.method);
    };
    const auto id = unclear_send(e, "k1");
    make_check_due(e, id);
    answer_definite(e, 200, check_rows(id, found));
    CHECK(e.sender.tick() == 1);
    // One POST for the mutation and one GET for the check, never a second POST.
    CHECK(methods == std::vector<std::string>{"POST", "GET"});
    CHECK(e.f.column(id, "audit_owed") == "false");
    CHECK(e.f.column(id, "probe_deadline IS NULL AND probe_next_at IS NULL") == "true");
    REQUIRE_FALSE(e.outcome_details.empty());
    CHECK(e.outcome_details.back().find(" probe=true") != std::string::npos);
    if (found == 1) {
        CHECK(e.f.column(id, "state") == "delivered");
        CHECK(e.f.column(id, "outcome_reason") == "probe_found");
        CHECK(e.f.column(id, "duplicate_found") == "false");
    } else if (found == 0) {
        CHECK(e.f.column(id, "state") == "needs_resolution");
        CHECK(e.f.column(id, "outcome_reason") == "probe_found_none");
        CHECK(e.f.column(id, "duplicate_found") == "false");
    } else {
        CHECK(e.f.column(id, "state") == "needs_resolution");
        CHECK(e.f.column(id, "outcome_reason") == "probe_found_many");
        CHECK(e.f.column(id, "duplicate_found") == "true");
    }
    CHECK(e.sender.tick() == 0);

    // The operator's send again: allowed only after none. It queues the resend; the sender is not
    // ticked again here, so the transport count stays at the mutation and the check.
    const auto attempt = std::stoi(e.f.column(id, "attempt_no"));
    const auto again = e.f.store->resolve_send_again(id, attempt, kDefaultTtl);
    REQUIRE(again.has_value());
    CHECK(again->applied == (found == 0));
    if (found == 0) {
        CHECK(e.f.column(id, "state") == "pending");
        CHECK(e.f.column(id, "generation") == "2");
    } else {
        CHECK(e.f.column(id, "generation") == "1");
        CHECK(e.f.column(id, "state") == (found == 1 ? "delivered" : "needs_resolution"));
    }
    CHECK(e.transport.sends == 2);
}

TEST_CASE("sender over the store[pg]: a check that found more than one row but settled stale "
          "still refuses send again for good",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_probe]") {
    E2e e{1, kE2eProbePack};
    std::vector<std::string> methods;
    e.transport.on_request = [&](const PreparedRequest& request) {
        methods.push_back(request.method);
    };
    const auto id = unclear_send(e, "k1");
    make_check_due(e, id);
    answer_definite(e, 200, check_rows(id, 2));
    // A new leader takes over while the check is in flight: the former leader's settle is stale.
    e.transport.during_send = [&] {
        e.f.sql("UPDATE leader_elector.leader_state SET current_leader_epoch = " +
                std::to_string(kEpoch + 1));
    };
    CHECK(e.sender.tick() == 1);
    e.transport.during_send = nullptr;
    CHECK(e.f.column(id, "state") == "sending"); // the former leader changed no state
    CHECK(result_of_attempt(e, id, 2) == "probe_found_many");
    CHECK(e.f.column(id, "duplicate_found") == "true"); // the finding is recorded all the same

    // The new leader recovers the claim: the check is reclaimed and still open.
    e.epoch = kEpoch + 1;
    e.f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 "
            "second' WHERE id = '" +
            id + "'");
    CHECK(e.sender.tick() == 0);
    CHECK(e.f.column(id, "state") == "needs_resolution");
    CHECK(e.f.column(id, "outcome_reason") == "probe_lost");
    CHECK(e.f.column(id, "probe_deadline IS NOT NULL") == "true");
    // Its time runs out and the sweep ends it.
    make_check_overdue(e, id);
    CHECK(e.sender.tick() == 0);
    CHECK(e.f.column(id, "outcome_reason") == "probe_timed_out");
    CHECK(e.f.column(id, "probe_deadline IS NULL") == "true");
    // Once the owed row is stored, send again is refused: the request was found twice.
    const auto attempt = std::stoi(e.f.column(id, "attempt_no"));
    REQUIRE(e.f.store->mark_audit_written(id, attempt, "probe_timed_out").value());
    const auto again = e.f.store->resolve_send_again(id, attempt, kDefaultTtl);
    REQUIRE(again.has_value());
    CHECK_FALSE(again->applied);
    CHECK(e.f.column(id, "state") == "needs_resolution");
    CHECK(e.f.column(id, "generation") == "1");
    CHECK(methods == std::vector<std::string>{"POST", "GET"});
}

TEST_CASE("sender over the store[pg]: a check that runs out while its row is being stored leaves "
          "the flag set, and the reconciler writes one row for the timeout",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_reconciler]"
          "[outbound_probe]") {
    E2e e{1, kE2eProbePack};
    const auto id = unclear_send(e, "k1");
    make_check_due(e, id);
    answer_unclear(e); // the check gets no usable answer: it asks again
    // The sweep ends the check between the sender's settle and its flag clear.
    e.on_outcome_audit = [&] {
        make_check_overdue(e, id);
        const auto ended = e.f.store->end_overdue_probes(10, fence());
        REQUIRE(ended.has_value());
        CHECK(*ended == 1);
    };
    CHECK(e.sender.tick() == 1);
    REQUIRE(e.outcome_details.size() == 2);
    CHECK(e.outcome_details[1].find("reason=probe_retry") != std::string::npos);
    // The sender's row was for probe_retry; the request now holds probe_timed_out, so the flag
    // stays set.
    CHECK(e.f.column(id, "outcome_reason") == "probe_timed_out");
    CHECK(e.f.column(id, "audit_owed") == "true");
    CHECK(e.f.column(id, "probe_deadline IS NULL") == "true");

    StoreReconcilerBackend backend{*e.f.store};
    std::vector<SubmitAuditRow> rows;
    OutboundAuditReconciler reconciler{ReconcilerDeps{backend,
                                                      [&](const SubmitAuditRow& row) {
                                                          rows.push_back(row);
                                                          return true;
                                                      },
                                                      [] { return false; }, [] { return true; },
                                                      nullptr}};
    e.f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 minute'");
    CHECK(reconciler.pass().written == 1);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("reason=probe_timed_out") != std::string::npos);
    CHECK(e.f.column(id, "audit_owed") == "false");
    CHECK(reconciler.pass().written == 0);
    CHECK(e.transport.sends == 2); // the mutation once, the check once
}

TEST_CASE("sender over the store[pg]: with no sweep in between, the sender's flag clear stands",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_probe]") {
    E2e e{1, kE2eProbePack};
    const auto id = unclear_send(e, "k1");
    make_check_due(e, id);
    answer_unclear(e);
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "outcome_reason") == "probe_retry");
    CHECK(e.f.column(id, "audit_owed") == "false");
    CHECK(e.f.column(id, "probe_deadline IS NOT NULL") == "true");
    CHECK(e.outcome_details.size() == 2);
}

TEST_CASE("sender over the store[pg]: a sweep that keeps the reason of the unclear send leaves no "
          "row for the timeout",
          "[pg][outbound_request][outbound_claim][outbound_sender][outbound_probe]") {
    E2e e{1, kE2eProbePack};
    const auto id = e.enqueue("k1");
    answer_unclear(e);
    // The check's time runs out while the sender stores the row of the unclear send. The row owes
    // with the reason of that send, which the sweep keeps, so the sender's clear matches.
    e.on_outcome_audit = [&] {
        make_check_overdue(e, id);
        const auto ended = e.f.store->end_overdue_probes(10, fence());
        REQUIRE(ended.has_value());
        CHECK(*ended == 1);
    };
    CHECK(e.sender.tick() == 1);
    CHECK(e.f.column(id, "state") == "needs_resolution");
    CHECK(e.f.column(id, "outcome_reason") == "ambiguous_send");
    CHECK(e.f.column(id, "probe_deadline IS NULL") == "true");
    CHECK(e.f.column(id, "audit_owed") == "false");
    // One row, for the unclear send: nothing records that the check timed out.
    REQUIRE(e.outcome_details.size() == 1);
    CHECK(e.outcome_details[0].find("reason=ambiguous_send") != std::string::npos);
    CHECK(e.transport.sends == 1);
}
