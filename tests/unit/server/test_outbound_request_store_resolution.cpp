/**
 * test_outbound_request_store_resolution.cpp -- PR 1.9 (outbound REST engine): the operator writes
 * of the Postgres request store (outbound_request_store.hpp): cancel, resolve_delivered,
 * resolve_send_again, resolve_abandon, head_of, attempts_for and the needs_resolution gauges, and
 * (PR 2.4) replay_dead and payload_dropped.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md section 7).
 */
#include "outbound_request_store.hpp"

#include "outbound_audit_reconciler.hpp"
#include "outbound_resolution_service.hpp"

#include "outbound_request_support.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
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
        throw std::runtime_error("outboundresolution template: store failed to migrate");
    // The reclaim reads the elector's table; make it, with one leader at epoch kEpoch.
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
        throw std::runtime_error("outboundresolution template: leader_state not made");
}

yuzu::test::PgTestTemplate resolution_tpl{"outboundresolution", &setup_template};

struct Fixture {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    std::unique_ptr<OutboundRequestStore> store;
    yuzu::MetricsRegistry metrics;
    std::int64_t next_connection = 0;

    explicit Fixture(std::size_t pool_size = 8) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(resolution_tpl);
        INFO("fixture status (blank == database came up OK): " << db->error());
        REQUIRE(db->available());
        pool.emplace(PgPool::Options{.conninfo = db->dsn(), .size = pool_size});
        REQUIRE(pool->valid());
        store = std::make_unique<OutboundRequestStore>(*pool);
        REQUIRE(store->is_open());
        store->set_metrics(&metrics);
    }
    void sql(const std::string& text) const { run_sql(db->dsn(), text); }
    [[nodiscard]] std::string value(const std::string& text) const {
        return query(db->dsn(), text);
    }
    [[nodiscard]] std::string column(const std::string& id, const std::string& col) const {
        return value("SELECT (" + col + ")::text FROM outbound_request_store.request WHERE id = '" +
                     id + "'");
    }
    [[nodiscard]] std::string attempt_rows(const std::string& id) const {
        return value("SELECT count(*) FROM outbound_request_store.attempt WHERE request_id = '" +
                     id + "'");
    }

    /// A request ready to enqueue, as `enqueue` builds it, for a case that enqueues from a thread
    /// of its own (the REQUIRE of `enqueue` is not safe off the main thread).
    NewRequest new_request(const std::string& key, std::int64_t connection = 0) {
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
        return r;
    }
    /// `connection` 0 gives each request a connection of its own, so the one-in-flight rule does
    /// not hold back a case that claims several requests.
    std::string enqueue(const std::string& key, std::int64_t connection = 0) {
        const auto out = store->enqueue(new_request(key, connection));
        REQUIRE(out.has_value());
        return out->id;
    }
    RequestRecord claim() {
        const auto got = store->claim_next(fence());
        REQUIRE(got.has_value());
        REQUIRE(got->has_value());
        return **got;
    }
    /// A request that may carry an ordering key, on `connection`, of `submitter`.
    std::string enqueue_ordered(const std::string& key, const std::optional<std::string>& ordering,
                                std::int64_t connection, const std::string& submitter = "alice") {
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
    /// Takes request `id` to `dead` the way a definite rejection leaves it: attempt number
    /// `attempt_no`, no claim, nothing owed.
    void make_dead(const std::string& id, int attempt_no = 1) const {
        sql("UPDATE outbound_request_store.request SET state = 'dead', outcome = 'rejected', "
            "outcome_reason = 'rejected_by_vendor', attempt_no = " +
            std::to_string(attempt_no) + ", audit_owed = false WHERE id = '" + id + "'");
    }
    /// `n` rows in state `pending` of `submitter`, `body_bytes` each: queue filler.
    void fill_pending(std::int64_t n, std::int64_t body_bytes, const std::string& submitter) const {
        sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
            "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
            "body_bytes, state, expires_at) SELECT 1, 'p', 1, decode(repeat('00', 32), 'hex'), "
            "'d', '" +
            submitter +
            "', decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), '\\x00', " +
            std::to_string(body_bytes) +
            ", 'pending', now() + interval '1 day' FROM "
            "generate_series(1, " +
            std::to_string(n) + ")");
    }
    /// A request that was sent once and whose claim was lost after the send intent: it waits in
    /// `needs_resolution` with attempt number 1. `token` receives the attempt's token.
    std::string needs_resolution(const std::string& key, std::string* token = nullptr) {
        const auto id = enqueue(key);
        const auto rec = claim();
        REQUIRE(rec.id == id);
        REQUIRE(rec.attempt_token.has_value());
        if (token)
            *token = *rec.attempt_token;
        const auto intent = store->record_send_intent(id, *rec.attempt_token, fence());
        REQUIRE(intent.has_value());
        REQUIRE(*intent);
        sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval "
            "'1 second' WHERE id = '" +
            id + "'");
        const auto counts = store->reclaim_expired(10, fence());
        REQUIRE(counts.has_value());
        REQUIRE(counts->ambiguous == 1);
        REQUIRE(column(id, "state") == "needs_resolution");
        return id;
    }
    /// The sender's outcome row of the request's last attempt is stored and its flag cleared. The
    /// reclaim and the settle leave `audit_owed` set, and no resolve statement matches a request
    /// that still owes that row; in production the resolution service stores the row first.
    void clear_owed(const std::string& id) const {
        const auto cleared = store->mark_audit_written(id, std::stoi(column(id, "attempt_no")),
                                                       column(id, "outcome_reason"));
        REQUIRE(cleared.has_value());
        REQUIRE(*cleared);
        REQUIRE(column(id, "audit_owed") == "false");
    }
};

// Whether a replay changed the row. A store error fails the case here, instead of aborting the
// binary on a dereference of an error result.
bool replay_applied(const Fixture& f, std::string_view id, std::int32_t attempt_no,
                    std::chrono::seconds ttl) {
    const auto out = f.store->replay_dead(id, attempt_no, ttl);
    REQUIRE(out.has_value());
    return out->applied;
}

/// The real store behind the resolution service, with two hooks that stand for the sender acting
/// in the windows the service cannot see: `before_first_change` runs once, just before the first
/// change statement (after the service's first read of the request), and `after_first_miss` runs
/// once, after a first change that matched nothing and before the service's fresh read. The
/// store's statements, guards and the service's loop are the production ones; only the timing of
/// the sender is fixed by the test, so no case depends on the clock or on thread timing.
class HookedBackend final : public ResolutionBackend {
public:
    explicit HookedBackend(OutboundRequestStore& store) : inner_(store) {}

    std::function<void()> before_first_change;
    std::function<void()> after_first_miss;
    /// Runs once, at the start of the first flag clear: stands for the sweep of an overdue check
    /// acting after the service stored the owed row and before it clears the flag.
    std::function<void()> before_mark;
    int changes = 0; ///< change statements made

    [[nodiscard]] bool open() const override { return inner_.open(); }
    [[nodiscard]] Result<RequestHead> head_of(std::string_view id,
                                              const RequestReadScope& scope) const override {
        return inner_.head_of(id, scope);
    }
    [[nodiscard]] Result<RequestRecord> record_of(std::string_view id) const override {
        return inner_.record_of(id);
    }
    [[nodiscard]] Result<bool> mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                                  std::string_view outcome_reason) override {
        if (before_mark) {
            const auto hook = std::move(before_mark);
            before_mark = nullptr;
            hook();
        }
        return inner_.mark_audit_written(id, attempt_no, outcome_reason);
    }
    [[nodiscard]] Result<TransitionOutcome> cancel(std::string_view id, RequestState from,
                                                   std::int32_t attempt_no) override {
        return change([&] { return inner_.cancel(id, from, attempt_no); });
    }
    [[nodiscard]] Result<TransitionOutcome>
    resolve_delivered(std::string_view id, std::int32_t attempt_no, std::string_view ref) override {
        return change([&] { return inner_.resolve_delivered(id, attempt_no, ref); });
    }
    [[nodiscard]] Result<TransitionOutcome> resolve_send_again(std::string_view id,
                                                               std::int32_t attempt_no,
                                                               std::chrono::seconds ttl) override {
        return change([&] { return inner_.resolve_send_again(id, attempt_no, ttl); });
    }
    [[nodiscard]] Result<TransitionOutcome> resolve_abandon(std::string_view id,
                                                            std::int32_t attempt_no) override {
        return change([&] { return inner_.resolve_abandon(id, attempt_no); });
    }
    [[nodiscard]] Result<RequestRecord>
    record_with_variables_of(std::string_view id, const RequestReadScope& scope) const override {
        return inner_.record_with_variables_of(id, scope);
    }
    [[nodiscard]] Result<TransitionOutcome>
    replay_dead(std::string_view id, std::int32_t attempt_no, std::chrono::seconds ttl) override {
        return change([&] { return inner_.replay_dead(id, attempt_no, ttl); });
    }
    [[nodiscard]] Result<bool> payload_dropped(std::string_view id) const override {
        return inner_.payload_dropped(id);
    }
    [[nodiscard]] Result<std::vector<AttemptEvidence>>
    attempts_for(std::string_view id) const override {
        return inner_.attempts_for(id);
    }
    [[nodiscard]] ConnectionResult connection_of(std::int64_t id) const override {
        return inner_.connection_of(id);
    }
    [[nodiscard]] const DefinitionCatalogue& catalogue() const override {
        return inner_.catalogue();
    }

private:
    Result<TransitionOutcome> change(const std::function<Result<TransitionOutcome>()>& call) {
        const int n = ++changes;
        if (n == 1 && before_first_change)
            before_first_change();
        auto out = call();
        if (n == 1 && out && !out->applied && after_first_miss)
            after_first_miss();
        return out;
    }

    StoreResolutionBackend inner_;
};

/// The service over a HookedBackend, with an audit sink that keeps every row.
struct ServiceRig {
    HookedBackend backend;
    std::vector<SubmitAuditRow> rows;
    ResolutionService service;
    Actor actor;

    explicit ServiceRig(OutboundRequestStore& store)
        : backend(store), service(backend, [this](const SubmitAuditRow& row) {
              rows.push_back(row);
              return true;
          }) {
        actor.principal = "operator-1";
        actor.correlation_id = "corr-1";
    }
    [[nodiscard]] std::size_t count_rows(std::string_view action, std::string_view result) const {
        std::size_t n = 0;
        for (const auto& row : rows)
            n += row.action == action && row.result == result ? 1 : 0;
        return n;
    }
};

SettleSpec retry_wait_spec() {
    SettleSpec spec;
    spec.to = S::RetryWait;
    spec.result = "retryable";
    spec.reason = "upstream_unavailable";
    return spec;
}

} // namespace

TEST_CASE("request store[pg]: cancel ends a pending or retry_wait request and nothing else",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto pending = f.enqueue("k-pending");
    const auto waiting = f.enqueue("k-waiting");
    f.sql("UPDATE outbound_request_store.request SET state = 'retry_wait' WHERE id = '" + waiting +
          "'");
    for (const auto& id : {pending, waiting}) {
        const auto out = cancel_now(*f.store, id);
        REQUIRE(out.has_value());
        CHECK(out->applied);
        CHECK(out->state_after == S::Cancelled);
        CHECK(f.column(id, "state") == "cancelled");
        CHECK(f.column(id, "outcome_reason") == "operator_cancelled");
        CHECK(f.attempt_rows(id) == "0");
        // The time is the database's own now(), not a bound value.
        CHECK(f.value("SELECT (abs(extract(epoch FROM (updated_at - now()))) < 5)::int FROM "
                      "outbound_request_store.request WHERE id = '" +
                      id + "'") == "1");
    }
    // Cancelled again, or in any other state: zero rows, nothing changed.
    CHECK_FALSE(cancel_now(*f.store, pending)->applied);

    const auto sending = f.enqueue("k-sending");
    const auto rec = f.claim();
    REQUIRE(rec.id == sending);
    const auto refused = cancel_now(*f.store, sending);
    REQUIRE(refused.has_value());
    CHECK_FALSE(refused->applied);
    CHECK(f.column(sending, "state") == "sending");
    CHECK(f.column(sending, "attempt_token") == *rec.attempt_token);

    const auto held = f.needs_resolution("k-held");
    CHECK_FALSE(cancel_now(*f.store, held)->applied);
    CHECK(f.column(held, "state") == "needs_resolution");

    for (const char* state : {"delivered", "dead", "expired", "abandoned"}) {
        const auto id = f.enqueue(std::string{"k-"} + state);
        f.sql(std::string{"UPDATE outbound_request_store.request SET state = '"} + state +
              "', outcome_reason = 'x' WHERE id = '" + id + "'");
        CHECK_FALSE(cancel_now(*f.store, id)->applied);
        CHECK(f.column(id, "state") == state);
    }
    CHECK(error_of(f.store->cancel("not-an-id", S::Pending, 0)) == Err::BadId);
    const auto unknown = f.store->cancel("00000000-0000-0000-0000-000000000000", S::Pending, 0);
    REQUIRE(unknown.has_value());
    CHECK_FALSE(unknown->applied);
}

TEST_CASE("request store[pg]: cancel ends a request only in the state and attempt the caller read",
          "[pg][outbound_request][outbound_resolution][outbound_replay][outbound_ordering]") {
    Fixture f;
    // A keyed dead head is read, another operator replays it, and then the cancel arrives with
    // what the first read saw: the row is pending again and the replay stands.
    const auto head = f.enqueue_ordered("k-cancel-replayed", "order-replayed", 31);
    f.make_dead(head, 2);
    const auto seen = f.store->head_of(head, RequestReadScope::all());
    REQUIRE(seen.has_value());
    REQUIRE(seen->state == S::Dead);
    REQUIRE(seen->attempt_no == 2);
    REQUIRE(replay_applied(f, head, 2, kDefaultTtl));
    const auto late = f.store->cancel(head, seen->state, seen->attempt_no);
    REQUIRE(late.has_value());
    CHECK_FALSE(late->applied);
    CHECK(f.column(head, "state") == "pending");
    CHECK(f.column(head, "generation") == "2");
    CHECK(f.column(head, "outcome_reason") == "operator_replayed");
    // The same row, read as it is now, can be cancelled (the replay was not an end).
    const auto now = f.store->head_of(head, RequestReadScope::all());
    REQUIRE(now.has_value());
    CHECK(now->state == S::Pending);
    CHECK(cancel_now(*f.store, head)->applied);

    // A state or attempt number other than the row's matches nothing, even when the state given is
    // one a cancel starts from.
    const auto pending = f.enqueue("k-cancel-read");
    CHECK_FALSE(f.store->cancel(pending, S::RetryWait, 0)->applied);
    CHECK_FALSE(f.store->cancel(pending, S::Dead, 0)->applied);
    CHECK_FALSE(f.store->cancel(pending, S::Pending, 1)->applied);
    CHECK(f.column(pending, "state") == "pending");
    CHECK(f.store->cancel(pending, S::Pending, 0)->applied);
    CHECK(f.column(pending, "state") == "cancelled");

    // A state no cancel starts from is refused without touching the row, and a negative attempt
    // number is not a request the store takes.
    const auto waiting = f.enqueue("k-cancel-wait");
    f.sql("UPDATE outbound_request_store.request SET state = 'retry_wait' WHERE id = '" + waiting +
          "'");
    for (const auto from : {S::Sending, S::NeedsResolution, S::Delivered, S::Cancelled}) {
        const auto out = f.store->cancel(waiting, from, 0);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->applied);
    }
    CHECK(error_of(f.store->cancel(waiting, S::RetryWait, -1)) == Err::DbError);
    CHECK(f.column(waiting, "state") == "retry_wait");
    CHECK(f.store->cancel(waiting, S::RetryWait, 0)->applied);
}

TEST_CASE("request store[pg]: cancel does not match a request that still owes the sender's "
          "outcome row",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto pending = f.enqueue("k-owed-pending");
    const auto waiting = f.enqueue("k-owed-waiting");
    const auto dead = f.enqueue("k-owed-dead");
    f.sql("UPDATE outbound_request_store.request SET state = 'retry_wait', "
          "outcome_reason = 'upstream_unavailable' WHERE id = '" +
          waiting + "'");
    // The flag is cleared by the reason its row names, so the pending request needs one too.
    f.sql("UPDATE outbound_request_store.request SET outcome_reason = 'upstream_unavailable' "
          "WHERE id = '" +
          pending + "'");
    // A dead request that carries an ordering key, as the sender leaves it before its own outcome
    // row is stored.
    f.sql("UPDATE outbound_request_store.request SET state = 'dead', outcome = 'rejected', "
          "outcome_reason = 'rejected_by_vendor', ordering_key = 'order-owed', ordering_seq = "
          "COALESCE((SELECT max(ordering_seq) FROM outbound_request_store.request), 0) + 1 "
          "WHERE id = '" +
          dead + "'");
    for (const auto& id : {pending, waiting, dead})
        f.sql("UPDATE outbound_request_store.request SET audit_owed = true WHERE id = '" + id +
              "'");

    for (const auto& id : {pending, waiting, dead}) {
        const auto before = f.column(id, "state");
        // The state and attempt number are the ones the row has: only the owed flag refuses it.
        const auto refused = cancel_now(*f.store, id);
        REQUIRE(refused.has_value());
        CHECK_FALSE(refused->applied);
        // Nothing changed: the state, the reason and the flag are as they were.
        CHECK(f.column(id, "state") == before);
        CHECK(f.column(id, "outcome_reason") != "operator_cancelled");
        CHECK(f.column(id, "audit_owed") == "true");
    }
    CHECK(f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "cancelled"}})
              .value() == 0);

    // Once the row is stored and the flag cleared, the same cancel applies.
    for (const auto& id : {pending, waiting, dead}) {
        const auto cleared = f.store->mark_audit_written(id, std::stoi(f.column(id, "attempt_no")),
                                                         f.column(id, "outcome_reason"));
        REQUIRE(cleared.has_value());
        CHECK(*cleared);
        const auto applied = cancel_now(*f.store, id);
        REQUIRE(applied.has_value());
        CHECK(applied->applied);
        CHECK(f.column(id, "state") == "cancelled");
        CHECK(f.column(id, "outcome_reason") == "operator_cancelled");
    }
    CHECK(f.column(dead, "outcome") == "rejected");
}

TEST_CASE("request store[pg]: cancel and claim racing on many threads never both win",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f(24);
    std::vector<std::string> ids;
    for (int i = 0; i < 16; ++i)
        ids.push_back(f.enqueue("race-" + std::to_string(i)));
    std::atomic<int> start{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
            while (start.load() == 0)
                std::this_thread::yield();
            for (const auto& id : ids)
                (void)cancel_now(*f.store, id);
        });
        threads.emplace_back([&] {
            while (start.load() == 0)
                std::this_thread::yield();
            for (std::size_t i = 0; i < ids.size(); ++i) {
                const auto got = f.store->claim_next(fence());
                if (got && got->has_value() && (*got)->attempt_token)
                    (void)f.store->record_send_intent((*got)->id, *(*got)->attempt_token, fence());
            }
        });
    }
    start.store(1);
    for (auto& t : threads)
        t.join();
    int cancelled = 0;
    int sent = 0;
    for (const auto& id : ids) {
        const auto state = f.column(id, "state");
        const auto attempts = f.attempt_rows(id);
        if (state == "cancelled") {
            ++cancelled;
            // A cancelled request was never claimed: no attempt row, attempt number 0.
            CHECK(attempts == "0");
            CHECK(f.column(id, "attempt_no") == "0");
        } else {
            CHECK(state == "sending");
            ++sent;
        }
        CHECK_FALSE((state == "cancelled" && attempts != "0"));
    }
    CHECK(cancelled + sent == 16);
}

TEST_CASE("request store[pg]: each resolve works only on needs_resolution with the attempt "
          "number the caller saw",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.needs_resolution("k-guard");
    REQUIRE(f.column(id, "attempt_no") == "1");
    f.clear_owed(id); // so that the refusals below come from the attempt number and the state

    // Wrong attempt number: zero rows, nothing changed, for every action.
    CHECK_FALSE(f.store->resolve_delivered(id, 0, "REF")->applied);
    CHECK_FALSE(f.store->resolve_delivered(id, 2, "REF")->applied);
    CHECK_FALSE(f.store->resolve_send_again(id, 2, kDefaultTtl)->applied);
    CHECK_FALSE(f.store->resolve_abandon(id, 2)->applied);
    CHECK(f.column(id, "state") == "needs_resolution");
    CHECK(f.column(id, "generation") == "1");
    CHECK(f.column(id, "external_ref").empty());

    // Wrong state: pending, sending and terminal rows are refused.
    const auto pending = f.enqueue("k-pending");
    CHECK_FALSE(f.store->resolve_delivered(pending, 0, "")->applied);
    CHECK_FALSE(f.store->resolve_send_again(pending, 0, kDefaultTtl)->applied);
    CHECK_FALSE(f.store->resolve_abandon(pending, 0)->applied);
    CHECK(f.column(pending, "state") == "pending");

    const auto done = f.store->resolve_abandon(id, 1);
    REQUIRE(done.has_value());
    CHECK(done->applied);
    CHECK_FALSE(f.store->resolve_delivered(id, 1, "REF")->applied);
    CHECK_FALSE(f.store->resolve_send_again(id, 1, kDefaultTtl)->applied);
    CHECK_FALSE(f.store->resolve_abandon(id, 1)->applied);
    CHECK(f.column(id, "state") == "abandoned");

    // Arguments the store refuses before it runs a statement.
    CHECK(error_of(f.store->resolve_delivered("x", 1, "")) == Err::BadId);
    CHECK(error_of(f.store->resolve_delivered(id, -1, "")) == Err::DbError);
    CHECK(error_of(f.store->resolve_delivered(id, 1, std::string(kMaxExternalRefBytes + 1, 'r'))) ==
          Err::DbError);
    CHECK(error_of(f.store->resolve_send_again(id, 1, std::chrono::seconds{0})) == Err::BadTtl);
    CHECK(error_of(f.store->resolve_send_again(id, 1, kMaxTtl + std::chrono::seconds{1})) ==
          Err::BadTtl);
    CHECK(error_of(f.store->resolve_abandon("x", 1)) == Err::BadId);
}

TEST_CASE("request store[pg]: resolve delivered stores the reference and the operator reason",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto with_ref = f.needs_resolution("k-ref");
    const auto without = f.needs_resolution("k-noref");
    f.clear_owed(with_ref);
    f.clear_owed(without);

    const auto a = f.store->resolve_delivered(with_ref, 1, "INC0012345");
    REQUIRE(a.has_value());
    CHECK(a->applied);
    CHECK(a->state_after == S::Delivered);
    CHECK(f.column(with_ref, "state") == "delivered");
    CHECK(f.column(with_ref, "outcome_reason") == "operator_delivered");
    CHECK(f.column(with_ref, "external_ref") == "INC0012345");
    // The audit flag is left as it was (clear): the statement never changes it.
    CHECK(f.column(with_ref, "audit_owed") == "false");

    const auto b = f.store->resolve_delivered(without, 1, "");
    REQUIRE(b.has_value());
    CHECK(b->applied);
    CHECK(f.column(without, "state") == "delivered");
    CHECK(f.value("SELECT (external_ref IS NULL)::int FROM outbound_request_store.request WHERE "
                  "id = '" +
                  without + "'") == "1");
}

TEST_CASE("request store[pg]: send again bumps the generation, resets the lifetime and can be "
          "claimed again",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.needs_resolution("k-again");
    f.clear_owed(id);
    // The request's own lifetime has passed: without a reset the expiry pass would end it.
    f.sql("UPDATE outbound_request_store.request SET expires_at = now() - interval '1 second', "
          "created_at = now() - interval '1 hour' WHERE id = '" +
          id + "'");
    const auto key_before = f.column(id, "caller_key");
    const auto digest_before = f.column(id, "payload_digest");
    const auto wire_before = derive_wire_key(id, 1);

    const auto out = f.store->resolve_send_again(id, 1, std::chrono::seconds{3600});
    REQUIRE(out.has_value());
    CHECK(out->applied);
    CHECK(out->state_after == S::Pending);
    CHECK(out->generation == 2);
    CHECK(f.column(id, "state") == "pending");
    CHECK(f.column(id, "generation") == "2");
    CHECK(f.column(id, "outcome_reason") == "operator_resend");
    CHECK(f.column(id, "attempt_no") == "1");
    CHECK(f.value("SELECT (attempt_token IS NULL AND claim_expires_at IS NULL)::int FROM "
                  "outbound_request_store.request WHERE id = '" +
                  id + "'") == "1");
    // due now, and expires an hour after the database's now()
    CHECK(f.value("SELECT (next_attempt_at <= now())::int FROM outbound_request_store.request "
                  "WHERE id = '" +
                  id + "'") == "1");
    CHECK(f.value("SELECT (abs(extract(epoch FROM (expires_at - now())) - 3600) < 5)::int FROM "
                  "outbound_request_store.request WHERE id = '" +
                  id + "'") == "1");
    // the caller key and the payload digest are untouched
    CHECK(f.column(id, "caller_key") == key_before);
    CHECK(f.column(id, "payload_digest") == digest_before);
    // the vendor would see another key
    const auto wire_after = derive_wire_key(id, out->generation);
    REQUIRE(wire_before.has_value());
    REQUIRE(wire_after.has_value());
    CHECK(*wire_before != *wire_after);

    const auto expired = f.store->expire_due(10);
    REQUIRE(expired.has_value());
    CHECK(expired->empty());
    CHECK(f.column(id, "state") == "pending");

    // The sender claims it again: a new attempt, the old attempt's evidence stays.
    const auto rec = f.claim();
    CHECK(rec.id == id);
    CHECK(rec.generation == 2);
    CHECK(rec.attempt_no == 2);
    CHECK(f.attempt_rows(id) == "1");
}

TEST_CASE("request store[pg]: abandon frees the queue and the caller key stays",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.needs_resolution("k-abandon");
    f.clear_owed(id);
    const auto before = f.store->count_queue();
    REQUIRE(before.has_value());
    CHECK(before->by_state[static_cast<std::size_t>(S::NeedsResolution)] == 1);
    const auto queued_before = before->queued_requests();

    const auto out = f.store->resolve_abandon(id, 1);
    REQUIRE(out.has_value());
    CHECK(out->applied);
    CHECK(out->state_after == S::Abandoned);
    CHECK(f.column(id, "outcome_reason") == "operator_abandoned");
    const auto after = f.store->count_queue();
    REQUIRE(after.has_value());
    CHECK(after->queued_requests() == queued_before - 1);
    CHECK(after->by_state[static_cast<std::size_t>(S::NeedsResolution)] == 0);

    // The same caller key still finds the request (a retry needs a new key).
    const auto hit = f.store->find_by_key(*namespace_key("alice", 1000, "create_record"), "k-abandon");
    REQUIRE(hit.has_value());
    REQUIRE(hit->has_value());
    CHECK((*hit)->id == id);
    CHECK((*hit)->state == S::Abandoned);

    const auto cancelled = f.enqueue("k-cancelled");
    REQUIRE(cancel_now(*f.store, cancelled)->applied);
    const auto hit_cancelled =
        f.store->find_by_key(*namespace_key("alice", 1001, "create_record"), "k-cancelled");
    REQUIRE(hit_cancelled.has_value());
    REQUIRE(hit_cancelled->has_value());
    CHECK((*hit_cancelled)->state == S::Cancelled);
}

TEST_CASE("request store[pg]: every operator action works on a row whose variables are not "
          "canonical",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const std::string garbage = "UPDATE outbound_request_store.request SET variables = "
                                "'\\xffffffff'::bytea WHERE id = '";
    const auto pending = f.enqueue("k-garbage-pending");
    f.sql(garbage + pending + "'");
    CHECK(cancel_now(*f.store, pending)->applied);

    const auto a = f.needs_resolution("k-garbage-a");
    const auto b = f.needs_resolution("k-garbage-b");
    const auto c = f.needs_resolution("k-garbage-c");
    for (const auto& id : {a, b, c}) {
        f.sql(garbage + id + "'");
        f.clear_owed(id);
    }
    CHECK(f.store->resolve_abandon(a, 1)->applied);
    CHECK(f.store->resolve_delivered(b, 1, "REF")->applied);
    CHECK(f.store->resolve_send_again(c, 1, kDefaultTtl)->applied);
    // the variables were never read or rewritten
    CHECK(f.column(a, "variables") == "\\xffffffff");
    CHECK(f.column(c, "variables") == "\\xffffffff");
    CHECK(f.store->head_of(a, RequestReadScope::all())->state == S::Abandoned);
}

TEST_CASE("request store[pg]: head_of answers the columns an operator action needs",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.needs_resolution("k-head");
    const auto head = f.store->head_of(id, RequestReadScope::all());
    REQUIRE(head.has_value());
    CHECK(head->state == S::NeedsResolution);
    CHECK(head->attempt_no == 1);
    CHECK(head->generation == 1);
    REQUIRE(head->outcome_reason.has_value());
    CHECK(*head->outcome_reason == reason::kClaimLostAfterIntent);
    CHECK(head->audit_owed);

    const auto pending = f.enqueue("k-head-pending");
    const auto fresh = f.store->head_of(pending, RequestReadScope::all());
    REQUIRE(fresh.has_value());
    CHECK(fresh->attempt_no == 0);
    CHECK_FALSE(fresh->outcome_reason.has_value());
    CHECK_FALSE(fresh->audit_owed);

    CHECK(error_of(f.store->head_of("00000000-0000-0000-0000-000000000000",
                                    RequestReadScope::all())) == Err::NotFound);
    CHECK(error_of(f.store->head_of("x", RequestReadScope::all())) == Err::BadId);
}

TEST_CASE("request store[pg]: attempts_for lists the attempt evidence, late results included",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    std::string token;
    const auto id = f.needs_resolution("k-evidence", &token);
    auto list = f.store->attempts_for(id, RequestReadScope::all());
    REQUIRE(list.has_value());
    REQUIRE(list->size() == 1);
    CHECK((*list)[0].attempt_no == 1);
    CHECK_FALSE((*list)[0].result.has_value());
    CHECK_FALSE((*list)[0].settled_at_ms.has_value());
    CHECK_FALSE((*list)[0].late_result);
    CHECK((*list)[0].send_intent_at_ms > 0);

    // A former sender's result arrives after the claim was lost: evidence only.
    const auto late = f.store->record_late_result(id, token, "ok");
    REQUIRE(late.has_value());
    REQUIRE(*late);
    list = f.store->attempts_for(id, RequestReadScope::all());
    REQUIRE(list.has_value());
    REQUIRE(list->size() == 1);
    REQUIRE((*list)[0].result.has_value());
    CHECK(*(*list)[0].result == "ok");
    CHECK((*list)[0].late_result);
    REQUIRE((*list)[0].settled_at_ms.has_value());
    CHECK(*(*list)[0].settled_at_ms >= (*list)[0].send_intent_at_ms);
    CHECK(f.column(id, "state") == "needs_resolution");

    const auto none = f.store->attempts_for(f.enqueue("k-no-attempt"), RequestReadScope::all());
    REQUIRE(none.has_value());
    CHECK(none->empty());
    CHECK(error_of(f.store->attempts_for("x", RequestReadScope::all())) == Err::BadId);
}

TEST_CASE("request store[pg]: attempts_for answers a request the scope does not admit as an "
          "unknown id",
          "[pg][outbound_request][outbound_resolution][outbound_read_scope]") {
    Fixture f;
    const auto mine = f.needs_resolution("k-scope-mine");
    const auto theirs = f.needs_resolution("k-scope-theirs");
    f.sql("UPDATE outbound_request_store.request SET submitter = 'bob' WHERE id = '" + theirs +
          "'");
    const auto count = [&](const std::string& id, const RequestReadScope& scope) {
        const auto list = f.store->attempts_for(id, scope);
        REQUIRE(list.has_value());
        return list->size();
    };
    // Positive controls: every submitter's scope and the submitter's own read the attempt.
    CHECK(count(mine, RequestReadScope::all()) == 1);
    CHECK(count(theirs, RequestReadScope::all()) == 1);
    CHECK(count(mine, RequestReadScope::own("alice")) == 1);
    CHECK(count(theirs, RequestReadScope::own("bob")) == 1);

    // Another submitter's request reads as an unknown id does: an empty list, no error.
    const std::string unknown = "00000000-0000-4000-8000-000000000000";
    CHECK(count(unknown, RequestReadScope::all()) == 0);
    CHECK(count(theirs, RequestReadScope::own("alice")) == 0);
    CHECK(count(mine, RequestReadScope::own("bob")) == 0);
    CHECK(count(unknown, RequestReadScope::own("alice")) == 0);

    // The comparison is exact, and the empty name matches no request: it is not all().
    CHECK(count(mine, RequestReadScope::own("Alice")) == 0);
    CHECK(count(mine, RequestReadScope::own("")) == 0);
    CHECK(count(theirs, RequestReadScope::own("")) == 0);
}

TEST_CASE("request store[pg]: the service previews through the store under the caller's scope",
          "[pg][outbound_request][outbound_resolution][outbound_read_scope]") {
    Fixture f;
    const auto pending = f.enqueue("k-preview-scope-pending");
    const auto dead = f.enqueue("k-preview-scope-dead");
    f.make_dead(dead);
    ServiceRig rig{*f.store};
    const auto refusal = [&](const std::string& id, const RequestReadScope& scope) {
        const auto p = rig.service.preview(rig.actor, id, scope);
        REQUIRE_FALSE(p.has_value());
        return p.error();
    };
    // A request the scope admits is read: a pending one is refused for its state, and the answer
    // names that state, so the record was read. A dead one gets past the state check and stops at
    // the connection, which this backend does not have (unavailable).
    for (const auto& scope : {RequestReadScope::own("alice"), RequestReadScope::all()}) {
        const auto wrong = refusal(pending, scope);
        CHECK(wrong.error == ResolutionError::WrongState);
        REQUIRE(wrong.current_state.has_value());
        CHECK(*wrong.current_state == S::Pending);
        CHECK(refusal(dead, scope).error == ResolutionError::Unavailable);
    }
    // A request the scope does not admit is not found, as an id nobody submitted is, and the
    // answer names no state.
    for (const auto& scope : {RequestReadScope::own("bob"), RequestReadScope::own("")}) {
        for (const auto& id : {pending, dead}) {
            const auto none = refusal(id, scope);
            CHECK(none.error == ResolutionError::NotFound);
            CHECK_FALSE(none.current_state.has_value());
        }
    }
    const auto unknown = refusal("00000000-0000-4000-8000-000000000000",
                                 RequestReadScope::own("alice"));
    CHECK(unknown.error == ResolutionError::NotFound);
    CHECK_FALSE(unknown.current_state.has_value());
    CHECK(rig.rows.empty());
}

TEST_CASE("request store[pg]: another submitter's request whose check is open or found more than "
          "one row previews as an unknown id does",
          "[pg][outbound_request][outbound_resolution][outbound_probe][outbound_read_scope]") {
    Fixture f;
    const auto open_check = f.needs_resolution("k-pv-check-open");
    const auto many = f.needs_resolution("k-pv-many");
    const auto dead_many = f.enqueue("k-pv-dead-many");
    f.make_dead(dead_many);
    f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() + interval '1 hour', "
          "probe_next_at = now() + interval '1 hour' WHERE id = '" +
          open_check + "'");
    f.sql("UPDATE outbound_request_store.request SET duplicate_found = true WHERE id IN ('" + many +
          "', '" + dead_many + "')");
    f.sql("UPDATE outbound_request_store.request SET submitter = 'bob' WHERE id IN ('" +
          open_check + "', '" + many + "', '" + dead_many + "')");
    ServiceRig rig{*f.store};
    const auto refusal = [&](const std::string& id, const RequestReadScope& scope) {
        const auto p = rig.service.preview(rig.actor, id, scope);
        REQUIRE_FALSE(p.has_value());
        return p.error();
    };
    const auto unknown = refusal("00000000-0000-4000-8000-000000000000",
                                 RequestReadScope::own("alice"));
    CHECK(unknown.error == ResolutionError::NotFound);
    CHECK_FALSE(unknown.current_state.has_value());

    struct Shape {
        const std::string& id;
        ResolutionError refusal;
        S state;
    };
    const Shape shapes[] = {
        {open_check, ResolutionError::CheckOpen, S::NeedsResolution},
        {many, ResolutionError::DuplicateFound, S::NeedsResolution},
        {dead_many, ResolutionError::DuplicateFound, S::Dead},
    };
    for (const auto& shape : shapes) {
        INFO(shape.id);
        // Another submitter's request answers exactly as an id nobody submitted does.
        for (const auto& scope : {RequestReadScope::own("alice"), RequestReadScope::own("")}) {
            const auto none = refusal(shape.id, scope);
            CHECK(none.error == unknown.error);
            CHECK(none.current_state == unknown.current_state);
            CHECK(none.refusal.has_value() == unknown.refusal.has_value());
        }
        // Controls: its submitter and an all scope are told the check state.
        for (const auto& scope : {RequestReadScope::own("bob"), RequestReadScope::all()}) {
            const auto told = refusal(shape.id, scope);
            CHECK(told.error == shape.refusal);
            REQUIRE(told.current_state.has_value());
            CHECK(*told.current_state == shape.state);
        }
    }
    CHECK(rig.rows.empty());
}

TEST_CASE("request store[pg]: the needs_resolution gauges follow the queue",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto empty = f.store->needs_resolution_stats();
    REQUIRE(empty.has_value());
    CHECK(empty->count == 0);
    CHECK(empty->oldest_age_seconds == 0);

    const auto old_one = f.needs_resolution("k-old");
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '2 hours' "
          "WHERE id = '" +
          old_one + "'");
    const auto young = f.needs_resolution("k-young");
    f.clear_owed(old_one);
    f.clear_owed(young);
    const auto stats = f.store->needs_resolution_stats();
    REQUIRE(stats.has_value());
    CHECK(stats->count == 2);
    CHECK(stats->oldest_age_seconds >= 7195);
    CHECK(stats->oldest_age_seconds < 7300);

    f.store->refresh_resolution_gauges();
    CHECK(f.metrics.gauge("yuzu_server_outbound_needs_resolution").value() == 2.0);
    CHECK(f.metrics.gauge("yuzu_server_outbound_needs_resolution_oldest_age_seconds").value() >=
          7195.0);

    // A state change refreshes them without a separate call.
    REQUIRE(f.store->resolve_abandon(old_one, 1)->applied);
    CHECK(f.metrics.gauge("yuzu_server_outbound_needs_resolution").value() == 1.0);
    CHECK(f.metrics.gauge("yuzu_server_outbound_needs_resolution_oldest_age_seconds").value() <
          100.0);
    REQUIRE(f.store->resolve_abandon(young, 1)->applied);
    CHECK(f.metrics.gauge("yuzu_server_outbound_needs_resolution").value() == 0.0);
    CHECK(f.metrics.gauge("yuzu_server_outbound_needs_resolution_oldest_age_seconds").value() ==
          0.0);
}

TEST_CASE("request store[pg]: operator actions count the state the request entered",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.enqueue("k-count");
    REQUIRE(cancel_now(*f.store, id)->applied);
    CHECK(f.metrics
              .counter("yuzu_server_outbound_requests_total", {{"state", "cancelled"}})
              .value() == 1.0);
    // a refused (zero-row) action counts nothing
    REQUIRE_FALSE(cancel_now(*f.store, id)->applied);
    CHECK(f.metrics
              .counter("yuzu_server_outbound_requests_total", {{"state", "cancelled"}})
              .value() == 1.0);
}

TEST_CASE("request store[pg]: an operator-resolved request still gets the sender's row for the "
          "ambiguous attempt, and no success row",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.needs_resolution("k-owed");
    REQUIRE(f.column(id, "audit_owed") == "true");

    std::vector<SubmitAuditRow> rows;
    const SubmitAuditSink sink = [&](const SubmitAuditRow& row) {
        rows.push_back(row);
        return true;
    };
    StoreResolutionBackend backend{*f.store};
    ResolutionService service{backend, sink};
    Actor actor;
    actor.principal = "operator-1";
    actor.correlation_id = "corr-1";
    ResolveCommand command;
    command.id = id;
    command.action = ResolveAction::Delivered;
    command.expected_attempt_no = 1;
    const auto done = service.resolve(actor, command);
    REQUIRE(done.has_value());
    CHECK(f.column(id, "state") == "delivered");
    CHECK(f.column(id, "audit_owed") == "false");

    // The enqueue left the submit success row owed (its own flag); the enqueue service clears it
    // once that row is stored. Clear it here so the pass below sees only the outcome debt.
    REQUIRE(f.column(id, "submit_audit_owed") == "true");
    REQUIRE(f.store->mark_submit_audit_written(id).value());
    // The reconciler's pass, with the row old enough to be listed, has nothing left to write.
    f.sql("UPDATE outbound_request_store.request SET updated_at = now() - interval '1 hour' "
          "WHERE id = '" + id + "'");
    StoreReconcilerBackend reconciler_backend{*f.store};
    std::vector<SubmitAuditRow> reconciled;
    OutboundAuditReconciler reconciler{ReconcilerDeps{
        reconciler_backend,
        [&](const SubmitAuditRow& row) {
            reconciled.push_back(row);
            return true;
        },
        [] { return false; }, [] { return true; }, nullptr}};
    const auto counts = reconciler.pass();
    CHECK(reconciled.empty());
    CHECK(counts.written == 0);

    // The service's rows: attempted, the sender's owed row for the ambiguous attempt, the outcome.
    std::size_t outcome_rows = 0;
    for (const auto& row : rows) {
        if (row.action != "outbound.request.outcome")
            continue;
        ++outcome_rows;
        CHECK(row.result == "recorded");
        CHECK(row.detail.find("state=needs_resolution") != std::string::npos);
        CHECK(row.detail.find("reason=claim_lost_after_intent") != std::string::npos);
        CHECK(row.detail.find("attempt=1") != std::string::npos);
    }
    CHECK(outcome_rows == 1);
}

// --- PR 2.4: replay of a dead request ------------------------------------------------------------

TEST_CASE("request store[pg]: replay of a dead request bumps the generation, resets the lifetime "
          "and keeps the ordering position",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    Fixture f;
    const auto id = f.enqueue_ordered("k-replay", "order-a", 7);
    f.make_dead(id);
    // The request's own lifetime has passed: without a reset the expiry pass would end it.
    f.sql("UPDATE outbound_request_store.request SET expires_at = now() - interval '1 second', "
          "created_at = now() - interval '1 hour' WHERE id = '" +
          id + "'");
    const auto key_before = f.column(id, "caller_key");
    const auto digest_before = f.column(id, "payload_digest");
    const auto variables_before = f.column(id, "variables");
    const auto ordering_key_before = f.column(id, "ordering_key");
    const auto ordering_seq_before = f.column(id, "ordering_seq");
    REQUIRE(ordering_key_before == "order-a");
    REQUIRE_FALSE(ordering_seq_before.empty());
    const auto wire_before = derive_wire_key(id, 1);
    const auto pending_before =
        f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "pending"}}).value();

    const auto out = f.store->replay_dead(id, 1, std::chrono::seconds{3600});
    REQUIRE(out.has_value());
    CHECK(out->applied);
    CHECK(out->state_after == S::Pending);
    CHECK(out->generation == 2);
    CHECK(f.column(id, "state") == "pending");
    CHECK(f.column(id, "generation") == "2");
    CHECK(f.column(id, "outcome_reason") == "operator_replayed");
    CHECK(f.column(id, "attempt_no") == "1");
    CHECK(f.value("SELECT (attempt_token IS NULL AND claim_expires_at IS NULL)::int FROM "
                  "outbound_request_store.request WHERE id = '" +
                  id + "'") == "1");
    // due now, and expires an hour after the database's now()
    CHECK(f.value("SELECT (next_attempt_at <= now())::int FROM outbound_request_store.request "
                  "WHERE id = '" +
                  id + "'") == "1");
    CHECK(f.value("SELECT (abs(extract(epoch FROM (expires_at - now())) - 3600) < 5)::int FROM "
                  "outbound_request_store.request WHERE id = '" +
                  id + "'") == "1");
    // the ordering position, the caller key, the payload digest and the variables are untouched
    CHECK(f.column(id, "ordering_key") == ordering_key_before);
    CHECK(f.column(id, "ordering_seq") == ordering_seq_before);
    CHECK(f.column(id, "caller_key") == key_before);
    CHECK(f.column(id, "payload_digest") == digest_before);
    CHECK(f.column(id, "variables") == variables_before);
    // the vendor would see another key
    const auto wire_after = derive_wire_key(id, out->generation);
    REQUIRE(wire_before.has_value());
    REQUIRE(wire_after.has_value());
    CHECK(*wire_before != *wire_after);
    // the metric counts the state entered
    CHECK(
        f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "pending"}}).value() ==
        pending_before + 1.0);

    const auto expired = f.store->expire_due(10);
    REQUIRE(expired.has_value());
    CHECK(expired->empty());
    CHECK(f.column(id, "state") == "pending");

    // The sender claims it again: a new attempt number and the new generation.
    const auto rec = f.claim();
    CHECK(rec.id == id);
    CHECK(rec.generation == 2);
    CHECK(rec.attempt_no == 2);

    // An unkeyed request replays the same way and has no ordering position to keep.
    const auto plain = f.enqueue("k-replay-plain");
    f.make_dead(plain, 3);
    const auto again = f.store->replay_dead(plain, 3, kDefaultTtl);
    REQUIRE(again.has_value());
    CHECK(again->applied);
    CHECK(again->generation == 2);
    CHECK(f.value("SELECT (ordering_key IS NULL AND ordering_seq IS NULL)::int FROM "
                  "outbound_request_store.request WHERE id = '" +
                  plain + "'") == "1");
}

TEST_CASE("request store[pg]: replay works only on a dead request with the attempt number the "
          "caller saw",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    Fixture f;
    const auto id = f.enqueue("k-guard-dead");
    f.make_dead(id, 2);
    // Wrong attempt number: zero rows, nothing changed.
    for (const int wrong : {0, 1, 3}) {
        const auto out = f.store->replay_dead(id, wrong, kDefaultTtl);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->applied);
    }
    CHECK(f.column(id, "state") == "dead");
    CHECK(f.column(id, "generation") == "1");
    CHECK(f.column(id, "outcome_reason") == "rejected_by_vendor");

    // Wrong state, with the attempt number the row has: needs_resolution, sending, pending and the
    // ended states other than dead are refused, and nothing about them changes. (The two that need
    // a claim are made first, while each is the only request waiting.)
    const auto held = f.needs_resolution("k-guard-held");
    CHECK_FALSE(replay_applied(f, held, 1, kDefaultTtl));
    CHECK(f.column(held, "state") == "needs_resolution");
    CHECK(f.column(held, "generation") == "1");

    const auto sending = f.enqueue("k-guard-sending");
    const auto claimed = f.claim();
    REQUIRE(claimed.id == sending);
    CHECK_FALSE(replay_applied(f, sending, 1, kDefaultTtl));
    CHECK(f.column(sending, "state") == "sending");
    REQUIRE(claimed.attempt_token.has_value());
    CHECK(f.column(sending, "attempt_token") == *claimed.attempt_token);

    const auto pending = f.enqueue("k-guard-pending");
    CHECK_FALSE(replay_applied(f, pending, 0, kDefaultTtl));
    CHECK(f.column(pending, "state") == "pending");
    CHECK(f.column(pending, "generation") == "1");

    for (const char* state : {"delivered", "cancelled", "expired", "abandoned"}) {
        const auto other = f.enqueue(std::string{"k-guard-"} + state);
        f.sql(std::string{"UPDATE outbound_request_store.request SET state = '"} + state +
              "', outcome_reason = 'x' WHERE id = '" + other + "'");
        CHECK_FALSE(replay_applied(f, other, 0, kDefaultTtl));
        CHECK(f.column(other, "state") == state);
        CHECK(f.column(other, "generation") == "1");
    }

    // A replayed request is `pending` and is not replayed a second time.
    CHECK(replay_applied(f, id, 2, kDefaultTtl));
    CHECK_FALSE(replay_applied(f, id, 2, kDefaultTtl));
    CHECK(f.column(id, "generation") == "2");

    // Arguments the store refuses before it runs a statement, and an unknown id.
    CHECK(error_of(f.store->replay_dead("x", 2, kDefaultTtl)) == Err::BadId);
    CHECK(error_of(f.store->replay_dead(id, -1, kDefaultTtl)) == Err::DbError);
    CHECK(error_of(f.store->replay_dead(id, 2, std::chrono::seconds{0})) == Err::BadTtl);
    CHECK(error_of(f.store->replay_dead(id, 2, kMaxTtl + std::chrono::seconds{1})) == Err::BadTtl);
    CHECK(error_of(f.store->replay_dead("00000000-0000-0000-0000-000000000000", 0, kDefaultTtl)) ==
          Err::NotFound);
}

TEST_CASE("request store[pg]: a dead request whose payload was dropped is not replayed and is "
          "left as it was",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    Fixture f;
    const auto keyed = f.enqueue_ordered("k-dropped-keyed", "order-d", 7);
    const auto plain = f.enqueue("k-dropped-plain");
    f.make_dead(keyed);
    f.make_dead(plain);
    CHECK_FALSE(f.store->payload_dropped(keyed).value());
    CHECK_FALSE(f.store->payload_dropped(plain).value());
    // The retention pass drops an unkeyed request's payload; a keyed head is not dropped by it, but
    // the store's own guard must hold for any row that carries the marker.
    for (const auto& id : {keyed, plain}) {
        f.sql("UPDATE outbound_request_store.request SET payload_dropped_at = now(), variables = "
              "'\\x' WHERE id = '" +
              id + "'");
        CHECK(f.store->payload_dropped(id).value());
        const auto before_updated = f.column(id, "updated_at");
        const auto out = f.store->replay_dead(id, 1, kDefaultTtl);
        REQUIRE(out.has_value());
        CHECK_FALSE(out->applied);
        CHECK(f.column(id, "state") == "dead");
        CHECK(f.column(id, "generation") == "1");
        CHECK(f.column(id, "outcome_reason") == "rejected_by_vendor");
        CHECK(f.column(id, "updated_at") == before_updated);
        CHECK(f.store->payload_dropped(id).value());
    }
    // The queue is untouched: nothing became pending.
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'pending'") ==
          "0");

    CHECK(error_of(f.store->payload_dropped("x")) == Err::BadId);
    CHECK(error_of(f.store->payload_dropped("00000000-0000-0000-0000-000000000000")) ==
          Err::NotFound);
}

TEST_CASE("request store[pg]: a dead request that still owes the sender's outcome row is not "
          "replayed until the flag is cleared",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    Fixture f;
    const auto keyed = f.enqueue_ordered("k-owed-keyed", "order-o", 7);
    const auto plain = f.enqueue("k-owed-plain");
    for (const auto& id : {keyed, plain}) {
        f.make_dead(id);
        f.sql("UPDATE outbound_request_store.request SET audit_owed = true WHERE id = '" + id +
              "'");
        const auto state = f.column(id, "state");
        const auto generation = f.column(id, "generation");
        const auto expires_at = f.column(id, "expires_at");
        const auto updated_at = f.column(id, "updated_at");
        REQUIRE(f.column(id, "audit_owed") == "true");

        // The row is built from the state and reason the replay would replace, so it is stored
        // first: until then the replay matches nothing and changes nothing, the flag included.
        CHECK_FALSE(replay_applied(f, id, 1, kDefaultTtl));
        CHECK(f.column(id, "state") == state);
        CHECK(f.column(id, "generation") == generation);
        CHECK(f.column(id, "audit_owed") == "true");
        CHECK(f.column(id, "expires_at") == expires_at);
        CHECK(f.column(id, "updated_at") == updated_at);
        CHECK(f.column(id, "outcome_reason") == "rejected_by_vendor");

        f.clear_owed(id);
        CHECK(replay_applied(f, id, 1, kDefaultTtl));
        CHECK(f.column(id, "state") == "pending");
        CHECK(f.column(id, "generation") == "2");
        CHECK(f.column(id, "outcome_reason") == "operator_replayed");
    }
    // The queue holds what was replayed after the flags were cleared, and nothing else.
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'pending'") ==
          "2");
}

TEST_CASE("request store[pg]: replay obeys the global request cap, for a keyed and an unkeyed "
          "request",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    for (const bool keyed : {false, true}) {
        for (const bool at_limit : {false, true}) {
            INFO("keyed " << keyed << ", at the limit " << at_limit);
            Fixture f;
            const auto id = f.enqueue_ordered(
                "k-cap-global", keyed ? std::optional<std::string>{"order-g"} : std::nullopt, 7);
            f.make_dead(id);
            // Another submitter's queued work: one short of the cap, or at it. A dead request
            // (keyed or not) is not queued work, so only the filler counts.
            f.fill_pending(at_limit ? kMaxQueuedRequests : kMaxQueuedRequests - 1, 1, "bulk");
            const auto out = f.store->replay_dead(id, 1, kDefaultTtl);
            if (at_limit) {
                CHECK(error_of(out) == Err::QueueFull);
                CHECK(f.column(id, "state") == "dead");
                CHECK(f.column(id, "generation") == "1");
                CHECK(f.column(id, "outcome_reason") == "rejected_by_vendor");
            } else {
                REQUIRE(out.has_value());
                CHECK(out->applied);
                CHECK(f.column(id, "state") == "pending");
                CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = "
                              "'pending'") == std::to_string(kMaxQueuedRequests));
            }
        }
    }
}

TEST_CASE("request store[pg]: replay obeys the byte cap, for a keyed and an unkeyed request",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    for (const bool keyed : {false, true}) {
        for (const bool at_limit : {false, true}) {
            INFO("keyed " << keyed << ", at the limit " << at_limit);
            Fixture f;
            const auto id = f.enqueue_ordered(
                "k-cap-bytes", keyed ? std::optional<std::string>{"order-b"} : std::nullopt, 7);
            f.make_dead(id); // rendered body of 10 bytes
            // Another submitter holds the rest of the bytes: the replayed request's 10 bytes fit
            // exactly, or are one over.
            f.fill_pending(1, kMaxQueuedBytes - (at_limit ? 9 : 10), "bulk");
            const auto out = f.store->replay_dead(id, 1, kDefaultTtl);
            if (at_limit) {
                CHECK(error_of(out) == Err::QueueFull);
                CHECK(f.column(id, "state") == "dead");
                CHECK(f.column(id, "generation") == "1");
            } else {
                REQUIRE(out.has_value());
                CHECK(out->applied);
                CHECK(f.column(id, "state") == "pending");
            }
        }
    }
}

TEST_CASE("request store[pg]: replay obeys the per-submitter cap and counts a keyed request once",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    for (const bool keyed : {false, true}) {
        for (const bool at_limit : {false, true}) {
            INFO("keyed " << keyed << ", at the limit " << at_limit);
            Fixture f;
            const auto id = f.enqueue_ordered(
                "k-cap-mine", keyed ? std::optional<std::string>{"order-m"} : std::nullopt, 7);
            f.make_dead(id);
            // The submitter's other queued work: one short of its cap, or at it. A keyed dead
            // request already counts toward the submitter's figure; the replay must not count it
            // again, so one short of the cap still admits it, keyed or not.
            f.fill_pending(at_limit ? kMaxQueuedPerSubmitter : kMaxQueuedPerSubmitter - 1, 1,
                           "alice");
            const auto out = f.store->replay_dead(id, 1, kDefaultTtl);
            if (at_limit) {
                CHECK(error_of(out) == Err::QueueFull);
                CHECK(f.column(id, "state") == "dead");
                CHECK(f.column(id, "generation") == "1");
            } else {
                REQUIRE(out.has_value());
                CHECK(out->applied);
                CHECK(f.column(id, "state") == "pending");
                // exactly at the cap now, and a further enqueue of the submitter is refused
                CHECK(error_of(f.store->has_room("alice", 1)) == Err::QueueFull);
            }
            // Another submitter is not held back by alice's cap.
            if (!at_limit)
                CHECK(f.store->has_room("bob", 1).value());
        }
    }
}

TEST_CASE("request store[pg]: a replayed keyed head is claimed before the request waiting behind "
          "it",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    Fixture f;
    const auto head = f.enqueue_ordered("k-order-head", "order-1", 7);
    const auto behind = f.enqueue_ordered("k-order-next", "order-1", 7);
    f.make_dead(head);
    // The dead head holds its key: the request behind it is not claimed.
    const auto held = f.store->claim_next(fence());
    REQUIRE(held.has_value());
    CHECK_FALSE(held->has_value());

    const auto out = f.store->replay_dead(head, 1, kDefaultTtl);
    REQUIRE(out.has_value());
    CHECK(out->applied);
    CHECK(f.value("SELECT (h.ordering_seq < b.ordering_seq)::int FROM "
                  "outbound_request_store.request h, outbound_request_store.request b WHERE h.id = "
                  "'" +
                  head + "' AND b.id = '" + behind + "'") == "1");
    // The head is next in line again, although it was made due after the request behind it.
    const auto first = f.claim();
    CHECK(first.id == head);
    CHECK(first.generation == 2);
}

TEST_CASE("request store[pg]: two replays of one dead request race and one wins",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    Fixture f(24);
    const auto id = f.enqueue_ordered("k-replay-race", "order-r", 7);
    f.make_dead(id);
    std::atomic<int> applied{0};
    {
        // Leaving this scope, also by an exception from a later thread launch, opens the gate and
        // then joins, so no thread is left spinning or destroyed while joinable.
        struct Gate {
            std::atomic<bool> open{false};
            std::vector<std::thread> threads;
            Gate() = default;
            Gate(const Gate&) = delete;
            Gate& operator=(const Gate&) = delete;
            ~Gate() {
                open.store(true);
                for (auto& thread : threads)
                    thread.join();
            }
        } gate;
        for (int t = 0; t < 4; ++t) {
            gate.threads.emplace_back([&] {
                while (!gate.open.load())
                    std::this_thread::yield();
                const auto out = f.store->replay_dead(id, 1, kDefaultTtl);
                if (out && out->applied)
                    applied.fetch_add(1);
            });
        }
    }
    CHECK(applied.load() == 1);
    CHECK(f.column(id, "state") == "pending");
    CHECK(f.column(id, "generation") == "2");
}

TEST_CASE("request store[pg]: a replayed keyed head that is not sent before its lifetime ends "
          "expires, is not replayed again and releases its key",
          "[pg][outbound_request][outbound_resolution][outbound_replay][outbound_ordering]") {
    // The state of a replay on a paused connection once its lifetime has passed: the sender holds
    // the request and sends nothing, so the store sees a pending head that expires. (The pause
    // itself is the sender's and the connection's; this is the store's side of it.)
    Fixture f;
    const auto head = f.enqueue_ordered("k-held-head", "order-held", 7);
    const auto follower = f.enqueue_ordered("k-held-follower", "order-held", 7);
    f.make_dead(head);
    const auto blocked = [&](const std::string& id) {
        const auto record = f.store->get(id, RequestReadScope::all(), false);
        REQUIRE(record.has_value());
        return record->blocked_by;
    };

    // Control, no replay: the dead head holds its key and nothing behind it is claimed.
    REQUIRE(blocked(follower).has_value());
    CHECK(*blocked(follower) == head);
    const auto none = f.store->claim_next(fence());
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());

    // The replay moves the head to pending, and the follower still waits behind it.
    REQUIRE(replay_applied(f, head, 1, kDefaultTtl));
    REQUIRE(blocked(follower).has_value());
    CHECK(*blocked(follower) == head);

    // Its lifetime passes without a send: the expiry ends it, as unsent, and no attempt is made.
    // (The lifetime must stay later than the creation time, so the creation time moves back too.)
    f.sql("UPDATE outbound_request_store.request SET expires_at = now() - interval '1 second', "
          "created_at = now() - interval '1 hour' WHERE id = '" +
          head + "'");
    const auto expired = f.store->expire_due(10);
    REQUIRE(expired.has_value());
    REQUIRE(expired->size() == 1);
    CHECK(expired->front() == head);
    CHECK(f.column(head, "state") == "expired");
    CHECK(f.column(head, "outcome_reason") == "expired_unsent");
    CHECK(f.attempt_rows(head) == "0");

    // The key is released: the follower is the next claim, and the ended head cannot be replayed.
    CHECK_FALSE(blocked(follower).has_value());
    const auto next = f.claim();
    CHECK(next.id == follower);
    const auto again = f.store->replay_dead(head, 1, kDefaultTtl);
    REQUIRE(again.has_value());
    CHECK_FALSE(again->applied);
    CHECK(f.column(head, "state") == "expired");
    CHECK(f.column(head, "generation") == "2");

    // The service says why, from the state it reads.
    ServiceRig rig{*f.store};
    ReplayCommand command;
    command.id = head;
    command.expected_attempt_no = 1;
    command.preview_token = std::string(kPreviewTokenBytes, 'a');
    const auto refused = rig.service.replay(rig.actor, command);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().error == ResolutionError::WrongState);
    REQUIRE(refused.error().current_state.has_value());
    CHECK(*refused.error().current_state == S::Expired);
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].result == "denied");
}

namespace {

/// A row held `FOR UPDATE` by a transaction of its own, until it is released (or destroyed, which
/// rolls the transaction back).
class RowHold {
public:
    RowHold(const std::string& dsn, const std::string& id) : conn_{PQconnectdb(dsn.c_str())} {
        REQUIRE(PQstatus(conn_.get()) == CONNECTION_OK);
        run("BEGIN");
        run("SELECT 1 FROM outbound_request_store.request WHERE id = '" + id + "' FOR UPDATE");
        held_ = true;
    }
    RowHold(const RowHold&) = delete;
    RowHold& operator=(const RowHold&) = delete;
    ~RowHold() {
        if (held_) {
            PgResult res{PQexec(conn_.get(), "ROLLBACK")};
        }
    }
    /// A change the holder makes inside its own transaction, while it holds the row.
    void execute(const std::string& sql) { run(sql); }
    void release() {
        if (held_) {
            held_ = false;
            run("COMMIT");
        }
    }

private:
    void run(const std::string& sql) {
        PgResult res{PQexec(conn_.get(), sql.c_str())};
        INFO(sql << " -> " << PQerrorMessage(conn_.get()));
        REQUIRE(res.ok());
    }
    PgConn conn_;
    bool held_ = false;
};

/// Threads that are joined when the object goes away, on every exit path.
struct Joiner {
    std::vector<std::thread> threads;
    Joiner() = default;
    Joiner(const Joiner&) = delete;
    Joiner& operator=(const Joiner&) = delete;
    void join_all() {
        for (auto& thread : threads) {
            if (thread.joinable())
                thread.join();
        }
    }
    ~Joiner() { join_all(); }
};

/// A connection of its own that stays open, for a case that reads the database many times while
/// calls are in flight: no new connection per read, and so little use of the store's own lock and
/// statement bounds that run meanwhile.
class Probe {
public:
    explicit Probe(const std::string& dsn) : conn_{PQconnectdb(dsn.c_str())} {
        REQUIRE(PQstatus(conn_.get()) == CONNECTION_OK);
    }
    Probe(const Probe&) = delete;
    Probe& operator=(const Probe&) = delete;
    /// The first column of the rows `sql` returns, one row per line.
    [[nodiscard]] std::string value(const std::string& sql) const {
        PgResult res{PQexec(conn_.get(), sql.c_str())};
        INFO(sql << " -> " << PQerrorMessage(conn_.get()));
        REQUIRE(res.ok());
        std::string out;
        for (int i = 0; i < PQntuples(res.get()); ++i)
            out += std::string{i ? "\n" : ""} + PQgetvalue(res.get(), i, 0);
        return out;
    }

private:
    PgConn conn_;
};

/// True once the scalar `sql` answers `want`, or false after ten seconds or, when `ended` is given,
/// as soon as `*ended` leaves -1 (the call it watches has answered, so what the poll waits for can
/// no longer happen). It reads every five milliseconds on the probe's connection.
bool wait_for_value(const Probe& probe, const std::string& sql, const std::string& want,
                    const std::atomic<int>* ended = nullptr) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (std::chrono::steady_clock::now() < deadline) {
        if (probe.value(sql) == want)
            return true;
        if (ended != nullptr && ended->load() != -1)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return false;
}

/// True once `n` sessions of the test database are waiting for a lock, or false after the bound.
bool lock_waiters_reach(const Probe& probe, int n, const std::atomic<int>* ended = nullptr) {
    return wait_for_value(probe,
                          "SELECT count(*) FROM pg_stat_activity WHERE datname = "
                          "current_database() AND wait_event_type = 'Lock'",
                          std::to_string(n), ended);
}

} // namespace

TEST_CASE("request store[pg]: a cancel and a replay queued on one dead head both wait for its "
          "lock, and exactly one of them applies",
          "[pg][outbound_request][outbound_resolution][outbound_replay][outbound_ordering]") {
    Fixture f;
    const auto id = f.enqueue_ordered("k-queued-pair", "order-queued", 7);
    f.make_dead(id);
    const auto seen = f.store->head_of(id, RequestReadScope::all());
    REQUIRE(seen.has_value());
    REQUIRE(seen->state == S::Dead);

    std::atomic<int> replays{0};
    std::atomic<int> cancels{0};
    std::atomic<int> faults{0};
    Probe probe{f.db->dsn()};
    Joiner joiner; // declared before the hold: the hold is released first, then the threads join
    RowHold hold{f.db->dsn(), id};
    joiner.threads.emplace_back([&] {
        const auto out = f.store->replay_dead(id, seen->attempt_no, kDefaultTtl);
        if (!out)
            faults.fetch_add(1);
        else if (out->applied)
            replays.fetch_add(1);
    });
    joiner.threads.emplace_back([&] {
        const auto out = f.store->cancel(id, seen->state, seen->attempt_no);
        if (!out)
            faults.fetch_add(1);
        else if (out->applied)
            cancels.fetch_add(1);
    });

    // Both calls are waiting for the row, and neither has changed it.
    REQUIRE(lock_waiters_reach(probe, 2));
    CHECK(f.column(id, "state") == "dead");
    CHECK(f.column(id, "generation") == "1");
    CHECK(replays.load() + cancels.load() + faults.load() == 0);

    hold.release();
    joiner.join_all();
    CHECK(faults.load() == 0);
    CHECK(replays.load() + cancels.load() == 1);
    // The loser did not act on what it read: never a cancelled request at the replayed generation.
    const auto state = f.column(id, "state");
    const auto generation = f.column(id, "generation");
    if (replays.load() == 1) {
        CHECK(state == "pending");
        CHECK(generation == "2");
    } else {
        CHECK(state == "cancelled");
        CHECK(generation == "1");
    }
}

TEST_CASE("resolution service[pg]: a cancel that read a dead keyed head does not end the replay "
          "that lands before its change",
          "[pg][outbound_request][outbound_resolution][outbound_replay][outbound_ordering]") {
    Fixture f;
    const auto id = f.enqueue_ordered("k-cancel-vs-replay", "order-cvr", 7);
    f.make_dead(id);

    ServiceRig rig{*f.store};
    // Another operator replays the head after this cancel read it and before its change.
    rig.backend.before_first_change = [&] {
        REQUIRE(replay_applied(f, id, 1, kDefaultTtl));
    };
    const auto refused = rig.service.cancel(rig.actor, id, std::nullopt);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().error == ResolutionError::WrongState);
    REQUIRE(refused.error().current_state.has_value());
    CHECK(*refused.error().current_state == S::Pending);
    CHECK(rig.backend.changes == 1);
    // The replay stands: pending at the next generation, and it is the head's own request again.
    CHECK(f.column(id, "state") == "pending");
    CHECK(f.column(id, "generation") == "2");
    CHECK(f.column(id, "outcome_reason") == "operator_replayed");
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].result == "denied");
    CHECK(rig.rows[1].detail.find("reason=wrong_state") != std::string::npos);
}

TEST_CASE("resolution service[pg]: a cancel made after another operator's replay ends the queued "
          "replay unsent, and one made while the replay is being sent is in_flight",
          "[pg][outbound_request][outbound_resolution][outbound_replay][outbound_ordering]") {
    Fixture f;
    // A cancel reaches the service after another operator has replayed the request. The service
    // reads the request as it is at that moment, so the cancel is a fresh one on a queued
    // request, not a repeat of an earlier one. The case calls the service directly: no approval
    // ticket is minted or spent in it.
    const auto head = f.enqueue_ordered("k-late-cancel", "order-lc", 7);
    const auto follower = f.enqueue_ordered("k-late-cancel-next", "order-lc", 7);
    f.make_dead(head);
    REQUIRE(replay_applied(f, head, 1, kDefaultTtl));
    REQUIRE(f.column(head, "state") == "pending");

    ServiceRig rig{*f.store};
    const auto cancelled = rig.service.cancel(rig.actor, head, std::nullopt);
    REQUIRE(cancelled.has_value());
    CHECK_FALSE(cancelled->repeat);
    CHECK(cancelled->state == S::Cancelled);
    CHECK(cancelled->generation == 2);
    // The replayed request ended unsent: no attempt was made, and the key it held is free.
    CHECK(f.column(head, "state") == "cancelled");
    CHECK(f.column(head, "outcome_reason") == "operator_cancelled");
    CHECK(f.attempt_rows(head) == "0");
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].result == "success");
    const auto next = f.claim();
    CHECK(next.id == follower);

    // The replay is being sent: the same late cancel answers in_flight and changes nothing.
    const auto sent = f.enqueue_ordered("k-late-cancel-sent", "order-lc-2", 8);
    f.make_dead(sent);
    REQUIRE(replay_applied(f, sent, 1, kDefaultTtl));
    const auto claimed = f.claim();
    REQUIRE(claimed.id == sent);
    REQUIRE(claimed.attempt_token.has_value());
    ServiceRig second{*f.store};
    const auto refused = second.service.cancel(second.actor, sent, std::nullopt);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().error == ResolutionError::InFlight);
    REQUIRE(refused.error().current_state.has_value());
    CHECK(*refused.error().current_state == S::Sending);
    CHECK(f.column(sent, "state") == "sending");
    CHECK(f.column(sent, "generation") == "2");
    CHECK(f.column(sent, "attempt_token") == *claimed.attempt_token);
    REQUIRE(second.rows.size() == 2);
    CHECK(second.rows[0].result == "attempted");
    CHECK(second.rows[1].result == "denied");
}

TEST_CASE("resolution service[pg]: a replayed head whose claim is lost after the send intent waits "
          "for an operator, is not replayed again and keeps holding its key",
          "[pg][outbound_request][outbound_resolution][outbound_replay][outbound_ordering]") {
    Fixture f;
    const auto head = f.enqueue_ordered("k-lost-replay", "order-lr", 7);
    const auto follower = f.enqueue_ordered("k-lost-replay-next", "order-lr", 7);
    f.make_dead(head);
    REQUIRE(replay_applied(f, head, 1, kDefaultTtl));

    // The sender claims the replayed head and records the send intent; its process is then lost
    // (the claim runs out), as a killed server would leave it. The intent is the last write before
    // the send, so at most one call to the vendor can have been made for this generation.
    const auto rec = f.claim();
    REQUIRE(rec.id == head);
    CHECK(rec.generation == 2);
    CHECK(rec.attempt_no == 2);
    REQUIRE(rec.attempt_token.has_value());
    REQUIRE(f.store->record_send_intent(head, *rec.attempt_token, fence()).value());
    f.sql(
        "UPDATE outbound_request_store.request SET claim_expires_at = now() - interval '1 second' "
        "WHERE id = '" +
        head + "'");
    const auto counts = f.store->reclaim_expired(10, fence());
    REQUIRE(counts.has_value());
    CHECK(counts->ambiguous == 1);
    CHECK(counts->unsent == 0);
    CHECK(f.column(head, "state") == "needs_resolution");
    CHECK(f.column(head, "outcome_reason") == "claim_lost_after_intent");
    CHECK(f.column(head, "generation") == "2");
    CHECK(f.attempt_rows(head) == "1");

    // A further replay matches nothing, and the service says why from the state it reads.
    CHECK_FALSE(replay_applied(f, head, 2, kDefaultTtl));
    ServiceRig rig{*f.store};
    ReplayCommand command;
    command.id = head;
    command.expected_attempt_no = 2;
    command.preview_token = std::string(kPreviewTokenBytes, 'a');
    const auto refused = rig.service.replay(rig.actor, command);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().error == ResolutionError::WrongState);
    REQUIRE(refused.error().current_state.has_value());
    CHECK(*refused.error().current_state == S::NeedsResolution);
    CHECK(f.column(head, "state") == "needs_resolution");
    CHECK(f.column(head, "generation") == "2");
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].result == "denied");

    // The follower stays held behind the head, and nothing is claimed: one attempt for the
    // generation and no second one.
    const auto held = f.store->get(follower, RequestReadScope::all(), false);
    REQUIRE(held.has_value());
    REQUIRE(held->blocked_by.has_value());
    CHECK(*held->blocked_by == head);
    const auto none = f.store->claim_next(fence());
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());
    CHECK(f.attempt_rows(head) == "1");
}

TEST_CASE(
    "request store[pg]: a payload dropped while a replay waits on the row is not replayed and "
    "is told apart from a missing request",
    "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    Fixture f;
    const auto id = f.enqueue("k-drop-while-waiting");
    f.make_dead(id);
    REQUIRE_FALSE(f.store->payload_dropped(id).value());

    std::atomic<int> replay_result{-1}; // -1 running; 0 not applied; 1 applied; 100 + error
    // The replay's wait for the row is bounded at two seconds by the store, and nothing outside it
    // can lift that bound, so the connections the case needs are open before the replay starts and
    // only the poll, the holder's update and its commit run inside the window.
    Probe probe{f.db->dsn()};
    Joiner joiner; // declared before the hold: released first, then joined
    RowHold hold{f.db->dsn(), id};
    joiner.threads.emplace_back([&] {
        const auto out = f.store->replay_dead(id, 1, kDefaultTtl);
        replay_result.store(!out ? 100 + static_cast<int>(out.error()) : out->applied ? 1 : 0);
    });
    // The replay waits for the row, and has changed nothing.
    REQUIRE(lock_waiters_reach(probe, 1));
    CHECK(replay_result.load() == -1);
    // The retention pass's own update, made by the holder while it holds the row: the variables go
    // and the drop is stamped.
    hold.execute("UPDATE outbound_request_store.request SET variables = ''::bytea, "
                 "payload_dropped_at = now() WHERE id = '" +
                 id + "'");
    hold.release();
    joiner.join_all();

    // The replay read the row again after the wait: it found the drop and queued nothing. An
    // answer of 100 plus `Busy` means the machine took longer than the store's two second lock
    // bound between the replay starting to wait and the release.
    INFO("replay answer " << replay_result.load() << " (Busy is "
                          << 100 + static_cast<int>(Err::Busy) << ")");
    CHECK(replay_result.load() == 0);
    CHECK(f.column(id, "state") == "dead");
    CHECK(f.column(id, "generation") == "1");
    CHECK(f.column(id, "outcome_reason") == "rejected_by_vendor");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'pending'") ==
          "0");
    // The answer the service turns into payload_expired: the request is there and its payload is
    // not.
    CHECK(f.store->payload_dropped(id).value());
}

TEST_CASE("request store[pg]: a replay that waits on a held row past the lock bound is refused as "
          "busy and changes nothing, and an enqueue that waits behind it is not left stuck",
          "[pg][outbound_request][outbound_resolution][outbound_replay]") {
    Fixture f;
    const auto id = f.enqueue("k-held-past-bound");
    f.make_dead(id);
    const auto unrelated = f.new_request("k-unrelated-enqueue");

    using Clock = std::chrono::steady_clock;
    const auto since = [](Clock::time_point begin) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - begin).count();
    };
    std::atomic<int> replay_result{-1};  // -1 running; 0 not applied; 1 applied; 100 + error
    std::atomic<int> enqueue_result{-1}; // -1 running; 1 stored; 100 + error
    std::atomic<std::int64_t> replay_ms{-1};
    std::atomic<std::int64_t> enqueue_ms{-1};
    Probe probe{f.db->dsn()};
    Joiner joiner;
    RowHold hold{f.db->dsn(), id};
    joiner.threads.emplace_back([&] {
        const auto begin = Clock::now();
        const auto out = f.store->replay_dead(id, 1, kDefaultTtl);
        replay_ms.store(since(begin));
        replay_result.store(!out ? 100 + static_cast<int>(out.error()) : out->applied ? 1 : 0);
    });
    // The replay holds the enqueue lock and waits for the row.
    REQUIRE(lock_waiters_reach(probe, 1));
    joiner.threads.emplace_back([&] {
        const auto begin = Clock::now();
        const auto out = f.store->enqueue(unrelated);
        enqueue_ms.store(since(begin));
        enqueue_result.store(out ? 1 : 100 + static_cast<int>(out.error()));
    });
    // The enqueue waits for the enqueue lock that the replay holds, while the replay still waits
    // for the row: two sessions wait, one of them on an advisory lock. The replay's lock bound is
    // two seconds, so the second wait is seen within that time or not at all; if the replay has
    // answered first, the wait is given up and this fails, which means the machine was slower than
    // the store's own bound.
    REQUIRE(wait_for_value(probe,
                           "SELECT count(*) FILTER (WHERE wait_event = 'advisory') || '/' || "
                           "count(*) FROM pg_stat_activity WHERE datname = current_database() AND "
                           "wait_event_type = 'Lock'",
                           "1/2", &replay_result));
    CHECK(replay_result.load() == -1);
    // The store's own lock bound (two seconds) then ends the replay while the row is still held.
    const auto deadline = Clock::now() + std::chrono::seconds{20};
    while (replay_result.load() == -1 && Clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    REQUIRE(replay_result.load() != -1);
    CHECK(replay_result.load() == 100 + static_cast<int>(Err::Busy));
    // It was the lock bound that ended it, not the five second statement bound.
    CHECK(replay_ms.load() < 4500);
    CHECK(f.column(id, "state") == "dead");
    CHECK(f.column(id, "generation") == "1");
    CHECK(f.column(id, "outcome_reason") == "rejected_by_vendor");
    hold.release();
    joiner.join_all();

    // The other enqueue waited for the replay's enqueue lock, not for the held row. It was stored
    // when the replay ended, or refused as busy within its own two second bound; it is not stuck.
    const bool stored = enqueue_result.load() == 1;
    CHECK((stored || enqueue_result.load() == 100 + static_cast<int>(Err::Busy)));
    CHECK(enqueue_ms.load() < 4500);
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE caller_key = "
                  "'k-unrelated-enqueue'") == (stored ? "1" : "0"));
    // With the row free, the same replay applies.
    CHECK(replay_applied(f, id, 1, kDefaultTtl));
    CHECK(f.column(id, "state") == "pending");
}

namespace {

/// A deferred constraint trigger that raises at COMMIT after any UPDATE of a request row: the
/// statement matches and answers, and the commit then fails. The same shape as a connection lost
/// after the server committed and before it answered, which a test cannot cause directly: the
/// caller has seen the statement succeed and cannot tell whether the change was made.
void fail_commit_after_update(const Fixture& f) {
    f.sql("CREATE FUNCTION outbound_request_store.fail_commit() RETURNS trigger AS $$ BEGIN "
          "RAISE EXCEPTION 'commit refused'; END $$ LANGUAGE plpgsql");
    f.sql("CREATE CONSTRAINT TRIGGER fail_commit AFTER UPDATE ON outbound_request_store.request "
          "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION "
          "outbound_request_store.fail_commit()");
}

void allow_commit_again(const Fixture& f) {
    f.sql("DROP TRIGGER fail_commit ON outbound_request_store.request");
}

} // namespace

TEST_CASE("request store[pg]: a commit that fails after a replay matched is outcome_unknown and "
          "leaves the row as it was",
          "[pg][outbound_request][outbound_resolution][outbound_replay][outcome_unknown]") {
    Fixture f;
    const auto id = f.enqueue_ordered("k-replay-lost", "order-lost", 7);
    f.make_dead(id);
    const auto pending_before =
        f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "pending"}}).value();
    fail_commit_after_update(f);

    // The UPDATE matched and answered; the commit failed. That is not "failed": the change may
    // have been made, so the answer is its own and nothing is counted as entered.
    CHECK(error_of(f.store->replay_dead(id, 1, kDefaultTtl)) == Err::OutcomeUnknown);
    CHECK(f.column(id, "state") == "dead");
    CHECK(f.column(id, "generation") == "1");
    CHECK(f.column(id, "outcome_reason") == "rejected_by_vendor");
    CHECK(
        f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "pending"}}).value() ==
        pending_before);

    // A call that matches no row writes nothing, so no commit fails: its answer stays "not
    // applied", and a refused argument keeps its own name.
    const auto nothing = f.store->replay_dead(id, 2, kDefaultTtl);
    REQUIRE(nothing.has_value());
    CHECK_FALSE(nothing->applied);
    CHECK(error_of(f.store->replay_dead(id, 1, std::chrono::seconds{0})) == Err::BadTtl);

    // With the commit able to succeed again, the same call applies.
    allow_commit_again(f);
    CHECK(replay_applied(f, id, 1, kDefaultTtl));
    CHECK(f.column(id, "state") == "pending");
    CHECK(f.column(id, "generation") == "2");
}

TEST_CASE("request store[pg]: a commit that fails after a cancel or a resolve matched is "
          "outcome_unknown and leaves the row as it was",
          "[pg][outbound_request][outbound_resolution][outcome_unknown]") {
    Fixture f;
    // Each request is made ready before the trigger exists: its own set-up writes would fail.
    const auto again = f.needs_resolution("k-lost-again");
    const auto delivered = f.needs_resolution("k-lost-delivered");
    const auto abandon = f.needs_resolution("k-lost-abandon");
    for (const auto& id : {again, delivered, abandon})
        f.clear_owed(id);
    const auto pending = f.enqueue("k-lost-cancel");
    const auto head = f.store->head_of(pending, RequestReadScope::all());
    REQUIRE(head.has_value());
    fail_commit_after_update(f);

    CHECK(error_of(f.store->cancel(pending, head->state, head->attempt_no)) == Err::OutcomeUnknown);
    CHECK(error_of(f.store->resolve_send_again(again, 1, kDefaultTtl)) == Err::OutcomeUnknown);
    CHECK(error_of(f.store->resolve_delivered(delivered, 1, "REF")) == Err::OutcomeUnknown);
    CHECK(error_of(f.store->resolve_abandon(abandon, 1)) == Err::OutcomeUnknown);
    CHECK(f.column(pending, "state") == "pending");
    for (const auto& id : {again, delivered, abandon}) {
        CHECK(f.column(id, "state") == "needs_resolution");
        CHECK(f.column(id, "generation") == "1");
        CHECK(f.column(id, "external_ref").empty());
    }

    // A call that matches no row writes nothing, so no commit fails: not applied, not unknown.
    const auto nothing = f.store->resolve_abandon(abandon, 2);
    REQUIRE(nothing.has_value());
    CHECK_FALSE(nothing->applied);

    // With the commit able to succeed again, the same calls apply.
    allow_commit_again(f);
    CHECK(f.store->cancel(pending, head->state, head->attempt_no)->applied);
    CHECK(f.store->resolve_send_again(again, 1, kDefaultTtl)->applied);
    CHECK(f.store->resolve_delivered(delivered, 1, "REF")->applied);
    CHECK(f.store->resolve_abandon(abandon, 1)->applied);
}

TEST_CASE("resolution service[pg]: a cancel or a send again whose commit is not confirmed is "
          "outcome_unknown, with a failure row, one change and no second try",
          "[pg][outbound_request][outbound_resolution][outcome_unknown]") {
    Fixture f;
    const auto again = f.needs_resolution("k-svc-lost-again");
    f.clear_owed(again);
    const auto pending = f.enqueue("k-svc-lost-cancel");
    fail_commit_after_update(f);

    ServiceRig rig{*f.store};
    const auto cancelled = rig.service.cancel(rig.actor, pending, std::nullopt);
    REQUIRE_FALSE(cancelled.has_value());
    CHECK(cancelled.error().error == ResolutionError::OutcomeUnknown);
    CHECK(rig.backend.changes == 1);
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].action == kCancelAuditAction);
    CHECK(rig.rows[1].result == "failure");
    CHECK(rig.rows[1].detail.find(" reason=outcome_unknown") != std::string::npos);
    CHECK(f.column(pending, "state") == "pending");

    ServiceRig second{*f.store};
    ResolveCommand command;
    command.id = again;
    command.action = ResolveAction::SendAgain;
    command.expected_attempt_no = 1;
    command.confirm_duplicate_risk = true;
    const auto resent = second.service.resolve(second.actor, command);
    REQUIRE_FALSE(resent.has_value());
    CHECK(resent.error().error == ResolutionError::OutcomeUnknown);
    CHECK(second.backend.changes == 1);
    REQUIRE(second.rows.size() == 2);
    CHECK(second.rows[1].result == "failure");
    CHECK(second.rows[1].detail.find(" reason=outcome_unknown") != std::string::npos);
    CHECK(f.column(again, "state") == "needs_resolution");
    CHECK(f.column(again, "generation") == "1");

    // Read again, the request shows what the change did: nothing, so the same call applies.
    allow_commit_again(f);
    const auto retried = rig.service.cancel(rig.actor, pending, std::nullopt);
    REQUIRE(retried.has_value());
    CHECK_FALSE(retried->repeat);
    CHECK(retried->state == S::Cancelled);
}

TEST_CASE("request store: a store that did not open refuses the operator actions, the replay and "
          "the payload read included",
          "[outbound_request][outbound_resolution][outbound_replay]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const std::string id = "11111111-2222-3333-4444-555555555555";
    CHECK(error_of(store.cancel(id, S::Pending, 0)) == Err::Unavailable);
    CHECK(error_of(store.resolve_delivered(id, 1, "REF")) == Err::Unavailable);
    CHECK(error_of(store.resolve_send_again(id, 1, kDefaultTtl)) == Err::Unavailable);
    CHECK(error_of(store.resolve_abandon(id, 1)) == Err::Unavailable);
    CHECK(error_of(store.replay_dead(id, 1, kDefaultTtl)) == Err::Unavailable);
    // The closed check comes before the argument checks, so no argument is read as a refusal.
    CHECK(error_of(store.replay_dead("x", -1, std::chrono::seconds{0})) == Err::Unavailable);
    // The payload read is a read: it answers unavailable and counts the closed store.
    const auto reads_before = metrics
                                  .counter("yuzu_server_outbound_request_read_degrade_total",
                                           {{"reason", "store_not_open"}})
                                  .value();
    CHECK(error_of(store.payload_dropped(id)) == Err::Unavailable);
    CHECK(metrics
              .counter("yuzu_server_outbound_request_read_degrade_total",
                       {{"reason", "store_not_open"}})
              .value() == reads_before + 1.0);
}

TEST_CASE("request store[pg]: each resolve refuses a request that still owes the sender's outcome "
          "row, and takes it once the flag is cleared",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto delivered = f.needs_resolution("k-owed-delivered");
    const auto again = f.needs_resolution("k-owed-again");
    const auto abandon = f.needs_resolution("k-owed-abandon");
    for (const auto& id : {delivered, again, abandon})
        REQUIRE(f.column(id, "audit_owed") == "true");

    // The attempt number is the one the request holds: the refusal comes from the flag alone.
    const auto a = f.store->resolve_delivered(delivered, 1, "REF");
    const auto b = f.store->resolve_send_again(again, 1, kDefaultTtl);
    const auto c = f.store->resolve_abandon(abandon, 1);
    for (const auto& out : {a, b, c}) {
        REQUIRE(out.has_value());
        CHECK_FALSE(out->applied);
    }
    // Nothing changed: the state, the reason, the generation, the reference and the flag.
    for (const auto& id : {delivered, again, abandon}) {
        CHECK(f.column(id, "state") == "needs_resolution");
        CHECK(f.column(id, "outcome_reason") == "claim_lost_after_intent");
        CHECK(f.column(id, "generation") == "1");
        CHECK(f.column(id, "audit_owed") == "true");
    }
    CHECK(f.column(delivered, "external_ref").empty());
    CHECK(f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "delivered"}})
              .value() == 0);
    CHECK(f.metrics.counter("yuzu_server_outbound_requests_total", {{"state", "abandoned"}})
              .value() == 0);

    // Once the row is stored and the flag cleared, the same calls apply.
    for (const auto& id : {delivered, again, abandon})
        f.clear_owed(id);
    CHECK(f.store->resolve_delivered(delivered, 1, "REF")->applied);
    CHECK(f.store->resolve_send_again(again, 1, kDefaultTtl)->applied);
    CHECK(f.store->resolve_abandon(abandon, 1)->applied);
    CHECK(f.column(delivered, "state") == "delivered");
    CHECK(f.column(again, "state") == "pending");
    CHECK(f.column(abandon, "state") == "abandoned");
}

TEST_CASE("resolution service[pg]: a cancel of a request the sender settled after the first read "
          "stores the sender's row, then cancels",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.enqueue("k-race-cancel");
    const auto rec = f.claim();
    REQUIRE(rec.id == id);
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence()).value());

    ServiceRig rig{*f.store};
    // The service reads the request while it is being sent. Before its change the sender settles
    // it to retry_wait, which leaves the sender's own row owed.
    rig.backend.before_first_change = [&] {
        REQUIRE(f.store->settle(id, *rec.attempt_token, retry_wait_spec(), fence()).value());
    };
    const auto done = rig.service.cancel(rig.actor, id, std::nullopt);
    REQUIRE(done.has_value());
    CHECK(done->state == S::Cancelled);
    CHECK_FALSE(done->repeat);
    CHECK(rig.backend.changes == 2);
    CHECK(f.column(id, "state") == "cancelled");
    CHECK(f.column(id, "outcome_reason") == "operator_cancelled");
    CHECK(f.column(id, "audit_owed") == "false");

    // The rows: attempted, the sender's row for its attempt (state and reason as it left them),
    // then the cancel's success. No refusal row.
    REQUIRE(rig.rows.size() == 3);
    CHECK(rig.rows[0].action == kCancelAuditAction);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].action == "outbound.request.outcome");
    CHECK(rig.rows[1].result == "recorded");
    CHECK(rig.rows[1].detail.find("state=retry_wait") != std::string::npos);
    CHECK(rig.rows[1].detail.find("reason=upstream_unavailable") != std::string::npos);
    CHECK(rig.rows[1].detail.find("attempt=1") != std::string::npos);
    CHECK(rig.rows[2].action == kCancelAuditAction);
    CHECK(rig.rows[2].result == "success");
    CHECK(rig.count_rows(kCancelAuditAction, "denied") == 0);
}

TEST_CASE("resolution service[pg]: a cancel is applied when the sender stored its own row between "
          "the change and the fresh read",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.enqueue("k-race-cleared");
    const auto rec = f.claim();
    REQUIRE(rec.id == id);
    REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence()).value());

    ServiceRig rig{*f.store};
    rig.backend.before_first_change = [&] {
        REQUIRE(f.store->settle(id, *rec.attempt_token, retry_wait_spec(), fence()).value());
    };
    // The first cancel matches nothing (the row is owed); then the sender stores its row and
    // clears the flag, so the fresh read shows a request that is not owed and is still waiting.
    rig.backend.after_first_miss = [&] {
        REQUIRE(f.store->mark_audit_written(id, 1, f.column(id, "outcome_reason")).value());
    };
    const auto done = rig.service.cancel(rig.actor, id, std::nullopt);
    REQUIRE(done.has_value());
    CHECK(done->state == S::Cancelled);
    CHECK(rig.backend.changes == 2);
    CHECK(f.column(id, "state") == "cancelled");
    CHECK(f.column(id, "audit_owed") == "false");
    // The sender's row is the sender's to store, so the service wrote none and no refusal.
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].result == "success");
    CHECK(rig.count_rows(kCancelAuditAction, "denied") == 0);
}

TEST_CASE("resolution service[pg]: each resolve of a request whose claim was lost after the first "
          "read stores the sender's row first, one row per attempt",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    // Send again is last: the request it leaves `pending` is due at once and would be the one the
    // next claim took.
    for (const auto action :
         {ResolveAction::Delivered, ResolveAction::Abandon, ResolveAction::SendAgain}) {
        const std::string name{resolve_action_name(action)};
        INFO(name);
        const auto id = f.enqueue("k-race-" + name);
        const auto rec = f.claim();
        REQUIRE(rec.id == id);
        REQUIRE(f.store->record_send_intent(id, *rec.attempt_token, fence()).value());

        ServiceRig rig{*f.store};
        // The service reads the request while it is being sent (attempt 1). Before its change the
        // claim is lost after the send intent: the reclaim moves the request to needs_resolution
        // and leaves the sender's row owed.
        rig.backend.before_first_change = [&] {
            f.sql("UPDATE outbound_request_store.request SET claim_expires_at = now() - interval "
                  "'1 second' WHERE id = '" +
                  id + "'");
            const auto counts = f.store->reclaim_expired(10, fence());
            REQUIRE(counts.has_value());
            REQUIRE(counts->ambiguous == 1);
        };
        ResolveCommand command;
        command.id = id;
        command.action = action;
        command.expected_attempt_no = 1;
        command.confirm_duplicate_risk = action == ResolveAction::SendAgain;
        const auto done = rig.service.resolve(rig.actor, command);
        REQUIRE(done.has_value());
        CHECK(rig.backend.changes == 2);
        CHECK(f.column(id, "audit_owed") == "false");
        CHECK(f.column(id, "state") == (action == ResolveAction::Delivered   ? "delivered"
                                        : action == ResolveAction::SendAgain ? "pending"
                                                                             : "abandoned"));

        // attempted, the sender's row (the state and reason the claim loss left, not the
        // operator's), the resolve's success: one outcome row for the one attempt.
        REQUIRE(rig.rows.size() == 3);
        CHECK(rig.rows[0].result == "attempted");
        CHECK(rig.rows[1].action == "outbound.request.outcome");
        CHECK(rig.rows[1].detail.find("state=needs_resolution") != std::string::npos);
        CHECK(rig.rows[1].detail.find("reason=claim_lost_after_intent") != std::string::npos);
        CHECK(rig.rows[1].detail.find("attempt=1") != std::string::npos);
        CHECK(rig.rows[2].action == kResolveAuditAction);
        CHECK(rig.rows[2].result == "success");
        CHECK(rig.count_rows("outbound.request.outcome", "recorded") == 1);
        CHECK(rig.count_rows(kResolveAuditAction, "denied") == 0);
    }
    // After a send again no request is left `pending` with the flag set.
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.request WHERE state = 'pending' "
                  "AND audit_owed") == "0");
}

TEST_CASE("resolution service[pg]: a cancel of a request that is being sent is in_flight, not "
          "unavailable, even when it still carries an earlier attempt's flag",
          "[pg][outbound_request][outbound_resolution]") {
    Fixture f;
    const auto id = f.enqueue("k-sending-owed");
    const auto first = f.claim();
    REQUIRE(f.store->record_send_intent(id, *first.attempt_token, fence()).value());
    REQUIRE(f.store->settle(id, *first.attempt_token, retry_wait_spec(), fence()).value());
    REQUIRE(f.column(id, "audit_owed") == "true");
    // The claim does not take a retry_wait request that owes its row, so a request that is being
    // sent and still carries the first attempt's flag cannot come from the sender's own writes.
    // The one way left is a pending request that carries the flag (a row from before the claim
    // guard, or one edited by hand), which the claim takes: the service's branch for a request
    // that is being sent stays reachable from it, and this case covers that branch.
    const auto none = f.store->claim_next(fence());
    REQUIRE(none.has_value());
    REQUIRE_FALSE(none->has_value());
    f.sql("UPDATE outbound_request_store.request SET state = 'pending', next_attempt_at = now() "
          "WHERE id = '" +
          id + "'");
    const auto second = f.claim();
    REQUIRE(second.id == id);
    REQUIRE(second.attempt_no == 2);
    REQUIRE(f.column(id, "state") == "sending");
    REQUIRE(f.column(id, "audit_owed") == "true");

    ServiceRig rig{*f.store};
    const auto refused = rig.service.cancel(rig.actor, id, std::nullopt);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().error == ResolutionError::InFlight);
    REQUIRE(refused.error().current_state.has_value());
    CHECK(*refused.error().current_state == S::Sending);
    // Nothing was changed and no owed row was built or stored.
    CHECK(f.column(id, "state") == "sending");
    CHECK(f.column(id, "attempt_no") == "2");
    CHECK(f.column(id, "audit_owed") == "true");
    CHECK(f.column(id, "attempt_token") == *second.attempt_token);
    REQUIRE(rig.rows.size() == 2);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[1].result == "denied");
    CHECK(rig.count_rows("outbound.request.outcome", "recorded") == 0);
    CHECK(rig.count_rows(kCancelAuditAction, "failure") == 0);
}

// --- an owed row and the sweep of an overdue check
// ------------------------------------------------

namespace {

SettleSpec check_settle(ProbeStep step, std::string reason, std::chrono::seconds delay) {
    SettleSpec spec;
    spec.to = S::NeedsResolution;
    spec.result = reason;
    spec.reason = std::move(reason);
    spec.probe = step;
    spec.probe_delay = delay;
    return spec;
}

/// A request whose unclear send opened a check, whose check asked again (reason probe_retry) and
/// whose outcome row for that is still owed; the attempt number is 2 and the check is open.
std::string owing_check(Fixture& f, const std::string& key) {
    const auto id = f.enqueue(key);
    const auto sent = f.claim();
    REQUIRE(sent.id == id);
    REQUIRE(f.store->record_send_intent(id, *sent.attempt_token, fence(), std::chrono::seconds{60})
                .value());
    REQUIRE(f.store
                ->settle(id, *sent.attempt_token,
                         check_settle(ProbeStep::Open, "ambiguous_send", std::chrono::seconds{60}),
                         fence())
                .value());
    f.clear_owed(id);
    f.sql("UPDATE outbound_request_store.request SET probe_next_at = now() - interval '1 second' "
          "WHERE id = '" +
          id + "'");
    const auto check = f.claim();
    REQUIRE(check.id == id);
    REQUIRE(check.claim_is_probe);
    REQUIRE(f.store->record_send_intent(id, *check.attempt_token, fence()).value());
    REQUIRE(f.store
                ->settle(id, *check.attempt_token,
                         check_settle(ProbeStep::Again, "probe_retry", std::chrono::seconds{30}),
                         fence())
                .value());
    REQUIRE(f.column(id, "audit_owed") == "true");
    REQUIRE(f.column(id, "outcome_reason") == "probe_retry");
    REQUIRE(f.column(id, "attempt_no") == "2");
    return id;
}

} // namespace

TEST_CASE("resolution service[pg]: an owed row whose check is swept before its flag clear is "
          "written again for the reason the request holds now",
          "[pg][outbound_request][outbound_resolution][outbound_probe]") {
    const bool sweep = GENERATE(true, false);
    INFO("the sweep runs between the owed row and its flag clear: " << sweep);
    Fixture f;
    const auto id = owing_check(f, "k-swept");
    ServiceRig rig{*f.store};
    if (sweep) {
        rig.backend.before_mark = [&] {
            f.sql("UPDATE outbound_request_store.request SET probe_deadline = now() - interval '1 "
                  "second', probe_next_at = now() - interval '2 seconds' WHERE id = '" +
                  id + "'");
            const auto ended = f.store->end_overdue_probes(10, fence());
            REQUIRE(ended.has_value());
            CHECK(*ended == 1);
        };
    }
    ResolveCommand command;
    command.id = id;
    command.action = ResolveAction::Delivered;
    command.expected_attempt_no = 2;
    const auto done = rig.service.resolve(rig.actor, command);
    REQUIRE(done.has_value());
    CHECK(f.column(id, "state") == "delivered");
    CHECK(f.column(id, "audit_owed") == "false");
    CHECK(f.column(id, "probe_deadline IS NULL") == "true");

    // The sender's row for probe_retry; with the sweep, a second one for probe_timed_out, because
    // the first clear found another reason and left the flag set (the change then matched
    // nothing). The operator's change is made once the flag is clear, never over an owed row.
    std::vector<std::string> owed_rows;
    for (const auto& row : rig.rows) {
        if (row.action == "outbound.request.outcome")
            owed_rows.push_back(row.detail);
    }
    REQUIRE(owed_rows.size() == (sweep ? 2U : 1U));
    CHECK(owed_rows[0].find("reason=probe_retry") != std::string::npos);
    if (sweep)
        CHECK(owed_rows[1].find("reason=probe_timed_out") != std::string::npos);
    CHECK(rig.backend.changes == (sweep ? 2 : 1));
}
