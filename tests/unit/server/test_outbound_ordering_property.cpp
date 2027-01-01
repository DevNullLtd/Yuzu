/**
 * test_outbound_ordering_property.cpp -- PR 2.3 (outbound REST engine): the ordering rule of the
 * request store under random fault schedules. Yuzu does not start sending a keyed request until
 * every earlier request of its key (same connection, same submitter) has ended; `dead` and
 * `needs_resolution` hold the key until an operator acts or, for an unclear class C send, until
 * its check finds the record and ends it `delivered`, and retention never removes a keyed
 * `dead` request that holds its key. Arrival order at the vendor while an earlier ambiguous
 * attempt may still be in flight is not promised and is not tested here.
 *
 * One schedule is a seeded random walk over the store's public writes: submit, claim (sometimes
 * with a connection held back), send intent, settle to each outcome, a crash (the claim is made
 * to expire and the store reclaims it), a settle by a former token, expiry, the operator's cancel,
 * the three resolutions, the reconciler's pass and a retention pass with the database's rows aged
 * past every window. A settle to retry_wait leaves the attempt's outcome audit row owed: the model
 * stores the sender's row at once (and clears the flag) in some schedules and leaves it owed in
 * the others, where the request is not claimed again until the reconciler's step, a cancel or the
 * final drain stores the row.
 * A model of the requests in the test is advanced with each step and compared with the table
 * after it. The safety rule is checked on every successful claim, against the model and against
 * a query of the table: every earlier request of the claimed request's connection, submitter and
 * key is delivered, cancelled, expired or abandoned. The model also says which requests the claim
 * may take, so a claim that returns nothing while the model has one is a failure too. A keyed
 * `dead` request is never deleted and never loses its payload before an operator releases it.
 * Liveness is checked at the end: every held key is released, the queue is drained and every
 * request is in an ended state.
 *
 * The seed of a schedule is printed with a failure. YUZU_ORDERING_SEED=<n> replays that one
 * schedule; YUZU_ORDERING_SCHEDULES=<n> changes how many run (default 200).
 *
 * The [pg] case skips when YUZU_TEST_POSTGRES_DSN is unset and fails when it is set but broken
 * (docs/postgres-store-playbook.md section 7). The checker's own cases need no database.
 */
#include "outbound_request_retention.hpp"
#include "outbound_request_store.hpp"

#include "outbound_request_support.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::test::cancel_now;
using namespace std::chrono_literals;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using S = RequestState;

namespace {

constexpr const char* kLock = "server_background_leader";
constexpr std::int64_t kEpoch = 100;
constexpr int kDefaultSchedules = 200;
constexpr int kStepsPerSchedule = 60;
constexpr std::int64_t kConnections[] = {7, 8};
constexpr const char* kSubmitters[] = {"alice", "bob"};
constexpr const char* kKeys[] = {"order-a", "order-b", "order-c"};

LeaderFence fence() {
    return LeaderFence{kLock, kEpoch};
}

/// A failed check of a schedule: carries the reason; the schedule's runner adds the seed.
struct Violation : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] void fail(const std::string& why) {
    throw Violation{why};
}

void expect(bool ok, const std::string& why) {
    if (!ok)
        fail(why);
}

/// The value of a store answer, or a failure of the schedule when the store refused.
template <class T, class E> const T& need(const std::expected<T, E>& answer, const char* what) {
    if (!answer)
        fail(std::string{what} + ": the store answered an error");
    return *answer;
}

// --- the model -------------------------------------------------------------------------------

/// The model of one request. `seq` is the position among keyed requests (submission order, which
/// is commit order here because the schedule is one thread).
struct Row {
    std::string id;
    std::int64_t connection = 0;
    std::string submitter;
    std::optional<std::string> key;
    std::int64_t seq = 0;
    S state = S::Pending;
    std::optional<std::string> token; ///< the current claim's token, while sending
    bool intent = false;              ///< the current claim has recorded its send intent
    std::int32_t attempt_no = 0;
    bool due = true; ///< next_attempt_at has passed
    /// A settle to retry_wait left the attempt's outcome audit row owed and nothing has stored it:
    /// the store does not claim the request until it is stored.
    bool owed = false;
    bool deleted = false;
};

/// A state in which a request holds its key (spelled here on its own, not read from the store).
bool holds_key(S s) {
    switch (s) {
    case S::Pending:
    case S::Sending:
    case S::RetryWait:
    case S::NeedsResolution:
    case S::Dead:
        return true;
    case S::Delivered:
    case S::Cancelled:
    case S::Expired:
    case S::Abandoned:
        return false;
    default:
        return true;
    }
}

/// A state a request must be in before a later request of its key may be claimed.
bool has_ended(S s) {
    return s == S::Delivered || s == S::Cancelled || s == S::Expired || s == S::Abandoned;
}

bool same_scope(const Row& a, const Row& b) {
    return a.key && b.key && a.connection == b.connection && a.submitter == b.submitter &&
           *a.key == *b.key;
}

/// The earliest request of `row`'s scope that is earlier than it and has not ended, or null.
const Row* earlier_unended(const std::vector<Row>& rows, const Row& row) {
    const Row* found = nullptr;
    for (const Row& other : rows) {
        if (other.deleted || !same_scope(other, row) || other.seq >= row.seq ||
            has_ended(other.state))
            continue;
        if (!found || other.seq < found->seq)
            found = &other;
    }
    return found;
}

/// Whether the claim may take `row`, by the rule in the header of the store: pending or
/// retry_wait, due, not a retry_wait request that still owes its outcome audit row, its connection
/// not held back and with no request sending, and, for a keyed request, no earlier request of its
/// scope in a state that holds the key.
bool claimable(const std::vector<Row>& rows, const Row& row,
               const std::vector<std::int64_t>& excluded) {
    if (row.deleted || (row.state != S::Pending && row.state != S::RetryWait) || !row.due)
        return false;
    if (row.state == S::RetryWait && row.owed)
        return false;
    if (std::find(excluded.begin(), excluded.end(), row.connection) != excluded.end())
        return false;
    for (const Row& other : rows)
        if (!other.deleted && other.connection == row.connection && other.state == S::Sending)
            return false;
    if (row.key)
        for (const Row& other : rows)
            if (!other.deleted && same_scope(other, row) && other.seq < row.seq &&
                holds_key(other.state))
                return false;
    return true;
}

std::set<std::string> claimable_ids(const std::vector<Row>& rows,
                                    const std::vector<std::int64_t>& excluded) {
    std::set<std::string> ids;
    for (const Row& row : rows)
        if (claimable(rows, row, excluded))
            ids.insert(row.id);
    return ids;
}

// --- the database ----------------------------------------------------------------------------

/// One plain connection for the test's own SQL.
class Db {
public:
    explicit Db(const std::string& dsn) : conn_{PQconnectdb(dsn.c_str())} {
        if (PQstatus(conn_.get()) != CONNECTION_OK)
            fail("the test's SQL connection did not open");
    }
    void exec(const std::string& sql) const {
        PgResult res{PQexec(conn_.get(), sql.c_str())};
        if (!res.ok())
            fail("SQL failed: " + sql + " -> " + PQerrorMessage(conn_.get()));
    }
    [[nodiscard]] std::vector<std::vector<std::string>> rows(const std::string& sql) const {
        PgResult res{PQexec(conn_.get(), sql.c_str())};
        if (!res.ok())
            fail("SQL failed: " + sql + " -> " + PQerrorMessage(conn_.get()));
        std::vector<std::vector<std::string>> out;
        for (int r = 0; r < PQntuples(res.get()); ++r) {
            std::vector<std::string> line;
            for (int c = 0; c < PQnfields(res.get()); ++c)
                line.emplace_back(PQgetvalue(res.get(), r, c));
            out.push_back(std::move(line));
        }
        return out;
    }
    [[nodiscard]] std::string scalar(const std::string& sql) const {
        const auto out = rows(sql);
        return out.empty() || out[0].empty() ? std::string{} : out[0][0];
    }

private:
    PgConn conn_;
};

void setup_template(const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    OutboundRequestStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("outboundorderprop template: store failed to migrate");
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
        throw std::runtime_error("outboundorderprop template: leader_state not made");
}

yuzu::test::PgTestTemplate property_tpl{"outboundorderprop", &setup_template};

/// One database, pool, store and retention for every schedule; reset() empties the tables.
struct Env {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundRequestStore> store;
    std::unique_ptr<OutboundRequestRetention> retention;
    std::optional<Db> sql;

    Env() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(property_tpl);
        INFO("fixture status (blank == database came up OK): " << db->error());
        REQUIRE(db->available());
        pool.emplace(PgPool::Options{.conninfo = db->dsn(), .size = 8});
        REQUIRE(pool->valid());
        store = std::make_unique<OutboundRequestStore>(*pool);
        REQUIRE(store->is_open());
        store->set_metrics(&metrics);
        retention = std::make_unique<OutboundRequestRetention>(*pool, *store);
        retention->set_metrics(&metrics);
        sql.emplace(db->dsn());
    }

    void reset() const {
        sql->exec("TRUNCATE outbound_request_store.attempt, outbound_request_store.request, "
                  "outbound_request_store.dedup_tombstone");
        sql->exec("DELETE FROM outbound_request_store.retention_meta");
    }
};

// --- one schedule ----------------------------------------------------------------------------

struct FormerToken {
    std::string id;
    std::string token;
};

class Schedule {
public:
    Schedule(Env& env, std::uint64_t seed) : env_{env}, seed_{seed}, rng_{seed} {}

    /// Runs the schedule: nullopt when every check held, else the failure and the steps before it.
    std::optional<std::string> run() {
        try {
            for (int i = 0; i < kStepsPerSchedule; ++i) {
                step_ = i;
                one_step();
                compare_with_table();
            }
            step_ = kStepsPerSchedule;
            note("end of the random steps");
            check_position_order();
            drain();
            compare_with_table();
            return std::nullopt;
        } catch (const Violation& v) {
            return describe(v.what());
        } catch (const std::exception& e) {
            return describe(std::string{"unexpected exception: "} + e.what());
        }
    }

    [[nodiscard]] std::size_t requests() const { return rows_.size(); }

private:
    Env& env_;
    std::uint64_t seed_;
    std::mt19937_64 rng_;
    std::vector<Row> rows_;
    std::vector<FormerToken> former_;
    std::vector<std::string> trace_;
    std::int64_t next_seq_ = 0;
    int next_name_ = 0;
    int step_ = 0;

    std::size_t rnd(std::size_t n) { return static_cast<std::size_t>(rng_() % n); }

    void note(const std::string& line) {
        trace_.push_back("step " + std::to_string(step_) + ": " + line);
    }

    [[nodiscard]] std::string describe(const std::string& why) const {
        std::string out = "ordering property failed, seed " + std::to_string(seed_) +
                          " (replay with YUZU_ORDERING_SEED=" + std::to_string(seed_) + "), step " +
                          std::to_string(step_) + ": " + why + "\nsteps so far:";
        const std::size_t from = trace_.size() > 40 ? trace_.size() - 40 : 0;
        for (std::size_t i = from; i < trace_.size(); ++i)
            out += "\n  " + trace_[i];
        return out;
    }

    static std::string brief(const std::string& id) { return id.substr(0, 8); }

    Row* find(const std::string& id) {
        for (Row& r : rows_)
            if (r.id == id)
                return &r;
        return nullptr;
    }

    template <class Pred> Row* pick_row(Pred pred) {
        std::vector<Row*> candidates;
        for (Row& r : rows_)
            if (!r.deleted && pred(r))
                candidates.push_back(&r);
        return candidates.empty() ? nullptr : candidates[rnd(candidates.size())];
    }

    void one_step() {
        // Weights: submit 30, claim 18, settle 16, crash 4, stale settle 4, expiry 4, cancel 6,
        // resolve 6, time passes 4, reconciler 4, retention 3.
        const std::size_t roll = rnd(99);
        if (roll < 30)
            step_submit();
        else if (roll < 48)
            step_claim();
        else if (roll < 64)
            step_settle();
        else if (roll < 68)
            step_crash();
        else if (roll < 72)
            step_stale_settle();
        else if (roll < 76)
            step_expire();
        else if (roll < 82)
            step_cancel();
        else if (roll < 88)
            step_resolve();
        else if (roll < 92)
            step_time_passes();
        else if (roll < 96)
            step_reconcile();
        else
            step_retention();
    }

    // --- the writes ---------------------------------------------------------------------------

    std::string enqueue(std::int64_t connection, const std::string& submitter,
                        const std::optional<std::string>& ordering, const std::string& caller) {
        NewRequest r;
        r.connection_id = connection;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest = *sha256_bytes("pack-bytes");
        r.definition_id = "create_record";
        r.submitter = submitter;
        r.namespace_key = *namespace_key(submitter, connection, "create_record");
        r.caller_key = caller;
        r.ordering_key = ordering;
        std::optional<std::string_view> ordering_view;
        if (ordering)
            ordering_view = std::string_view{*ordering};
        r.payload_digest = *payload_digest("example_api", 1, r.pack_digest, "create_record",
                                           connection, 4, "payload-" + caller, ordering_view);
        r.variables = std::string{"\0\0\0\1x", 5} + caller;
        r.body_bytes = 10;
        const auto out = env_.store->enqueue(r);
        return need(out, "enqueue").id;
    }

    void step_submit() {
        // Half of the requests go to one hot scope, so a key often has several requests.
        std::int64_t connection = kConnections[0];
        std::string submitter = kSubmitters[0];
        std::optional<std::string> key = std::string{kKeys[0]};
        if (rnd(2) == 0) {
            connection = kConnections[rnd(2)];
            submitter = kSubmitters[rnd(2)];
            key = rnd(10) < 3 ? std::nullopt : std::optional<std::string>{kKeys[rnd(3)]};
        }
        const std::string caller = "req-" + std::to_string(next_name_++);
        Row row;
        row.id = enqueue(connection, submitter, key, caller);
        row.connection = connection;
        row.submitter = submitter;
        row.key = key;
        if (key)
            row.seq = ++next_seq_;
        if (rnd(100) < 15) {
            env_.sql->exec("UPDATE outbound_request_store.request SET next_attempt_at = now() + "
                           "interval '1 hour' WHERE id = '" +
                           row.id + "'");
            row.due = false;
        }
        note("submit " + brief(row.id) + " conn " + std::to_string(connection) + " " + submitter +
             " key " + (key ? *key : std::string{"-"}) + (row.due ? "" : " (not due)"));
        rows_.push_back(std::move(row));
    }

    /// One claim: the claimed row of the model, or null when nothing was claimed. Every check of
    /// the safety rule is here.
    Row* claim_one(const std::vector<std::int64_t>& excluded) {
        const auto want = claimable_ids(rows_, excluded);
        const auto got = env_.store->claim_next(fence(), kClaimTtl, excluded);
        if (!need(got, "claim_next").has_value()) {
            if (!want.empty())
                fail("the claim returned nothing but the model has a request it may take: " +
                     brief(*want.begin()));
            return nullptr;
        }
        const RequestRecord& rec = **got;
        Row* row = find(rec.id);
        expect(row != nullptr, "the claim returned a request the schedule never made");
        // Safety, in the model: every earlier request of the scope has ended.
        if (const Row* blocker = earlier_unended(rows_, *row))
            fail("SAFETY: " + brief(rec.id) + " was claimed while the earlier " +
                 brief(blocker->id) + " of its key is " + std::string{state_name(blocker->state)});
        // Safety, in the table.
        if (rec.ordering_key) {
            expect(rec.ordering_seq.has_value(), "a keyed claim has no position");
            const std::string blocking = env_.sql->scalar(
                "SELECT count(*) FROM outbound_request_store.request WHERE connection_id = " +
                std::to_string(rec.connection_id) + " AND submitter = '" + rec.submitter +
                "' AND ordering_key = '" + *rec.ordering_key + "' AND ordering_seq < " +
                std::to_string(*rec.ordering_seq) +
                " AND state NOT IN ('delivered','cancelled','expired','abandoned')");
            expect(blocking == "0",
                   "SAFETY: " + brief(rec.id) + " was claimed while " + blocking +
                       " earlier request(s) of its key in the table had not ended");
        }
        expect(!rec.audit_owed, "SAFETY: " + brief(rec.id) +
                                    " was claimed while it still owed its earlier attempt's row");
        expect(want.count(rec.id) == 1, "the claim took " + brief(rec.id) +
                                            ", which the model holds back (state " +
                                            std::string{state_name(row->state)} + ")");
        expect(rec.attempt_no == row->attempt_no + 1, "the claim's attempt number is not the next");
        expect(rec.attempt_token.has_value(), "the claim has no token");
        row->state = S::Sending;
        row->token = rec.attempt_token;
        row->intent = false;
        row->attempt_no = rec.attempt_no;
        return row;
    }

    void step_claim() {
        std::vector<std::int64_t> excluded;
        if (rnd(100) < 20)
            excluded.push_back(kConnections[rnd(2)]);
        Row* row = claim_one(excluded);
        note(std::string{"claim"} + (excluded.empty() ? "" : " (connection held back)") + " -> " +
             (row ? brief(row->id) : std::string{"nothing"}));
    }

    void send_intent(Row& row) {
        if (row.intent)
            return;
        expect(need(env_.store->record_send_intent(row.id, *row.token, fence()), "send intent"),
               "the send intent of the current claim was refused");
        row.intent = true;
    }

    static SettleSpec settle_spec(S to, const std::string& reason,
                                  std::chrono::seconds delay = 0s) {
        SettleSpec s;
        s.to = to;
        s.result = reason;
        s.reason = reason;
        s.delay = delay;
        if (to == S::Delivered)
            s.external_ref = "vendor-ref";
        return s;
    }

    void end_claim(Row& row, S to, std::chrono::seconds delay) {
        former_.push_back({row.id, *row.token});
        row.state = to;
        row.token.reset();
        row.intent = false;
        row.due = to == S::RetryWait && delay.count() == 0;
    }

    void settle_delivered(Row& row) {
        send_intent(row);
        expect(need(env_.store->settle(row.id, *row.token, settle_spec(S::Delivered, "delivered"),
                                       fence()),
                    "settle"),
               "the settle of the current claim was refused");
        end_claim(row, S::Delivered, 0s);
    }

    void step_settle() {
        Row* row = pick_row([](const Row& r) { return r.state == S::Sending; });
        if (!row) {
            note("settle: no request is sending");
            return;
        }
        const std::chrono::seconds delay = rnd(2) == 0 ? 0s : 3600s;
        if (!row->intent && rnd(100) < 30) {
            // Nothing was sent: the claim is given back, or ended dead.
            ReleaseSpec give;
            const bool dead = rnd(100) < 15;
            give.to = dead ? S::Dead : S::RetryWait;
            give.reason = dead ? "refused_before_send" : "connection_paused";
            give.delay = dead ? 0s : delay;
            expect(need(env_.store->release_unsent(row->id, *row->token, give, fence()),
                        "release_unsent"),
                   "the release of the current claim was refused");
            end_claim(*row, give.to, give.delay);
            note("release unsent " + brief(row->id) + " -> " + std::string{state_name(give.to)});
            return;
        }
        send_intent(*row);
        const std::size_t roll = rnd(100);
        SettleSpec spec;
        if (roll < 40)
            spec = settle_spec(S::Delivered, "delivered");
        else if (roll < 55)
            spec = settle_spec(S::RetryWait, "throttled", delay);
        else if (roll < 65)
            spec = settle_spec(S::RetryWait, "not_sent", delay);
        else if (roll < 85)
            spec = settle_spec(S::NeedsResolution, "ambiguous_send");
        else
            spec = settle_spec(S::Dead, "rejected_by_vendor");
        expect(need(env_.store->settle(row->id, *row->token, spec, fence()), "settle"),
               "the settle of the current claim was refused");
        end_claim(*row, spec.to, spec.delay);
        if (spec.to == S::RetryWait) {
            // The settle left the attempt's row owed. In some schedules the sender stores it and
            // clears the flag at once (the usual case); in the others the audit store is down and
            // the request waits, owed, for the reconciler.
            if (rnd(100) < 60)
                clear_owed_flag(*row);
            else
                row->owed = true;
        }
        note("settle " + brief(row->id) + " -> " + std::string{state_name(spec.to)} +
             (row->owed ? " (its outcome row is owed)" : ""));
    }

    void step_crash() {
        Row* row = pick_row([](const Row& r) { return r.state == S::Sending; });
        if (!row) {
            note("crash: no request is sending");
            return;
        }
        if (rnd(2) == 0)
            send_intent(*row);
        env_.sql->exec("UPDATE outbound_request_store.request SET claim_expires_at = now() - "
                       "interval '1 second' WHERE id = '" +
                       row->id + "'");
        const auto counts = need(env_.store->reclaim_expired(100, fence()), "reclaim_expired");
        expect(counts.unsent + counts.ambiguous == 1,
               "the reclaim took back " + std::to_string(counts.unsent + counts.ambiguous) +
                   " claims, not the one that expired");
        expect(row->intent ? counts.ambiguous == 1 : counts.unsent == 1,
               "the reclaim sent the crashed claim to the wrong state");
        end_claim(*row, row->intent ? S::NeedsResolution : S::RetryWait, 0s);
        note("crash " + brief(row->id) + " -> " + std::string{state_name(row->state)});
    }

    void step_stale_settle() {
        if (former_.empty()) {
            note("stale settle: no former token yet");
            return;
        }
        const FormerToken& old = former_[rnd(former_.size())];
        const auto answer =
            env_.store->settle(old.id, old.token, settle_spec(S::Delivered, "delivered"), fence());
        expect(need(answer, "stale settle") == false,
               "a settle by a former token of " + brief(old.id) + " was accepted");
        (void)need(env_.store->record_late_result(old.id, old.token, "late_result"),
                   "record_late_result");
        note("stale settle " + brief(old.id) + " refused");
    }

    void step_expire() {
        Row* row =
            pick_row([](const Row& r) { return r.state == S::Pending || r.state == S::RetryWait; });
        if (!row) {
            note("expire: nothing is waiting");
            return;
        }
        env_.sql->exec("UPDATE outbound_request_store.request SET created_at = now() - interval "
                       "'1 hour', expires_at = now() - interval '1 second' WHERE id = '" +
                       row->id + "'");
        const auto ids = need(env_.store->expire_due(100), "expire_due");
        expect(ids.size() == 1 && ids[0] == row->id,
               "expire_due did not expire exactly " + brief(row->id));
        row->state = S::Expired;
        note("expire " + brief(row->id));
    }

    /// The sender's outcome row of the request's last attempt is stored and its flag cleared, which
    /// the store's cancel and resolves require: none of them matches a request that still owes
    /// that row. In production the sender's own write or the reconciler clears the flag, and the
    /// resolution service writes the owed row first; this model calls the store directly, so it
    /// clears the flag the same way (false from the store means nothing was owed).
    void clear_owed_flag(Row& row) {
        // The flag clears only while the request holds the reason the row is built from, which
        // here is the reason it holds now ("none" when it holds none: nothing is owed then).
        const auto stored =
            need(env_.store->get(row.id, RequestReadScope::all(), false), "get");
        (void)need(env_.store->mark_audit_written(row.id, row.attempt_no,
                                                  stored.outcome_reason.value_or("none")),
                   "mark_audit_written");
        row.owed = false;
    }

    /// The reconciler's pass: one request that owes its outcome row has it stored and its flag
    /// cleared, so the sender may claim it again.
    void step_reconcile() {
        Row* row = pick_row([](const Row& r) { return r.owed; });
        if (!row) {
            note("reconcile: no request owes its row");
            return;
        }
        clear_owed_flag(*row);
        note("reconcile " + brief(row->id));
    }

    void step_cancel() {
        Row* row = rnd(100) < 70 ? pick_row([](const Row& r) {
            return r.state == S::Pending || r.state == S::RetryWait || r.state == S::Dead;
        })
                                 : pick_row([](const Row&) { return true; });
        if (!row) {
            note("cancel: no request");
            return;
        }
        // A waiting request is cancelled; a keyed dead one is released; nothing else matches.
        const bool expected = row->state == S::Pending || row->state == S::RetryWait ||
                              (row->state == S::Dead && row->key.has_value());
        clear_owed_flag(*row);
        const auto out = need(cancel_now(*env_.store, row->id), "cancel");
        expect(out.applied == expected, "cancel of " + brief(row->id) + " in state " +
                                            std::string{state_name(row->state)} +
                                            (row->key ? " (keyed)" : " (unkeyed)") +
                                            (expected ? " was refused" : " applied"));
        if (out.applied) {
            expect(out.state_after == S::Cancelled, "cancel did not end in cancelled");
            row->state = S::Cancelled;
            row->token.reset();
        }
        note("cancel " + brief(row->id) + (out.applied ? " applied" : " refused"));
    }

    void step_resolve() {
        Row* row = pick_row([](const Row& r) { return r.state == S::NeedsResolution; });
        if (!row) {
            note("resolve: nothing needs resolution");
            return;
        }
        const std::size_t roll = rnd(3);
        clear_owed_flag(*row);
        TransitionOutcome out;
        S to = S::Delivered;
        if (roll == 0) {
            out = need(env_.store->resolve_delivered(row->id, row->attempt_no, "operator-ref"),
                       "resolve_delivered");
        } else if (roll == 1) {
            to = S::Pending;
            out = need(env_.store->resolve_send_again(row->id, row->attempt_no, 3600s),
                       "resolve_send_again");
        } else {
            to = S::Abandoned;
            out = need(env_.store->resolve_abandon(row->id, row->attempt_no), "resolve_abandon");
        }
        expect(out.applied, "the resolution of " + brief(row->id) + " was refused");
        row->state = to;
        row->token.reset();
        row->intent = false;
        row->due = true; // send again is due now
        note("resolve " + brief(row->id) + " -> " + std::string{state_name(to)});
    }

    void step_time_passes() {
        env_.sql->exec("UPDATE outbound_request_store.request SET next_attempt_at = now() - "
                       "interval '1 second' WHERE state IN ('pending','retry_wait')");
        for (Row& row : rows_)
            if (!row.deleted && (row.state == S::Pending || row.state == S::RetryWait))
                row.due = true;
        note("every waiting request is due");
    }

    void step_retention() {
        // A fresh request that ended just now, so the passes find a survivor and do not decline
        // as a would-wipe; it is not one of the model's requests.
        const std::string survivor =
            enqueue(9, "survivor", std::nullopt, "survivor-" + std::to_string(next_name_++));
        env_.sql->exec("UPDATE outbound_request_store.request SET state = 'delivered', "
                       "outcome_reason = 'ended', attempt_token = NULL, claim_expires_at = NULL, "
                       "audit_owed = false, submit_audit_owed = false, updated_at = now() WHERE "
                       "id = '" +
                       survivor + "'");
        // The clock moves past every window: every ended request last changed 400 days ago and
        // owes no audit row.
        env_.sql->exec("UPDATE outbound_request_store.request SET audit_owed = false, "
                       "submit_audit_owed = false, created_at = now() - interval '401 days', "
                       "updated_at = now() - interval '400 days' WHERE state IN "
                       "('delivered','dead','cancelled','expired','abandoned') AND caller_key NOT "
                       "LIKE 'survivor-%'");
        env_.sql->exec(
            "INSERT INTO outbound_request_store.retention_meta (key, value) VALUES "
            "('payload_prune_settled', '1'), ('request_prune_settled', '1'), "
            "('payload_prune_anchor', (EXTRACT(EPOCH FROM now()) * 1000)::bigint::text), "
            "('request_prune_anchor', (EXTRACT(EPOCH FROM now()) * 1000)::bigint::text) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value");
        expect(env_.retention->run_payload_pass() >= 0, "the payload pass failed");
        expect(env_.retention->run_request_pass() >= 0, "the request pass failed");
        // What the passes may remove: every ended request, a dead one without a key included;
        // not a dead one that holds its key.
        std::size_t removed = 0;
        for (Row& row : rows_) {
            if (row.deleted)
                continue;
            const bool ended = has_ended(row.state) || (row.state == S::Dead && !row.key);
            if (ended) {
                row.deleted = true;
                ++removed;
            }
        }
        note("retention pass, " + std::to_string(removed) + " ended request(s) removed");
    }

    // --- the comparison with the table ---------------------------------------------------------

    void compare_with_table() {
        const auto table = env_.sql->rows(
            "SELECT id::text, state, (payload_dropped_at IS NOT NULL)::text, "
            "(length(variables) = 0)::text FROM outbound_request_store.request WHERE caller_key "
            "NOT LIKE 'survivor-%'");
        std::size_t present = 0;
        for (const Row& row : rows_) {
            const std::vector<std::string>* line = nullptr;
            for (const auto& l : table)
                if (l[0] == row.id)
                    line = &l;
            if (row.deleted) {
                expect(line == nullptr,
                       "the model removed " + brief(row.id) + " but the table still holds it");
                continue;
            }
            if (!line)
                fail(std::string{"the table lost "} + brief(row.id) + " in state " +
                     std::string{state_name(row.state)} +
                     (row.state == S::Dead && row.key ? " (a keyed dead request that holds its key)"
                                                      : ""));
            ++present;
            expect((*line)[1] == state_name(row.state),
                   brief(row.id) + " is " + (*line)[1] + " in the table, " +
                       std::string{state_name(row.state)} + " in the model");
            if (row.state == S::Dead && row.key)
                expect((*line)[2] == "false" && (*line)[3] == "false",
                       "a keyed dead request lost its payload: " + brief(row.id));
        }
        expect(table.size() == present, "the table holds " + std::to_string(table.size()) +
                                            " requests, the model " + std::to_string(present));
    }

    /// The positions of the keyed requests that are left follow the order they were submitted in.
    void check_position_order() {
        const auto table = env_.sql->rows("SELECT id::text FROM outbound_request_store.request "
                                          "WHERE ordering_seq IS NOT NULL ORDER BY ordering_seq");
        std::vector<const Row*> keyed;
        for (const Row& row : rows_)
            if (!row.deleted && row.key)
                keyed.push_back(&row);
        std::sort(keyed.begin(), keyed.end(),
                  [](const Row* a, const Row* b) { return a->seq < b->seq; });
        expect(table.size() == keyed.size(),
               "the keyed requests of the table and the model differ");
        for (std::size_t i = 0; i < keyed.size(); ++i)
            expect(table[i][0] == keyed[i]->id, "the stored position order is not the submission "
                                                "order at " +
                                                    std::to_string(i));
    }

    // --- liveness ------------------------------------------------------------------------------

    [[nodiscard]] bool anything_open() const {
        for (const Row& row : rows_)
            if (!row.deleted &&
                (row.state == S::Pending || row.state == S::Sending || row.state == S::RetryWait ||
                 row.state == S::NeedsResolution || (row.state == S::Dead && row.key)))
                return true;
        return false;
    }

    /// Releases every head and drains the queue: each request ends, and no key stays held by
    /// nothing.
    void drain() {
        step_time_passes();
        const std::size_t limit = rows_.size() * 4 + 40;
        for (std::size_t round = 0; round < limit && anything_open(); ++round) {
            bool progress = false;
            std::size_t alternate = 0;
            for (Row& row : rows_) {
                if (row.deleted)
                    continue;
                if (row.state == S::RetryWait && row.owed) {
                    clear_owed_flag(row);
                    progress = true;
                } else if (row.state == S::Sending) {
                    settle_delivered(row);
                    progress = true;
                } else if (row.state == S::NeedsResolution) {
                    const bool delivered = (alternate++ % 2) == 0;
                    clear_owed_flag(row);
                    const auto out =
                        delivered ? need(env_.store->resolve_delivered(row.id, row.attempt_no,
                                                                       "operator-ref"),
                                         "resolve_delivered")
                                  : need(env_.store->resolve_abandon(row.id, row.attempt_no),
                                         "resolve_abandon");
                    expect(out.applied, "the resolution of " + brief(row.id) + " was refused");
                    row.state = delivered ? S::Delivered : S::Abandoned;
                    progress = true;
                } else if (row.state == S::Dead && row.key) {
                    clear_owed_flag(row);
                    expect(need(cancel_now(*env_.store, row.id), "cancel").applied,
                           "the release of the keyed dead " + brief(row.id) + " was refused");
                    row.state = S::Cancelled;
                    progress = true;
                }
            }
            while (Row* claimed = claim_one({})) {
                settle_delivered(*claimed);
                progress = true;
            }
            if (!progress)
                break;
        }
        if (anything_open()) {
            std::string left;
            for (const Row& row : rows_)
                if (!row.deleted && holds_key(row.state) && !(row.state == S::Dead && !row.key))
                    left += " " + brief(row.id) + "=" + std::string{state_name(row.state)};
            fail("LIVENESS: after every head was released and the queue drained, requests are "
                 "still open:" +
                 left);
        }
        note("drained: every request has ended");
    }
};

std::optional<std::uint64_t> env_number(const char* name) {
    const char* text = std::getenv(name);
    if (text == nullptr || *text == '\0')
        return std::nullopt;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(text, &end, 10);
    if (end == text || *end != '\0')
        FAIL(std::string{name} + " is not a number: " + text);
    return static_cast<std::uint64_t>(value);
}

} // namespace

// --- the schedules
// ------------------------------------------------------------------------------

TEST_CASE("ordering property[pg]: no keyed request is claimed before the earlier requests of its "
          "key have ended, under random faults, and every key is released in the end",
          "[pg][outbound_request][outbound_ordering_property]") {
    Env env;
    const auto replay = env_number("YUZU_ORDERING_SEED");
    const auto count = env_number("YUZU_ORDERING_SCHEDULES");
    const int schedules = replay ? 1 : static_cast<int>(count.value_or(kDefaultSchedules));
    const auto started = std::chrono::steady_clock::now();
    std::size_t requests = 0;
    for (int i = 0; i < schedules; ++i) {
        const std::uint64_t seed = replay ? *replay : static_cast<std::uint64_t>(i) + 1;
        env.reset();
        Schedule schedule{env, seed};
        const auto failure = schedule.run();
        requests += schedule.requests();
        INFO("schedule " << i << ", seed " << seed << ", replay with YUZU_ORDERING_SEED=" << seed);
        INFO(failure.value_or(std::string{}));
        REQUIRE_FALSE(failure.has_value());
    }
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - started);
    INFO(schedules << " schedules, " << requests << " requests, " << seconds.count() << " s");
    // The schedules must have had work to order: more than a few requests each, on average.
    CHECK(requests >= static_cast<std::size_t>(schedules) * 5);
    // The time budget of the property test is a design target; a slow machine warns, never fails.
    if (seconds > 60s)
        WARN("the ordering property test took " << seconds.count() << " s (budget 60 s)");
}

// --- the checker itself (no database)
// ---------------------------------------------------------------

namespace {

Row make_row(const char* id, S state, std::optional<std::string> key, std::int64_t seq) {
    Row r;
    r.id = id;
    r.connection = 7;
    r.submitter = "alice";
    r.key = std::move(key);
    r.seq = seq;
    r.state = state;
    return r;
}

} // namespace

TEST_CASE("ordering property: the model names the earlier requests that hold a key",
          "[outbound_request][outbound_ordering_property]") {
    // A planted bad claim: the successor taken while its head is in each state that holds a key
    // is found; the same successor is clean once the head has ended.
    for (const S head : {S::Pending, S::Sending, S::RetryWait, S::NeedsResolution, S::Dead}) {
        INFO("the head is " << state_name(head));
        const std::vector<Row> rows{make_row("head", head, "k", 1),
                                    make_row("next", S::Sending, "k", 2)};
        const Row* blocker = earlier_unended(rows, rows[1]);
        REQUIRE(blocker != nullptr);
        CHECK(blocker->id == "head");
        CHECK(holds_key(head));
        CHECK_FALSE(has_ended(head));
    }
    for (const S head : {S::Delivered, S::Cancelled, S::Expired, S::Abandoned}) {
        INFO("the head is " << state_name(head));
        const std::vector<Row> rows{make_row("head", head, "k", 1),
                                    make_row("next", S::Sending, "k", 2)};
        CHECK(earlier_unended(rows, rows[1]) == nullptr);
        CHECK_FALSE(holds_key(head));
        CHECK(has_ended(head));
    }
}

TEST_CASE("ordering property: the model's claim rule follows the scope of a key",
          "[outbound_request][outbound_ordering_property]") {
    std::vector<Row> rows{make_row("head", S::Dead, "k", 1), make_row("next", S::Pending, "k", 2),
                          make_row("other-key", S::Pending, "j", 3),
                          make_row("unkeyed", S::Pending, std::nullopt, 0)};
    rows[3].connection = 8; // the unkeyed request is alone on its connection
    // The successor waits for the dead head; the other key and the unkeyed request do not.
    CHECK_FALSE(claimable(rows, rows[1], {}));
    CHECK(claimable(rows, rows[2], {}));
    CHECK(claimable(rows, rows[3], {}));
    // A connection held back is never claimed.
    CHECK_FALSE(claimable(rows, rows[3], {8}));
    // A retry_wait request that owes its outcome row waits until it is stored; a pending one with
    // the same flag does not (the store claims it).
    rows[3].state = S::RetryWait;
    rows[3].owed = true;
    CHECK_FALSE(claimable(rows, rows[3], {}));
    rows[3].state = S::Pending;
    CHECK(claimable(rows, rows[3], {}));
    rows[3].owed = false;
    // A request that is not due waits, and so does one behind a sending request of its connection.
    rows[3].due = false;
    CHECK_FALSE(claimable(rows, rows[3], {}));
    rows[3].due = true;
    rows[0].state = S::Cancelled;
    CHECK(claimable(rows, rows[1], {}));
    rows[2].state = S::Sending;
    CHECK_FALSE(claimable(rows, rows[1], {}));
    // A removed request holds nothing.
    rows[2].state = S::Pending;
    rows[0].state = S::Dead;
    rows[0].deleted = true;
    CHECK(claimable(rows, rows[1], {}));
}
