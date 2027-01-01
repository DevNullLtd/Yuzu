/**
 * test_outbound_request_retention.cpp -- the clock-guarded passes of the request store
 * (outbound_request_retention.hpp). A request that ended loses its variable values 30 days after it
 * ended (the payload pass, an UPDATE that keeps every other column) and is deleted, with its
 * attempts, 180 days after it ended (the request pass), leaving a dedup tombstone when it carried a
 * caller key; a tombstone is deleted 30 days after that. A request that has not ended is never
 * selected by any pass, and the request pass also keeps one whose audit row is still owed. A `dead`
 * request that carries an ordering key (PR 2.3) holds its key until an operator releases it, so no
 * pass selects it at any age; once released (cancelled) it ages like the others, and a `dead`
 * request without a key does so from the start. The guard cases run on each of the three passes: a
 * missing anchor, a clock step of either direction, a would-wipe, an unusable reading, the cap, the
 * lock and the shared anchor.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md section 7). The cases without that tag need no database.
 */
#include "outbound_request_retention.hpp"

#include "outbound_request_store.hpp"
#include "outbound_request_support.hpp"
#include "outbound_sha256.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <libpq-fe.h>
#include <yuzu/metrics.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::server::audit_retention::Anomaly;
using yuzu::server::pg::ClockGuardedPruneOutcome;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using yuzu::test::cancel_now;

namespace {

constexpr const char* kPasses = "yuzu_server_outbound_retention_passes_total";
constexpr const char* kDeleted = "yuzu_server_outbound_retention_deleted_total";
constexpr const char* kPayloadsDropped = "yuzu_server_outbound_retention_payloads_dropped_total";
constexpr const char* kDeclines = "yuzu_server_outbound_retention_declines_total";
constexpr const char* kTombstones = "yuzu_server_outbound_tombstones";
constexpr const char* kPayloadsOverdue = "yuzu_server_outbound_retention_payloads_overdue";
constexpr const char* kNeedsResolution = "yuzu_server_outbound_needs_resolution";
constexpr const char* kReadDegrade = "yuzu_server_outbound_request_read_degrade_total";
constexpr const char* kDepth = "yuzu_server_outbound_queue_depth";
constexpr std::int64_t kDayMs = 86'400'000;

constexpr const char* kTerminalStates[] = {"delivered", "dead", "cancelled", "expired",
                                           "abandoned"};

std::string quote(const std::string& text) {
    std::string out = "'";
    for (const char c : text)
        out += c == '\'' ? std::string{"''"} : std::string{c};
    return out + "'";
}

bool is_terminal(const std::string& state) {
    for (const char* s : kTerminalStates)
        if (state == s)
            return true;
    return false;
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
        throw std::runtime_error("outboundretention template: store failed to migrate");
}

yuzu::test::PgTestTemplate retention_tpl{"outboundretention", &setup_template};

/// An ephemeral database cloned from the template, with its own pool, store and retention.
struct Fixture {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<PgPool> pool;
    yuzu::MetricsRegistry metrics;
    std::unique_ptr<OutboundRequestStore> store;
    std::unique_ptr<OutboundRequestRetention> retention;

    Fixture() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db.emplace(retention_tpl);
        INFO("fixture status (blank == database came up OK): " << db->error());
        REQUIRE(db->available());
        pool.emplace(PgPool::Options{.conninfo = db->dsn(), .size = 8});
        REQUIRE(pool->valid());
        store = std::make_unique<OutboundRequestStore>(*pool);
        REQUIRE(store->is_open());
        store->set_metrics(&metrics);
        retention = std::make_unique<OutboundRequestRetention>(*pool, *store);
        retention->set_metrics(&metrics);
    }

    [[nodiscard]] std::string dsn() const { return db->dsn(); }
    void sql(const std::string& text) const { run_sql(dsn(), text); }
    [[nodiscard]] std::string value(const std::string& text) const { return query(dsn(), text); }
    [[nodiscard]] std::string requests(const std::string& where = "true") const {
        return value("SELECT count(*) FROM outbound_request_store.request WHERE " + where);
    }
    [[nodiscard]] std::string tombstones(const std::string& where = "true") const {
        return value("SELECT count(*) FROM outbound_request_store.dedup_tombstone WHERE " + where);
    }
    [[nodiscard]] std::string attempts() const {
        return value("SELECT count(*) FROM outbound_request_store.attempt");
    }
    [[nodiscard]] double passes(const char* target, const char* result) {
        return metrics.counter(kPasses, {{"target", target}, {"result", result}}).value();
    }
    [[nodiscard]] double deleted_total(const char* target) {
        return metrics.counter(kDeleted, {{"target", target}}).value();
    }
    [[nodiscard]] double payloads_dropped_total() {
        return metrics.counter(kPayloadsDropped).value();
    }
    [[nodiscard]] double declines(const char* target, const char* reason) {
        return metrics.counter(kDeclines, {{"target", target}, {"reason", reason}}).value();
    }
    /// Every decline counted, over all targets and reasons.
    [[nodiscard]] double all_declines() {
        double total = 0;
        for (const char* target : {"payload", "request", "tombstone"})
            for (const char* reason : {"no_anchor", "wipe", "step", "bad_state"})
                total += declines(target, reason);
        return total;
    }
    [[nodiscard]] std::int64_t now_ms() const {
        return std::stoll(value("SELECT (EXTRACT(EPOCH FROM now()) * 1000)::bigint"));
    }
    void set_meta(const std::string& key, const std::string& val) const {
        sql("INSERT INTO outbound_request_store.retention_meta (key, value) VALUES (" + quote(key) +
            ", " + quote(val) + ") ON CONFLICT (key) DO UPDATE SET value = excluded.value");
    }
    [[nodiscard]] std::string meta(const std::string& key) const {
        return value("SELECT value FROM outbound_request_store.retention_meta WHERE key = " +
                     quote(key));
    }
    /// Past the first-pass decline, with a fresh anchor: the next pass of `prefix` ("payload",
    /// "request" or "tombstone") classifies on the rows alone.
    void settle(const std::string& prefix, std::int64_t anchor_offset_ms = 0) const {
        set_meta(prefix + "_prune_settled", "1");
        set_meta(prefix + "_prune_anchor", std::to_string(now_ms() + anchor_offset_ms));
    }
};

struct Row {
    std::string state = "delivered";
    int age_days = 31; ///< how long ago the row last changed (its `updated_at`)
    std::string key;   ///< caller key; empty = none
    bool audit_owed = false;
    bool submit_audit_owed = false;
    std::string external_ref; ///< empty = none
    std::string variables = "variables-text";
    bool payload_dropped = false; ///< the payload pass had run: empty variables, the stamp set
    std::string ordering_key;     ///< ordering key; empty = none (the sequence number follows it)
};

std::string insert_row_sql(const Row& r) {
    const bool terminal = is_terminal(r.state);
    const bool sending = r.state == "sending";
    const std::string at = "now() - interval '" + std::to_string(r.age_days) + " days'";
    return "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
           "pack_digest, definition_id, submitter, namespace_key, caller_key, payload_digest, "
           "variables, body_bytes, state, attempt_token, claim_expires_at, expires_at, created_at, "
           "updated_at, outcome, outcome_reason, external_ref, audit_owed, submit_audit_owed, "
           "payload_dropped_at, ordering_key, ordering_seq) "
           "VALUES (7, 'example_api', 1, decode(repeat('aa', 32), 'hex'), 'create_record', "
           "'alice', decode(repeat('bb', 32), 'hex'), " +
           (r.key.empty() ? std::string{"NULL"} : quote(r.key)) +
           ", decode(repeat('cc', 32), 'hex'), convert_to(" +
           quote(r.payload_dropped ? "" : r.variables) + ", 'UTF8'), 10, " + quote(r.state) + ", " +
           (sending ? "gen_random_uuid()" : "NULL") + ", " +
           (sending ? "now() + interval '1 hour'" : "NULL") + ", now() + interval '1 day', " + at +
           ", " + at + ", " + (terminal ? "'ok'" : "NULL") + ", " +
           (terminal ? "'seeded_reason'" : "NULL") + ", " +
           (r.external_ref.empty() ? std::string{"NULL"} : quote(r.external_ref)) + ", " +
           (r.audit_owed ? "true" : "false") + ", " + (r.submit_audit_owed ? "true" : "false") +
           ", " + (r.payload_dropped ? "now() - interval '1 day'" : "NULL") + ", " +
           (r.ordering_key.empty()
                ? std::string{"NULL, NULL"}
                : quote(r.ordering_key) +
                      ", nextval('outbound_request_store.request_ordering_seq')") +
           ") RETURNING id";
}

std::string add(const Fixture& f, const Row& row) {
    return f.value(insert_row_sql(row));
}

/// `n` keyed `delivered` requests last changed `age_days` ago, keys `<tag>-1` .. `<tag>-n`.
void add_bulk_requests(const Fixture& f, int n, int age_days, const std::string& tag) {
    const std::string at = "now() - interval '" + std::to_string(age_days) + " days'";
    f.sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
          "pack_digest, definition_id, submitter, namespace_key, caller_key, payload_digest, "
          "variables, body_bytes, state, expires_at, created_at, updated_at, outcome_reason) "
          "SELECT 7, 'example_api', 1, decode(repeat('aa', 32), 'hex'), 'create_record', 'alice', "
          "decode(repeat('bb', 32), 'hex'), '" +
          tag +
          "-' || g, decode(repeat('cc', 32), 'hex'), '\\x00', 10, 'delivered', "
          "now() + interval '1 day', " +
          at + ", " + at + ", 'seeded_reason' FROM generate_series(1, " + std::to_string(n) +
          ") g");
}

/// `n` requests in `state`, as a store from before the ordering key left them: inserted by SQL
/// without the two ordering columns, so it works only on a database rewound with
/// rewind_to_version_4. Keys `<tag>-1` .. `<tag>-n`, last changed `age_days` ago.
void add_pre_ordering_requests(const Fixture& f, int n, int age_days, const std::string& tag,
                               const std::string& state) {
    const std::string at = "now() - interval '" + std::to_string(age_days) + " days'";
    f.sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
          "pack_digest, definition_id, submitter, namespace_key, caller_key, payload_digest, "
          "variables, body_bytes, state, expires_at, created_at, updated_at, outcome_reason) "
          "SELECT 7, 'example_api', 1, decode(repeat('aa', 32), 'hex'), 'create_record', 'alice', "
          "decode(repeat('bb', 32), 'hex'), '" +
          tag + "-' || g, decode(repeat('cc', 32), 'hex'), '\\x00', 10, '" + state +
          "', now() + interval '1 day', " + at + ", " + at +
          ", 'seeded_reason' FROM generate_series(1, " + std::to_string(n) + ") g");
}

/// Sets the database to schema version 4: none of the check columns of migration 6 or the duplicate
/// look columns of migration 7, no ordering key, sequence number or sequence, the prune,
/// payload-drop and per-submitter indexes in their version 4 form, the recorded version 4 and no
/// recorded hash for version 5, 6 or 7. Dropping the
/// columns takes with it every constraint and index that names them.
void rewind_to_version_4(const Fixture& f) {
    const std::string prunable =
        "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
        "AND NOT audit_owed AND NOT submit_audit_owed "
        "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
    const std::string droppable =
        "CASE WHEN state IN ('delivered','dead','cancelled','expired','abandoned') "
        "AND payload_dropped_at IS NULL "
        "THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END";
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

/// `n` tombstones whose request row was deleted `age_days` ago, keys `<tag>-1` .. `<tag>-n`.
void add_bulk_tombstones(const Fixture& f, int n, int age_days, const std::string& tag) {
    f.sql("INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, caller_key, "
          "payload_digest, request_id, state, pruned_at_ms) SELECT decode(repeat('bb', 32), "
          "'hex'), '" +
          tag +
          "-' || g, decode(repeat('cc', 32), 'hex'), gen_random_uuid(), 'delivered', "
          "(EXTRACT(EPOCH FROM now()) * 1000)::bigint - " +
          std::to_string(static_cast<std::int64_t>(age_days) * kDayMs) +
          " FROM generate_series(1, " + std::to_string(n) + ") g");
}

/// The three passes, for the cases that run the same checks over each.
enum class Stage { Payload, Request, Tombstone };

const char* stage_name(Stage s) {
    return s == Stage::Payload ? "payload" : s == Stage::Request ? "request" : "tombstone";
}

int run_stage(const Fixture& f, Stage s) {
    return s == Stage::Payload   ? f.retention->run_payload_pass()
           : s == Stage::Request ? f.retention->run_request_pass()
                                 : f.retention->run_tombstone_pass();
}

/// `n` rows or tombstones a pass of `s` may change, one day past its window.
void seed_due(const Fixture& f, Stage s, int n) {
    if (s == Stage::Tombstone)
        add_bulk_tombstones(f, n, 31, std::string{stage_name(s)} + "-due");
    else
        add_bulk_requests(f, n, s == Stage::Payload ? 31 : 181,
                          std::string{stage_name(s)} + "-due");
}

/// One row or tombstone of `s` that is far inside its window: the survivor that keeps a table
/// from being a would-wipe.
void seed_recent(const Fixture& f, Stage s) {
    if (s == Stage::Tombstone)
        add_bulk_tombstones(f, 1, 1, std::string{stage_name(s)} + "-recent");
    else
        add_bulk_requests(f, 1, 1, std::string{stage_name(s)} + "-recent");
}

/// How many of the seeded due rows or tombstones of `s` are still unchanged.
std::string still_due(const Fixture& f, Stage s) {
    if (s == Stage::Payload)
        return f.requests("payload_dropped_at IS NULL AND updated_at < now() - interval '20 days'");
    if (s == Stage::Request)
        return f.requests("updated_at < now() - interval '100 days'");
    return f.tombstones("pruned_at_ms < " + std::to_string(f.now_ms() - 20 * kDayMs));
}

/// Every column the payload pass may or may not change, the attempts and the tombstones, as one
/// string: equal before and after exactly when a pass changed nothing.
std::string snapshot(const Fixture& f) {
    return f.value("SELECT md5(coalesce(string_agg(concat_ws('|', id::text, "
                   "encode(variables, 'hex'), payload_dropped_at::text, updated_at::text, state), "
                   "';' ORDER BY id), '')) FROM outbound_request_store.request") +
           "/" + f.tombstones() + "/" + f.attempts();
}

/// Every column of every request except `variables` and `payload_dropped_at`: what a payload drop
/// must leave as it was.
std::string kept_columns(const Fixture& f) {
    return f.value("SELECT coalesce(string_agg(concat_ws('|', id::text, connection_id::text, pack, "
                   "pack_version::text, encode(pack_digest, 'hex'), definition_id, submitter, "
                   "encode(namespace_key, 'hex'), caller_key, encode(payload_digest, 'hex'), "
                   "body_bytes::text, state, generation::text, attempt_no::text, "
                   "next_attempt_at::text, expires_at::text, created_at::text, updated_at::text, "
                   "outcome, outcome_reason, external_ref, audit_owed::text, "
                   "submit_audit_owed::text), ';' ORDER BY id), '') FROM "
                   "outbound_request_store.request");
}

void add_attempt(const Fixture& f, const std::string& request_id) {
    f.sql("INSERT INTO outbound_request_store.attempt (request_id, attempt_token, attempt_no) "
          "VALUES ('" +
          request_id + "', gen_random_uuid(), 1)");
}

Sha256Digest digest_of(std::uint8_t byte) {
    Sha256Digest d{};
    d.fill(byte);
    return d;
}

/// A submit that the seeded rows of `add` answer: same namespace key, key and payload digest.
NewRequest resubmit(const std::string& key) {
    NewRequest r;
    r.connection_id = 7;
    r.pack = "example_api";
    r.pack_version = 1;
    r.pack_digest = digest_of(0xaa);
    r.definition_id = "create_record";
    r.submitter = "alice";
    r.namespace_key = digest_of(0xbb);
    r.caller_key = key;
    r.payload_digest = digest_of(0xcc);
    r.variables = "";
    r.body_bytes = 10;
    return r;
}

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

/// A session-level advisory lock held by a connection of its own. Destroying the object closes the
/// connection, which releases the lock, so a failed check cannot leave a waiter stuck.
class AdvisoryGate {
public:
    AdvisoryGate(const std::string& dsn, std::string key_sql)
        : conn_{PQconnectdb(dsn.c_str())}, key_sql_(std::move(key_sql)) {
        REQUIRE(PQstatus(conn_.get()) == CONNECTION_OK);
        run("SELECT pg_advisory_lock(" + key_sql_ + ")");
        held_ = true;
    }
    AdvisoryGate(const AdvisoryGate&) = delete;
    AdvisoryGate& operator=(const AdvisoryGate&) = delete;
    ~AdvisoryGate() = default;
    void release() {
        if (held_) {
            held_ = false;
            run("SELECT pg_advisory_unlock(" + key_sql_ + ")");
        }
    }

private:
    void run(const std::string& sql) {
        PgResult res{PQexec(conn_.get(), sql.c_str())};
        INFO(sql << " -> " << PQerrorMessage(conn_.get()));
        REQUIRE(res.ok());
    }
    PgConn conn_;
    std::string key_sql_;
    bool held_ = false;
};

/// A connection of its own that stays open, for a case that reads the database many times while
/// two calls are in flight: no new connection per read, so the reads cost little of the store's
/// own lock and statement bounds that run meanwhile.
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

/// True once the scalar `sql` answers `want`, or false after `limit`. Used to see that a session is
/// waiting, so a case orders two calls by what the database shows, never by a fixed delay. It reads
/// every five milliseconds on the probe's one connection.
bool wait_for_value(const Probe& probe, const std::string& sql, const std::string& want,
                    std::chrono::milliseconds limit = std::chrono::seconds{10}) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < deadline) {
        if (probe.value(sql) == want)
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return false;
}

/// Rows of filler in the overlap case's table: a few hundred rows inside the window, so that the
/// table has the size and the statistics a table of this kind has (and the cases that look at the
/// plan have something to plan over).
constexpr int kFillerRows = 300;

} // namespace

// --- no database ---------------------------------------------------------------------------------

TEST_CASE("retention: the windows and caps are the documented ones", "[outbound_retention]") {
    STATIC_REQUIRE(kPayloadRetentionMs == 30 * kDayMs);
    STATIC_REQUIRE(kRowRetentionMs == 180 * kDayMs);
    STATIC_REQUIRE(kTombstoneRetentionMs == 30 * kDayMs);
    STATIC_REQUIRE(kPayloadDropCapPerPass == 1000);
    STATIC_REQUIRE(kRowPruneCapPerPass == 1000);
    STATIC_REQUIRE(kTombstonePruneCapPerPass == 5000);
    STATIC_REQUIRE(kPruneDrainPasses == 240);
    STATIC_REQUIRE(kPruneDrainBudget == std::chrono::minutes{5});
    STATIC_REQUIRE(kPayloadOverdueAfter == std::chrono::hours{24 * 31});
    STATIC_REQUIRE(kPayloadOverdueAfterMs == 31 * kDayMs);
    // The payload goes no later than the row.
    STATIC_REQUIRE(kRowRetention >= kPayloadRetention);
    // A key is answered from its tombstone for as long as a receiver may still dedup it.
    STATIC_REQUIRE(kTombstoneRetention >= kMaxDedupWindow);
}

TEST_CASE("retention: a drain is out of budget at five minutes and not before",
          "[outbound_retention]") {
    using std::chrono::minutes;
    using std::chrono::nanoseconds;
    CHECK_FALSE(drain_budget_spent(nanoseconds{0}));
    CHECK_FALSE(drain_budget_spent(minutes{4}));
    CHECK_FALSE(drain_budget_spent(minutes{5} - nanoseconds{1}));
    CHECK(drain_budget_spent(minutes{5}));
    CHECK(drain_budget_spent(minutes{60}));
    // The count of statements and the budget are two bounds. This pins that 240 statements of the
    // payload cap reach at least 230,400 rows an hour, which is 4 times 4 workers at 4 sends a
    // second each over an hour: the figure the count is sized from, not a bound on every way a
    // request ends.
    STATIC_REQUIRE(kPruneDrainPasses * kPayloadDropCapPerPass >= 4 * (4 * 4 * 3600));
}

TEST_CASE("retention: every guard outcome maps to one result label", "[outbound_retention]") {
    ClockGuardedPruneOutcome o;
    CHECK(std::string{retention_result_label(o)} == "nothing_due");
    o.deleted = 3;
    CHECK(std::string{retention_result_label(o)} == "deleted");

    ClockGuardedPruneOutcome skipped;
    skipped.skipped_lock = true;
    CHECK(std::string{retention_result_label(skipped)} == "skipped_lock");

    // A decline on a missing anchor is counted apart from a clock alarm.
    ClockGuardedPruneOutcome boot;
    boot.declined = true;
    boot.anomaly = Anomaly::NoAnchor;
    CHECK(std::string{retention_result_label(boot)} == "declined_bootstrap");
    for (const Anomaly a : {Anomaly::Step, Anomaly::Wipe, Anomaly::BadState}) {
        ClockGuardedPruneOutcome clock;
        clock.declined = true;
        clock.anomaly = a;
        CHECK(std::string{retention_result_label(clock)} == "declined_clock");
    }
    // An anomaly that did not decline (an identical repeat drains) is an ordinary pass.
    ClockGuardedPruneOutcome drained;
    drained.anomaly = Anomaly::Wipe;
    drained.deleted = 2;
    CHECK(std::string{retention_result_label(drained)} == "deleted");

    ClockGuardedPruneOutcome held;
    held.error = true;
    held.lock_held = true;
    CHECK(std::string{retention_result_label(held)} == "lock_held");
    ClockGuardedPruneOutcome failed;
    failed.error = true;
    CHECK(std::string{retention_result_label(failed)} == "error");
}

TEST_CASE("retention: a declined pass maps its anomaly to one decline reason",
          "[outbound_retention]") {
    // Each of the guard's four anomalies has its own reason, so a quiet-table wipe is told apart
    // from a backward clock step.
    const std::pair<Anomaly, const char*> reasons[] = {{Anomaly::NoAnchor, "no_anchor"},
                                                       {Anomaly::Wipe, "wipe"},
                                                       {Anomaly::Step, "step"},
                                                       {Anomaly::BadState, "bad_state"}};
    for (const auto& [anomaly, reason] : reasons) {
        ClockGuardedPruneOutcome o;
        o.declined = true;
        o.anomaly = anomaly;
        REQUIRE(retention_decline_reason(o) != nullptr);
        CHECK(std::string{retention_decline_reason(o)} == reason);
    }
    // A pass that did not decline has no reason, whatever anomaly an identical repeat carried.
    ClockGuardedPruneOutcome drained;
    drained.anomaly = Anomaly::Wipe;
    CHECK(retention_decline_reason(drained) == nullptr);
    CHECK(retention_decline_reason(ClockGuardedPruneOutcome{}) == nullptr);
}

TEST_CASE("retention: a store that did not open is refused and counted", "[outbound_retention]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    yuzu::MetricsRegistry metrics;
    OutboundRequestRetention retention{pool, store};
    retention.set_metrics(&metrics);

    // The series are pre-seeded at zero: 3 targets x 7 results, 3 targets x 4 decline reasons,
    // the deleted totals of the two passes that delete, the payload counter and the gauge, and
    // every help text is ASCII.
    const std::string text = metrics.serialize();
    const auto occurrences = [&](const std::string& needle) {
        std::size_t n = 0;
        for (auto at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1))
            ++n;
        return n;
    };
    CHECK(occurrences(std::string{kPasses} + "{") == 21);
    CHECK(occurrences(std::string{kDeleted} + "{") == 2);
    CHECK(occurrences(std::string{kDeclines} + "{") == 12);
    CHECK(text.find(std::string{kPayloadsDropped} + " 0") != std::string::npos);
    CHECK(text.find(std::string{kTombstones} + " 0") != std::string::npos);
    bool ascii = true;
    for (const char c : text)
        ascii = ascii && static_cast<unsigned char>(c) < 0x80;
    CHECK(ascii);

    CHECK(retention.run_payload_pass() == -1);
    CHECK(retention.run_request_pass() == -1);
    CHECK(retention.run_tombstone_pass() == -1);
    CHECK(metrics.counter(kPasses, {{"target", "payload"}, {"result", "error"}}).value() == 1);
    CHECK(metrics.counter(kPasses, {{"target", "request"}, {"result", "error"}}).value() == 1);
    CHECK(metrics.counter(kPasses, {{"target", "tombstone"}, {"result", "error"}}).value() == 1);
    CHECK(metrics.counter(kDeleted, {{"target", "request"}}).value() == 0);
    CHECK(metrics.counter(kPayloadsDropped).value() == 0);
}

// --- the three passes, the same guard cases on each ---------------------------------------------

TEST_CASE("retention[pg]: a fresh store and a store with nothing due are not declined",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const Stage stage = GENERATE(Stage::Payload, Stage::Request, Stage::Tombstone);
    INFO("pass: " << stage_name(stage));
    // No rows and no anchor at all: nothing is expired, so there is nothing to hold back.
    CHECK(run_stage(f, stage) == 0);
    CHECK(f.passes(stage_name(stage), "nothing_due") == 1);
    CHECK(f.passes(stage_name(stage), "declined_bootstrap") == 0);
    seed_recent(f, stage);
    CHECK(run_stage(f, stage) == 0);
    CHECK(f.passes(stage_name(stage), "nothing_due") == 2);
    CHECK(f.all_declines() == 0);
}

TEST_CASE("retention[pg]: every pass declines on each anomaly, changes nothing, then drains",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const Stage stage = GENERATE(Stage::Payload, Stage::Request, Stage::Tombstone);
    // A missing anchor; a stored reading ahead of the database clock (a backward step of the shared
    // clock), a negative one and an implausibly early one; a step of two days; and a table in
    // which every datable row is due.
    const std::string kind =
        GENERATE(as<std::string>{}, "no_anchor", "future", "negative", "early", "step", "wipe");
    INFO("pass: " << stage_name(stage) << ", anomaly: " << kind);
    const std::string name = stage_name(stage);
    const bool wipe = kind == "wipe";
    const int due = wipe ? 2 : 1;
    seed_due(f, stage, due);
    if (!wipe)
        seed_recent(f, stage);
    if (kind != "no_anchor")
        f.settle(name, kind == "future" ? 3'600'000 : kind == "step" ? -2 * kDayMs : 0);
    if (kind == "negative")
        f.set_meta(name + "_prune_anchor", "-5");
    if (kind == "early")
        f.set_meta(name + "_prune_anchor", "123");
    const char* reason = kind == "no_anchor" ? "no_anchor"
                         : kind == "step"    ? "step"
                         : kind == "wipe"    ? "wipe"
                                             : "bad_state";
    const char* result = kind == "no_anchor" ? "declined_bootstrap" : "declined_clock";

    const std::string before = snapshot(f);
    CHECK(run_stage(f, stage) == 0);
    // The declined pass changed nothing: every variable byte, stamp, `updated_at`, state, attempt
    // and tombstone is as it was, and every seeded row or tombstone is still due.
    CHECK(snapshot(f) == before);
    CHECK(still_due(f, stage) == std::to_string(due));
    CHECK(f.passes(name.c_str(), result) == 1);
    CHECK(f.declines(name.c_str(), reason) == 1);
    CHECK(f.all_declines() == 1); // exactly one decline, of one reason, of this pass
    // Only this pass's own anchor, settled marker and facts were written.
    CHECK(
        f.value("SELECT count(*) FROM outbound_request_store.retention_meta WHERE key NOT LIKE '" +
                name + "\\_prune\\_%'") == "0");
    CHECK(f.meta(name + "_prune_settled") == "1");
    CHECK(f.value("SELECT (value::bigint BETWEEN " + std::to_string(f.now_ms() - 60'000) + " AND " +
                  std::to_string(f.now_ms() + 60'000) +
                  ")::text FROM "
                  "outbound_request_store.retention_meta WHERE key = '" +
                  name + "_prune_anchor'") == "true");

    // The decline re-anchored at the database clock, so the next pass reads a usable one and
    // drains.
    CHECK(run_stage(f, stage) == due);
    CHECK(snapshot(f) != before);
    CHECK(still_due(f, stage) == "0");
    CHECK(f.passes(name.c_str(), result) == 1);
    CHECK(f.all_declines() == 1);
    CHECK(f.passes(name.c_str(), "deleted") == 1);
}

TEST_CASE("retention[pg]: a step below the floor does not decline any pass",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const Stage stage = GENERATE(Stage::Payload, Stage::Request, Stage::Tombstone);
    INFO("pass: " << stage_name(stage));
    seed_due(f, stage, 1);
    seed_recent(f, stage);
    f.settle(stage_name(stage), -3'600'000); // an hour back, the cadence
    CHECK(run_stage(f, stage) == 1);
    CHECK(f.passes(stage_name(stage), "declined_clock") == 0);
    CHECK(f.all_declines() == 0);
}

TEST_CASE("retention[pg]: the three passes keep their own anchor, markers and locks",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // A first pass of each declines on its own missing anchor; the other two are not marked.
    for (const Stage stage : {Stage::Payload, Stage::Request, Stage::Tombstone}) {
        seed_due(f, stage, 1);
        seed_recent(f, stage);
    }
    CHECK(f.retention->run_payload_pass() == 0);
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.retention_meta WHERE key LIKE "
                  "'request\\_prune\\_%' OR key LIKE 'tombstone\\_prune\\_%'") == "0");
    CHECK(f.passes("payload", "declined_bootstrap") == 1);
    // The payload pass's decline leaves the request pass its own first decline, and so on.
    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.passes("request", "declined_bootstrap") == 1);
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.retention_meta WHERE key LIKE "
                  "'tombstone\\_prune\\_%'") == "0");
    CHECK(f.retention->run_tombstone_pass() == 0);
    CHECK(f.passes("tombstone", "declined_bootstrap") == 1);
    for (const char* name : {"payload", "request", "tombstone"})
        CHECK(f.meta(std::string{name} + "_prune_settled") == "1");
    // Each then drains on its own. The request pass's row is old enough for the payload pass too,
    // so the payload pass takes both rows; the request pass then deletes the one it was seeded
    // with.
    CHECK(f.retention->run_payload_pass() == 2);
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.retention->run_tombstone_pass() == 1);
}

// --- the payload pass ----------------------------------------------------------------------------

TEST_CASE("payload retention[pg]: an ended request loses its variables 30 days after it ended and "
          "nothing else",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // One request of each ended state last changed 31 days ago, each with a caller key, a vendor
    // reference and an attempt record; one 29 days ago, one yesterday and one that has not ended.
    std::vector<std::string> old_ids;
    for (const char* state : kTerminalStates)
        old_ids.push_back(add(f, {.state = state,
                                  .age_days = 31,
                                  .key = std::string{"old-"} + state,
                                  .external_ref = std::string{"ref-"} + state}));
    const std::string young = add(f, {.age_days = 29, .key = "young-29"});
    const std::string recent = add(f, {.age_days = 1, .key = "recent-1"});
    const std::string queued = add(f, {.state = "pending", .age_days = 31, .key = "queued-31"});
    for (const std::string& id : old_ids)
        add_attempt(f, id);
    add_attempt(f, recent);
    f.settle("payload");
    const std::string kept_before = kept_columns(f);

    CHECK(f.retention->run_payload_pass() == 5);

    // The values are gone and the drop is stamped, on exactly the five.
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == "5");
    CHECK(f.requests("payload_dropped_at IS NOT NULL AND length(variables) = 0") == "5");
    for (const std::string& id : old_ids)
        CHECK(f.requests("id = '" + id + "' AND payload_dropped_at IS NOT NULL") == "1");
    // The stamp is the database's own clock.
    CHECK(f.requests("payload_dropped_at IS NOT NULL AND abs(extract(epoch from now() - "
                     "payload_dropped_at)) < 60") == "5");
    // Everything else is as it was, `updated_at` included: the drop does not restart the evidence
    // window. Attempts stay, no tombstone is written and no row is deleted.
    CHECK(kept_columns(f) == kept_before);
    CHECK(f.requests() == "8");
    CHECK(f.attempts() == "6");
    CHECK(f.tombstones() == "0");
    // The 29-day request, the recent one and the one that has not ended keep their values.
    for (const std::string& id : {young, recent, queued})
        CHECK(f.requests("id = '" + id +
                         "' AND payload_dropped_at IS NULL AND "
                         "convert_from(variables, 'UTF8') = 'variables-text'") == "1");

    CHECK(f.passes("payload", "deleted") == 1);
    CHECK(f.payloads_dropped_total() == 5);
    // The payload pass deletes nothing, so the delete totals do not move.
    CHECK(f.deleted_total("request") == 0);
    CHECK(f.deleted_total("tombstone") == 0);
    CHECK(f.meta("payload_prune_settled") == "1");
}

TEST_CASE("payload retention[pg]: a request whose payload was dropped is still read and answered",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string id = add(f, {.age_days = 31, .key = "k-dropped"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");
    CHECK(f.retention->run_payload_pass() == 1);

    const auto rec = f.store->get(id, RequestReadScope::all());
    REQUIRE(rec.has_value());
    CHECK(rec->id == id);
    CHECK(rec->state == RequestState::Delivered);
    CHECK(rec->payload_digest_hex == std::string(64, 'c'));
    CHECK(rec->caller_key == "k-dropped");
    CHECK(rec->body_bytes == 10);
    const auto with_variables = f.store->get(id, RequestReadScope::all(), true);
    REQUIRE(with_variables.has_value());
    REQUIRE(with_variables->variables.has_value());
    CHECK(with_variables->variables->empty());

    // The key still answers from the live row, with its digest.
    const auto hit = f.store->find_by_key(digest_of(0xbb), "k-dropped");
    REQUIRE(hit.has_value());
    REQUIRE(hit->has_value());
    CHECK((*hit)->id == id);
    CHECK((*hit)->state == RequestState::Delivered);
    CHECK((*hit)->payload_digest_hex == std::string(64, 'c'));
    const auto again = f.store->enqueue(resubmit("k-dropped"));
    REQUIRE(again.has_value());
    CHECK(again->existing);
    CHECK(again->id == id);
    CHECK(f.requests() == "2");
}

TEST_CASE(
    "payload retention[pg]: a second pass finds nothing and does not select a dropped row again",
    "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // A keyless request, a dead one, one with an audit row still owed and one with the submit
    // audit row owed: the pass removes values, and an owed audit row does not hold them back.
    const std::string keyless = add(f, {.age_days = 31});
    add(f, {.state = "dead", .age_days = 40, .key = "k-dead"});
    add(f, {.age_days = 50, .key = "k-audit-owed", .audit_owed = true});
    add(f, {.age_days = 60, .key = "k-submit-owed", .submit_audit_owed = true});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");

    CHECK(f.retention->run_payload_pass() == 4);
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == "4");
    CHECK(f.requests("id = '" + keyless + "' AND length(variables) = 0") == "1");
    CHECK(f.requests("audit_owed OR submit_audit_owed") == "2"); // the flags are not touched
    const std::string dropped_at =
        f.value("SELECT string_agg(payload_dropped_at::text, ',' ORDER BY id) FROM "
                "outbound_request_store.request WHERE payload_dropped_at IS NOT NULL");

    // The stamp makes the row's payload expression NULL: nothing is due, and the stamps stay.
    CHECK(f.retention->run_payload_pass() == 0);
    CHECK(f.passes("payload", "nothing_due") == 1);
    CHECK(f.value("SELECT string_agg(payload_dropped_at::text, ',' ORDER BY id) FROM "
                  "outbound_request_store.request WHERE payload_dropped_at IS NOT NULL") ==
          dropped_at);
    CHECK(f.payloads_dropped_total() == 4);
    CHECK(f.passes("payload", "deleted") == 1);
}

TEST_CASE("payload retention[pg]: a request that has not ended keeps its variables at any age",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // Each held back by its state, 400 days old; plus one ended request that may be dropped and a
    // recent one that makes the table more than a would-wipe.
    const std::vector<std::string> kept = {
        add(f, {.state = "pending", .age_days = 400, .key = "k-pending"}),
        add(f, {.state = "sending", .age_days = 400, .key = "k-sending"}),
        add(f, {.state = "retry_wait", .age_days = 400, .key = "k-retry"}),
        add(f, {.state = "needs_resolution", .age_days = 400, .key = "k-resolve"}),
    };
    const std::string goes = add(f, {.age_days = 400, .key = "k-goes"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");

    CHECK(f.retention->run_payload_pass() == 1);
    CHECK(f.retention->run_payload_pass() == 0);
    CHECK(f.retention->run_payload_pass() == 0);
    for (const std::string& id : kept)
        CHECK(f.requests("id = '" + id +
                         "' AND payload_dropped_at IS NULL AND "
                         "convert_from(variables, 'UTF8') = 'variables-text'") == "1");
    CHECK(f.requests("id = '" + goes + "' AND payload_dropped_at IS NOT NULL") == "1");
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == "1");
    CHECK(f.requests() == "6");
}

TEST_CASE("payload retention[pg]: the database refuses a stamp on a request that has not ended",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // The pass never selects such a row; the constraint is the second line, so a path that
    // makes a dropped request claimable again fails instead of sending empty variables.
    const std::string id = add(f, {.state = "pending", .age_days = 1, .key = "k-pending"});
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult stamp{PQexec(conn.get(), ("UPDATE outbound_request_store.request SET "
                                       "payload_dropped_at = now() WHERE id = '" +
                                       id + "'")
                                          .c_str())};
    CHECK_FALSE(stamp.ok());
    CHECK(std::string{PQresultErrorMessage(stamp.get())}.find("request_payload_drop_needs_end") !=
          std::string::npos);
    const std::string ended = add(f, {.age_days = 31, .key = "k-dropped-then-replayed"});
    f.settle("payload");
    add(f, {.age_days = 1, .key = "k-recent"});
    CHECK(f.retention->run_payload_pass() == 1);
    PgResult replay{PQexec(conn.get(), ("UPDATE outbound_request_store.request SET "
                                        "state = 'pending', outcome = NULL, outcome_reason = NULL "
                                        "WHERE id = '" +
                                        ended + "'")
                                           .c_str())};
    CHECK_FALSE(replay.ok());
    CHECK(std::string{PQresultErrorMessage(replay.get())}.find("request_payload_drop_needs_end") !=
          std::string::npos);
    CHECK(f.requests("id = '" + ended + "' AND state = 'delivered'") == "1");
}

TEST_CASE("payload retention[pg]: a dead request without an ordering key is dropped and pruned "
          "like the others",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // A dead request with no ordering key blocks nothing, so it is not held back. The one that
    // carries an ordering key is held back, by the cases below.
    const std::string dead = add(f, {.state = "dead", .age_days = 181, .key = "k-dead"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");
    f.settle("request");
    CHECK(f.retention->run_payload_pass() == 1);
    CHECK(f.requests("id = '" + dead + "' AND payload_dropped_at IS NOT NULL") == "1");
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.requests("id = '" + dead + "'") == "0");
    CHECK(f.tombstones("caller_key = 'k-dead' AND state = 'dead'") == "1");
}

TEST_CASE("payload retention[pg]: a dead head that holds its ordering key keeps its payload at any "
          "age, until it is released",
          "[pg][outbound_request][outbound_retention][outbound_ordering]") {
    Fixture f;
    // A pruned-eligible dead head: 400 days old, with a waiting request of its key behind it.
    // Beside it a dead request without a key and a delivered one with a key, of the same age, which
    // go.
    const std::string head =
        add(f, {.state = "dead", .age_days = 400, .key = "k-head", .ordering_key = "order-1"});
    add(f, {.state = "pending", .age_days = 1, .key = "k-next", .ordering_key = "order-1"});
    const std::string unkeyed = add(f, {.state = "dead", .age_days = 400, .key = "k-unkeyed-dead"});
    const std::string delivered =
        add(f, {.age_days = 400, .key = "k-keyed-delivered", .ordering_key = "order-2"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");
    const std::string held = "' AND payload_dropped_at IS NULL AND "
                             "convert_from(variables, 'UTF8') = 'variables-text'";

    CHECK(f.retention->run_payload_pass() == 2);
    // Pass after pass, the head keeps its payload and is never stamped.
    for (int i = 0; i < 3; ++i)
        CHECK(f.retention->run_payload_pass() == 0);
    CHECK(f.requests("id = '" + head + held) == "1");
    CHECK(f.requests("id IN ('" + unkeyed + "', '" + delivered +
                     "') AND payload_dropped_at IS NOT NULL AND length(variables) = 0") == "2");

    // The operator releases it. It is cancelled, its window runs from the release, and the next
    // pass after that window drops its payload.
    const auto released = cancel_now(*f.store, head);
    REQUIRE(released.has_value());
    REQUIRE(released->applied);
    CHECK(f.requests("id = '" + head +
                     "' AND state = 'cancelled' AND outcome = 'ok' AND "
                     "outcome_reason = 'operator_cancelled'") == "1");
    CHECK(f.retention->run_payload_pass() == 0);
    CHECK(f.requests("id = '" + head + held) == "1");
    f.sql("UPDATE outbound_request_store.request SET updated_at = updated_at - interval '31 days' "
          "WHERE id = '" +
          head + "'");
    CHECK(f.retention->run_payload_pass() == 1);
    CHECK(f.requests("id = '" + head + "' AND payload_dropped_at IS NOT NULL") == "1");
}

TEST_CASE("payload retention[pg]: a held dead head is not an overdue payload",
          "[pg][outbound_request][outbound_retention][outbound_ordering]") {
    Fixture f;
    add(f, {.state = "dead", .age_days = 100, .key = "k-head", .ordering_key = "order-1"});
    f.store->refresh_depth_gauges();
    CHECK(f.metrics.gauge(kPayloadsOverdue).value() == 0);
    // The same request without a key is overdue.
    add(f, {.state = "dead", .age_days = 100, .key = "k-unkeyed-dead"});
    f.store->refresh_depth_gauges();
    CHECK(f.metrics.gauge(kPayloadsOverdue).value() == 1);
}

TEST_CASE("payload retention[pg]: the drop does not restart the evidence window",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string id = add(f, {.age_days = 31, .key = "k-evidence"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");
    const std::string updated_at = f.value(
        "SELECT updated_at::text FROM outbound_request_store.request WHERE id = '" + id + "'");

    CHECK(f.retention->run_payload_pass() == 1);
    CHECK(f.value("SELECT updated_at::text FROM outbound_request_store.request WHERE id = '" + id +
                  "'") == updated_at);

    // 179 days after it ended: it stays, though the drop was 148 days ago.
    f.sql("UPDATE outbound_request_store.request SET updated_at = updated_at - interval '148 days' "
          "WHERE id = '" +
          id + "'");
    f.settle("request");
    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.requests("id = '" + id + "'") == "1");
    // 181 days after it ended: it goes, the drop being counted from nothing.
    f.sql("UPDATE outbound_request_store.request SET updated_at = updated_at - interval '2 days' "
          "WHERE id = '" +
          id + "'");
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.requests("id = '" + id + "'") == "0");
    CHECK(f.tombstones("caller_key = 'k-evidence'") == "1");
}

TEST_CASE("payload retention[pg]: a pass drops at most the cap and the next takes the rest",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_requests(f, static_cast<int>(kPayloadDropCapPerPass) + 1, 31, "bulk");
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");

    CHECK(f.retention->run_payload_pass() == kPayloadDropCapPerPass);
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == std::to_string(kPayloadDropCapPerPass));
    CHECK(f.retention->run_payload_pass() == 1);
    CHECK(f.requests("payload_dropped_at IS NOT NULL") ==
          std::to_string(kPayloadDropCapPerPass + 1));
    CHECK(f.retention->run_payload_pass() == 0);
    CHECK(f.requests() == std::to_string(kPayloadDropCapPerPass + 2));
    CHECK(f.passes("payload", "deleted") == 2);
    CHECK(f.passes("payload", "nothing_due") == 1);
    CHECK(f.payloads_dropped_total() == static_cast<double>(kPayloadDropCapPerPass + 1));
}

TEST_CASE("payload retention[pg]: a failed pass changes nothing and the next one drops",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string id = add(f, {.age_days = 31, .key = "k-old"});
    add_attempt(f, id);
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");
    const std::string before = snapshot(f);
    // A stamp the table refuses: the update fails, and the pass stands undone whole.
    f.sql("ALTER TABLE outbound_request_store.request ADD CONSTRAINT refuse_stamp "
          "CHECK (payload_dropped_at IS NULL) NOT VALID");

    CHECK(f.retention->run_payload_pass() == -1);
    CHECK(snapshot(f) == before);
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == "0");
    CHECK(f.passes("payload", "error") == 1);
    CHECK(f.payloads_dropped_total() == 0);

    f.sql("ALTER TABLE outbound_request_store.request DROP CONSTRAINT refuse_stamp");
    CHECK(f.retention->run_payload_pass() == 1);
    CHECK(f.requests("id = '" + id + "' AND length(variables) = 0") == "1");
    CHECK(f.attempts() == "1");
}

TEST_CASE("payload retention[pg]: a held pass lock skips; the other passes have their own locks",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    seed_due(f, Stage::Payload, 1);
    seed_recent(f, Stage::Payload);
    seed_due(f, Stage::Request, 1);
    f.settle("payload");
    f.settle("request");

    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult lock{PQexec(holder.get(), "SELECT pg_advisory_lock(hashtextextended("
                                       "'outbound_request_store:retention_payload', 0))")};
    REQUIRE(lock.ok());
    const std::string before = snapshot(f);
    CHECK(f.retention->run_payload_pass() == 0);
    CHECK(f.passes("payload", "skipped_lock") == 1);
    CHECK(snapshot(f) == before); // the holder won the tick
    // The request pass is not held by the payload pass's lock.
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.passes("request", "skipped_lock") == 0);

    PgResult unlock{PQexec(holder.get(), "SELECT pg_advisory_unlock(hashtextextended("
                                         "'outbound_request_store:retention_payload', 0))")};
    CHECK(unlock.ok());
    CHECK(f.retention->run_payload_pass() == 1);
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == "1");
}

TEST_CASE("payload retention[pg]: a second replica's pass finds the anchor the first one stored",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    seed_due(f, Stage::Payload, 2);
    seed_recent(f, Stage::Payload);
    PgPool other_pool{{.conninfo = f.dsn(), .size = 2}};
    REQUIRE(other_pool.valid());
    OutboundRequestRetention other{other_pool, *f.store};

    CHECK(f.retention->run_payload_pass() == 0); // the first pass of the fleet declines
    CHECK(other.run_payload_pass() == 2);        // the anchor is shared, so the second does not
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == "2");
}

TEST_CASE("payload retention[pg]: the payload index serves the guard's probe",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_requests(f, 50, 31, "idx");
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult off{PQexec(conn.get(), "SET enable_seqscan = off")};
    REQUIRE(off.ok());
    const std::string probe = "SELECT EXISTS(SELECT 1 FROM outbound_request_store.request WHERE " +
                              std::string{kPayloadDroppableAtSql} + " < 1000)";
    PgResult plan{PQexec(conn.get(), ("EXPLAIN " + probe).c_str())};
    REQUIRE(plan.ok());
    std::string text;
    for (int i = 0; i < PQntuples(plan.get()); ++i)
        text += std::string{PQgetvalue(plan.get(), i, 0)} + "\n";
    INFO(text);
    CHECK(text.find("request_payload_drop_idx") != std::string::npos);
}

TEST_CASE("payload retention[pg]: a backlog above 12,000 rows drains within the drain bound",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // More than 12,000 rows (12 statements of the cap) and not a multiple of the cap, so the
    // drain runs past 12 statements and the last statement is a partial one that ends it.
    const int backlog = static_cast<int>(kPayloadDropCapPerPass) * 12 + 500;
    add_bulk_requests(f, backlog, 31, "backlog");
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");

    // The drain loop of the server, with its stops: a result below the cap, kPruneDrainPasses
    // statements, or the budget (the loop itself is pinned in server.cpp by the lexical gate).
    int statements = 0;
    int dropped_total = 0;
    const auto start = std::chrono::steady_clock::now();
    for (int drain = 0;
         drain < kPruneDrainPasses && !drain_budget_spent(std::chrono::steady_clock::now() - start);
         ++drain) {
        const int dropped = f.retention->run_payload_pass();
        ++statements;
        REQUIRE(dropped >= 0);
        dropped_total += dropped;
        if (dropped != kPayloadDropCapPerPass)
            break;
    }
    CHECK(statements == 13);
    CHECK(dropped_total == backlog);
    CHECK(f.requests("payload_dropped_at IS NULL AND updated_at < now() - interval '20 days'") ==
          "0");
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == std::to_string(backlog));
    CHECK(f.payloads_dropped_total() == static_cast<double>(backlog));
}

TEST_CASE("payload retention[pg]: a row another transaction holds is left, the pass drops the rest",
          "[pg][outbound_request][outbound_retention][skip-locked]") {
    Fixture f;
    const std::string held = add(f, {.age_days = 40, .key = "k-held"});
    add(f, {.age_days = 40, .key = "k-b"});
    add(f, {.age_days = 40, .key = "k-c"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("payload");

    // A second pool whose connections give up a lock wait after 1.5 s, so that a pass that waited
    // for the held row would fail here instead of waiting out the default.
    PgPool short_wait{{.conninfo = f.dsn(), .size = 2, .lock_timeout_ms = 1500}};
    REQUIRE(short_wait.valid());
    OutboundRequestRetention other{short_wait, *f.store};

    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult begin{PQexec(holder.get(), "BEGIN")};
    REQUIRE(begin.ok());
    PgResult lock{PQexec(
        holder.get(),
        ("SELECT id FROM outbound_request_store.request WHERE id = '" + held + "' FOR UPDATE")
            .c_str())};
    REQUIRE(lock.ok());

    CHECK(other.run_payload_pass() == 2);
    CHECK(f.requests("payload_dropped_at IS NOT NULL") == "2");
    CHECK(f.requests("id = '" + held +
                     "' AND payload_dropped_at IS NULL AND "
                     "convert_from(variables, 'UTF8') = 'variables-text'") == "1");

    PgResult done{PQexec(holder.get(), "COMMIT")};
    REQUIRE(done.ok());
    // The held row is taken by a later pass.
    CHECK(other.run_payload_pass() == 1);
    CHECK(f.requests("id = '" + held + "' AND payload_dropped_at IS NOT NULL") == "1");
}

TEST_CASE("payload retention[pg]: the overdue gauge counts only ended requests that still hold "
          "their variables past 31 days",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    CHECK(f.metrics.gauge(kPayloadsOverdue).value() == 0);
    add(f, {.age_days = 40, .key = "k-over-40"});
    add(f, {.age_days = 32, .key = "k-over-32"});
    add(f, {.state = "dead", .age_days = 100, .key = "k-over-dead"});
    // None of these counts: payload already dropped, variables already empty, inside the window,
    // past the window but inside the day of slack, and not ended at any age.
    add(f, {.age_days = 40, .key = "k-dropped", .payload_dropped = true});
    add(f, {.age_days = 40, .key = "k-empty", .variables = ""});
    add(f, {.age_days = 20, .key = "k-inside"});
    add(f, {.age_days = 30, .key = "k-slack"});
    add(f, {.state = "pending", .age_days = 400, .key = "k-pending"});
    add(f, {.state = "needs_resolution", .age_days = 400, .key = "k-resolve"});

    f.store->refresh_depth_gauges();
    CHECK(f.metrics.gauge(kPayloadsOverdue).value() == 3);

    // The payload pass drops them and the next refresh sees none.
    f.settle("payload");
    // The three overdue rows, the empty one (stamped, it has nothing to drop) and the 30 day row.
    CHECK(f.retention->run_payload_pass() == 5);
    f.store->refresh_depth_gauges();
    CHECK(f.metrics.gauge(kPayloadsOverdue).value() == 0);
}

TEST_CASE("payload retention[pg]: a failed overdue read keeps the gauge and counts the degrade",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 40, .key = "k-keep-1"});
    add(f, {.age_days = 40, .key = "k-keep-2"});
    f.store->refresh_depth_gauges();
    REQUIRE(f.metrics.gauge(kPayloadsOverdue).value() == 2);
    const auto degrades = [&] {
        return f.metrics.counter(kReadDegrade, {{"reason", "query_error"}}).value();
    };
    // Only the overdue count reads this column, so only that read fails; the queue counts and the
    // resolution read still answer.
    f.sql("ALTER TABLE outbound_request_store.request "
          "RENAME COLUMN payload_dropped_at TO payload_dropped_at_renamed");
    const double before = degrades();
    f.store->refresh_depth_gauges();
    // The gauge keeps its last value (it is not set to 0) and the failure is counted once.
    CHECK(f.metrics.gauge(kPayloadsOverdue).value() == 2);
    CHECK(degrades() - before == 1);
}

TEST_CASE("payload retention[pg]: the resolution gauge refreshes when the all-state count fails",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.state = "needs_resolution", .age_days = 1, .key = "k-nr-1"});
    f.store->refresh_depth_gauges();
    REQUIRE(f.metrics.gauge(kNeedsResolution).value() == 1);
    // A second request waits for an operator, and a row holds a state the count does not know, so
    // the count of every state fails on it. The read of the waiting requests does not.
    add(f, {.state = "needs_resolution", .age_days = 1, .key = "k-nr-2"});
    f.sql("ALTER TABLE outbound_request_store.request DROP CONSTRAINT request_state_check");
    add(f, {.state = "unknown_state", .age_days = 1, .key = "k-odd"});
    const auto degrades = [&] {
        return f.metrics.counter(kReadDegrade, {{"reason", "query_error"}}).value();
    };
    const double before = degrades();
    f.store->refresh_depth_gauges();
    CHECK(degrades() - before == 1);
    CHECK(f.metrics.gauge(kNeedsResolution).value() == 2);
}

TEST_CASE("payload retention[pg]: the payload index serves the overdue count",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_requests(f, 50, 40, "overdue-idx");
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult off{PQexec(conn.get(), "SET enable_seqscan = off")};
    REQUIRE(off.ok());
    // The statement the gauge runs, with its one parameter put in as a literal.
    std::string sql = payload_overdue_count_sql();
    const std::string param = "$1";
    const auto at = sql.find(param);
    REQUIRE(at != std::string::npos);
    sql.replace(at, param.size(), std::to_string(kPayloadOverdueAfterMs));
    CHECK(sql.find("$") == std::string::npos);
    PgResult plan{PQexec(conn.get(), ("EXPLAIN " + sql).c_str())};
    REQUIRE(plan.ok());
    std::string text;
    for (int i = 0; i < PQntuples(plan.get()); ++i)
        text += std::string{PQgetvalue(plan.get(), i, 0)} + "\n";
    INFO(text);
    CHECK(text.find("request_payload_drop_idx") != std::string::npos);
}

// --- the request pass ----------------------------------------------------------------------------

TEST_CASE("request retention[pg]: an ended request goes 180 days after it ended, with its attempts",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // One request of each terminal state last changed 181 days ago, each with a caller key and an
    // attempt record; one 179 days ago and one yesterday stay.
    std::vector<std::string> old_ids;
    for (const char* state : kTerminalStates)
        old_ids.push_back(add(f, {.state = state,
                                  .age_days = 181,
                                  .key = std::string{"old-"} + state,
                                  .external_ref = std::string{"ref-"} + state}));
    const std::string young = add(f, {.age_days = 179, .key = "young-179"});
    const std::string recent = add(f, {.age_days = 1, .key = "recent-1"});
    for (const std::string& id : old_ids)
        add_attempt(f, id);
    add_attempt(f, recent);
    f.settle("request");

    CHECK(f.retention->run_request_pass() == 5);
    CHECK(f.requests() == "2");
    CHECK(f.requests("id IN ('" + young + "', '" + recent + "')") == "2");
    // The attempts of the deleted requests went with them; the survivor's stays.
    CHECK(f.attempts() == "1");
    // Every keyed request left its tombstone (the row trigger of the store runs in the same
    // statement as the delete): the ones that stayed left none.
    CHECK(f.tombstones() == "5");
    CHECK(f.tombstones("caller_key IN ('young-179', 'recent-1')") == "0");
    for (std::size_t i = 0; i < old_ids.size(); ++i) {
        const std::string state = kTerminalStates[i];
        CHECK(f.value("SELECT concat_ws('|', request_id::text, state, outcome, outcome_reason, "
                      "external_ref, encode(payload_digest, 'hex') = repeat('cc', 32), "
                      "encode(namespace_key, 'hex') = repeat('bb', 32)) FROM "
                      "outbound_request_store.dedup_tombstone WHERE caller_key = 'old-" +
                      state + "'") ==
              old_ids[i] + "|" + state + "|ok|seeded_reason|ref-" + state + "|t|t");
    }
    // A tombstone's own clock is the delete's: it dates from this pass.
    CHECK(f.tombstones("abs(pruned_at_ms - " + std::to_string(f.now_ms()) + ") < 60000") == "5");

    CHECK(f.passes("request", "deleted") == 1);
    CHECK(f.deleted_total("request") == 5);
    CHECK(f.payloads_dropped_total() == 0); // the request pass drops no payload
}

TEST_CASE(
    "request retention[pg]: a request goes at 180 days whether or not its payload was dropped",
    "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string kept_payload = add(f, {.age_days = 181, .key = "k-kept-payload"});
    const std::string dropped =
        add(f, {.age_days = 182, .key = "k-dropped", .payload_dropped = true});
    const std::string dropped_young =
        add(f, {.age_days = 100, .key = "k-dropped-young", .payload_dropped = true});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request");

    CHECK(f.retention->run_request_pass() == 2);
    CHECK(f.requests("id IN ('" + kept_payload + "', '" + dropped + "')") == "0");
    CHECK(f.requests("id = '" + dropped_young + "'") == "1"); // dropped, but not yet 180 days
    CHECK(f.tombstones() == "2");
}

TEST_CASE("request retention[pg]: a request without a caller key leaves no tombstone",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 181});
    add(f, {.state = "dead", .age_days = 181});
    add(f, {.age_days = 1});
    f.settle("request");
    CHECK(f.retention->run_request_pass() == 2);
    CHECK(f.requests() == "1");
    CHECK(f.tombstones() == "0");
}

TEST_CASE("request retention[pg]: a dead head that holds its ordering key is never pruned until it "
          "is released, then it goes at the next window",
          "[pg][outbound_request][outbound_retention][outbound_ordering]") {
    Fixture f;
    // A pruned-eligible dead head: 400 days old, with a waiting request of its key behind it.
    // Beside it a dead request without a key and a delivered one with a key, of the same age, which
    // go.
    const std::string head =
        add(f, {.state = "dead", .age_days = 400, .key = "k-head", .ordering_key = "order-1"});
    const std::string next =
        add(f, {.state = "pending", .age_days = 1, .key = "k-next", .ordering_key = "order-1"});
    add(f, {.state = "dead", .age_days = 400, .key = "k-unkeyed-dead"});
    add(f, {.age_days = 400, .key = "k-keyed-delivered", .ordering_key = "order-2"});
    add(f, {.age_days = 1, .key = "k-recent"});
    add_attempt(f, head);
    f.settle("request");

    CHECK(f.retention->run_request_pass() == 2);
    // It survives every pass, with its attempt record, and leaves no tombstone.
    for (int i = 0; i < 3; ++i)
        CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.requests("id = '" + head + "' AND state = 'dead'") == "1");
    CHECK(f.attempts() == "1");
    CHECK(f.tombstones("caller_key = 'k-head'") == "0");

    // Released, it is cancelled and its window runs from the release.
    const auto released = cancel_now(*f.store, head);
    REQUIRE(released.has_value());
    REQUIRE(released->applied);
    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.requests("id = '" + head + "'") == "1");
    f.sql("UPDATE outbound_request_store.request SET updated_at = updated_at - interval '181 days' "
          "WHERE id = '" +
          head + "'");
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.requests("id = '" + head + "'") == "0");
    CHECK(f.attempts() == "0");
    CHECK(f.tombstones("caller_key = 'k-head' AND state = 'cancelled' AND "
                       "outcome = 'ok' AND outcome_reason = 'operator_cancelled'") == "1");
    // The waiting request is not an ended request: it stays.
    CHECK(f.requests("id = '" + next + "' AND state = 'pending'") == "1");
}

TEST_CASE("request retention[pg]: rows from before the ordering key keep their windows after the "
          "upgrade",
          "[pg][outbound_request][outbound_retention][outbound_ordering]") {
    Fixture f;
    rewind_to_version_4(f);
    // As that build left them: dead and delivered requests that ended 400 days ago, and a recent
    // one.
    add_pre_ordering_requests(f, 3, 400, "old-dead", "dead");
    add_pre_ordering_requests(f, 2, 400, "old-delivered", "delivered");
    add_pre_ordering_requests(f, 1, 1, "old-recent", "delivered");
    {
        OutboundRequestStore upgraded{*f.pool};
        REQUIRE(upgraded.is_open());
    }
    CHECK(f.value("SELECT version FROM public.schema_meta WHERE store = "
                  "'outbound_request_store'") == "7");
    // No row has a key or a sequence number, and the indexes are the ones that serve the new text.
    CHECK(f.requests("ordering_key IS NULL AND ordering_seq IS NULL") == "6");
    CHECK(f.value("SELECT count(*) FROM pg_indexes WHERE schemaname = 'outbound_request_store' "
                  "AND indexname IN ('request_prune_idx', 'request_payload_drop_idx', "
                  "'request_submitter_queue_idx') AND indexdef LIKE '%ordering_key%'") == "3");
    f.settle("payload");
    f.settle("request");
    // Every old dead request is dropped and pruned as before, with its tombstone.
    CHECK(f.retention->run_payload_pass() == 5);
    CHECK(f.retention->run_request_pass() == 5);
    CHECK(f.requests() == "1");
    CHECK(f.tombstones() == "5");
    CHECK(f.tombstones("state = 'dead'") == "3");
}

TEST_CASE("request retention[pg]: a request that has not ended is never selected, at any age",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // Each held back by its state or by an audit row still owed, 400 days old; plus one ended
    // request that may go and a recent one that makes the table more than a would-wipe.
    const std::vector<std::string> kept = {
        add(f, {.state = "pending", .age_days = 400, .key = "k-pending"}),
        add(f, {.state = "sending", .age_days = 400, .key = "k-sending"}),
        add(f, {.state = "retry_wait", .age_days = 400, .key = "k-retry"}),
        add(f, {.state = "needs_resolution", .age_days = 400, .key = "k-resolve"}),
        add(f, {.age_days = 400, .key = "k-audit-owed", .audit_owed = true}),
        add(f, {.age_days = 400, .key = "k-submit-owed", .submit_audit_owed = true}),
    };
    add(f, {.age_days = 400, .key = "k-goes"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request");

    // Pass until a drain ends: the first removes the one eligible row, the next find nothing.
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.retention->run_request_pass() == 0);
    for (const std::string& id : kept)
        CHECK(f.requests("id = '" + id + "'") == "1");
    CHECK(f.requests() == "7");
    CHECK(f.requests("state = 'pending'") == "1");
    CHECK(f.requests("state = 'sending'") == "1");
    CHECK(f.requests("state = 'retry_wait'") == "1");
    CHECK(f.requests("state = 'needs_resolution'") == "1");
    CHECK(f.tombstones() == "1");

    // Once the reconciler clears an owed flag the row is an ordinary ended request.
    f.sql("UPDATE outbound_request_store.request SET audit_owed = false, "
          "submit_audit_owed = false");
    CHECK(f.retention->run_request_pass() == 2);
    CHECK(f.requests() == "5");
    CHECK(f.requests("state IN ('delivered', 'dead', 'cancelled', 'expired', 'abandoned')") == "1");
}

TEST_CASE("request retention[pg]: a row stamped far ahead does not disarm the would-wipe check",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 181, .key = "k-old"});
    // Ten days ahead of the database clock is skew, not a survivor: the bound is one day, not
    // the window.
    f.sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
          "pack_digest, definition_id, submitter, namespace_key, payload_digest, variables, "
          "body_bytes, state, expires_at, created_at, updated_at, outcome_reason) VALUES (7, "
          "'example_api', 1, decode(repeat('aa', 32), 'hex'), 'create_record', 'alice', "
          "decode(repeat('bb', 32), 'hex'), decode(repeat('cc', 32), 'hex'), '\\x00', 10, "
          "'delivered', now() + interval '20 days', now(), now() + interval '10 days', 'seeded')");
    f.settle("request");
    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.passes("request", "declined_clock") == 1);
    CHECK(f.requests() == "2");
    // The future row is never deleted, before or after the decline.
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.requests() == "1");
}

TEST_CASE("request retention[pg]: a pass deletes at most the cap and the next takes the rest",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_requests(f, static_cast<int>(kRowPruneCapPerPass) + 1, 181, "bulk");
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request");

    CHECK(f.retention->run_request_pass() == kRowPruneCapPerPass);
    CHECK(f.requests() == "2");
    // The tombstones of the rows deleted so far are exactly those rows.
    CHECK(f.tombstones() == std::to_string(kRowPruneCapPerPass));
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.requests() == "1");
    CHECK(f.tombstones() == std::to_string(kRowPruneCapPerPass + 1));
    CHECK(f.deleted_total("request") == static_cast<double>(kRowPruneCapPerPass + 1));
}

TEST_CASE("request retention[pg]: a failed pass deletes nothing and writes no tombstone",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    const std::string id = add(f, {.age_days = 181, .key = "k-old"});
    add_attempt(f, id);
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request");
    // A tombstone that cannot be written: the delete may not stand without it.
    f.sql("ALTER TABLE outbound_request_store.dedup_tombstone ADD CONSTRAINT refuse_all "
          "CHECK (false) NOT VALID");

    CHECK(f.retention->run_request_pass() == -1);
    CHECK(f.requests() == "2");
    CHECK(f.attempts() == "1");
    CHECK(f.tombstones() == "0");
    CHECK(f.passes("request", "error") == 1);
    CHECK(f.deleted_total("request") == 0);

    f.sql("ALTER TABLE outbound_request_store.dedup_tombstone DROP CONSTRAINT refuse_all");
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.requests() == "1");
    CHECK(f.attempts() == "0");
    CHECK(f.tombstones() == "1");
}

TEST_CASE("request retention[pg]: a held pass lock skips; the tombstone pass has its own lock",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 181, .key = "k-old"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request");
    add_bulk_tombstones(f, 2, 31, "tomb-old");
    add_bulk_tombstones(f, 1, 1, "tomb-recent");
    f.settle("tombstone");

    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult lock{PQexec(holder.get(), "SELECT pg_advisory_lock(hashtextextended("
                                       "'outbound_request_store:retention_request', 0))")};
    REQUIRE(lock.ok());

    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.passes("request", "skipped_lock") == 1);
    CHECK(f.requests() == "2"); // the holder won the tick
    // The tombstone pass is not held by the request pass's lock.
    CHECK(f.retention->run_tombstone_pass() == 2);
    CHECK(f.passes("tombstone", "skipped_lock") == 0);

    PgResult unlock{PQexec(holder.get(), "SELECT pg_advisory_unlock(hashtextextended("
                                         "'outbound_request_store:retention_request', 0))")};
    CHECK(unlock.ok());
    CHECK(f.retention->run_request_pass() == 1);

    // And the other way round.
    add_bulk_tombstones(f, 1, 31, "tomb-old2");
    PgResult lock2{PQexec(holder.get(), "SELECT pg_advisory_lock(hashtextextended("
                                        "'outbound_request_store:retention_tombstone', 0))")};
    REQUIRE(lock2.ok());
    CHECK(f.retention->run_tombstone_pass() == 0);
    CHECK(f.passes("tombstone", "skipped_lock") == 1);
    PgResult unlock2{PQexec(holder.get(), "SELECT pg_advisory_unlock(hashtextextended("
                                          "'outbound_request_store:retention_tombstone', 0))")};
    CHECK(unlock2.ok());
}

TEST_CASE("request retention[pg]: a replay and a request pass that overlap on one old dead "
          "request leave one winner, and a pending request is never deleted",
          "[pg][outbound_request][outbound_retention][outbound_replay]") {
    Fixture f;
    // The one state in which a request is both prunable and replayable: it has ended as `dead`
    // with no ordering key (a keyed dead head is never pruned), it carries a caller key (so a
    // delete leaves a tombstone) and its payload is still held, because the payload pass has not
    // reached it. That is reachable: the payload pass runs on its own anchor and may decline or
    // not have run for the whole of a 180 day window, and the request pass does not look at the
    // payload. A replay then needs only the state, the attempt number and the held payload.
    const std::string id = add(f, {.state = "dead", .age_days = 181, .key = "k-replay-prune"});
    add_attempt(f, id);
    add(f, {.age_days = 1, .key = "k-recent"});
    // A table of the size and with the statistics a real one has, so that the planner chooses as it
    // does there (the first section looks at the plan). The filler is inside the window: no pass
    // selects it.
    add_bulk_requests(f, kFillerRows, 1, "filler");
    f.sql("ANALYZE outbound_request_store.request");
    f.settle("request");
    REQUIRE(f.requests("id = '" + id +
                       "' AND payload_dropped_at IS NULL AND ordering_key IS NULL "
                       "AND " +
                       std::string{kPrunableAtSql} + " < " +
                       std::to_string(f.now_ms() - kRowRetentionMs)) == "1");

    // -1 while the call runs; 0 not applied; 1 applied; 100 plus the error otherwise.
    std::atomic<int> replay_result{-1};
    std::atomic<int> replay_generation{0};
    std::atomic<int> pruned{-100};
    const auto start_replay = [&](Joiner& joiner) {
        joiner.threads.emplace_back([&] {
            const auto out = f.store->replay_dead(id, 0, kDefaultTtl);
            if (!out) {
                replay_result.store(100 + static_cast<int>(out.error()));
                return;
            }
            replay_generation.store(out->generation);
            replay_result.store(out->applied ? 1 : 0);
        });
    };
    const std::string waiting_on_advisory =
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND "
        "wait_event_type = 'Lock' AND wait_event = 'advisory'";
    const std::string id_text = "id = '" + id + "'";

    // How long the case waits to see a call waiting. It is under the store's five second statement
    // bound, so a wait that runs out fails the case at the wait, not as a later `Busy` answer. The
    // store's own bounds on the held replay (two seconds on its lock wait, five on a statement) run
    // meanwhile, and the case polls on one connection every five milliseconds to stay well inside
    // them.
    constexpr auto kWindow = std::chrono::seconds{4};
    const std::string delete_waiting =
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND "
        "wait_event_type = 'Lock' AND query LIKE 'DELETE FROM%'";

    SECTION("the replay holds the row first and the pass waits for it") {
        // The replay's UPDATE is stalled, inside its transaction and after it has locked the row,
        // by a trigger that waits for an advisory lock this case holds. The trigger lifts the lock
        // wait bound of that one transaction (the store sets two seconds). It cannot lift the
        // statement bound (five seconds) of the UPDATE it runs in, which is armed when the
        // statement starts; so the work between the stall and the release is kept to two waits
        // (each reads on one connection every five milliseconds), one thread start and one row
        // read.
        f.sql("CREATE FUNCTION outbound_request_store.stall_replay() RETURNS trigger AS $$ BEGIN "
              "IF OLD.state = 'dead' AND NEW.state = 'pending' THEN "
              "PERFORM set_config('lock_timeout', '0', true); "
              "PERFORM pg_advisory_xact_lock(7240417::bigint); END IF; RETURN NEW; END $$ "
              "LANGUAGE plpgsql");
        f.sql("CREATE TRIGGER stall_replay BEFORE UPDATE ON outbound_request_store.request FOR "
              "EACH ROW EXECUTE FUNCTION outbound_request_store.stall_replay()");

        // The plan that matters. A delete of the form `WHERE ctid IN (SELECT ctid ... LIMIT n)`
        // that is planned as a Tid Scan removed a row that the replay had made `pending` while the
        // delete waited for it, on PostgreSQL 16.10 and 17.6 (16.11, 16.15 and 18.4 kept it). On
        // this table the planner chooses a hash join instead (seen on 16.10: the row survived), so
        // the case would pass on those versions with or without the guard's repeat of the cutoff.
        // The prune therefore runs on a pool whose sessions have hash and merge joins and
        // sequential scans switched off (a database-level setting, seen by connections opened
        // after it), which leaves the Tid Scan as the way to join on ctid.
        f.sql("DO $$ BEGIN "
              "EXECUTE format('ALTER DATABASE %I SET enable_hashjoin = off', current_database()); "
              "EXECUTE format('ALTER DATABASE %I SET enable_mergejoin = off', current_database()); "
              "EXECUTE format('ALTER DATABASE %I SET enable_seqscan = off', current_database()); "
              "END $$");
        // The guard builds its statement inside its own function, so the text below is a copy of
        // the delete without the cutoff repeated outside the subselect (the
        // repeat is pinned by the retention lexical gate). It is the statement on which the
        // versions above delete the replayed row; this check shows that the table and the
        // settings give it the Tid Scan. The pass below runs the guard's own statement, which
        // repeats the cutoff, and the case checks that the row is kept.
        const std::string unrepeated =
            "DELETE FROM outbound_request_store.request WHERE ctid IN (SELECT ctid FROM "
            "outbound_request_store.request WHERE " +
            std::string{kPrunableAtSql} + " < " + std::to_string(f.now_ms() - kRowRetentionMs) +
            "::bigint LIMIT " + std::to_string(kRowPruneCapPerPass) + "::integer) RETURNING 1";
        const std::string plan = f.value("EXPLAIN " + unrepeated);
        INFO(plan);
        REQUIRE(plan.find("Tid Scan") != std::string::npos);
        PgPool steered_pool{{.conninfo = f.dsn(), .size = 2}};
        REQUIRE(steered_pool.valid());
        OutboundRequestRetention steered{steered_pool, *f.store};
        steered.set_metrics(&f.metrics);

        Probe probe{f.dsn()};
        Joiner
            joiner; // declared before the gate: the gate is released first, then the threads join
        AdvisoryGate gate{f.dsn(), "7240417::bigint"};
        start_replay(joiner);
        // The replay is inside its transaction, stalled at its UPDATE, with the row locked.
        REQUIRE(wait_for_value(probe, waiting_on_advisory, "1", kWindow));
        CHECK(replay_result.load() == -1);

        joiner.threads.emplace_back([&] { pruned.store(steered.run_request_pass()); });
        // The pass has selected the old row and its DELETE waits for the row the replay holds:
        // both calls are in flight at once, and neither has changed the row.
        REQUIRE(wait_for_value(probe, delete_waiting, "1", kWindow));
        CHECK(pruned.load() == -100);
        CHECK(replay_result.load() == -1);
        CHECK(probe.value("SELECT count(*) FROM outbound_request_store.request WHERE " + id_text +
                          " AND state = 'dead' AND generation = 1") == "1");

        gate.release();
        joiner.join_all();

        // The replay won: the row is there, pending, one generation on, with its attempt record
        // and without a tombstone; the pass deleted nothing and did not decline. A replay that
        // answers `Busy` here ran out of the store's own bound while the case waited: the machine
        // was too slow for the window above.
        INFO("replay answer " << replay_result.load() << " (Busy is "
                              << 100 + static_cast<int>(RequestError::Busy) << ")");
        CHECK(replay_result.load() == 1);
        CHECK(replay_generation.load() == 2);
        CHECK(pruned.load() == 0);
        CHECK(f.requests(id_text + " AND state = 'pending' AND generation = 2 AND "
                                   "outcome_reason = 'operator_replayed'") == "1");
        CHECK(f.requests() == std::to_string(2 + kFillerRows));
        CHECK(f.attempts() == "1");
        CHECK(f.tombstones() == "0");
        CHECK(f.passes("request", "nothing_due") == 1);
        CHECK(f.deleted_total("request") == 0);
        CHECK(f.all_declines() == 0);
        // A pending request has no retention timestamp, so no later pass selects it either.
        CHECK(f.retention->run_request_pass() == 0);
        CHECK(f.requests(id_text) == "1");
    }

    SECTION("the pass deletes first and the replay finds nothing to replay") {
        // The replay is held at the first thing it does, the enqueue lock, so it is in flight but
        // has not looked at the row when the pass runs. The pass deletes the old row and writes
        // its tombstone; the replay then answers not found and brings nothing back. The replay's
        // wait for that lock is bounded at two seconds by the store and nothing can lift that
        // bound from outside, so only the pass runs inside the window; every row check follows
        // the release.
        Probe probe{f.dsn()};
        Joiner joiner;
        AdvisoryGate gate{f.dsn(), "hashtextextended('outbound_request_store:enqueue', 0)"};
        start_replay(joiner);
        REQUIRE(wait_for_value(probe, waiting_on_advisory, "1", kWindow));
        CHECK(replay_result.load() == -1);

        CHECK(f.retention->run_request_pass() == 1);

        gate.release();
        joiner.join_all();

        // A replay that answers `Busy` here ran out of the store's two second lock bound before
        // the release: the machine was too slow for the window above.
        INFO("replay answer " << replay_result.load() << " (Busy is "
                              << 100 + static_cast<int>(RequestError::Busy) << ")");
        CHECK(replay_result.load() == 100 + static_cast<int>(RequestError::NotFound));
        CHECK(f.requests(id_text) == "0");
        CHECK(f.tombstones("caller_key = 'k-replay-prune'") == "1");
        CHECK(f.requests("state = 'pending'") == "0");
        CHECK(f.requests() == std::to_string(1 + kFillerRows));
        CHECK(f.attempts() == "0");
        CHECK(f.tombstones() == "1");
    }
}

TEST_CASE("request retention[pg]: a second replica's pass finds the anchor the first one stored",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 181, .key = "k-old-1"});
    add(f, {.age_days = 181, .key = "k-old-2"});
    add(f, {.age_days = 1, .key = "k-recent"});
    PgPool other_pool{{.conninfo = f.dsn(), .size = 2}};
    REQUIRE(other_pool.valid());
    OutboundRequestRetention other{other_pool, *f.store};

    CHECK(f.retention->run_request_pass() == 0); // the first pass of the fleet declines
    CHECK(other.run_request_pass() == 2);        // the anchor is shared, so the second does not
    CHECK(f.requests() == "1");
}

TEST_CASE("request retention[pg]: the prune index serves the guard's probe",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_requests(f, 50, 181, "idx");
    PgConn conn{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult off{PQexec(conn.get(), "SET enable_seqscan = off")};
    REQUIRE(off.ok());
    const std::string probe = "SELECT EXISTS(SELECT 1 FROM outbound_request_store.request WHERE " +
                              std::string{kPrunableAtSql} + " < 1000)";
    PgResult plan{PQexec(conn.get(), ("EXPLAIN " + probe).c_str())};
    REQUIRE(plan.ok());
    std::string text;
    for (int i = 0; i < PQntuples(plan.get()); ++i)
        text += std::string{PQgetvalue(plan.get(), i, 0)} + "\n";
    INFO(text);
    CHECK(text.find("request_prune_idx") != std::string::npos);
}

// Kills: a request pass that reads the depth gauges itself, after each deleting statement (the
// gauge would be 1 straight after the pass), a finish_request_drain that never reads them, and one
// that reads them after a drain in which no pass deleted rows.
TEST_CASE("request retention[pg]: the terminal-state gauges are read when the drain ends, not "
          "after each pass",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 181, .key = "k-old-1"});
    add(f, {.age_days = 181, .key = "k-old-2"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request");
    f.store->refresh_depth_gauges();
    CHECK(f.metrics.gauge(kDepth, {{"state", "delivered"}}).value() == 3);

    // The pass deletes two rows and reads no gauge.
    CHECK(f.retention->run_request_pass() == 2);
    CHECK(f.metrics.gauge(kDepth, {{"state", "delivered"}}).value() == 3);
    // The end of the drain reads them once.
    f.retention->finish_request_drain();
    CHECK(f.metrics.gauge(kDepth, {{"state", "delivered"}}).value() == 1);

    // A second end of drain with no deleting pass since reads nothing: a row added behind the
    // gauge's back stays unread.
    add(f, {.age_days = 1, .key = "k-recent-2"});
    f.retention->finish_request_drain();
    CHECK(f.metrics.gauge(kDepth, {{"state", "delivered"}}).value() == 1);
    // A pass that deletes nothing sets no read either.
    CHECK(f.retention->run_request_pass() == 0);
    f.retention->finish_request_drain();
    CHECK(f.metrics.gauge(kDepth, {{"state", "delivered"}}).value() == 1);
}

TEST_CASE("retention[pg]: no request value reaches the log",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 181,
            .key = "secret-caller-key",
            .external_ref = "secret-vendor-ref",
            .variables = "secret-variable-text"});
    add(f, {.age_days = 1, .key = "k-recent"});
    {
        yuzu::test::LogCapture capture;
        // The passes that complete: a decline and a drop of the payload, then a decline, a delete
        // and two with nothing due of the request pass, and a decline of the tombstone pass.
        CHECK(f.retention->run_payload_pass() == 0);
        CHECK(f.retention->run_payload_pass() == 1);
        CHECK(f.retention->run_request_pass() == 0);
        CHECK(f.retention->run_request_pass() == 1);
        CHECK(f.retention->run_request_pass() == 0);
        f.settle("tombstone", 0);
        CHECK(f.retention->run_tombstone_pass() == 0);
        capture.stop();
        const std::string log = capture.text();
        CHECK_FALSE(log.empty());
        // A declined pass is named with its stage and reason, and nothing else.
        CHECK(log.find("payload pass declined: no_anchor") != std::string::npos);
        CHECK(log.find("request pass declined: no_anchor") != std::string::npos);
        CHECK(log.find("secret-caller-key") == std::string::npos);
        CHECK(log.find("secret-vendor-ref") == std::string::npos);
        CHECK(log.find("secret-variable-text") == std::string::npos);
        CHECK(log.find("cccccccc") == std::string::npos);
    }
}

// --- the tombstone pass --------------------------------------------------------------------------

TEST_CASE("tombstone retention[pg]: a tombstone goes 30 days after its request was deleted",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_tombstones(f, 2, 31, "tomb-old");
    add_bulk_tombstones(f, 1, 29, "tomb-young");
    f.settle("tombstone");

    CHECK(f.retention->run_tombstone_pass() == 2);
    CHECK(f.tombstones() == "1");
    CHECK(f.tombstones("caller_key = 'tomb-young-1'") == "1");
    CHECK(f.passes("tombstone", "deleted") == 1);
    CHECK(f.deleted_total("tombstone") == 2);
    CHECK(f.metrics.gauge(kTombstones).value() == 1);
    // The tombstone prune keeps its own anchor, settled marker and lock: nothing of the
    // request prune's was written.
    CHECK(f.meta("tombstone_prune_settled") == "1");
    CHECK(f.value("SELECT count(*) FROM outbound_request_store.retention_meta WHERE key LIKE "
                  "'request\\_prune\\_%'") == "0");
}

TEST_CASE("tombstone retention[pg]: a first pass declines; a quiet table declines, then drains",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_tombstones(f, 2, 31, "tomb-old");
    add_bulk_tombstones(f, 1, 1, "tomb-recent");
    CHECK(f.retention->run_tombstone_pass() == 0);
    CHECK(f.passes("tombstone", "declined_bootstrap") == 1);
    CHECK(f.tombstones() == "3");
    CHECK(f.retention->run_tombstone_pass() == 2);
    CHECK(f.tombstones() == "1");

    // After a quiet 30 days every tombstone is old: a would-wipe, declined once.
    f.sql("UPDATE outbound_request_store.dedup_tombstone SET pruned_at_ms = pruned_at_ms - " +
          std::to_string(40 * kDayMs));
    CHECK(f.retention->run_tombstone_pass() == 0);
    CHECK(f.passes("tombstone", "declined_clock") == 1);
    CHECK(f.tombstones() == "1");
    CHECK(f.retention->run_tombstone_pass() == 1);
    CHECK(f.tombstones() == "0");
    CHECK(f.metrics.gauge(kTombstones).value() == 0);
}

TEST_CASE("tombstone retention[pg]: a pass deletes at most its cap",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_tombstones(f, static_cast<int>(kTombstonePruneCapPerPass) + 1, 31, "tomb-old");
    add_bulk_tombstones(f, 1, 1, "tomb-recent");
    f.settle("tombstone");
    CHECK(f.retention->run_tombstone_pass() == kTombstonePruneCapPerPass);
    CHECK(f.tombstones() == "2");
    CHECK(f.retention->run_tombstone_pass() == 1);
    CHECK(f.tombstones() == "1");
}

TEST_CASE("request retention[pg]: a request whose check is open keeps its row and its variables at "
          "any age",
          "[pg][outbound_request][outbound_retention][outbound_probe]") {
    Fixture f;
    // A needs_resolution request that waits for the check of its unclear send, 400 days since it
    // last changed, beside one ended request the passes may remove and a recent one that makes the
    // table more than a would-wipe.
    const std::string checking =
        add(f, {.state = "needs_resolution", .age_days = 400, .key = "k-checking"});
    f.sql("UPDATE outbound_request_store.request SET probe_next_at = now() + interval '1 hour', "
          "probe_deadline = now() + interval '2 hours' WHERE id = '" +
          checking + "'");
    add(f, {.age_days = 400, .key = "k-goes"});
    add(f, {.age_days = 1, .key = "k-recent"});
    add_bulk_requests(f, 5, 1, "recent");

    // Neither retention expression selects it: the request is not an ended request.
    CHECK(f.requests("id = '" + checking + "' AND (" + std::string{kPrunableAtSql} +
                     ") IS NULL AND (" + std::string{kPayloadDroppableAtSql} + ") IS NULL") == "1");

    f.settle("payload");
    CHECK(f.retention->run_payload_pass() == 1);
    CHECK(f.requests("id = '" + checking +
                     "' AND payload_dropped_at IS NULL AND "
                     "convert_from(variables, 'UTF8') = 'variables-text'") == "1");
    f.settle("request");
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.requests("id = '" + checking + "' AND probe_deadline IS NOT NULL") == "1");
    CHECK(f.requests() == "7");
}
