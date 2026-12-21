/**
 * test_outbound_request_retention.cpp -- PR 1.10 (outbound REST engine): the clock-guarded prunes
 * of the request store (outbound_request_retention.hpp). A request that ended is deleted 30 days
 * after it ended, with its attempts, and leaves a dedup tombstone when it carried a caller key; a
 * tombstone is deleted 30 days after that. A request that has not ended, or whose audit row is
 * still owed, is never selected. The guard cases pin the parts the retention doc names: a missing
 * anchor, a clock step, a would-wipe, an unusable reading, the cap, the lock and the shared anchor.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken
 * (docs/postgres-store-playbook.md section 7). The cases without that tag need no database.
 */
#include "outbound_request_retention.hpp"

#include "outbound_request_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <libpq-fe.h>
#include <yuzu/metrics.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::server::audit_retention::Anomaly;
using yuzu::server::pg::ClockGuardedPruneOutcome;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

constexpr const char* kPasses = "yuzu_server_outbound_retention_passes_total";
constexpr const char* kDeleted = "yuzu_server_outbound_retention_deleted_total";
constexpr const char* kTombstones = "yuzu_server_outbound_tombstones";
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
    /// Past the first-pass decline, with a fresh anchor: the next pass of `prefix` ("request" or
    /// "tombstone") classifies on the rows alone.
    void settle(const std::string& prefix, std::int64_t anchor_offset_ms = 0) const {
        set_meta(prefix + "_prune_settled", "1");
        set_meta(prefix + "_prune_anchor", std::to_string(now_ms() + anchor_offset_ms));
    }
};

struct Row {
    std::string state = "delivered";
    int age_days = 31;   ///< how long ago the row last changed (its `updated_at`)
    std::string key;     ///< caller key; empty = none
    bool audit_owed = false;
    bool submit_audit_owed = false;
    std::string external_ref; ///< empty = none
    std::string variables = "variables-text";
};

std::string insert_row_sql(const Row& r) {
    const bool terminal = is_terminal(r.state);
    const bool sending = r.state == "sending";
    const std::string at = "now() - interval '" + std::to_string(r.age_days) + " days'";
    return "INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
           "pack_digest, definition_id, submitter, namespace_key, caller_key, payload_digest, "
           "variables, body_bytes, state, attempt_token, claim_expires_at, expires_at, created_at, "
           "updated_at, outcome, outcome_reason, external_ref, audit_owed, submit_audit_owed) "
           "VALUES (7, 'example_api', 1, decode(repeat('aa', 32), 'hex'), 'create_record', "
           "'alice', decode(repeat('bb', 32), 'hex'), " +
           (r.key.empty() ? std::string{"NULL"} : quote(r.key)) +
           ", decode(repeat('cc', 32), 'hex'), convert_to(" + quote(r.variables) +
           ", 'UTF8'), 10, " + quote(r.state) + ", " +
           (sending ? "gen_random_uuid()" : "NULL") + ", " +
           (sending ? "now() + interval '1 hour'" : "NULL") + ", now() + interval '1 day', " + at +
           ", " + at + ", " + (terminal ? "'ok'" : "NULL") + ", " +
           (terminal ? "'seeded_reason'" : "NULL") + ", " +
           (r.external_ref.empty() ? std::string{"NULL"} : quote(r.external_ref)) + ", " +
           (r.audit_owed ? "true" : "false") + ", " + (r.submit_audit_owed ? "true" : "false") +
           ") RETURNING id";
}

std::string add(const Fixture& f, const Row& row) { return f.value(insert_row_sql(row)); }

/// `n` keyed `delivered` requests last changed `age_days` ago, keys `<tag>-1` .. `<tag>-n`.
void add_bulk_requests(const Fixture& f, int n, int age_days, const std::string& tag) {
    const std::string at = "now() - interval '" + std::to_string(age_days) + " days'";
    f.sql("INSERT INTO outbound_request_store.request (connection_id, pack, pack_version, "
          "pack_digest, definition_id, submitter, namespace_key, caller_key, payload_digest, "
          "variables, body_bytes, state, expires_at, created_at, updated_at, outcome_reason) "
          "SELECT 7, 'example_api', 1, decode(repeat('aa', 32), 'hex'), 'create_record', 'alice', "
          "decode(repeat('bb', 32), 'hex'), '" +
          tag + "-' || g, decode(repeat('cc', 32), 'hex'), '\\x00', 10, 'delivered', "
          "now() + interval '1 day', " +
          at + ", " + at + ", 'seeded_reason' FROM generate_series(1, " + std::to_string(n) +
          ") g");
}

/// `n` tombstones whose request row was deleted `age_days` ago, keys `<tag>-1` .. `<tag>-n`.
void add_bulk_tombstones(const Fixture& f, int n, int age_days, const std::string& tag) {
    f.sql("INSERT INTO outbound_request_store.dedup_tombstone (namespace_key, caller_key, "
          "payload_digest, request_id, state, pruned_at_ms) SELECT decode(repeat('bb', 32), "
          "'hex'), '" +
          tag + "-' || g, decode(repeat('cc', 32), 'hex'), gen_random_uuid(), 'delivered', "
          "(EXTRACT(EPOCH FROM now()) * 1000)::bigint - " +
          std::to_string(static_cast<std::int64_t>(age_days) * kDayMs) +
          " FROM generate_series(1, " + std::to_string(n) + ") g");
}

} // namespace

// --- no database ---------------------------------------------------------------------------------

TEST_CASE("retention: the windows and caps are the documented ones", "[outbound_retention]") {
    STATIC_REQUIRE(kRowRetentionMs == 30 * kDayMs);
    STATIC_REQUIRE(kTombstoneRetentionMs == 30 * kDayMs);
    STATIC_REQUIRE(kRowPruneCapPerPass == 1000);
    STATIC_REQUIRE(kTombstonePruneCapPerPass == 5000);
    STATIC_REQUIRE(kPruneDrainPasses == 12);
    // A key is answered from its tombstone for as long as a receiver may still dedup it.
    STATIC_REQUIRE(kTombstoneRetention >= kMaxDedupWindow);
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

TEST_CASE("retention: a store that did not open is refused and counted", "[outbound_retention]") {
    PgPool pool{{.conninfo = "this is not a conninfo string"}};
    OutboundRequestStore store{pool};
    REQUIRE_FALSE(store.is_open());
    yuzu::MetricsRegistry metrics;
    OutboundRequestRetention retention{pool, store};
    retention.set_metrics(&metrics);

    // The series are pre-seeded at zero: 2 targets x 7 results, 2 deleted totals and the gauge,
    // and every help text is ASCII.
    const std::string text = metrics.serialize();
    const auto occurrences = [&](const std::string& needle) {
        std::size_t n = 0;
        for (auto at = text.find(needle); at != std::string::npos; at = text.find(needle, at + 1))
            ++n;
        return n;
    };
    CHECK(occurrences(std::string{kPasses} + "{") == 14);
    CHECK(occurrences(std::string{kDeleted} + "{") == 2);
    CHECK(text.find(std::string{kTombstones} + " 0") != std::string::npos);
    bool ascii = true;
    for (const char c : text)
        ascii = ascii && static_cast<unsigned char>(c) < 0x80;
    CHECK(ascii);

    CHECK(retention.run_request_pass() == -1);
    CHECK(retention.run_tombstone_pass() == -1);
    CHECK(metrics.counter(kPasses, {{"target", "request"}, {"result", "error"}}).value() == 1);
    CHECK(metrics.counter(kPasses, {{"target", "tombstone"}, {"result", "error"}}).value() == 1);
    CHECK(metrics.counter(kDeleted, {{"target", "request"}}).value() == 0);
}

// --- the request pass ----------------------------------------------------------------------------

TEST_CASE("request retention[pg]: an ended request goes 30 days after it ended, with its attempts",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // One request of each terminal state last changed 31 days ago, each with a caller key and an
    // attempt record; one 29 days ago and one yesterday stay.
    std::vector<std::string> old_ids;
    for (const char* state : kTerminalStates)
        old_ids.push_back(add(f, {.state = state,
                                  .age_days = 31,
                                  .key = std::string{"old-"} + state,
                                  .external_ref = std::string{"ref-"} + state}));
    const std::string young = add(f, {.age_days = 29, .key = "young-29"});
    const std::string recent = add(f, {.age_days = 1, .key = "recent-1"});
    for (const std::string& id : old_ids)
        f.sql("INSERT INTO outbound_request_store.attempt (request_id, attempt_token, attempt_no) "
              "VALUES ('" + id + "', gen_random_uuid(), 1)");
    f.sql("INSERT INTO outbound_request_store.attempt (request_id, attempt_token, attempt_no) "
          "VALUES ('" + recent + "', gen_random_uuid(), 1)");
    f.settle("request");

    CHECK(f.retention->run_request_pass() == 5);
    CHECK(f.requests() == "2");
    CHECK(f.requests("id IN ('" + young + "', '" + recent + "')") == "2");
    // The attempts of the deleted requests went with them; the survivor's stays.
    CHECK(f.attempts() == "1");
    // Every keyed request left its tombstone (the row trigger of the store runs in the same
    // statement as the delete): the ones that stayed left none.
    CHECK(f.tombstones() == "5");
    CHECK(f.tombstones("caller_key IN ('young-29', 'recent-1')") == "0");
    for (std::size_t i = 0; i < old_ids.size(); ++i) {
        const std::string state = kTerminalStates[i];
        CHECK(f.value("SELECT concat_ws('|', request_id::text, state, outcome, outcome_reason, "
                      "external_ref, encode(payload_digest, 'hex') = repeat('cc', 32), "
                      "encode(namespace_key, 'hex') = repeat('bb', 32)) FROM "
                      "outbound_request_store.dedup_tombstone WHERE caller_key = 'old-" +
                      state + "'") ==
              old_ids[i] + "|" + state + "|ok|seeded_reason|ref-" + state + "|true|true");
    }
    // A tombstone's own clock is the delete's: it dates from this pass.
    CHECK(f.tombstones("abs(pruned_at_ms - " + std::to_string(f.now_ms()) + ") < 60000") == "5");

    CHECK(f.passes("request", "deleted") == 1);
    CHECK(f.deleted_total("request") == 5);
}

TEST_CASE("request retention[pg]: a request without a caller key leaves no tombstone",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31});
    add(f, {.state = "dead", .age_days = 31});
    add(f, {.age_days = 1});
    f.settle("request");
    CHECK(f.retention->run_request_pass() == 2);
    CHECK(f.requests() == "1");
    CHECK(f.tombstones() == "0");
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

TEST_CASE("request retention[pg]: a fresh store and a store with nothing due are not declined",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    // No rows and no anchor at all: nothing is expired, so there is nothing to hold back.
    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.passes("request", "nothing_due") == 1);
    CHECK(f.passes("request", "declined_bootstrap") == 0);
    add(f, {.age_days = 1, .key = "k-recent"});
    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.passes("request", "nothing_due") == 2);
    CHECK(f.requests() == "1");
}

TEST_CASE("request retention[pg]: a first pass with data and no anchor declines, the next deletes",

          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31, .key = "k-old-1"});
    add(f, {.age_days = 32, .key = "k-old-2"});
    add(f, {.age_days = 1, .key = "k-recent"});

    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.requests() == "3");
    CHECK(f.tombstones() == "0");
    CHECK(f.passes("request", "declined_bootstrap") == 1);
    CHECK(f.passes("request", "declined_clock") == 0);
    CHECK(f.meta("request_prune_settled") == "1");
    CHECK(f.meta("request_prune_anchor") != "");

    CHECK(f.retention->run_request_pass() == 2);
    CHECK(f.requests() == "1");
    CHECK(f.passes("request", "deleted") == 1);
    CHECK(f.deleted_total("request") == 2);
}

TEST_CASE("request retention[pg]: a clock step declines once, then the identical repeat drains",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31, .key = "k-old"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request", -2 * kDayMs); // the last reading is two days back: a step of two days

    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.requests() == "2");
    CHECK(f.passes("request", "declined_clock") == 1);
    // The pass re-anchored, so the next pass sees no step and deletes.
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.requests() == "1");
    CHECK(f.passes("request", "deleted") == 1);
}

TEST_CASE("request retention[pg]: a step below the floor does not decline",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31, .key = "k-old"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request", -3'600'000); // an hour back, the cadence
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.passes("request", "declined_clock") == 0);
}

TEST_CASE("request retention[pg]: a table of only expired rows declines once, then drains",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31, .key = "k-old-1"});
    add(f, {.state = "dead", .age_days = 90, .key = "k-old-2"});
    f.settle("request");

    CHECK(f.retention->run_request_pass() == 0); // would wipe every datable row
    CHECK(f.requests() == "2");
    CHECK(f.passes("request", "declined_clock") == 1);
    CHECK(f.retention->run_request_pass() == 2);
    CHECK(f.requests() == "0");
    CHECK(f.passes("request", "declined_clock") == 1);
}

TEST_CASE("request retention[pg]: a row stamped far ahead does not disarm the would-wipe check",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31, .key = "k-old"});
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

TEST_CASE("request retention[pg]: an unusable reading declines once, then the next pass drains",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31, .key = "k-old"});
    add(f, {.age_days = 1, .key = "k-recent"});
    // A reading in the future (a backward step of the shared clock), a negative one and an
    // implausibly early one are each an anomaly, never a quiet reset.
    const std::string kind =
        GENERATE(std::string{"future"}, std::string{"negative"}, std::string{"early"});
    INFO("stored reading: " << kind);
    f.settle("request", kind == "future" ? 3'600'000 : 0);
    if (kind == "negative")
        f.set_meta("request_prune_anchor", "-5");
    if (kind == "early")
        f.set_meta("request_prune_anchor", "123");

    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.passes("request", "declined_clock") == 1);
    CHECK(f.requests() == "2");
    // The decline re-anchored at the database clock, so the next pass reads a usable one.
    CHECK(f.retention->run_request_pass() == 1);
    CHECK(f.requests() == "1");
}

TEST_CASE("request retention[pg]: a pass deletes at most the cap and the next takes the rest",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_requests(f, static_cast<int>(kRowPruneCapPerPass) + 1, 31, "bulk");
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
    const std::string id = add(f, {.age_days = 31, .key = "k-old"});
    f.sql("INSERT INTO outbound_request_store.attempt (request_id, attempt_token, attempt_no) "
          "VALUES ('" + id + "', gen_random_uuid(), 1)");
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
    add(f, {.age_days = 31, .key = "k-old"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request");
    add_bulk_tombstones(f, 2, 31, "tomb-old");
    add_bulk_tombstones(f, 1, 1, "tomb-recent");
    f.settle("tombstone");

    PgConn holder{PQconnectdb(f.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    PgResult lock{PQexec(holder.get(),
                         "SELECT pg_advisory_lock(hashtextextended("
                         "'outbound_request_store:retention_request', 0))")};
    REQUIRE(lock.ok());

    CHECK(f.retention->run_request_pass() == 0);
    CHECK(f.passes("request", "skipped_lock") == 1);
    CHECK(f.requests() == "2"); // the holder won the tick
    // The tombstone pass is not held by the request pass's lock.
    CHECK(f.retention->run_tombstone_pass() == 2);
    CHECK(f.passes("tombstone", "skipped_lock") == 0);

    PgResult unlock{PQexec(holder.get(),
                           "SELECT pg_advisory_unlock(hashtextextended("
                           "'outbound_request_store:retention_request', 0))")};
    CHECK(unlock.ok());
    CHECK(f.retention->run_request_pass() == 1);

    // And the other way round.
    add_bulk_tombstones(f, 1, 31, "tomb-old2");
    PgResult lock2{PQexec(holder.get(),
                          "SELECT pg_advisory_lock(hashtextextended("
                          "'outbound_request_store:retention_tombstone', 0))")};
    REQUIRE(lock2.ok());
    CHECK(f.retention->run_tombstone_pass() == 0);
    CHECK(f.passes("tombstone", "skipped_lock") == 1);
    PgResult unlock2{PQexec(holder.get(),
                            "SELECT pg_advisory_unlock(hashtextextended("
                            "'outbound_request_store:retention_tombstone', 0))")};
    CHECK(unlock2.ok());
}

TEST_CASE("request retention[pg]: a second replica's pass finds the anchor the first one stored",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31, .key = "k-old-1"});
    add(f, {.age_days = 31, .key = "k-old-2"});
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
    add_bulk_requests(f, 50, 31, "idx");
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

TEST_CASE("request retention[pg]: a pass lowers the terminal-state gauges of the store",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31, .key = "k-old-1"});
    add(f, {.age_days = 31, .key = "k-old-2"});
    add(f, {.age_days = 1, .key = "k-recent"});
    f.settle("request");
    f.store->refresh_depth_gauges();
    CHECK(f.metrics.gauge(kDepth, {{"state", "delivered"}}).value() == 3);

    CHECK(f.retention->run_request_pass() == 2);
    CHECK(f.metrics.gauge(kDepth, {{"state", "delivered"}}).value() == 1);
}

TEST_CASE("request retention[pg]: no request value reaches the log",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add(f, {.age_days = 31,
            .key = "secret-caller-key",
            .external_ref = "secret-vendor-ref",
            .variables = "secret-variable-text"});
    add(f, {.age_days = 1, .key = "k-recent"});
    {
        yuzu::test::LogCapture capture;
        // The passes that complete: a decline, a delete and two with nothing due.
        CHECK(f.retention->run_request_pass() == 0);
        CHECK(f.retention->run_request_pass() == 1);
        CHECK(f.retention->run_request_pass() == 0);
        f.settle("tombstone", 0);
        CHECK(f.retention->run_tombstone_pass() == 0);
        capture.stop();
        const std::string log = capture.text();
        CHECK_FALSE(log.empty());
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

TEST_CASE("tombstone retention[pg]: a clock step declines the tombstone pass too",
          "[pg][outbound_request][outbound_retention]") {
    Fixture f;
    add_bulk_tombstones(f, 1, 31, "tomb-old");
    add_bulk_tombstones(f, 1, 1, "tomb-recent");
    f.settle("tombstone", -2 * kDayMs);
    CHECK(f.retention->run_tombstone_pass() == 0);
    CHECK(f.passes("tombstone", "declined_clock") == 1);
    CHECK(f.tombstones() == "2");
    CHECK(f.retention->run_tombstone_pass() == 1);
}
