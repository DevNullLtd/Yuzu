/**
 * test_guaranteed_state_store.cpp — Unit tests for GuaranteedStateStore
 *
 * Covers:
 *   - schema migration applies cleanly against a fresh in-memory DB
 *   - rule CRUD round-trip (create / get / list / update / delete)
 *   - event insert + query with filtering
 *   - UNIQUE(name) and PRIMARY KEY rejection surface as kConflictPrefix errors
 *   - unknown-rule update/delete return a non-conflict error
 *   - signature BLOB round-trip (incl. empty vs non-empty)
 *   - query_events tie-break ordering with distinct timestamps
 *   - query_events limit clamped to kMaxEventsLimit
 *   - bad-path constructor returns sentinels from every method
 *   - migration idempotency: re-open existing on-disk DB
 *   - #452 §2 created_by / updated_by round-trip
 *   - #452 §5 TTL reaper deletes expired events on demand
 *   - #452 §7 batch insert_events transactional semantics
 *
 * No legacy-SQLite backfill test coverage: the dedicated [backfill] TEST_CASE
 * suite (5 cases, ADR-0038's 5-table shape) was removed (2026-08-25) as part
 * of a fresh-start-by-default policy change (ADR-0009 amendment) — no
 * production fleet has ever run a pre-Postgres build.
 * GuaranteedStateStore::migrate_from_sqlite() itself was retired
 * (chore/retire-migrate-from-sqlite-batch-b, #3623). The unrelated "legacy
 * slice-1 crash keys" test (PR #1311 JSON field-naming compat, nothing to do
 * with the SQLite backfill) is kept.
 */

#include "guaranteed_state_store.hpp"
#include "guardian_rule_error.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "store_errors.hpp"
#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <limits>
#include <map>
#include <optional>
#include <random>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;
namespace pg = yuzu::server::pg;

namespace {

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every test
// below constructs its own GuaranteedStateStore against a clone of this schema
// (ADR-0038 migration). Shared key "guardianstate" — SAME spelling as every
// other GuaranteedStateStore test file's template.
yuzu::test::PgTestTemplate guardianstate_tpl{"guardianstate", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardianstate template: store failed to migrate");
}};

GuaranteedStateRuleRow make_rule(std::string rule_id, std::string name) {
    GuaranteedStateRuleRow r;
    r.rule_id = std::move(rule_id);
    r.name = std::move(name);
    r.yaml_source = "apiVersion: yuzu.io/v1alpha1\nkind: GuaranteedStateRule\n";
    r.version = 1;
    r.enabled = true;
    r.enforcement_mode = "enforce";
    r.severity = "high";
    r.os_target = "windows";
    r.scope_expr = "tag:workstations";
    r.signature = {0xDE, 0xAD, 0xBE, 0xEF};
    r.created_at = "2026-04-19T12:00:00Z";
    r.updated_at = "2026-04-19T12:00:00Z";
    r.created_by = "alice";
    r.updated_by = "alice";
    return r;
}

// The census table has a foreign key to the rule table (schema v3), so a census row needs its
// rule to exist first.
void create_rules(GuaranteedStateStore& store, std::initializer_list<const char*> ids) {
    for (const char* id : ids)
        REQUIRE(store.create_rule(make_rule(id, std::string("guard-") + id)));
}

GuaranteedStateEventRow make_event(std::string event_id, std::string rule_id,
                                   std::string agent_id, std::string severity = "high",
                                   std::string timestamp = "2026-04-19T12:00:00Z") {
    GuaranteedStateEventRow e;
    e.event_id = std::move(event_id);
    e.rule_id = std::move(rule_id);
    e.agent_id = std::move(agent_id);
    e.event_type = "drift.remediated";
    e.severity = std::move(severity);
    e.guard_type = "registry";
    e.guard_category = "event";
    e.detected_value = "0";
    e.expected_value = "1";
    e.remediation_action = "registry-write";
    e.remediation_success = true;
    e.detection_latency_us = 500;
    e.remediation_latency_us = 1200;
    e.timestamp = std::move(timestamp);
    return e;
}

// RAII guard for a per-test temp database file. Constructed FIRST so the
// destructor fires even if downstream construction throws (prior governance
// memory qe-B1 — partial-construction leaks when RAII wraps come later).
// Use the shared fixture (unique_temp_path + -wal/-shm cleanup) rather than a
// local random_device variant — matches the CLAUDE.md test-helper mandate and
// avoids the flake-#473 salt pitfalls (qa-S4 / #1209).
using yuzu::test::TempDbFile;

// Run a raw SQL statement against the test database on a second connection —
// lets a test simulate a sibling replica / an aged ttl / a poisoned gc_meta
// row that the public API deliberately cannot produce. Mirrors
// test_result_set_store.cpp's exec_sql.
void exec_sql(const std::string& dsn, const std::string& sql) {
    pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

// Scalar SELECT on a second connection — column 0, row 0, as text; "" when
// the result set is genuinely empty. Mirrors test_result_set_store.cpp's
// query_scalar.
std::string query_scalar(const std::string& dsn, const std::string& sql) {
    pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
    if (PQntuples(r.get()) == 0)
        return "";
    return PQgetvalue(r.get(), 0, 0);
}

// PostgreSQL's own clock, for tests that need to reason about what the FIXED
// reap_expired() actually compares against — mirrors test_audit_store.cpp's
// pg_now(). A fixed epoch constant would drift from "what the guard compares
// against" the same way test_audit_store.cpp's own history warns about.
int64_t pg_now(const std::string& dsn) {
    return std::stoll(query_scalar(dsn, "SELECT EXTRACT(EPOCH FROM now())::bigint"));
}

// Pass `reap_expired()` over an EMPTY table BEFORE seeding, so the #2579
// missing-anchor trigger's bootstrap decline is consumed on nothing — mirrors
// test_audit_store.cpp's `anchor_guard`. Needed because the trigger makes "no
// stored reading, and rows already expired" a decline in its own right;
// almost every reap test here is about something else (the cap, the dedup
// rule, one specific detector) and would otherwise spend its first pass
// absorbing a bootstrap decline it never meant to exercise.
//
// Exact rather than approximate: with nothing expired, `classify()`
// short-circuits to `None` on `!has_expired` before it ever tests
// `no_anchor`, so no counter moves and no anomaly is recorded — but the pass
// still reaches a verdict and settles `bootstrap_settled` (see
// `guaranteed_state_store.cpp`'s `reap_expired`), which is the effect this
// helper exists for. Call it immediately after construction, before seeding.
//
// The `last_anomaly_facts` check is load-bearing, not decorative (governance
// UP-consistency finding): the reaped-count checks above hold identically on
// ANY decline path, since nothing is ever deleted on a decline — they cannot
// tell a genuinely clean `None` short-circuit apart from a wrong-reason
// decline (`Wipe`/`BadState`) a future `classify()`-path regression might
// cause on an empty table. Only the ABSENCE of a recorded anomaly fact set
// discriminates the two.
void anchor_guard(GuaranteedStateStore& store, const std::string& dsn) {
    store.reap_expired();
    REQUIRE(store.events_reaped_total() == 0);
    REQUIRE(store.observations_reaped_total() == 0);
    REQUIRE(query_scalar(dsn, "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key = "
                              "'last_anomaly_facts'") == "0");
}

} // namespace

// ── Lifecycle ──────────────────────────────────────────────────────────────

TEST_CASE("GuaranteedStateStore: opens in-memory and runs migrations",
          "[pg][guaranteed_state_store][db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    CHECK(store.rule_count() == 0);
    CHECK(store.event_count() == 0);
}

TEST_CASE("GuaranteedStateStore: retention_days() reports the constructor-time window",
          "[pg][guaranteed_state_store][db][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, 31);
    REQUIRE(store.is_open());
    CHECK(store.retention_days() == 31);
}
// ── M6 / #1209: monotonic policy generation ─────────────────────────────────

TEST_CASE("GuaranteedStateStore: policy_generation bumps monotonically on mutations",
          "[pg][guaranteed_state_store][generation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    CHECK(store.current_policy_generation() == 0);  // seeded at 0

    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    CHECK(store.current_policy_generation() == 1);  // create bumped

    auto r = make_rule("r1", "guard-one");
    r.enabled = false;
    REQUIRE(store.update_rule(r));
    CHECK(store.current_policy_generation() == 2);  // update bumped

    REQUIRE(store.delete_rule("r1"));
    CHECK(store.current_policy_generation() == 3);  // delete bumped

    // A failed mutation (unknown rule) must NOT advance the generation —
    // otherwise a reconcile would chase a phantom version.
    CHECK_FALSE(store.update_rule(make_rule("nope", "missing")));
    CHECK(store.current_policy_generation() == 3);
}

TEST_CASE("GuaranteedStateStore: policy_generation persists across reopen",
          "[pg][guaranteed_state_store][generation]") {
    // Postgres redesign (ADR-0038): "reopen the same SQLite file" has no direct
    // analogue — the persisted state lives in the shared database, not a
    // process-local handle. The equivalent behaviour is a SECOND store
    // constructed against the SAME dsn (a fresh PgPool, a fresh
    // GuaranteedStateStore instance, same underlying schema) — the generation
    // counter must be visible to it exactly as an agent talking to a
    // server restarted (or load-balanced to a second replica) would see it.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
        CHECK(store.current_policy_generation() == 1);
    }
    // Second store, same dsn: the counter is persisted in Postgres, not reset
    // — an agent that applied generation 1 before a server restart must not
    // look stale afterwards.
    PgPool pool2{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore reopened(pool2);
    CHECK(reopened.current_policy_generation() == 1);
}

// ── #5513 chaos-F1: the post-mutation hook ───────────────────────────────────

namespace {

// Make the generation bump fail deterministically: with its table renamed the
// UPDATE errors (42P01), while the rule tables the mutation itself writes are untouched.
// Restores on destruction.
class BrokenBump {
public:
    // The constructor may REQUIRE (a throw there leaves no object, so no destructor runs); the
    // destructor path below never throws, because a Catch2 REQUIRE failing during unwinding
    // would std::terminate the whole binary.
    explicit BrokenBump(PgPool& pool) : pool_(pool) {
        active_ = rename("guardian_meta", "guardian_meta_off");
        REQUIRE(active_);
    }
    ~BrokenBump() { (void)restore(); }
    bool restore() noexcept {
        if (!active_)
            return true;
        active_ = !rename("guardian_meta_off", "guardian_meta");
        return !active_;
    }
    BrokenBump(const BrokenBump&) = delete;
    BrokenBump& operator=(const BrokenBump&) = delete;

private:
    bool rename(const char* from, const char* to) noexcept {
        try {
            auto lease = pool_.acquire();
            if (!lease)
                return false;
            const std::string sql =
                std::string("ALTER TABLE guaranteed_state_store.") + from + " RENAME TO " + to;
            pg::PgResult r = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
            return r.status() == PGRES_COMMAND_OK;
        } catch (...) {
            return false;
        }
    }
    PgPool& pool_;
    bool active_{false};
};

} // namespace

TEST_CASE("GuaranteedStateStore: the rule-mutation hook fires once per successful create, update and delete",
          "[pg][guaranteed_state_store][generation][rule_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    // What the hook sees: the committed row, the already-bumped generation, and whether a
    // pool lease was free (the pool has size 1 below for that last probe, not here).
    int fired = 0;
    std::vector<std::optional<std::uint64_t>> generations_seen;
    std::vector<bool> row_present_seen;
    store.set_on_rule_mutation([&] {
        ++fired;
        generations_seen.push_back(store.current_policy_generation());
        const auto row = store.get_rule("r1");
        row_present_seen.push_back(row.has_value() && row->has_value());
    });

    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    CHECK(fired == 1);
    auto upd = make_rule("r1", "guard-one");
    upd.enabled = false;
    REQUIRE(store.update_rule(upd));
    CHECK(fired == 2);
    REQUIRE(store.delete_rule("r1"));
    CHECK(fired == 3);

    // AFTER the bump attempt, not before it: each call saw its own bump already applied.
    REQUIRE(generations_seen.size() == 3);
    CHECK(generations_seen[0] == 1);
    CHECK(generations_seen[1] == 2);
    CHECK(generations_seen[2] == 3);
    // AFTER commit: the create's row was visible, the delete's row already gone.
    CHECK(row_present_seen[0]);
    CHECK(row_present_seen[1]);
    CHECK_FALSE(row_present_seen[2]);

    // A mutation that did not commit does not fire it (nothing changed, nothing to invalidate).
    CHECK_FALSE(store.update_rule(make_rule("nope", "missing")));
    CHECK_FALSE(store.delete_rule("nope"));
    REQUIRE(store.create_rule(make_rule("dup", "guard-dup")));
    CHECK(fired == 4);
    CHECK_FALSE(store.create_rule(make_rule("dup", "guard-dup")));  // conflict
    CHECK(fired == 4);
}

TEST_CASE("GuaranteedStateStore: a failed generation bump undoes the rule write and the hook does not fire",
          "[pg][guaranteed_state_store][generation][rule_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int fired = 0;
    store.set_on_rule_mutation([&] { ++fired; });

    // A rule that exists before the bump is broken, so update and delete have something to act on.
    REQUIRE(store.create_rule(make_rule("r0", "guard-zero")));
    CHECK(fired == 1);
    CHECK(store.current_policy_generation() == 1);

    BrokenBump broken(pool);
    // The write and the bump commit together (#8952): a bump that cannot run fails the write, so no
    // caller is told a change succeeded that no agent will be told about.
    const auto created = store.create_rule(make_rule("r1", "guard-one"));
    REQUIRE_FALSE(created);
    CHECK(created.error().find("policy generation bump failed: ") == 0);
    auto upd = make_rule("r0", "guard-zero");
    upd.enabled = false;
    const auto updated = store.update_rule(upd);
    REQUIRE_FALSE(updated);
    CHECK(updated.error().find("policy generation bump failed: ") == 0);
    REQUIRE_FALSE(store.delete_rule("r0"));
    CHECK(fired == 1);

    REQUIRE(broken.restore());
    // Nothing committed: the rule set and the generation are as they were.
    CHECK(store.current_policy_generation() == 1);
    CHECK_FALSE(store.get_rule("r1").value().has_value());
    const auto r0 = store.get_rule("r0");
    REQUIRE(r0.has_value());
    REQUIRE(r0->has_value());
    CHECK((*r0)->enabled);
}

TEST_CASE("GuaranteedStateStore: a throwing rule-mutation hook never breaks the mutation",
          "[pg][guaranteed_state_store][generation][rule_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int fired = 0;
    SECTION("std::exception") {
        store.set_on_rule_mutation([&] {
            ++fired;
            throw std::runtime_error("hook exploded");
        });
    }
    SECTION("a non-std exception") {
        store.set_on_rule_mutation([&] {
            ++fired;
            throw 42;
        });
    }
    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    const auto row = store.get_rule("r1");
    REQUIRE(row.has_value());
    CHECK(row->has_value());  // committed
    CHECK(store.current_policy_generation() == 1);  // bumped
    REQUIRE(store.delete_rule("r1"));
    CHECK(fired == 2);

    // And a store with no hook at all (the default, and what clearing it restores) is fine.
    store.set_on_rule_mutation({});
    REQUIRE(store.create_rule(make_rule("r2", "guard-two")));
    CHECK(fired == 2);
}

TEST_CASE("GuaranteedStateStore: the rule-mutation hook runs with no pool lease held",
          "[pg][guaranteed_state_store][generation][rule_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    // A single connection: if the mutating thread still held its lease while the hook ran, the
    // hook's own acquire could not succeed.
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int leases_granted = 0;
    int fired = 0;
    store.set_on_rule_mutation([&] {
        ++fired;
        if (auto lease = pool.try_acquire_for(std::chrono::milliseconds(200)))
            ++leases_granted;
    });
    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    REQUIRE(store.update_rule(make_rule("r1", "guard-one")));
    REQUIRE(store.delete_rule("r1"));
    CHECK(fired == 3);
    CHECK(leases_granted == 3);
}

// ── raise_policy_generation ──────────────────────────────────────────────────

namespace {

// Run one statement on its own connection (a second session, independent of the pool under
// test). Used to damage the schema the way the degrade tests above do.
void exec_on_side_connection(const std::string& dsn, const char* sql) {
    pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult r{PQexec(conn.get(), sql)};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

} // namespace

TEST_CASE("GuaranteedStateStore: raise_policy_generation raises monotonically and reports the "
          "value it replaced",
          "[pg][guaranteed_state_store][generation][raise]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    REQUIRE(store.current_policy_generation() == 0);

    auto first = store.raise_policy_generation(10);
    REQUIRE(first.has_value());
    CHECK(first->previous == 0);
    CHECK(first->resulting == 10);
    CHECK(first->raised);
    CHECK(store.current_policy_generation() == 10);

    // A higher target raises again and reports the intermediate value as `previous`.
    auto second = store.raise_policy_generation(25);
    REQUIRE(second.has_value());
    CHECK(second->previous == 10);
    CHECK(second->resulting == 25);
    CHECK(second->raised);
    CHECK(store.current_policy_generation() == 25);

    // The ordinary bump continues from the raised value.
    store.bump_policy_generation();
    CHECK(store.current_policy_generation() == 26);
}

TEST_CASE("GuaranteedStateStore: raise_policy_generation to a target at or below the stored "
          "value changes nothing",
          "[pg][guaranteed_state_store][generation][raise]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    REQUIRE(store.raise_policy_generation(40).has_value());

    for (const std::int64_t target : {std::int64_t{40}, std::int64_t{39}, std::int64_t{1}}) {
        INFO("target=" << target);
        auto r = store.raise_policy_generation(target);
        REQUIRE(r.has_value());
        CHECK(r->previous == 40);
        CHECK(r->resulting == 40);
        CHECK_FALSE(r->raised);
        CHECK(store.current_policy_generation() == 40);
    }
}

TEST_CASE("GuaranteedStateStore: raise_policy_generation fires the rule-mutation hook exactly "
          "once per raise and never for a no-op",
          "[pg][guaranteed_state_store][generation][raise][rule_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int fired = 0;
    std::vector<std::optional<std::uint64_t>> generations_seen;
    store.set_on_rule_mutation([&] {
        ++fired;
        generations_seen.push_back(store.current_policy_generation());
    });

    REQUIRE(store.raise_policy_generation(7).has_value());
    CHECK(fired == 1);
    // After the commit: the hook already sees the raised value.
    REQUIRE(generations_seen.size() == 1);
    CHECK(generations_seen[0] == 7);

    // A no-op (equal, then lower) fires nothing.
    REQUIRE(store.raise_policy_generation(7).has_value());
    REQUIRE(store.raise_policy_generation(3).has_value());
    CHECK(fired == 1);

    REQUIRE(store.raise_policy_generation(8).has_value());
    CHECK(fired == 2);
}

TEST_CASE("GuaranteedStateStore: raise_policy_generation runs its hook with no pool lease held",
          "[pg][guaranteed_state_store][generation][raise][rule_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    // One connection: a hook that ran while the raise still held its lease could not acquire.
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int leases_granted = 0;
    store.set_on_rule_mutation([&] {
        if (auto lease = pool.try_acquire_for(std::chrono::milliseconds(200)))
            ++leases_granted;
    });
    REQUIRE(store.raise_policy_generation(5).has_value());
    CHECK(leases_granted == 1);
}

TEST_CASE("GuaranteedStateStore: raise_policy_generation enforces 1 <= target <= the ceiling "
          "and changes nothing when it refuses",
          "[pg][guaranteed_state_store][generation][raise]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int fired = 0;
    store.set_on_rule_mutation([&] { ++fired; });

    constexpr std::int64_t kCeiling = 9'007'199'254'740'991;
    for (const std::int64_t bad : {std::int64_t{0}, std::int64_t{-1}, kCeiling + 1,
                                   std::numeric_limits<std::int64_t>::max(),
                                   std::numeric_limits<std::int64_t>::min()}) {
        INFO("target=" << bad);
        auto r = store.raise_policy_generation(bad);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PolicyGenerationRaiseError::kOutOfRange);
    }
    CHECK(store.current_policy_generation() == 0);
    CHECK(fired == 0);

    // The ceiling itself is accepted, and a following ordinary bump cannot overflow.
    auto top = store.raise_policy_generation(kCeiling);
    REQUIRE(top.has_value());
    CHECK(top->raised);
    CHECK(top->resulting == static_cast<std::uint64_t>(kCeiling));
    CHECK(fired == 1);
    store.bump_policy_generation();
    CHECK(store.current_policy_generation() == static_cast<std::uint64_t>(kCeiling) + 1);
    // The smallest accepted target is 1.
    auto low = store.raise_policy_generation(1);
    REQUIRE(low.has_value());
    CHECK_FALSE(low->raised);
}

TEST_CASE("GuaranteedStateStore: a negative stored generation is a degraded read, never a "
          "number, and raise_policy_generation repairs it",
          "[pg][guaranteed_state_store][generation][raise]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int fired = 0;
    store.set_on_rule_mutation([&] { ++fired; });

    // Only out-of-band SQL can store this. Casting it to unsigned would read as about 1.8e19,
    // which no raise (ceiling 2^53-1) could ever exceed.
    exec_on_side_connection(db.dsn(), "UPDATE guaranteed_state_store.guardian_meta "
                                      "SET value = -5 WHERE key = 'policy_generation'");
    CHECK_FALSE(store.current_policy_generation().has_value());
    // The ordinary bump keeps the value negative and the read stays degraded.
    store.bump_policy_generation();
    CHECK_FALSE(store.current_policy_generation().has_value());

    // The raise reports the negative value as a previous of 0, lands on the target, and
    // makes the generation readable again.
    auto repaired = store.raise_policy_generation(7);
    REQUIRE(repaired.has_value());
    CHECK(repaired->previous == 0);
    CHECK(repaired->resulting == 7);
    CHECK(repaired->raised);
    CHECK(fired == 1);
    REQUIRE(store.current_policy_generation().has_value());
    CHECK(*store.current_policy_generation() == 7);
}

TEST_CASE("GuaranteedStateStore: concurrent raises interleaved with ordinary bumps never lower "
          "the generation",
          "[pg][guaranteed_state_store][generation][raise][concurrency]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    constexpr int kRaisers = 4;
    constexpr int kRaisesEach = 25;
    constexpr int kBumps = 40;
    std::atomic<bool> go{false};
    std::atomic<int> bad_reports{0};
    std::atomic<std::uint64_t> highest_resulting{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kRaisers; ++t) {
        threads.emplace_back([&, t] {
            while (!go.load())
                std::this_thread::yield();
            for (int i = 0; i < kRaisesEach; ++i) {
                // Distinct, interleaved targets: thread t raises to 100 + t + 4*i.
                const std::int64_t target = 100 + t + static_cast<std::int64_t>(kRaisers) * i;
                auto r = store.raise_policy_generation(target);
                if (!r || r->resulting < static_cast<std::uint64_t>(target) ||
                    r->resulting < r->previous || (r->raised != (r->resulting > r->previous))) {
                    ++bad_reports;
                    continue;
                }
                auto seen = highest_resulting.load();
                while (r->resulting > seen &&
                       !highest_resulting.compare_exchange_weak(seen, r->resulting)) {
                }
            }
        });
    }
    threads.emplace_back([&] {
        while (!go.load())
            std::this_thread::yield();
        for (int i = 0; i < kBumps; ++i)
            store.bump_policy_generation();
    });
    go.store(true);
    for (auto& th : threads)
        th.join();

    CHECK(bad_reports.load() == 0);
    const auto final_value = store.current_policy_generation();
    REQUIRE(final_value.has_value());
    // Never below the highest raise target, and never below any value a raise reported.
    CHECK(*final_value >= 100 + (kRaisers - 1) + static_cast<std::uint64_t>(kRaisers) * (kRaisesEach - 1));
    CHECK(*final_value >= highest_resulting.load());
    // Each bump adds one to the value it finds, so no interleaving can end above the largest
    // target plus the number of bumps.
    CHECK(*final_value <= 100 + (kRaisers - 1) + static_cast<std::uint64_t>(kRaisers) * (kRaisesEach - 1) +
                              kBumps);
}

TEST_CASE("GuaranteedStateStore: concurrent raises to the same target report exactly one raise "
          "and fire the hook once",
          "[pg][guaranteed_state_store][generation][raise][concurrency]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    std::atomic<int> fired{0};
    store.set_on_rule_mutation([&] { ++fired; });

    constexpr int kThreads = 6;
    std::atomic<bool> go{false};
    std::atomic<int> raised_reports{0};
    std::atomic<int> consistent{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            while (!go.load())
                std::this_thread::yield();
            auto r = store.raise_policy_generation(500);
            if (!r)
                return;
            if (r->raised)
                ++raised_reports;
            // `previous` is the value this call replaced: 0 for the winner, 500 for the rest.
            if (r->resulting == 500 && r->previous == (r->raised ? 0u : 500u))
                ++consistent;
        });
    }
    go.store(true);
    for (auto& th : threads)
        th.join();

    CHECK(raised_reports.load() == 1);
    CHECK(consistent.load() == kThreads);
    CHECK(fired.load() == 1);
    CHECK(store.current_policy_generation() == 500);
}

TEST_CASE("GuaranteedStateStore: raise_policy_generation reports kStoreUnavailable, never 0, "
          "for a missing row or a closed store",
          "[pg][guaranteed_state_store][generation][raise]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    int fired = 0;
    store.set_on_rule_mutation([&] { ++fired; });

    SECTION("the policy_generation row is missing") {
        exec_on_side_connection(
            db.dsn(), "DELETE FROM guaranteed_state_store.guardian_meta WHERE key = 'policy_generation'");
        auto r = store.raise_policy_generation(9);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PolicyGenerationRaiseError::kStoreUnavailable);
        CHECK(fired == 0);
    }
    SECTION("the table is unreadable") {
        exec_on_side_connection(db.dsn(),
                                "ALTER TABLE guaranteed_state_store.guardian_meta RENAME TO guardian_meta_off");
        auto r = store.raise_policy_generation(9);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PolicyGenerationRaiseError::kStoreUnavailable);
        CHECK(fired == 0);
    }
    SECTION("a closed store") {
        PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
        GuaranteedStateStore bad(bad_pool);
        REQUIRE_FALSE(bad.is_open());
        auto r = bad.raise_policy_generation(9);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == PolicyGenerationRaiseError::kStoreUnavailable);
        // Out of range still wins over unavailable: the range check precedes any I/O.
        auto oob = bad.raise_policy_generation(0);
        REQUIRE_FALSE(oob.has_value());
        CHECK(oob.error() == PolicyGenerationRaiseError::kOutOfRange);
    }
}

TEST_CASE("GuaranteedStateStore: rule_count_checked returns the count and an error on degrade, "
          "never 0",
          "[pg][guaranteed_state_store][rules][raise]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    auto empty = store.rule_count_checked();
    REQUIRE(empty.has_value());
    CHECK(*empty == 0);

    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    REQUIRE(store.create_rule(make_rule("r2", "guard-two")));
    auto two = store.rule_count_checked();
    REQUIRE(two.has_value());
    CHECK(*two == 2);

    // Every row counts, enabled or not: the figure is the size of the rule set a raise
    // replaces, and a disabled rule is part of it.
    auto off = make_rule("r3", "guard-three");
    off.enabled = false;
    REQUIRE(store.create_rule(off));
    auto three = store.rule_count_checked();
    REQUIRE(three.has_value());
    CHECK(*three == 3);

    SECTION("a query-level failure") {
        exec_on_side_connection(
            db.dsn(), "DROP TABLE guaranteed_state_store.guaranteed_state_rules CASCADE");
        auto degraded = store.rule_count_checked();
        REQUIRE_FALSE(degraded.has_value());
        CHECK_FALSE(degraded.error().empty());
        // The plain form collapses the same failure to 0; this twin must not.
        CHECK(store.rule_count() == 0);
    }
    SECTION("a closed store") {
        PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
        GuaranteedStateStore bad(bad_pool);
        auto degraded = bad.rule_count_checked();
        REQUIRE_FALSE(degraded.has_value());
        CHECK_FALSE(degraded.error().empty());
    }
}

// ── Rule CRUD ──────────────────────────────────────────────────────────────

TEST_CASE("GuaranteedStateStore: rule round-trip", "[pg][guaranteed_state_store][rules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto rule = make_rule("rule-1", "block-smb-445");

    REQUIRE(store.create_rule(rule));
    REQUIRE(store.rule_count() == 1);

    // get_rule is three-state (ADR-0038): REQUIRE the outer expected (not
    // degraded), then the inner optional (genuinely found).
    auto fetched = store.get_rule("rule-1");
    REQUIRE(fetched.has_value());
    REQUIRE(fetched->has_value());
    CHECK((*fetched)->name == "block-smb-445");
    CHECK((*fetched)->enforcement_mode == "enforce");
    CHECK((*fetched)->os_target == "windows");
    CHECK((*fetched)->signature == rule.signature);
    CHECK((*fetched)->scope_expr == "tag:workstations");
    CHECK((*fetched)->created_by == "alice");
    CHECK((*fetched)->updated_by == "alice");
}

TEST_CASE("GuaranteedStateStore: rule version is bounded to 1..kMaxRuleVersion on create and update",
          "[pg][guaranteed_state_store][rules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    int n = 0;
    for (const int64_t bad : {int64_t{0}, int64_t{-1}, kMaxRuleVersion + 1,
                              std::numeric_limits<int64_t>::max()}) {
        INFO("version=" << bad);
        auto rule = make_rule("bad-" + std::to_string(++n), "bad-name-" + std::to_string(n));
        rule.version = bad;
        auto r = store.create_rule(rule);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().find("out of range") != std::string::npos);
    }
    CHECK(store.rule_count() == 0);

    auto edge = make_rule("edge", "edge-name");
    edge.version = kMaxRuleVersion;
    REQUIRE(store.create_rule(edge));

    auto low = make_rule("low", "low-name");
    REQUIRE(store.create_rule(low));
    low.version = std::numeric_limits<int64_t>::max();
    auto u = store.update_rule(low);
    REQUIRE_FALSE(u.has_value());
    CHECK(u.error().find("out of range") != std::string::npos);
}

// A row stored before the bound existed (or written out of band) can carry an out-of-range
// version. `apply_guard_change` rewrites the stored version UNCHANGED when an operator disables
// the rule, so update_rule must let an unchanged version through and refuse only a CHANGE to an
// out-of-range one; otherwise such a rule could not even be disabled.
TEST_CASE("GuaranteedStateStore: update_rule lets a legacy out-of-range version stay unchanged",
          "[pg][guaranteed_state_store][rules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    int n = 0;
    for (const int64_t legacy : {int64_t{0}, int64_t{1} << 40}) {
        INFO("stored version=" << legacy);
        const std::string id = "legacy-" + std::to_string(++n);
        REQUIRE(store.create_rule(make_rule(id, "legacy-name-" + std::to_string(n))));
        exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_rules SET version = " +
                               std::to_string(legacy) + " WHERE rule_id = '" + id + "'");

        // Disable it: the version round-trips UNCHANGED.
        auto row = store.get_rule(id);
        REQUIRE(row.has_value());
        REQUIRE(row->has_value());
        auto disabled = **row;
        REQUIRE(disabled.version == legacy);
        disabled.enabled = false;
        auto ok = store.update_rule(disabled);
        REQUIRE(ok.has_value());
        CHECK(query_scalar(db.dsn(), "SELECT enabled::text FROM guaranteed_state_store."
                                     "guaranteed_state_rules WHERE rule_id = '" + id + "'") ==
              "false");

        // A CHANGE to another out-of-range value is still refused; a change into range works.
        auto bad = disabled;
        bad.version = legacy == 0 ? -1 : legacy + 1; // legacy 0 + 1 would be IN range
        auto refused = store.update_rule(bad);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error().find("out of range") != std::string::npos);
        auto fixed = disabled;
        fixed.version = 5;
        REQUIRE(store.update_rule(fixed).has_value());
    }

    // An out-of-range version for a rule that does not exist is "not found", not "out of range".
    auto ghost = make_rule("ghost", "ghost-name");
    ghost.version = 0;
    auto g = store.update_rule(ghost);
    REQUIRE_FALSE(g.has_value());
    CHECK(g.error().find("not found") != std::string::npos);
}

TEST_CASE("GuaranteedStateStore: list returns all rules ordered by name",
          "[pg][guaranteed_state_store][rules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("r-2", "bravo")));
    REQUIRE(store.create_rule(make_rule("r-1", "alpha")));
    REQUIRE(store.create_rule(make_rule("r-3", "charlie")));

    // list_rules is type-distinguishable (ADR-0038 catastrophic-read set).
    auto rules = store.list_rules();
    REQUIRE(rules.has_value());
    REQUIRE(rules->size() == 3);
    CHECK((*rules)[0].name == "alpha");
    CHECK((*rules)[1].name == "bravo");
    CHECK((*rules)[2].name == "charlie");
}

TEST_CASE("GuaranteedStateStore: update mutates row", "[pg][guaranteed_state_store][rules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto rule = make_rule("rule-1", "name-v1");
    REQUIRE(store.create_rule(rule));

    rule.name = "name-v2";
    rule.version = 2;
    rule.enforcement_mode = "audit";
    rule.updated_at = "2026-04-19T13:00:00Z";
    rule.updated_by = "bob";
    REQUIRE(store.update_rule(rule));

    auto fetched = store.get_rule("rule-1");
    REQUIRE(fetched.has_value());
    REQUIRE(fetched->has_value());
    CHECK((*fetched)->name == "name-v2");
    CHECK((*fetched)->version == 2);
    CHECK((*fetched)->enforcement_mode == "audit");
    // created_by stays immutable; updated_by records the new principal.
    CHECK((*fetched)->created_by == "alice");
    CHECK((*fetched)->updated_by == "bob");
}

TEST_CASE("GuaranteedStateStore: update of unknown rule returns error",
          "[pg][guaranteed_state_store][rules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto rule = make_rule("does-not-exist", "ghost");
    auto r = store.update_rule(rule);
    REQUIRE_FALSE(r.has_value());
    CHECK_FALSE(is_conflict_error(r.error()));
    CHECK(r.error().find("not found") != std::string::npos);
}

// #8952 D-up-1 / D-up-2: update_rule with `expected` is a compare-and-set on the row the caller
// read, so two read-merge-write updates cannot revert each other and a write cannot land on a rule
// that was deleted and created again under the same rule_id.
TEST_CASE("GuaranteedStateStore: update_rule with an expected row refuses a parallel edit and "
          "lands over an unchanged row",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("cas-1", "cas-name")));
    const auto read = **store.get_rule("cas-1"); // what both writers read

    // Writer 1 narrows the scope (an edit: version + 1).
    auto narrow = read;
    narrow.scope_expr = "tag:pilot";
    narrow.version = read.version + 1;
    REQUIRE(store.update_rule(narrow, &read).has_value());

    // Writer 2, from the same stale read, re-enables the rule: a whole-row rewrite with the
    // version UNCHANGED (the dashboard enable/disable shape). It would have undone the narrowing.
    auto toggle = read;
    toggle.enabled = false;
    auto lost = store.update_rule(toggle, &read);
    REQUIRE_FALSE(lost.has_value());
    CHECK(is_conflict_error(lost.error()));
    CHECK(strip_conflict_prefix(lost.error()) == GuaranteedStateStore::kRuleModifiedSinceRead);
    const auto stored = **store.get_rule("cas-1");
    CHECK(stored.scope_expr == "tag:pilot"); // writer 1 survived
    CHECK(stored.enabled);                   // writer 2 wrote nothing
    CHECK(stored.version == read.version + 1);

    // From a fresh read the same change lands.
    const auto fresh = **store.get_rule("cas-1");
    auto retry = fresh;
    retry.enabled = false;
    REQUIRE(store.update_rule(retry, &fresh).has_value());
    CHECK_FALSE((**store.get_rule("cas-1")).enabled);
}

TEST_CASE("GuaranteedStateStore: update_rule with an expected row refuses a rule deleted and "
          "created again under the same rule_id",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("aba-1", "aba-name")));
    const auto read = **store.get_rule("aba-1");

    // Delete, then create the same rule_id again, same version, another mode and spec.
    REQUIRE(store.delete_rule("aba-1").has_value());
    auto again = make_rule("aba-1", "aba-name");
    again.enforcement_mode = "audit";
    again.spec_json = R"({"recreated":true})";
    again.created_at = "2026-04-19T12:00:05Z";
    REQUIRE(store.create_rule(again).has_value());

    auto stale = read;
    stale.enabled = false; // the stale writer's change, carrying the OLD mode and spec
    auto r = store.update_rule(stale, &read);
    REQUIRE_FALSE(r.has_value());
    CHECK(is_conflict_error(r.error()));
    const auto stored = **store.get_rule("aba-1");
    CHECK(stored.enforcement_mode == "audit"); // no silent mode flip
    CHECK(stored.spec_json == R"({"recreated":true})");
    CHECK(stored.enabled);
}

// The incarnation is the row's xmin, not created_at: a delete and create inside one second, with
// every compared column identical, repeats created_at and the content and must still be refused.
TEST_CASE("GuaranteedStateStore: update_rule with an expected row refuses a rule deleted and "
          "created again in the same second with identical content",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("aba-same-1", "aba-same-name")));
    const auto read = **store.get_rule("aba-same-1");
    CHECK_FALSE(read.row_token.empty());

    REQUIRE(store.delete_rule("aba-same-1").has_value());
    auto again = make_rule("aba-same-1", "aba-same-name"); // same make_rule: same created_at
    again.created_by = "another-operator";
    REQUIRE(store.create_rule(again).has_value());
    const auto recreated = **store.get_rule("aba-same-1");
    // The two rows agree on every column the comparison reads except the token.
    CHECK(recreated.created_at == read.created_at);
    CHECK(recreated.version == read.version);
    CHECK(recreated.spec_json == read.spec_json);
    CHECK(recreated.row_token != read.row_token);

    auto stale = read;
    stale.enabled = false;
    auto r = store.update_rule(stale, &read);
    REQUIRE_FALSE(r.has_value());
    CHECK(is_conflict_error(r.error()));
    CHECK((**store.get_rule("aba-same-1")).enabled); // the new incarnation is untouched
    // From a read of the new incarnation the same change lands.
    auto retry = recreated;
    retry.enabled = false;
    CHECK(store.update_rule(retry, &recreated).has_value());
}

TEST_CASE("GuaranteedStateStore: a write that changes nothing still moves the row token, so a "
          "stale read is refused",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("tok-1", "tok-name")));
    const auto first = **store.get_rule("tok-1");
    REQUIRE(store.update_rule(first, &first).has_value()); // identical row written back
    const auto second = **store.get_rule("tok-1");
    CHECK(second.row_token != first.row_token);
    auto from_first = first;
    from_first.enabled = false;
    auto r = store.update_rule(from_first, &first);
    REQUIRE_FALSE(r.has_value());
    CHECK(is_conflict_error(r.error()));
}

// The store-fault classifier (guardian_rule_error.hpp) and the messages the store returns.
TEST_CASE("guardian_rule_error_is_store_fault classifies the store's own messages",
          "[guardian_rule_error][sg5]") {
    CHECK(guardian_rule_error_is_store_fault("database not open"));
    CHECK(guardian_rule_error_is_store_fault("no database connection: pool exhausted"));
    CHECK(guardian_rule_error_is_store_fault(std::string(kGuardianPushProbeFault)));
    // A failed statement, the generation bump or the commit is a fault of the store, whatever
    // text the database adds after the prefix.
    for (const char* prefix : {"BEGIN failed: ", "insert failed: ", "update failed: ",
                               "delete failed: ", "policy generation bump failed: ",
                               "commit failed: "})
        CHECK(guardian_rule_error_is_store_fault(std::string(prefix) + "ERROR: canceling statement"));
    // The push-size REFUSAL is the store's verdict on the request, a client error.
    CHECK_FALSE(guardian_rule_error_is_store_fault(
        "the Guardian rule set would exceed the push size limit (an estimated 3700000 of 3670016 "
        "bytes across the enabled rules): disable, shorten or delete a rule first"));
    CHECK_FALSE(guardian_rule_error_is_store_fault(
        std::string(kConflictPrefix) + std::string(GuaranteedStateStore::kRuleModifiedSinceRead)));
    CHECK_FALSE(guardian_rule_error_is_store_fault("not found: rule_id 'x'"));
    // Caller text echoed after a fixed prefix never reads as a fault.
    CHECK_FALSE(guardian_rule_error_is_store_fault("rule name 'database not open' already exists"));
    CHECK_FALSE(guardian_rule_error_is_store_fault(
        std::string(kConflictPrefix) + "rule name 'no database connection: x' already exists"));
}

TEST_CASE("every store-fault message the classifier names is one the store returns",
          "[guardian_rule_error][sg5]") {
    namespace fs = std::filesystem;
    std::ifstream in(fs::path(YUZU_SERVER_SRC_DIR) / "guaranteed_state_store.cpp",
                     std::ios::binary);
    REQUIRE(in);
    std::ostringstream ss;
    ss << in.rdbuf();
    const std::string src = ss.str();
    CHECK(src.find("std::unexpected(\"database not open\")") != std::string::npos);
    CHECK(src.find("std::unexpected(\"no database connection: \"") != std::string::npos);
    CHECK(src.find("std::string(kGuardianPushProbeFault)") != std::string::npos);
    // Every prefix `store_fault(...)` is called with is one the classifier names...
    const std::string mark = "store_fault(\"";
    int seen = 0;
    for (auto pos = src.find(mark); pos != std::string::npos; pos = src.find(mark, pos + 1)) {
        const auto start = pos + mark.size();
        const auto end = src.find('"', start);
        REQUIRE(end != std::string::npos);
        const std::string prefix = src.substr(start, end - start);
        // The helper's own definition passes a variable, not a literal, so it never matches here.
        if (prefix.empty() || prefix == "{}")
            continue;
        ++seen;
        INFO("prefix in guaranteed_state_store.cpp: " << prefix);
        CHECK(guardian_rule_error_is_store_fault(prefix + "x"));
    }
    CHECK(seen >= 10);
    // ...and the three rule writers return NO other string built from a database error: every
    // `std::unexpected(` argument in create_rule .. delete_rule is a fixed client answer
    // (a conflict, not found, the version range, the size refusal) or a store_fault(...).
    const auto first = src.find("GuaranteedStateStore::create_rule(");
    const auto last = src.find("bool GuaranteedStateStore::delete_agent");
    REQUIRE(first != std::string::npos);
    REQUIRE(last != std::string::npos);
    const std::string writers = src.substr(first, last - first);
    CHECK(writers.find("std::unexpected(\"insert failed") == std::string::npos);
    CHECK(writers.find("std::unexpected(\"update failed") == std::string::npos);
    CHECK(writers.find("std::unexpected(\"delete failed") == std::string::npos);
    CHECK(writers.find("std::unexpected(std::string(\"BEGIN failed") == std::string::npos);
}

TEST_CASE("GuaranteedStateStore: update_rule with an expected row keeps not-found, the name "
          "conflict and a legacy out-of-range version working",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    auto ghost = make_rule("cas-ghost", "cas-ghost-name");
    auto missing = store.update_rule(ghost, &ghost);
    REQUIRE_FALSE(missing.has_value());
    CHECK_FALSE(is_conflict_error(missing.error()));
    CHECK(missing.error().find("not found") != std::string::npos);

    REQUIRE(store.create_rule(make_rule("cas-a", "cas-a-name")));
    REQUIRE(store.create_rule(make_rule("cas-b", "cas-b-name")));
    const auto b = **store.get_rule("cas-b");
    auto dup = b;
    dup.name = "cas-a-name";
    auto name_conflict = store.update_rule(dup, &b);
    REQUIRE_FALSE(name_conflict.has_value());
    CHECK(is_conflict_error(name_conflict.error()));
    CHECK(strip_conflict_prefix(name_conflict.error()) != GuaranteedStateStore::kRuleModifiedSinceRead);

    // A stored version outside the range stays disable-able when the row round-trips unchanged.
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_rules SET version = 0 "
                       "WHERE rule_id = 'cas-a'");
    const auto legacy = **store.get_rule("cas-a");
    REQUIRE(legacy.version == 0);
    auto disabled = legacy;
    disabled.enabled = false;
    CHECK(store.update_rule(disabled, &legacy).has_value());
}

// #8952 G10-cpps-5: the SQL size probe and `rule_push_cost_bytes` agree to the byte. The last rule
// is sized, with multibyte text (octet and character counts differ), so its C++ cost is exactly
// the room left: it is accepted, and one more byte of spec is refused. A SQL formula that drifted
// from the C++ one moves this edge.
TEST_CASE("GuaranteedStateStore: the SQL push-size probe agrees with rule_push_cost_bytes at the "
          "edge",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    const std::string big(65536, 'x');
    for (int i = 0; i < 80; ++i) {
        auto r = make_rule("fill-" + std::to_string(i), "fill-name-" + std::to_string(i));
        r.spec_json = big;
        if (!store.create_rule(r).has_value())
            break;
    }
    std::size_t others = 0;
    const auto all = store.list_rules();
    REQUIRE(all.has_value());
    for (const auto& r : *all)
        if (r.enabled)
            others += rule_push_cost_bytes(r);
    REQUIRE(others < kGuardianPushMaxBytes);
    const std::size_t room = kGuardianPushMaxBytes - others;

    // The text of `n` bytes: two-byte characters, plus one ASCII byte when n is odd.
    const auto text_of = [](std::size_t n) {
        std::string t;
        for (std::size_t i = 0; i + 1 < n; i += 2)
            t += "\xC3\xA9";
        if (n % 2)
            t += 'a';
        return t;
    };
    auto edge = make_rule("edge-1", "edge-name-1");
    // The largest n whose cost still fits (the cost never decreases as n grows): binary search.
    std::size_t lo = 0, hi = 200000;
    while (lo < hi) {
        const std::size_t mid = lo + (hi - lo + 1) / 2;
        edge.spec_json = text_of(mid);
        if (rule_push_cost_bytes(edge) > room)
            hi = mid - 1;
        else
            lo = mid;
    }
    const std::size_t fit = lo;
    REQUIRE(fit > 0);
    // One byte more of spec is over the limit: refused, and nothing stored.
    auto over = make_rule("edge-2", "edge-name-2"); // same id and name lengths as `edge`
    over.spec_json = text_of(fit + 1);
    REQUIRE(rule_push_cost_bytes(over) > room);
    auto refused = store.create_rule(over);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("push size limit") != std::string::npos);
    // The largest rule that still fits is accepted.
    edge.spec_json = text_of(fit);
    CHECK(store.create_rule(edge).has_value());
}

// #8952 D-up-6: the stored rules are bounded in total, so no agent's push can outgrow what an agent
// receives. An estimate (the real size is checked at send time), refusing growth only.
TEST_CASE("GuaranteedStateStore: the total push cost of the stored rules is bounded; shrinking "
          "and disabling stay possible over the limit",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    // Fill most of the budget with a few maximal rules (64 KiB specs): each costs spec + fixed.
    const std::string big(65536, 'x');
    int created = 0;
    for (; created < 80; ++created) {
        auto r = make_rule("big-" + std::to_string(created), "big-name-" + std::to_string(created));
        r.spec_json = big;
        auto ok = store.create_rule(r);
        if (!ok.has_value()) {
            CHECK(ok.error().find("push size limit") != std::string::npos);
            CHECK_FALSE(is_conflict_error(ok.error()));
            break;
        }
    }
    // About 3.5 MiB / (1.5 x 64 KiB + overhead) rules fit, so the loop stopped on the limit, not
    // the cap.
    REQUIRE(created < 80);
    REQUIRE(created >= 30);

    // A small rule still does not fit once the budget is spent; growing a stored one is refused.
    auto small = make_rule("small-1", "small-name-1");
    small.spec_json = std::string(1 << 20, 'y');
    CHECK_FALSE(store.create_rule(small).has_value());

    const auto first = **store.get_rule("big-0");
    auto grown = first;
    grown.spec_json = big + std::string(1 << 20, 'z'); // far more than the slack left
    auto grew = store.update_rule(grown, &first);
    REQUIRE_FALSE(grew.has_value());
    CHECK(grew.error().find("push size limit") != std::string::npos);

    // An update that does not grow the rule (disable it, or shorten it) is accepted.
    auto disabled = first;
    disabled.enabled = false;
    CHECK(store.update_rule(disabled, &first).has_value());
    const auto again = **store.get_rule("big-0");
    auto shorter = again;
    shorter.spec_json = "short";
    CHECK(store.update_rule(shorter, &again).has_value());

    // The freed room admits a rule of that size again, and a delete frees more.
    auto fits = make_rule("fits-1", "fits-name-1");
    fits.spec_json = big;
    CHECK(store.create_rule(fits).has_value());
    CHECK(store.delete_rule("big-1").has_value());
}

// #8952 review (UP-1, UP-2, UP-5, UP-6, hp-2): the size estimate counts ENABLED rules only, a
// disable and a delete are never refused for size, a re-enable is growth, and an update of a rule
// that does not exist answers not found, not the size refusal.
TEST_CASE("GuaranteedStateStore: the size bound counts enabled rules; disable and delete are "
          "never refused; a re-enable is growth",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    const std::string big(65536, 'x');
    int created = 0;
    for (; created < 80; ++created) {
        auto r = make_rule("en-" + std::to_string(created), "en-name-" + std::to_string(created));
        r.spec_json = big;
        if (!store.create_rule(r).has_value())
            break;
    }
    REQUIRE(created < 80);
    REQUIRE(created >= 30);

    // Full: a disabled rule is not in a push, so it costs nothing and is admitted.
    auto parked = make_rule("parked-1", "parked-name-1");
    parked.spec_json = big;
    parked.enabled = false;
    CHECK(store.create_rule(parked).has_value());

    // An update of a rule that does not exist is not found, not the size refusal.
    auto ghost = make_rule("ghost-1", "ghost-name-1");
    ghost.spec_json = std::string(1 << 20, 'g');
    auto missing = store.update_rule(ghost, &ghost);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().find("not found") != std::string::npos);
    CHECK(missing.error().find("push size limit") == std::string::npos);

    // Re-enabling the parked rule would put it into the push: refused while the room is spent.
    const auto parked_row = **store.get_rule("parked-1");
    auto reenabled = parked_row;
    reenabled.enabled = true;
    auto refused = store.update_rule(reenabled, &parked_row);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("push size limit") != std::string::npos);

    // Disabling an enabled rule frees its room and is never refused, even though the stored
    // spec grows by a byte on the way (the disabled row is not counted at all).
    const auto first = **store.get_rule("en-0");
    auto off = first;
    off.enabled = false;
    off.spec_json += "y";
    CHECK(store.update_rule(off, &first).has_value());

    // The freed room admits the re-enable, and a delete is never refused.
    const auto parked_again = **store.get_rule("parked-1");
    auto on = parked_again;
    on.enabled = true;
    CHECK(store.update_rule(on, &parked_again).has_value());
    CHECK(store.delete_rule("en-1").has_value());
}

TEST_CASE("GuaranteedStateStore: a set already over the limit can still be shrunk",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    // A set stored before the bound existed: seed past the limit directly.
    for (int i = 0; i < 3; ++i) {
        auto r = make_rule("legacy-" + std::to_string(i), "legacy-name-" + std::to_string(i));
        r.spec_json = "{}";
        REQUIRE(store.create_rule(r).has_value());
    }
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_rules SET spec_json = "
                       "repeat('x', 1500000)");
    auto fresh = make_rule("fresh-1", "fresh-name-1");
    CHECK_FALSE(store.create_rule(fresh).has_value()); // growth: refused

    const auto row = **store.get_rule("legacy-0");
    auto shorter = row;
    shorter.spec_json = "{}";
    CHECK(store.update_rule(shorter, &row).has_value()); // shrinking: accepted
    const auto next = **store.get_rule("legacy-1");
    auto off = next;
    off.enabled = false;
    CHECK(store.update_rule(off, &next).has_value());    // disabling: accepted
    CHECK(store.delete_rule("legacy-2").has_value());    // deleting: accepted
    CHECK(store.create_rule(fresh).has_value());         // and the room is back
}

// #8952 review (UP-4): the policy-generation bump commits WITH the rule write, so a bump that
// cannot run undoes the write instead of leaving a change no agent was told about.
TEST_CASE("GuaranteedStateStore: a failed generation bump rolls the rule write back",
          "[pg][guaranteed_state_store][rules][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    REQUIRE(store.create_rule(make_rule("atomic-a", "atomic-a-name")).has_value());
    const auto before = store.current_policy_generation();
    REQUIRE(before.has_value());

    // Without its row the bump matches nothing: the statement answers zero rows.
    exec_sql(db.dsn(), "DELETE FROM guaranteed_state_store.guardian_meta "
                       "WHERE key = 'policy_generation'");

    auto created = store.create_rule(make_rule("atomic-b", "atomic-b-name"));
    REQUIRE_FALSE(created.has_value());
    CHECK(created.error().starts_with("policy generation bump failed: "));
    CHECK(guardian_rule_error_is_store_fault(created.error()));
    CHECK_FALSE((*store.get_rule("atomic-b")).has_value());

    const auto row = **store.get_rule("atomic-a");
    auto changed = row;
    changed.severity = "low";
    auto updated = store.update_rule(changed, &row);
    REQUIRE_FALSE(updated.has_value());
    CHECK(guardian_rule_error_is_store_fault(updated.error()));
    CHECK((**store.get_rule("atomic-a")).severity == row.severity);

    auto deleted = store.delete_rule("atomic-a");
    REQUIRE_FALSE(deleted.has_value());
    CHECK(guardian_rule_error_is_store_fault(deleted.error()));
    CHECK((*store.get_rule("atomic-a")).has_value()); // the delete did not stick

    // Restore the row: the same writes now land, and each moves the generation by one.
    exec_sql(db.dsn(), "INSERT INTO guaranteed_state_store.guardian_meta(key, value) "
                       "VALUES ('policy_generation', " +
                           std::to_string(*before) + ")");
    REQUIRE(store.create_rule(make_rule("atomic-c", "atomic-c-name")).has_value());
    CHECK(store.current_policy_generation().value_or(0) == *before + 1);
}

// Tripwire (best effort, lexical): the store's update writers are compare-and-set only when a
// caller passes the row it read, so a NEW production caller that omits it silently restores
// last-writer-wins (#8952 D-up-1, D-up-2, B-up-2). Every `update_rule(` / `update_group(` call in
// the production routes must carry a second argument.
TEST_CASE("every production update_rule and update_group call passes the row it read",
          "[guaranteed_state_store][management_group][sg5]") {
    namespace fs = std::filesystem;
    struct Site {
        const char* file;
        const char* call;
        std::size_t min_calls;
    };
    for (const Site& site : {Site{"rest_api_v1.cpp", "update_rule(", 1},
                             Site{"mcp_server.cpp", "update_rule(", 1},
                             Site{"guardian_routes.cpp", "update_rule(", 2},
                             Site{"rest_api_v1.cpp", "update_group(", 1},
                             Site{"mcp_server.cpp", "update_group(", 1}}) {
        INFO(site.file << " " << site.call);
        std::ifstream in(fs::path(YUZU_SERVER_SRC_DIR) / site.file, std::ios::binary);
        REQUIRE(in);
        std::ostringstream ss;
        ss << in.rdbuf();
        const std::string src = ss.str();
        std::size_t calls = 0, pos = 0;
        while ((pos = src.find(std::string("->") + site.call, pos)) != std::string::npos ||
               (pos = src.find(std::string("store_->") + site.call, pos)) != std::string::npos) {
            const std::size_t open = src.find('(', pos);
            int depth = 0;
            std::size_t i = open;
            bool top_level_comma = false;
            for (; i < src.size(); ++i) {
                if (src[i] == '(')
                    ++depth;
                else if (src[i] == ')' && --depth == 0)
                    break;
                else if (src[i] == ',' && depth == 1)
                    top_level_comma = true;
            }
            ++calls;
            CHECK(top_level_comma);
            pos = i;
        }
        CHECK(calls >= site.min_calls);
    }
}

// Tripwire (best effort, lexical): a Guardian push reaches the wire only through
// guardian::serialize_push_bounded, so the size limit cannot be skipped by a new send site.
TEST_CASE("the two Guardian push send sites serialize through serialize_push_bounded",
          "[guardian_push_builder][sg5]") {
    namespace fs = std::filesystem;
    for (const char* file : {"guardian_reconcile_flow.hpp", "server.cpp"}) {
        INFO(file);
        std::ifstream in(fs::path(YUZU_SERVER_SRC_DIR) / file, std::ios::binary);
        REQUIRE(in);
        std::ostringstream ss;
        ss << in.rdbuf();
        const std::string src = ss.str();
        CHECK(src.find("serialize_push_bounded(") != std::string::npos);
        CHECK(src.find("push.SerializeAsString()") == std::string::npos);
    }
}

// The same chokepoint, from the other side: no source file that handles a push serializes one
// itself. A file counts as handling a push when it names the type or includes the builder header.
// Only guardian_push_builder.cpp may call a Serialize* function, and only once (inside
// serialize_push_bounded).
TEST_CASE("no source file other than the push builder serializes a Guardian push directly",
          "[guardian_push_builder][sg5]") {
    namespace fs = std::filesystem;
    const std::regex serialize{R"(\.Serialize(AsString|ToString|PartialToString|PartialAsString|ToArray|PartialToArray|ToOstream|ToCodedStream)\s*\()"};
    std::size_t files_seen = 0;
    for (const auto& entry : fs::directory_iterator(fs::path(YUZU_SERVER_SRC_DIR))) {
        const auto ext = entry.path().extension();
        if (!entry.is_regular_file() || (ext != ".cpp" && ext != ".hpp"))
            continue;
        std::ifstream in(entry.path(), std::ios::binary);
        std::ostringstream ss;
        ss << in.rdbuf();
        const std::string src = ss.str();
        if (src.find("GuaranteedStatePush") == std::string::npos &&
            src.find("guardian_push_builder.hpp") == std::string::npos)
            continue;
        ++files_seen;
        const auto name = entry.path().filename().string();
        const auto calls = static_cast<std::size_t>(
            std::distance(std::sregex_iterator(src.begin(), src.end(), serialize),
                          std::sregex_iterator()));
        INFO(name << " serializes " << calls << " time(s)");
        if (name == "guardian_push_builder.cpp")
            CHECK(calls == 1);
        else
            CHECK(calls == 0);
    }
    CHECK(files_seen >= 3);
}

TEST_CASE("GuaranteedStateStore: delete removes row", "[pg][guaranteed_state_store][rules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("rule-1", "to-remove")));
    REQUIRE(store.delete_rule("rule-1"));
    // Three-state (ADR-0038): the outer expected still has_value() (the read
    // succeeded) — genuinely-deleted is the INNER optional being empty.
    auto after_delete = store.get_rule("rule-1");
    REQUIRE(after_delete.has_value());
    CHECK_FALSE(after_delete->has_value());
    auto second = store.delete_rule("rule-1");
    REQUIRE_FALSE(second.has_value());
    CHECK(second.error().find("not found") != std::string::npos);
}

TEST_CASE("GuaranteedStateStore: duplicate name rejected with kConflictPrefix",
          "[pg][guaranteed_state_store][rules][conflict]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("rule-1", "same-name")));
    auto dup = store.create_rule(make_rule("rule-2", "same-name"));
    REQUIRE_FALSE(dup.has_value());
    CHECK(is_conflict_error(dup.error()));
    // Human-readable detail names the offending field so the 409 response
    // body can be shown verbatim to operators after strip_conflict_prefix.
    CHECK(dup.error().find("same-name") != std::string::npos);
    CHECK(std::string(strip_conflict_prefix(dup.error())).find("name") != std::string::npos);
}

TEST_CASE("GuaranteedStateStore: duplicate rule_id rejected with kConflictPrefix",
          "[pg][guaranteed_state_store][rules][conflict]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("same-id", "name-one")));
    auto dup = store.create_rule(make_rule("same-id", "name-two"));
    REQUIRE_FALSE(dup.has_value());
    CHECK(is_conflict_error(dup.error()));
    // PRIMARY KEY collision — detail calls out rule_id, not name.
    CHECK(dup.error().find("rule_id") != std::string::npos);
    CHECK(dup.error().find("same-id") != std::string::npos);
}

TEST_CASE("GuaranteedStateStore: update into an existing name is a conflict",
          "[pg][guaranteed_state_store][rules][conflict]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("a", "alpha")));
    REQUIRE(store.create_rule(make_rule("b", "bravo")));

    // Rename b → alpha must collide with a, returning a conflict error.
    auto rule = make_rule("b", "alpha");
    auto r = store.update_rule(rule);
    REQUIRE_FALSE(r.has_value());
    CHECK(is_conflict_error(r.error()));
}

// ── Events ─────────────────────────────────────────────────────────────────

TEST_CASE("GuaranteedStateStore: event insert + query", "[pg][guaranteed_state_store][events]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.insert_event(make_event("evt-1", "rule-1", "agent-A")));
    REQUIRE(store.insert_event(make_event("evt-2", "rule-1", "agent-B", "medium")));
    REQUIRE(store.insert_event(make_event("evt-3", "rule-2", "agent-A")));

    CHECK(store.event_count() == 3);
    CHECK(store.events_written_total() == 3);

    auto all = store.query_events();
    CHECK(all.size() == 3);

    GuaranteedStateEventQuery q;
    q.rule_id = "rule-1";
    auto by_rule = store.query_events(q);
    CHECK(by_rule.size() == 2);

    GuaranteedStateEventQuery q2;
    q2.agent_id = "agent-A";
    auto by_agent = store.query_events(q2);
    CHECK(by_agent.size() == 2);

    GuaranteedStateEventQuery q3;
    q3.severity = "medium";
    auto by_sev = store.query_events(q3);
    REQUIRE(by_sev.size() == 1);
    CHECK(by_sev[0].event_id == "evt-2");
}

TEST_CASE("GuaranteedStateStore: mismatched-payload event_id collision is dropped + counted (#1414)",
          "[pg][guaranteed_state_store][events]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.insert_event(make_event("evt-dup", "rule-1", "agent-A")));
    CHECK(store.events_written_total() == 1);
    CHECK(store.events_dropped_total() == 0);

    // Forged-id pre-claim / seq-reset: the SAME event_id from a DIFFERENT agent (a
    // MISMATCHED immutable field) is a genuine collision, not a redelivery — the
    // event must NOT be written, the failure surfaces as an error, and the loud
    // CC7.3 drop counter advances (#1414). A matching-fields redelivery is the quiet
    // redelivered path — covered by the tri-state test below.
    auto r = store.insert_event(make_event("evt-dup", "rule-1", "agent-B"));
    REQUIRE_FALSE(r);
    CHECK(store.event_count() == 1);
    CHECK(store.events_written_total() == 1);
    CHECK(store.events_dropped_total() == 1);
    CHECK(store.events_redelivered_total() == 0);
}

TEST_CASE("GuaranteedStateStore: matching-fields redelivery is quiet + counted apart (item-7)",
          "[pg][guaranteed_state_store][events][redelivery]") {
    // The durable agent lifecycle journal re-sends on every reconnect, so a
    // matching-fields event_id redelivery is EXPECTED + idempotent: NOT re-written,
    // reported as Redelivered (so ingest skips the DEX observers), counted on the
    // quiet redelivered metric. A SAME event_id with a DIFFERENT immutable field is a
    // loud Conflict; a server-enriched severity change is EXCLUDED from the match.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto e = make_event("evt-r", "rule-1", "agent-A");
    const std::int64_t before_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        std::chrono::system_clock::now().time_since_epoch())
                                        .count();
    const auto inserted = store.insert_event_classified(e);
    const std::int64_t after_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count();
    CHECK(inserted.outcome == EventInsertOutcome::Inserted);
    // #4606 criterion-10 T_server: a fresh Inserted result carries a real, recent
    // wall-clock commit instant (benchmark-diagnostic field, not a precision
    // assertion) — bounded between the timestamps taken immediately either side
    // of the call, with generous slack for scheduler jitter.
    CHECK(inserted.committed_wall_ns > 0);
    CHECK(inserted.committed_wall_ns >= before_ns);
    CHECK(inserted.committed_wall_ns <= after_ns + std::chrono::nanoseconds(std::chrono::seconds(5)).count());

    // Exact redelivery: identical row, same event_id.
    const auto redelivered = store.insert_event_classified(e);
    CHECK(redelivered.outcome == EventInsertOutcome::Redelivered);
    // committed_wall_ns is populated for Inserted only — 0 for every other outcome.
    CHECK(redelivered.committed_wall_ns == 0);
    CHECK(store.event_count() == 1);
    CHECK(store.events_written_total() == 1);
    CHECK(store.events_redelivered_total() == 1);
    CHECK(store.events_dropped_total() == 0);
    // The back-compat wrapper treats a redelivery as benign success.
    CHECK(store.insert_event(e).has_value());
    CHECK(store.events_redelivered_total() == 2);

    // Same event_id, DIFFERENT immutable field -> genuine collision, stays loud.
    auto forged = e;
    forged.detected_value = "TAMPERED";
    CHECK(store.insert_event_classified(forged).outcome == EventInsertOutcome::Conflict);
    CHECK(store.events_dropped_total() == 1);
    CHECK(store.events_redelivered_total() == 2); // unchanged
    CHECK(store.event_count() == 1);              // not written

    // Severity is server-enriched -> excluded from the match: a severity-only change
    // is still a redelivery, not a collision.
    auto sev = make_event("evt-r", "rule-1", "agent-A", "critical");
    CHECK(store.insert_event_classified(sev).outcome == EventInsertOutcome::Redelivered);
    CHECK(store.events_dropped_total() == 1); // no new drop
}

TEST_CASE("GuaranteedStateStore: an embedded-NUL event field is rejected as malformed (item-7)",
          "[pg][guaranteed_state_store][events][redelivery]") {
    // A NUL would be silently truncated by SQLite's -1 text binds and corrupt both the
    // event_id PK dedup and the redelivery compare — reject it as Error (malformed),
    // never store-truncate it, and never count it as a collision. Guardian fields are
    // structured text / JSON and never legitimately carry a NUL.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto e = make_event("evt-nul", "rule-1", "agent-A");
    e.detected_value = std::string("a\0b", 3); // embedded NUL
    CHECK(store.insert_event_classified(e).outcome == EventInsertOutcome::Error);
    CHECK(store.event_count() == 0);
    CHECK(store.events_dropped_total() == 0);       // malformed, NOT a collision
    CHECK(store.events_redelivered_total() == 0);
    CHECK_FALSE(store.insert_event(e).has_value()); // wrapper maps Error -> unexpected

    // A NUL in event_id (would truncate the PK) is likewise rejected.
    auto e2 = make_event(std::string("evt\0x", 5), "rule-1", "agent-A");
    CHECK(store.insert_event_classified(e2).outcome == EventInsertOutcome::Error);
    CHECK(store.event_count() == 0);
}

TEST_CASE("GuaranteedStateStore: every compared field triggers a Conflict when it differs (item-7)",
          "[pg][guaranteed_state_store][events][redelivery]") {
    // A same-event_id re-insert that differs in ANY ONE immutable compared field must be
    // a loud Conflict, not a quiet Redelivered — this pins the whole compare column set so
    // a column-index off-by-one in stored_event_matches_locked is caught (qa-S2). severity
    // is EXCLUDED (server-enriched) and is asserted to stay a Redelivery.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto base = make_event("evt-f", "rule-1", "agent-A");
    base.detail_json = R"({"k":"v"})";
    REQUIRE(store.insert_event_classified(base).outcome == EventInsertOutcome::Inserted);

    uint64_t dropped = 0;
    auto expect_conflict = [&](auto mutate) {
        auto e = base;
        mutate(e); // one field differs; event_id stays "evt-f" so it conflicts on the PK
        CHECK(store.insert_event_classified(e).outcome == EventInsertOutcome::Conflict);
        CHECK(store.events_dropped_total() == ++dropped);
        CHECK(store.event_count() == 1); // never written
    };

    expect_conflict([](GuaranteedStateEventRow& e) { e.rule_id = "rule-2"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.agent_id = "agent-Z"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.event_type = "drift.detected"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.guard_type = "etw"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.guard_category = "condition"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.detected_value = "1"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.expected_value = "0"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.remediation_action = "other"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.remediation_success = false; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.detection_latency_us = 999; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.remediation_latency_us = 999; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.timestamp = "2026-04-19T13:00:00Z"; });
    expect_conflict([](GuaranteedStateEventRow& e) { e.detail_json = R"({"k":"w"})"; });

    // Control: severity is server-enriched -> excluded -> a severity-only change stays a
    // Redelivery and does not bump the drop counter.
    auto sev = base;
    sev.severity = (base.severity == "high") ? "low" : "high";
    CHECK(store.insert_event_classified(sev).outcome == EventInsertOutcome::Redelivered);
    CHECK(store.events_dropped_total() == dropped); // unchanged
}

TEST_CASE("GuaranteedStateStore: ruleless crash observation skips the compliance census",
          "[pg][guaranteed_state_store][events][crash]") {
    // Guardian DEX slice 1: a fleet-wide process crash is RULELESS — sentinel
    // rule_id "__observation__" + event_type "process.crashed". It must insert
    // (rule_id is NOT NULL — the sentinel satisfies it), keep its agent-set
    // severity verbatim, and NOT create a per-(agent,rule) compliance census row
    // (process.crashed is not a compliance state). A normal drift event in the
    // same store still updates the census — proving the skip is crash-specific.
    // Pins the ruleless path the agent crash recorder relies on.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    // The census row has a foreign key to the rule (schema v3), so the rule must exist.
    REQUIRE(store.create_rule(make_rule("rule-1", "guard-one")));
    // A normal rule-bound drift (drift.remediated) -> updates the census.
    REQUIRE(store.insert_event(make_event("evt-drift", "rule-1", "agent-A")));

    // A ruleless crash observation.
    GuaranteedStateEventRow crash;
    crash.event_id = "__observation__-1718000000000-0";
    crash.rule_id = "__observation__";
    crash.agent_id = "agent-A";
    crash.event_type = "process.crashed";
    crash.severity = "info";
    crash.guard_type = "process";
    crash.guard_category = ""; // ruleless-ness + event_type IS the discriminator
    crash.detected_value = "notepad.exe pid=1234 code=0xC0000005 ACCESS_VIOLATION module=ntdll.dll";
    crash.timestamp = "2026-06-08T12:00:00Z";
    REQUIRE(store.insert_event(crash));

    // The crash is stored and keeps its severity verbatim (no rule to enrich from).
    GuaranteedStateEventQuery q;
    q.rule_id = "__observation__";
    auto crashes = store.query_events(q);
    REQUIRE(crashes.size() == 1);
    CHECK(crashes[0].event_type == "process.crashed");
    CHECK(crashes[0].severity == "info");
    CHECK(crashes[0].guard_category.empty());

    // The census has the drift's (agent,rule) row but NONE for the sentinel.
    // agent_rule_statuses is type-distinguishable (ADR-0038); REQUIRE the
    // outer expected then assert on the container.
    auto census_all = store.agent_rule_statuses();
    REQUIRE(census_all.has_value());
    CHECK(census_all->size() == 1);
    auto census_sentinel = store.agent_rule_statuses("__observation__");
    REQUIRE(census_sentinel.has_value());
    CHECK(census_sentinel->empty());
}

TEST_CASE("GuaranteedStateStore: a reserved sentinel rule_id never updates the census",
          "[pg][guaranteed_state_store][events][crash][security]") {
    // Security hardening (Gate-2 LOW → enforced): the "__observation__" sentinel is
    // reserved for ruleless observations and has no live rule. A (mis)behaving agent
    // could pair it with a COMPLIANCE event_type (drift.detected) to mint a phantom
    // per-(agent,rule) census row keyed to the reserved id. The store must skip the
    // census for ANY reserved __…__ rule_id regardless of event_type — not just for
    // process.crashed.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    // A rule row with the reserved id is created so the census foreign key would ACCEPT a
    // row for it: without this the key refuses the write on its own and the test could not
    // tell whether the store's reserved-id skip is still in place.
    REQUIRE(store.create_rule(make_rule("__observation__", "reserved-id-rule")));
    GuaranteedStateEventRow abuse;
    abuse.event_id = "__observation__-abuse-1";
    abuse.rule_id = "__observation__";
    abuse.agent_id = "agent-A";
    abuse.event_type = "drift.detected"; // a compliance verdict paired with the sentinel
    abuse.severity = "info";
    abuse.timestamp = "2026-06-09T12:00:00Z";
    REQUIRE(store.insert_event(abuse));

    // The event is still stored (rule_id is NOT NULL — the sentinel satisfies it)…
    GuaranteedStateEventQuery q;
    q.rule_id = "__observation__";
    REQUIRE(store.query_events(q).size() == 1);
    // …but it creates NO census row for the reserved id.
    auto census_all = store.agent_rule_statuses();
    REQUIRE(census_all.has_value());
    CHECK(census_all->empty());
    auto census_sentinel = store.agent_rule_statuses("__observation__");
    REQUIRE(census_sentinel.has_value());
    CHECK(census_sentinel->empty());

    // Regression guard: the skip is EXACT-match, NOT a "__"-prefix. A legitimately
    // authored guard whose name slugifies to a "__"-prefixed rule_id (e.g. "__foo-<hex>")
    // is a REAL rule-bound id and MUST keep its compliance census.
    REQUIRE(store.create_rule(make_rule("__foo-abc123", "guard-foo")));
    GuaranteedStateEventRow real;
    real.event_id = "evt-real-1";
    real.rule_id = "__foo-abc123"; // not the exact sentinel
    real.agent_id = "agent-A";
    real.event_type = "drift.detected";
    real.severity = "high";
    real.timestamp = "2026-06-09T12:01:00Z";
    REQUIRE(store.insert_event(real));
    auto census_real = store.agent_rule_statuses("__foo-abc123");
    REQUIRE(census_real.has_value());
    CHECK(census_real->size() == 1);
}

TEST_CASE("GuaranteedStateStore: observation projects uniform detail_json keys",
          "[pg][guaranteed_state_store][events][crash][dex]") {
    // A ruleless observation projects its UNIFORM detail_json facts
    // (subject/reason/symbolic/component/metric) into the guardian_observations
    // read model — generically, for every signal type. A plain drift event must
    // NOT project — the projection is observations-only.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.insert_event(make_event("evt-drift", "rule-1", "agent-A")));
    CHECK(store.query_observations().empty()); // drift does not project

    GuaranteedStateEventRow crash;
    crash.event_id = "__observation__-proj-1";
    crash.rule_id = "__observation__";
    crash.agent_id = "agent-A";
    crash.event_type = "process.crashed";
    crash.severity = "info";
    crash.detected_value = "notepad.exe pid=1234 code=0xC0000005 ACCESS_VIOLATION module=ntdll.dll";
    crash.detail_json =
        R"({"subject":"notepad.exe","pid":1234,"kind":"exception",)"
        R"("reason":"0xC0000005","symbolic":"ACCESS_VIOLATION",)"
        R"("component":"ntdll.dll","version":"11.0.26100.1","platform":"windows"})";
    crash.timestamp = "2026-06-08T12:00:00Z";
    REQUIRE(store.insert_event(crash));

    auto obs = store.query_observations();
    REQUIRE(obs.size() == 1); // the crash projected; the drift did not
    CHECK(obs[0].event_id == "__observation__-proj-1");
    CHECK(obs[0].agent_id == "agent-A");
    CHECK(obs[0].observed_at == "2026-06-08T12:00:00Z");
    CHECK(obs[0].obs_type == "process.crashed");
    CHECK(obs[0].subject == "notepad.exe");
    CHECK(obs[0].reason == "0xC0000005");
    CHECK(obs[0].symbolic == "ACCESS_VIOLATION");
    CHECK(obs[0].component == "ntdll.dll");
    CHECK(obs[0].version == "11.0.26100.1"); // slice 2b: per-version stability projects
    CHECK(obs[0].platform == "windows");
}

// ── #4665: log-injection neutralisation on the rule_id/event_id error paths ─
//
// guaranteed_state_store.cpp wraps every rule_id/event_id it hands to
// spdlog:: on these best-effort warn/error paths with yuzu::log_id_token (a
// hostile value cannot forge a log line or smuggle extra key=value tokens
// onto it). Each case below forces a GENUINE SQL-level failure via a
// second-connection exec_sql, rather than faking the log call, so it
// exercises the real production code path. agent_id is deliberately left
// unwrapped everywhere in this file (issue #489, a separate fleet-wide
// outcome) and is not asserted on here.
//
// Each assertion below checks the id= FIELD carries the neutralised form,
// not that the raw hostile string is globally absent from the captured
// text: the trailing {} in both log lines is PQerrorMessage()/pr.error()
// (deliberately unwrapped, same reasoning as `why` in
// guardian_push_builder.cpp) and Postgres's own constraint-violation DETAIL
// text ("Failing row contains (...)" / "Key (...)=(...) already exists")
// echoes the raw offending value back through THAT channel -- confirmed
// empirically while writing this test. That is a separate, out-of-scope
// exposure through the SQL diagnostic text itself (not an id/key field, and
// not something log_id_token/log_key_token is meant to touch); see the PR
// report for a note on it.

TEST_CASE("GuaranteedStateStore: a hostile rule_id is neutralised on a failed "
          "compliance-census upsert",
          "[pg][guaranteed_state_store][events][log_hygiene]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    // A CHECK constraint the public API can never violate on its own — added
    // directly so the census INSERT...ON CONFLICT genuinely fails (SQLSTATE 23514, not
    // the 23503 foreign-key refusal), exercising the real "census upsert failed" error
    // path rather than mocking the log call.
    exec_sql(db.dsn(),
             "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
             "ADD CONSTRAINT chk_test_no_newline_rule_id "
             "CHECK (rule_id NOT LIKE '%' || chr(10) || '%')");

    const std::string hostile_rule_id = "rule\ninjected-line";
    yuzu::test::LogCapture cap(spdlog::level::err);
    // drift.remediated -> "compliant" state, so the census upsert fires.
    REQUIRE(store.insert_event(make_event("evt-census-1", hostile_rule_id, "agent-A")));
    cap.stop();

    const std::string logs = cap.text();
    CHECK(logs.find("census upsert failed") != std::string::npos);
    // log_id_token(rule_id) is inserted correctly at the rule_id= field: the
    // embedded newline is folded to '_' rather than splitting the log line
    // or leaking a second, forged rule_id= token.
    CHECK(logs.find("rule_id=rule_injected-line") != std::string::npos);
    CHECK(logs.find("rule_id=rule\ninjected-line") == std::string::npos);
    // The database error text echoes the failing row, including the raw newline; the
    // logged message folds it too, so no second log line can start with the hostile text.
    CHECK(logs.find("\ninjected-line") == std::string::npos);
}

TEST_CASE("GuaranteedStateStore: a hostile event_id is neutralised on a failed "
          "observation projection",
          "[pg][guaranteed_state_store][events][crash][dex][log_hygiene]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    const std::string hostile_event_id = "obs-collide\ninjected-line";
    // Pre-seed a colliding PK directly in the read-model table -- the public
    // API can never produce two rows sharing an event_id, so this is the only
    // way to force project_observation's INSERT to genuinely fail rather than
    // faking the log call.
    exec_sql(db.dsn(), "INSERT INTO guaranteed_state_store.guardian_observations "
                       "(event_id, agent_id, observed_at, obs_type) VALUES ('" +
                           hostile_event_id +
                           "', 'agent-B', '2026-06-08T12:00:00Z', 'process.crashed')");

    GuaranteedStateEventRow crash;
    crash.event_id = hostile_event_id;
    crash.rule_id = "__observation__";
    crash.agent_id = "agent-B";
    crash.event_type = "process.crashed";
    crash.severity = "info";
    crash.detail_json = R"({"subject":"notepad.exe"})";
    crash.timestamp = "2026-06-08T12:00:00Z";

    yuzu::test::LogCapture cap(spdlog::level::err);
    REQUIRE(store.insert_event(crash)); // event itself is kept even though projection fails
    cap.stop();

    const std::string logs = cap.text();
    CHECK(logs.find("observation projection failed") != std::string::npos);
    // log_id_token(row.event_id) is inserted correctly at the event_id=
    // field, same reasoning as the rule_id case above.
    CHECK(logs.find("event_id=obs-collide_injected-line") != std::string::npos);
    CHECK(logs.find("event_id=obs-collide\ninjected-line") == std::string::npos);
}

TEST_CASE("GuaranteedStateStore: dex_device_top_apps splits crashes/hangs by version",
          "[pg][guaranteed_state_store][events][crash][dex]") {
    // Slice 2b: the per-device app-reliability query groups by (subject, version)
    // so "did THIS build crash more" is answerable. A missing version buckets
    // under "". Crashes on a DIFFERENT device must not leak into the count.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto crash = [&](const char* id, const char* agent, const char* subject, const char* version,
                     const char* type, const char* ts) {
        GuaranteedStateEventRow e;
        e.event_id = id;
        e.rule_id = "__observation__";
        e.agent_id = agent;
        e.event_type = type;
        e.severity = "info";
        nlohmann::json j{{"subject", subject}, {"platform", "windows"}};
        if (version[0])
            j["version"] = version;
        e.detail_json = j.dump();
        e.timestamp = ts;
        REQUIRE(store.insert_event(e));
    };
    // chrome on agent-A: 2 crashes on v125, 1 crash + 1 hang on v124.
    crash("o1", "agent-A", "chrome.exe", "125.0.6422.61", "process.crashed", "2026-06-08T10:00:00Z");
    crash("o2", "agent-A", "chrome.exe", "125.0.6422.61", "process.crashed", "2026-06-08T11:00:00Z");
    crash("o3", "agent-A", "chrome.exe", "124.0.6367.91", "process.crashed", "2026-06-08T09:00:00Z");
    crash("o4", "agent-A", "chrome.exe", "124.0.6367.91", "process.hung",    "2026-06-08T09:30:00Z");
    // an unknown-version crash (packaged app) buckets under "".
    crash("o5", "agent-A", "Teams.exe", "", "process.crashed", "2026-06-08T08:00:00Z");
    // a crash on ANOTHER device must not appear in agent-A's per-device query.
    crash("o6", "agent-B", "chrome.exe", "125.0.6422.61", "process.crashed", "2026-06-08T10:30:00Z");

    auto rows = store.dex_device_top_apps("agent-A", "2026-06-01T00:00:00Z", 50);
    // 3 (subject,version) buckets: chrome 125, chrome 124, Teams "".
    REQUIRE(rows.size() == 3);
    // Ranked by (crashes+hangs) desc → chrome 125 (2) and chrome 124 (2) lead.
    auto find = [&](const std::string& s, const std::string& v) {
        return std::find_if(rows.begin(), rows.end(),
                            [&](const auto& r) { return r.subject == s && r.version == v; });
    };
    auto v125 = find("chrome.exe", "125.0.6422.61");
    REQUIRE(v125 != rows.end());
    CHECK(v125->crashes == 2);   // agent-B's crash excluded
    CHECK(v125->hangs == 0);
    auto v124 = find("chrome.exe", "124.0.6367.91");
    REQUIRE(v124 != rows.end());
    CHECK(v124->crashes == 1);
    CHECK(v124->hangs == 1);
    auto teams = find("Teams.exe", "");
    REQUIRE(teams != rows.end()); // unknown version is its own honest bucket
    CHECK(teams->crashes == 1);
}

TEST_CASE("GuaranteedStateStore: dex_device_top_apps honors time-fence, ranking and limit",
          "[pg][guaranteed_state_store][events][crash][dex]") {
    // quality SHOULD-2: the prior test shares one timestamp band, so the
    // `observed_at >= ?` fence, the ORDER BY rank, and the LIMIT cap were all
    // unexercised — a regression dropping any of the three would pass. Pin them.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    int n = 0;
    auto crash = [&](const char* subject, const char* ts) {
        GuaranteedStateEventRow e;
        e.event_id = "o" + std::to_string(++n);
        e.rule_id = "__observation__";
        e.agent_id = "agent-A";
        e.event_type = "process.crashed";
        e.severity = "info";
        e.detail_json = nlohmann::json{{"subject", subject}, {"version", "1.0.0.0"}}.dump();
        e.timestamp = ts;
        REQUIRE(store.insert_event(e));
    };
    // hot.exe: 3 crashes in-window; cold.exe: 1 in-window. Plus one hot.exe crash
    // BEFORE the cutoff that must be fenced out.
    crash("hot.exe", "2026-06-10T10:00:00Z");
    crash("hot.exe", "2026-06-10T11:00:00Z");
    crash("hot.exe", "2026-06-10T12:00:00Z");
    crash("cold.exe", "2026-06-10T10:00:00Z");
    crash("hot.exe", "2026-05-01T10:00:00Z"); // pre-cutoff — must NOT count

    auto rows = store.dex_device_top_apps("agent-A", "2026-06-01T00:00:00Z", 50);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].subject == "hot.exe"); // ranking: highest (crashes+hangs) first
    CHECK(rows[0].crashes == 3);         // time-fence: the May crash excluded (else 4)
    CHECK(rows[1].subject == "cold.exe");

    // LIMIT cap: top-1 returns only the hottest bucket.
    auto capped = store.dex_device_top_apps("agent-A", "2026-06-01T00:00:00Z", 1);
    REQUIRE(capped.size() == 1);
    CHECK(capped[0].subject == "hot.exe");
}

TEST_CASE("GuaranteedStateStore: projection RE-CANONICALIZES the agent version (UP-4)",
          "[pg][guaranteed_state_store][events][crash][dex][security]") {
    // UP-4: the server must never trust the agent's version string. Re-running
    // canon_version at the projection boundary guarantees guardian_observations
    // .version is always a clean 4-group quad or "" — closing the latent
    // stored-XSS surface and the arity join, regardless of agent behaviour.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto project_version = [&](const char* id, const std::string& sent) -> std::string {
        GuaranteedStateEventRow e;
        e.event_id = id;
        e.rule_id = "__observation__";
        e.agent_id = "agent-A";
        e.event_type = "process.crashed";
        e.severity = "info";
        e.detail_json = nlohmann::json{{"subject", "a.exe"}, {"version", sent}}.dump();
        e.timestamp = "2026-06-08T12:00:00Z";
        REQUIRE(store.insert_event(e));
        for (const auto& o : store.query_observations())
            if (o.event_id == id)
                return o.version;
        return "<not-found>";
    };
    CHECK(project_version("rc1", "1.2") == "1.2.0.0");              // short -> padded (arity)
    CHECK(project_version("rc2", "01.02.03.04") == "1.2.3.4");      // leading zeros normalized
    CHECK(project_version("rc3", "<script>alert(1)</script>").empty()); // hostile -> "" (no XSS)
    CHECK(project_version("rc4", std::string(5000, '9')).empty());  // garbage length -> ""
    CHECK(project_version("rc5", "6.15.101.7085") == "6.15.101.7085"); // clean quad unchanged
}

TEST_CASE("GuaranteedStateStore: legacy slice-1 crash keys still project (fallback)",
          "[pg][guaranteed_state_store][events][crash][dex]") {
    // PR #1311 transition compat: an agent still emitting the slice-1 crash keys
    // (process/exception_code/faulting_module) must keep projecting — the
    // projection falls back to them when the uniform keys are absent.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    GuaranteedStateEventRow crash;
    crash.event_id = "__observation__-legacy-1";
    crash.rule_id = "__observation__";
    crash.agent_id = "agent-L";
    crash.event_type = "process.crashed";
    crash.severity = "info";
    crash.detail_json =
        R"({"process":"old-agent.exe","exception_code":"0xC0000374",)"
        R"("symbolic":"HEAP_CORRUPTION","faulting_module":"heap.dll","platform":"windows"})";
    crash.timestamp = "2026-06-08T12:00:00Z";
    REQUIRE(store.insert_event(crash));

    auto obs = store.query_observations();
    REQUIRE(obs.size() == 1);
    CHECK(obs[0].subject == "old-agent.exe");   // process → subject
    CHECK(obs[0].reason == "0xC0000374");       // exception_code → reason
    CHECK(obs[0].component == "heap.dll");      // faulting_module → component
}

TEST_CASE("GuaranteedStateStore: metric projects for numeric payloads, rejects garbage",
          "[pg][guaranteed_state_store][events][dex]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto boot = [&](const std::string& id, const std::string& json) {
        GuaranteedStateEventRow e;
        e.event_id = id;
        e.rule_id = "__observation__";
        e.agent_id = "agent-A";
        e.event_type = "os.boot";
        e.severity = "info";
        e.detail_json = json;
        e.timestamp = "2026-06-09T08:00:00Z";
        REQUIRE(store.insert_event(e));
    };
    boot("b1", R"({"subject":"boot","metric":43210.0,"platform":"windows"})");
    boot("b2", R"({"subject":"boot","metric":-99,"platform":"windows"})");   // negative → 0
    auto obs = store.query_observations();
    REQUIRE(obs.size() == 2);
    // newest-first ties broken by event_id DESC → b2 first
    CHECK(obs[0].metric == 0.0);
    CHECK(obs[1].metric == 43210.0);
}

TEST_CASE("GuaranteedStateStore: redelivered crash event_id does not double-count the projection",
          "[pg][guaranteed_state_store][events][crash][dex]") {
    // The event journal is at-least-once. The projection INSERT lives inside the
    // event INSERT's transaction, so a duplicate event_id fails the event PK and
    // rolls back BOTH — the projection inherits the dedup and never double-counts.
    // A plain round-trip test would miss this (the catch the advisor flagged).
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    GuaranteedStateEventRow crash;
    crash.event_id = "__observation__-dup-1";
    crash.rule_id = "__observation__";
    crash.agent_id = "agent-A";
    crash.event_type = "process.crashed";
    crash.severity = "info";
    crash.detail_json = R"({"process":"svc.exe","exception_code":"0xC0000409","platform":"windows"})";
    crash.timestamp = "2026-06-08T12:00:00Z";

    REQUIRE(store.insert_event(crash));
    // Matching-fields redelivery (item-7 PR-Sv): an idempotent success — NOT
    // re-inserted or re-projected (event_id PK dedup), counted on the quiet
    // redelivered metric, never the loud CC7.3 drop metric.
    auto dup = store.insert_event(crash); // same event_id redelivered
    REQUIRE(dup.has_value());
    CHECK(store.events_redelivered_total() == 1);
    CHECK(store.events_dropped_total() == 0);

    // Exactly one event row AND one projection row — no double-count.
    GuaranteedStateEventQuery q;
    q.rule_id = "__observation__";
    CHECK(store.query_events(q).size() == 1);
    CHECK(store.query_observations().size() == 1);
}

TEST_CASE("GuaranteedStateStore: malformed crash detail_json still records the observation",
          "[pg][guaranteed_state_store][events][crash][dex]") {
    // detail_json is parsed defensively: a malformed blob must NOT drop the crash
    // (the event itself is still valuable). The observation lands with empty crash
    // fields rather than failing the insert.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    GuaranteedStateEventRow crash;
    crash.event_id = "__observation__-bad-json-1";
    crash.rule_id = "__observation__";
    crash.agent_id = "agent-A";
    crash.event_type = "process.crashed";
    crash.severity = "info";
    crash.detail_json = "{not valid json";
    crash.timestamp = "2026-06-08T12:00:00Z";
    REQUIRE(store.insert_event(crash)); // does not fail

    auto obs = store.query_observations();
    REQUIRE(obs.size() == 1);
    CHECK(obs[0].obs_type == "process.crashed");
    CHECK(obs[0].subject.empty()); // degraded, not dropped
}

TEST_CASE("GuaranteedStateStore: DEX crash aggregations", "[pg][guaranteed_state_store][crash][dex]") {
    // Slice 2: crash-scoped GROUP BY over the projection. Known dataset with
    // verifiable counts, blast radius (distinct devices), tie-break, by-OS, by-day,
    // and the since-cutoff.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto crash = [&](const std::string& id, const std::string& agent, const std::string& proc,
                     const std::string& mod, const std::string& plat, const std::string& ts) {
        GuaranteedStateEventRow c;
        c.event_id = id;
        c.rule_id = "__observation__";
        c.agent_id = agent;
        c.event_type = "process.crashed";
        c.severity = "info";
        c.detail_json = "{\"subject\":\"" + proc + "\",\"reason\":\"0xC0000005\","
                        "\"symbolic\":\"ACCESS_VIOLATION\",\"component\":\"" + mod +
                        "\",\"platform\":\"" + plat + "\"}";
        c.timestamp = ts;
        REQUIRE(store.insert_event(c));
    };
    crash("e1", "agent-A", "chrome.exe", "ntdll.dll", "windows", "2026-06-08T10:00:00Z");
    crash("e2", "agent-A", "chrome.exe", "ntdll.dll", "windows", "2026-06-08T11:00:00Z");
    crash("e3", "agent-B", "chrome.exe", "chrome.dll", "windows", "2026-06-09T10:00:00Z");
    crash("e4", "agent-B", "Teams.exe", "ntdll.dll", "windows", "2026-06-09T11:00:00Z");
    crash("e5", "agent-C", "AcmeCRM.exe", "AcmeCRM.dll", "linux", "2026-06-09T12:00:00Z");

    auto sum = store.dex_crash_summary();
    CHECK(sum.total_crashes == 5);
    CHECK(sum.distinct_devices == 3);
    CHECK(sum.distinct_apps == 3);

    auto apps = store.dex_top_apps();
    REQUIRE(apps.size() == 3);
    CHECK(apps[0].subject == "chrome.exe");
    CHECK(apps[0].crashes == 3);
    CHECK(apps[0].hangs == 0); // crash-only dataset
    CHECK(apps[0].distinct_devices == 2); // blast radius: agent-A + agent-B
    CHECK(apps[0].last_seen == "2026-06-09T10:00:00Z");

    auto mods = store.dex_top_modules();
    REQUIRE(mods.size() == 3);
    CHECK(mods[0].component == "ntdll.dll");
    CHECK(mods[0].crashes == 3);
    CHECK(mods[0].distinct_apps == 2); // chrome.exe + Teams.exe

    auto devs = store.dex_top_devices();
    REQUIRE(devs.size() == 3);
    CHECK(devs[0].agent_id == "agent-A"); // ties at 2 broken by agent_id ASC
    CHECK(devs[0].crashes == 2);
    CHECK(devs[1].agent_id == "agent-B");
    CHECK(devs[2].agent_id == "agent-C");
    CHECK(devs[2].crashes == 1);

    auto os = store.dex_crashes_by_os();
    REQUIRE(os.size() == 2);
    CHECK(os[0].platform == "windows");
    CHECK(os[0].crashes == 4);
    CHECK(os[0].distinct_devices == 2);
    CHECK(os[1].platform == "linux");
    CHECK(os[1].crashes == 1);

    auto days = store.dex_crashes_by_day();
    REQUIRE(days.size() == 2);
    CHECK(days[0].day == "2026-06-08");
    CHECK(days[0].crashes == 2);
    CHECK(days[1].day == "2026-06-09");
    CHECK(days[1].crashes == 3);

    // since-cutoff: only 06-09 onward → e3,e4,e5
    auto recent = store.dex_crash_summary("2026-06-09T00:00:00Z");
    CHECK(recent.total_crashes == 3);
    CHECK(recent.distinct_devices == 2); // agent-B + agent-C
}

TEST_CASE("GuaranteedStateStore: generic per-obs_type drill-down + OS scope",
          "[pg][guaranteed_state_store][dex][signals]") {
    // The catalogue View-3 read-model: subjects / OS-split / devices / trend for
    // ANY obs_type (not crash-scoped), plus per-OS coverage scope.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto obs = [&](const std::string& id, const std::string& agent, const std::string& type,
                   const std::string& subject, const std::string& plat, const std::string& ts) {
        GuaranteedStateEventRow r;
        r.event_id = id;
        r.rule_id = "__observation__";
        r.agent_id = agent;
        r.event_type = type;
        r.severity = "info";
        r.detail_json = "{\"subject\":\"" + subject + "\",\"platform\":\"" + plat + "\"}";
        r.timestamp = ts;
        REQUIRE(store.insert_event(r));
    };
    obs("w1", "agent-A", "network.wifi_drop", "CorpNet", "windows", "2026-06-08T10:00:00Z");
    obs("w2", "agent-A", "network.wifi_drop", "CorpNet", "windows", "2026-06-08T11:00:00Z");
    obs("w3", "agent-B", "network.wifi_drop", "Guest", "windows", "2026-06-09T10:00:00Z");
    obs("w4", "mac-1", "network.wifi_drop", "Wi-Fi", "macos", "2026-06-09T11:00:00Z");
    obs("c1", "mac-1", "process.crashed", "Safari", "macos", "2026-06-09T12:00:00Z");

    auto subj = store.dex_signal_subjects("network.wifi_drop");
    REQUIRE(subj.size() == 3);
    CHECK(subj[0].subject == "CorpNet");
    CHECK(subj[0].count == 2);
    CHECK(subj[0].distinct_devices == 1);

    auto os = store.dex_signal_by_os("network.wifi_drop");
    REQUIRE(os.size() == 2);
    CHECK(os[0].platform == "windows");
    CHECK(os[0].crashes == 3); // generic event count
    CHECK(os[1].platform == "macos");
    CHECK(os[1].crashes == 1);

    auto devs = store.dex_signal_devices("network.wifi_drop");
    REQUIRE(devs.size() == 3);
    CHECK(devs[0].agent_id == "agent-A");
    CHECK(devs[0].crashes == 2);

    auto days = store.dex_signal_by_day("network.wifi_drop");
    REQUIRE(days.size() == 2);
    CHECK(days[0].day == "2026-06-08");
    CHECK(days[0].crashes == 2);

    // Per-OS scope: windows collects 1 type (3 events); macOS collects 2 types
    // (2 events). Ordered by total events desc.
    auto scope = store.dex_os_signal_scope();
    REQUIRE(scope.size() == 2);
    CHECK(scope[0].platform == "windows");
    CHECK(scope[0].distinct_types == 1);
    CHECK(scope[0].total_events == 3);
    CHECK(scope[1].platform == "macos");
    CHECK(scope[1].distinct_types == 2);
    CHECK(scope[1].total_events == 2);

    // day × obs_type matrix (the Trends source): grouped by (day, obs_type).
    auto mat = store.dex_signal_day_matrix();
    REQUIRE(mat.size() == 3);
    CHECK(mat[0].day == "2026-06-08");
    CHECK(mat[0].obs_type == "network.wifi_drop");
    CHECK(mat[0].count == 2);
    CHECK(mat[2].day == "2026-06-09");
    CHECK(mat[2].obs_type == "process.crashed");
    CHECK(mat[2].count == 1);
}

TEST_CASE("GuaranteedStateStore: DEX crash + signal aggregations are OS-scopable (C-DEX-1)",
          "[pg][guaranteed_state_store][dex][signals][crash]") {
    // process.crashed now arrives from BOTH Windows and macOS agents. The
    // crash-free headline is Windows-denominated, and the Catalogue drilldown
    // honours a single-OS lens, so both must be scopable by platform — the
    // default (empty platform) stays all-OS.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto obs = [&](const std::string& id, const std::string& agent, const std::string& type,
                   const std::string& subject, const std::string& plat, const std::string& ts) {
        GuaranteedStateEventRow r;
        r.event_id = id;
        r.rule_id = "__observation__";
        r.agent_id = agent;
        r.event_type = type;
        r.severity = "info";
        r.detail_json = "{\"subject\":\"" + subject + "\",\"platform\":\"" + plat + "\"}";
        r.timestamp = ts;
        REQUIRE(store.insert_event(r));
    };
    obs("c1", "win-1", "process.crashed", "chrome.exe", "windows", "2026-06-08T10:00:00Z");
    obs("c2", "win-1", "process.crashed", "chrome.exe", "windows", "2026-06-09T10:00:00Z");
    obs("c3", "win-2", "process.crashed", "outlook.exe", "windows", "2026-06-09T11:00:00Z");
    obs("c4", "mac-1", "process.crashed", "Safari", "macos", "2026-06-09T12:00:00Z");

    SECTION("dex_crash_summary scopes by platform; empty = all-OS") {
        auto all = store.dex_crash_summary();
        CHECK(all.total_crashes == 4);
        CHECK(all.distinct_devices == 3);

        auto win = store.dex_crash_summary("", "windows");
        CHECK(win.total_crashes == 3);
        CHECK(win.distinct_devices == 2); // win-1, win-2 — NOT mac-1

        auto mac = store.dex_crash_summary("", "macos");
        CHECK(mac.total_crashes == 1);
        CHECK(mac.distinct_devices == 1);
    }

    SECTION("subjects/devices/by_day OS-scope the drilldown; by_os stays cross-OS") {
        // subjects: the Windows lens sees chrome.exe + outlook.exe, never Safari.
        auto subj_win = store.dex_signal_subjects("process.crashed", "", 15, "windows");
        REQUIRE(subj_win.size() == 2);
        bool win_has_safari = false;
        for (const auto& s : subj_win)
            if (s.subject == "Safari")
                win_has_safari = true;
        CHECK_FALSE(win_has_safari);

        auto subj_mac = store.dex_signal_subjects("process.crashed", "", 15, "macos");
        REQUIRE(subj_mac.size() == 1);
        CHECK(subj_mac[0].subject == "Safari");

        // devices: the Windows lens is win-1/win-2 only.
        auto dev_win = store.dex_signal_devices("process.crashed", "", 15, "windows");
        REQUIRE(dev_win.size() == 2);
        for (const auto& d : dev_win)
            CHECK(d.agent_id != "mac-1");

        // by_day: the Windows lens excludes the macOS-only crash on 06-09.
        int64_t all_0609 = 0, win_0609 = 0;
        for (const auto& d : store.dex_signal_by_day("process.crashed"))
            if (d.day == "2026-06-09")
                all_0609 = d.crashes;
        for (const auto& d : store.dex_signal_by_day("process.crashed", "", "windows"))
            if (d.day == "2026-06-09")
                win_0609 = d.crashes;
        CHECK(all_0609 == 3); // c2(win) + c3(win) + c4(mac)
        CHECK(win_0609 == 2); // c2 + c3 only

        // by_os is deliberately NOT platform-scoped — it IS the cross-OS split.
        auto os = store.dex_signal_by_os("process.crashed");
        REQUIRE(os.size() == 2); // both windows and macos rows present
    }
}

TEST_CASE("GuaranteedStateStore: DEX drill-down aggregations", "[pg][guaranteed_state_store][crash][dex]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto crash = [&](const std::string& id, const std::string& agent, const std::string& proc,
                     const std::string& mod, const std::string& plat, const std::string& ts) {
        GuaranteedStateEventRow c;
        c.event_id = id;
        c.rule_id = "__observation__";
        c.agent_id = agent;
        c.event_type = "process.crashed";
        c.severity = "info";
        c.detail_json = "{\"subject\":\"" + proc + "\",\"reason\":\"0xC0000005\","
                        "\"symbolic\":\"ACCESS_VIOLATION\",\"component\":\"" + mod +
                        "\",\"platform\":\"" + plat + "\"}";
        c.timestamp = ts;
        REQUIRE(store.insert_event(c));
    };
    crash("e1", "agent-A", "chrome.exe", "ntdll.dll", "windows", "2026-06-08T10:00:00Z");
    crash("e2", "agent-A", "chrome.exe", "ntdll.dll", "windows", "2026-06-08T11:00:00Z");
    crash("e3", "agent-B", "chrome.exe", "chrome.dll", "windows", "2026-06-09T10:00:00Z");
    crash("e4", "agent-B", "Teams.exe", "ntdll.dll", "windows", "2026-06-09T11:00:00Z");

    // Per-app (chrome.exe): 3 crashes across 2 devices.
    auto as = store.dex_app_summary("chrome.exe");
    CHECK(as.crashes == 3);
    CHECK(as.hangs == 0);
    CHECK(as.distinct_devices == 2);
    CHECK(as.first_seen == "2026-06-08T10:00:00Z");
    CHECK(as.last_seen == "2026-06-09T10:00:00Z");

    auto am = store.dex_app_modules("chrome.exe");
    REQUIRE(am.size() == 2);
    CHECK(am[0].component == "ntdll.dll"); // 2 beats chrome.dll's 1
    CHECK(am[0].crashes == 2);

    auto ae = store.dex_app_exceptions("chrome.exe");
    REQUIRE(ae.size() == 1);
    CHECK(ae[0].reason == "0xC0000005");
    CHECK(ae[0].symbolic == "ACCESS_VIOLATION");
    CHECK(ae[0].crashes == 3);

    auto ad = store.dex_app_devices("chrome.exe");
    REQUIRE(ad.size() == 2);
    CHECK(ad[0].agent_id == "agent-A"); // 2 beats agent-B's 1
    CHECK(ad[0].crashes == 2);

    // Per-device (agent-A): 2 crashes, 1 distinct app; history newest-first.
    auto ds = store.dex_device_summary("agent-A");
    CHECK(ds.crashes == 2);
    CHECK(ds.signals == 2);
    CHECK(ds.distinct_apps == 1);

    auto dh = store.dex_device_history("agent-A");
    REQUIRE(dh.size() == 2);
    CHECK(dh[0].event_id == "e2"); // newest first (11:00 before 10:00)
    CHECK(dh[0].subject == "chrome.exe");
    CHECK(dh[1].event_id == "e1");
}

TEST_CASE("GuaranteedStateStore: multi-signal summary, hang-aware apps, boot stats",
          "[pg][guaranteed_state_store][dex][signals]") {
    // The multi-signal read model: mixed signal types land in ONE projection;
    // dex_signal_summary rolls up per type; dex_top_apps pivots crash+hang; the
    // boot aggregations read the metric column; the device history is unified.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto sig = [&](const std::string& id, const std::string& agent, const std::string& type,
                   const std::string& json, const std::string& ts) {
        GuaranteedStateEventRow e;
        e.event_id = id;
        e.rule_id = "__observation__";
        e.agent_id = agent;
        e.event_type = type;
        e.severity = "info";
        e.detail_json = json;
        e.timestamp = ts;
        REQUIRE(store.insert_event(e));
    };
    sig("s1", "agent-A", "process.crashed",
        R"({"subject":"chrome.exe","reason":"0xC0000005","symbolic":"ACCESS_VIOLATION","component":"ntdll.dll","platform":"windows"})",
        "2026-06-09T10:00:00Z");
    sig("s2", "agent-A", "process.hung",
        R"({"subject":"chrome.exe","symbolic":"NOT_RESPONDING","platform":"windows"})",
        "2026-06-09T10:05:00Z");
    sig("s3", "agent-B", "process.hung",
        R"({"subject":"chrome.exe","symbolic":"NOT_RESPONDING","platform":"windows"})",
        "2026-06-09T10:06:00Z");
    sig("s4", "agent-A", "service.crashed",
        R"({"subject":"Spooler","reason":"7031","symbolic":"SERVICE_CRASHED","platform":"windows"})",
        "2026-06-09T11:00:00Z");
    sig("s5", "agent-A", "os.boot",
        R"({"subject":"boot","metric":43210.0,"platform":"windows"})", "2026-06-09T08:00:00Z");
    sig("s6", "agent-B", "os.boot",
        R"({"subject":"boot","metric":91000.0,"platform":"windows"})", "2026-06-09T08:05:00Z");

    // Whole-catalogue rollup: 4 types, ordered by count.
    auto summary = store.dex_signal_summary();
    REQUIRE(summary.size() == 4);
    CHECK(summary[0].count == 2); // hung / boot tie at 2, obs_type ASC → os.boot first
    CHECK(summary[0].obs_type == "os.boot");
    CHECK(summary[1].obs_type == "process.hung");
    CHECK(summary[1].distinct_devices == 2);

    // Hang-aware app table: chrome has 1 crash + 2 hangs across 2 devices.
    auto apps = store.dex_top_apps();
    REQUIRE(apps.size() == 1); // only crash/hang subjects (Spooler/boot are other types)
    CHECK(apps[0].subject == "chrome.exe");
    CHECK(apps[0].crashes == 1);
    CHECK(apps[0].hangs == 2);
    CHECK(apps[0].distinct_devices == 2);

    // Crash summary stays crash-scoped: 1 crash, 1 device.
    auto cs = store.dex_crash_summary();
    CHECK(cs.total_crashes == 1);
    CHECK(cs.distinct_devices == 1);

    // Boot stats from the metric column.
    auto boot = store.dex_boot_stats();
    CHECK(boot.boots == 2);
    CHECK(boot.avg_ms == 67105.0); // (43210 + 91000) / 2
    CHECK(boot.max_ms == 91000.0);
    CHECK(boot.distinct_devices == 2);
    auto slow = store.dex_slowest_boots();
    REQUIRE(slow.size() == 2);
    CHECK(slow[0].agent_id == "agent-B"); // slowest average first
    CHECK(slow[0].max_ms == 91000.0);

    // Per-app summary spans crash + hang, fleet-wide.
    auto as = store.dex_app_summary("chrome.exe");
    CHECK(as.crashes == 1);  // s1
    CHECK(as.hangs == 2);    // s2 + s3
    CHECK(as.distinct_devices == 2);

    // Per-device summary + unified history for agent-A: crash + hang + service + boot.
    auto ds = store.dex_device_summary("agent-A");
    CHECK(ds.crashes == 1);
    CHECK(ds.hangs == 1);
    CHECK(ds.signals == 4);
    CHECK(ds.distinct_apps == 1); // only crash/hang subjects count as apps

    auto dh = store.dex_device_history("agent-A");
    REQUIRE(dh.size() == 4);
    CHECK(dh[0].obs_type == "service.crashed"); // newest first
    CHECK(dh[3].obs_type == "os.boot");
    CHECK(dh[3].metric == 43210.0);
}

TEST_CASE("GuaranteedStateStore: dex_signal_summary(platform) scopes to one OS; "
          "empty stays all-OS (#1746)",
          "[pg][guaranteed_state_store][dex][signals]") {
    // The Catalogue's single-OS filter needs its own signal rollup, not the
    // all-fleet composite read under a Linux/macOS heading. `platform` is an
    // ADDITIVE filter on top of the existing GROUP BY obs_type — proven here on
    // both a type shared across all three platforms (process.crashed) and a type
    // exclusive to one (network.wifi_drop, macOS-only).
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto sig = [&](const std::string& id, const std::string& agent, const std::string& type,
                   const std::string& plat, const std::string& ts) {
        GuaranteedStateEventRow e;
        e.event_id = id;
        e.rule_id = "__observation__";
        e.agent_id = agent;
        e.event_type = type;
        e.severity = "info";
        e.detail_json = "{\"subject\":\"x\",\"platform\":\"" + plat + "\"}";
        e.timestamp = ts;
        REQUIRE(store.insert_event(e));
    };
    sig("w1", "agent-A", "process.crashed", "windows", "2026-06-09T10:00:00Z");
    sig("w2", "agent-B", "process.crashed", "windows", "2026-06-09T10:05:00Z");
    sig("l1", "agent-C", "process.crashed", "linux", "2026-06-09T10:10:00Z");
    sig("m1", "agent-D", "process.crashed", "macos", "2026-06-09T10:15:00Z");
    sig("m2", "agent-D", "network.wifi_drop", "macos", "2026-06-09T10:20:00Z");
    // Non-canonical agent token: canonicalized at projection write (the per-OS
    // lens filters on exact platform match, so "Darwin" must land in "macos"
    // rather than silently vanishing from every single-OS lens).
    sig("m3", "agent-E", "network.wifi_drop", "Darwin", "2026-06-09T10:25:00Z");
    // QE-c: three more canonicalization edge cases on top of "Darwin" above.
    // "WINDOWS" (all-caps) lowercases to "windows" then starts_with("win") — an
    // ordinary canonicalization, landing in the windows lens like w1/w2.
    sig("w3", "agent-F", "process.crashed", "WINDOWS", "2026-06-09T10:30:00Z");
    // "Linux " (trailing space) lowercases to "linux " — starts_with("lin") still
    // matches on the PREFIX, and the canonicalization is a full literal
    // reassignment (not a trim), so the trailing space is discarded and this
    // still lands in the linux lens like l1.
    sig("l2", "agent-G", "process.crashed", "Linux ", "2026-06-09T10:35:00Z");
    // "" (no platform key/empty value): none of the canonicalization branches
    // match, so it stays "". It can never equal "windows"/"linux"/"macos" in the
    // scoped query's exact-match filter, so it is EXCLUDED from every single-OS
    // lens — but it has no platform filter at all in the unscoped ("all") query,
    // so it still counts there.
    sig("e1", "agent-H", "process.crashed", "", "2026-06-09T10:40:00Z");

    // Scoped to macOS: only macOS's own rows — its slice of process.crashed AND
    // its exclusive network.wifi_drop (including the "Darwin"-token agent). The
    // new WINDOWS/"Linux "/"" rows above are all non-macOS, so this is unchanged.
    // Windows/Linux crashes never leak in.
    auto mac = store.dex_signal_summary("", "macos");
    REQUIRE(mac.size() == 2);
    CHECK(mac[0].obs_type == "network.wifi_drop"); // count 2 > crashed's 1
    CHECK(mac[0].count == 2);
    CHECK(mac[0].distinct_devices == 2);
    CHECK(mac[1].obs_type == "process.crashed");
    CHECK(mac[1].count == 1);
    CHECK(mac[1].distinct_devices == 1);

    // Scoped to windows: w1/w2 plus the canonicalized "WINDOWS" row (w3) = 3
    // crashes, 3 devices; the macOS-only wifi_drop and the empty-platform row
    // are both absent.
    auto win = store.dex_signal_summary("", "windows");
    REQUIRE(win.size() == 1);
    CHECK(win[0].obs_type == "process.crashed");
    CHECK(win[0].count == 3);
    CHECK(win[0].distinct_devices == 3);

    // Scoped to linux: l1 plus the canonicalized "Linux " row (l2) = 2 crashes,
    // 2 devices; the empty-platform row is absent (never matches an exact
    // single-OS filter).
    auto lin = store.dex_signal_summary("", "linux");
    REQUIRE(lin.size() == 1);
    CHECK(lin[0].obs_type == "process.crashed");
    CHECK(lin[0].count == 2);
    CHECK(lin[0].distinct_devices == 2);

    // Unscoped (platform="", the default parameter): the full all-OS rollup now
    // also picks up the WINDOWS/"Linux "/"" rows — process.crashed climbs from 4
    // to 7 rows / 7 distinct agents (the empty-platform row counts here even
    // though it's excluded from every single-OS lens above); network.wifi_drop
    // is macOS-only (2 rows incl. the canonicalized "Darwin" agent), unchanged.
    auto all = store.dex_signal_summary();
    REQUIRE(all.size() == 2);
    CHECK(all[0].obs_type == "process.crashed"); // count=7 beats wifi_drop's count=2
    CHECK(all[0].count == 7);
    CHECK(all[0].distinct_devices == 7);
    CHECK(all[1].obs_type == "network.wifi_drop");
    CHECK(all[1].count == 2);
}

TEST_CASE("GuaranteedStateStore: event query honours limit/offset",
          "[pg][guaranteed_state_store][events]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    for (int i = 0; i < 10; ++i) {
        auto e = make_event("evt-" + std::to_string(i), "rule-1", "agent-A");
        REQUIRE(store.insert_event(e));
    }

    GuaranteedStateEventQuery q;
    q.limit = 3;
    auto page1 = store.query_events(q);
    CHECK(page1.size() == 3);

    q.offset = 3;
    auto page2 = store.query_events(q);
    CHECK(page2.size() == 3);
}

TEST_CASE("GuaranteedStateStore: event round-trip preserves all fields",
          "[pg][guaranteed_state_store][events]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto in = make_event("evt-1", "rule-1", "agent-X");
    in.detail_json = R"({"process":"notepad.exe","pid":1234})"; // route a' structured companion
    REQUIRE(store.insert_event(in));

    auto out = store.query_events();
    REQUIRE(out.size() == 1);
    CHECK(out[0].detail_json == in.detail_json); // persisted + read back through the new column
    CHECK(out[0].event_id == in.event_id);
    CHECK(out[0].rule_id == in.rule_id);
    CHECK(out[0].agent_id == in.agent_id);
    CHECK(out[0].event_type == in.event_type);
    CHECK(out[0].severity == in.severity);
    CHECK(out[0].guard_type == in.guard_type);
    CHECK(out[0].guard_category == in.guard_category);
    CHECK(out[0].detected_value == in.detected_value);
    CHECK(out[0].expected_value == in.expected_value);
    CHECK(out[0].remediation_action == in.remediation_action);
    CHECK(out[0].remediation_success == in.remediation_success);
    CHECK(out[0].detection_latency_us == in.detection_latency_us);
    CHECK(out[0].remediation_latency_us == in.remediation_latency_us);
    CHECK(out[0].timestamp == in.timestamp);
}

TEST_CASE("GuaranteedStateStore: duplicate event_id rejected with kConflictPrefix",
          "[pg][guaranteed_state_store][events][conflict]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.insert_event(make_event("evt-same", "rule-1", "agent-A")));
    auto dup = store.insert_event(make_event("evt-same", "rule-1", "agent-B"));
    REQUIRE_FALSE(dup.has_value());
    CHECK(is_conflict_error(dup.error()));
    CHECK(dup.error().find("evt-same") != std::string::npos);
}

// ── Regression tests carried forward from PR 1 governance ──────────────────

TEST_CASE("GuaranteedStateStore: empty signature round-trip stays empty",
          "[pg][guaranteed_state_store][rules]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto r = make_rule("r-empty", "sig-empty");
    r.signature.clear();
    REQUIRE(store.create_rule(r));

    auto fetched = store.get_rule("r-empty");
    REQUIRE(fetched.has_value());
    REQUIRE(fetched->has_value());
    CHECK((*fetched)->signature.empty());

    auto listed = store.list_rules();
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 1);
    CHECK((*listed)[0].signature.empty());
}

TEST_CASE("GuaranteedStateStore: event query tie-breaks by event_id on equal timestamp",
          "[pg][guaranteed_state_store][events]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.insert_event(
        make_event("older", "rule-1", "agent-A", "high", "2026-04-19T12:00:00Z")));
    REQUIRE(store.insert_event(
        make_event("newer", "rule-1", "agent-A", "high", "2026-04-19T13:00:00Z")));

    auto out = store.query_events();
    REQUIRE(out.size() == 2);
    CHECK(out[0].event_id == "newer");
    CHECK(out[1].event_id == "older");

    YUZU_REQUIRE_PG_DB_TPL(db2, guardianstate_tpl);

    PgPool pool2{{.conninfo = db2.dsn(), .size = 4}};

    GuaranteedStateStore tie_store(pool2);
    const std::string same_ts = "2026-04-19T12:00:00Z";
    REQUIRE(tie_store.insert_event(make_event("evt-A", "r", "a", "high", same_ts)));
    REQUIRE(tie_store.insert_event(make_event("evt-Z", "r", "a", "high", same_ts)));
    REQUIRE(tie_store.insert_event(make_event("evt-M", "r", "a", "high", same_ts)));

    auto tied = tie_store.query_events();
    REQUIRE(tied.size() == 3);
    CHECK(tied[0].event_id == "evt-Z");
    CHECK(tied[1].event_id == "evt-M");
    CHECK(tied[2].event_id == "evt-A");
}

TEST_CASE("GuaranteedStateStore: query_events limit is clamped and semantically consistent",
          "[pg][guaranteed_state_store][events]") {
    static_assert(kMaxEventsLimit == 10'000,
                  "kMaxEventsLimit changed — update REST layer cap + docs");

    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);

    PgPool pool{{.conninfo = db.dsn(), .size = 4}};

    GuaranteedStateStore store(pool);
    for (int i = 0; i < 5; ++i) {
        REQUIRE(store.insert_event(make_event("evt-" + std::to_string(i), "r", "a")));
    }

    GuaranteedStateEventQuery upper;
    upper.limit = 2'000'000'000;
    CHECK(store.query_events(upper).size() == 5);

    GuaranteedStateEventQuery zero;
    zero.limit = 0;
    CHECK(store.query_events(zero).empty());

    GuaranteedStateEventQuery neg;
    neg.limit = -42;
    CHECK(store.query_events(neg).empty());
}

TEST_CASE("GuaranteedStateStore: bad path yields closed store with sentinel returns",
          "[guaranteed_state_store][db]") {
    // Postgres redesign (ADR-0038): "bad file path" has no analogue — the
    // equivalent closed-store condition is an unreachable/invalid DSN, which
    // PgPool detects at construction (valid() == false, every acquire fails).
    // No live rig needed for this one (deliberately NOT gated behind
    // YUZU_REQUIRE_PG_DB_TPL) — an unroutable address fails fast everywhere.
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    // metrics is declared BEFORE bad so it outlives the store: bad only holds
    // a borrowed MetricsRegistry* (set_metrics), and C++ destroys locals in
    // reverse declaration order — declaring metrics first means bad's
    // destructor runs while metrics is still alive, never after.
    yuzu::MetricsRegistry metrics;
    GuaranteedStateStore bad(bad_pool);
    CHECK_FALSE(bad.is_open());
    bad.set_metrics(&metrics);

    CHECK_FALSE(bad.create_rule(make_rule("x", "x")));
    CHECK_FALSE(bad.update_rule(make_rule("x", "x")));
    CHECK_FALSE(bad.delete_rule("x"));
    // get_rule is three-state (ADR-0038): a closed store degrades (unexpected),
    // never a bare "not found" — CHECK_FALSE(...has_value()) on the OUTER
    // expected is the correct closed-store assertion here.
    CHECK_FALSE(bad.get_rule("x").has_value());
    // list_rules is type-distinguishable: closed store -> std::unexpected, not
    // a silent empty vector (the catastrophic-read posture this ADR exists
    // for) — assert on the outer expected, not .empty().
    CHECK_FALSE(bad.list_rules().has_value());
    CHECK_FALSE(bad.insert_event(make_event("e", "r", "a")));
    CHECK(bad.query_events().empty()); // DEX/analytics read: plain empty-on-degrade
    CHECK(bad.rule_count() == 0);
    CHECK(bad.event_count() == 0);
    // Batch insert on a closed store is also a graceful error.
    auto batch = bad.insert_events({make_event("e", "r", "a")});
    CHECK_FALSE(batch.has_value());
    // errored_rule_count (ADR-0017 INV-3, #2298 item 6d) is std::expected like
    // get_rule/list_rules above -> closed store is std::unexpected, never a
    // silent 0 (that posture is exactly what this method exists to avoid on
    // the confined read path), for BOTH the unscoped and an engaged non-empty
    // scoped form. The ONE deliberate exception: an engaged but EMPTY scope
    // (INV-2, "a real grant with zero visible agents is a legitimate 0, not a
    // denial") short-circuits to success(0) before the open-check even runs
    // -- pinned explicitly here (found by cpp-expert review: an earlier
    // version of this comment claimed "never a silent 0" unqualified, which
    // this third case disproves) so the fast path stays a documented
    // exception, not an accidental gap in this test's own coverage.
    CHECK_FALSE(bad.errored_rule_count(std::nullopt).has_value());
    CHECK_FALSE(bad.errored_rule_count(std::vector<std::string>{"WS-1"}).has_value());
    auto empty_scope = bad.errored_rule_count(std::vector<std::string>{});
    REQUIRE(empty_scope.has_value());
    CHECK(*empty_scope == 0);

    // #4856: the AUTHORITATIVE rule/status reads must ALSO bump the shared
    // yuzu_server_guardian_read_degrade_total counter, distinguished by
    // source="guardian_rules" from the DEX/observation family's
    // source="guardian_state" (query_events above) — previously these seven
    // reads surfaced a typed error WITHOUT bumping anything, so a sustained
    // read degrade on the catastrophic-read set was invisible on /metrics.
    CHECK_FALSE(bad.agent_rule_statuses("").has_value());
    CHECK_FALSE(bad.agent_rule_statuses_for_agent("agent-a").has_value());
    CHECK_FALSE(bad.rule_names().has_value());
    CHECK_FALSE(bad.rule_names_for(std::vector<std::string>{"r1"}).has_value());
    // rule_names_for's own empty-input short-circuit (success, not degrade —
    // mirrored by errored_rule_count's empty-scope case above) must NOT
    // increment either.
    auto empty_names = bad.rule_names_for(std::vector<std::string>{});
    REQUIRE(empty_names.has_value());
    CHECK(empty_names->empty());
    // 8 authoritative-read degrades total: get_rule, list_rules,
    // agent_rule_statuses, agent_rule_statuses_for_agent, rule_names,
    // rule_names_for, and errored_rule_count's two non-empty-scope calls
    // above — the metric label itself, not just the typed-error return, is
    // what a regression here would silently drop.
    CHECK(metrics
              .counter("yuzu_server_guardian_read_degrade_total",
                       {{"reason", "store_not_open"}, {"source", "guardian_rules"}})
              .value() == 8.0);
    // The DEX/observation family's own store_not_open degrade (query_events
    // above) stays on the ORIGINAL source — proof the two families are
    // counted separately rather than merged into one undifferentiated total.
    CHECK(metrics
              .counter("yuzu_server_guardian_read_degrade_total",
                       {{"reason", "store_not_open"}, {"source", "guardian_state"}})
              .value() == 1.0);
    // #4855: dex_device_signal_summary_checked is the type-distinguishable
    // twin — a closed store degrades to std::nullopt, never a silent empty
    // vector indistinguishable from "no signals" (that indistinguishability
    // is exactly what fabricated the healthy score-100 bug this twin fixes).
    CHECK_FALSE(bad.dex_device_signal_summary_checked("a1").has_value());
    // The plain form stays #2659-style empty-on-degrade (unchanged, byte-
    // identical to every other DEX/analytics read on a closed store).
    CHECK(bad.dex_device_signal_summary("a1").empty());
}

// #4855: dex_device_signal_summary_checked must distinguish a genuine
// QUERY-LEVEL failure (not just store-not-open above) from "no signals" —
// dropping the underlying table mid-test (guardian_agent_rule_status's own
// degrade tests use the identical DROP-TABLE-on-a-second-connection
// technique) forces exactly that failure mode while the store itself stays
// open (every OTHER table is intact).
TEST_CASE("GuaranteedStateStore: dex_device_signal_summary_checked distinguishes a query-level "
          "degrade from genuinely no signals",
          "[pg][guaranteed_state_store][dex][degraded]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());

    // Baseline: a real (empty) result is Some(empty), not None — the ONLY
    // thing this twin exists to distinguish is the degrade case below.
    {
        auto ok = store.dex_device_signal_summary_checked("no-such-agent");
        REQUIRE(ok.has_value());
        CHECK(ok->empty());
    }

    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guardian_observations")};
        REQUIRE(d.ok());
    }

    auto degraded = store.dex_device_signal_summary_checked("no-such-agent");
    CHECK_FALSE(degraded.has_value());
    // The plain form still collapses the SAME degrade to empty (#2659
    // posture, unchanged) — the two forms must read the identical failure
    // differently ONLY at the type level, not the underlying query.
    CHECK(store.dex_device_signal_summary("no-such-agent").empty());
}

TEST_CASE("GuaranteedStateStore: migration is idempotent across re-open",
          "[pg][guaranteed_state_store][db]") {
    // Postgres redesign (ADR-0038): "re-open the same file" -> a second store
    // against the SAME dsn (see the policy_generation-persists-across-reopen
    // test above for the same pattern). Exercises PgMigrationRunner's
    // idempotency (the second construction's migration pass is a no-op
    // against the already-applied schema_meta version).
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);

    {
        PgPool pool1{{.conninfo = db.dsn(), .size = 4}};
        GuaranteedStateStore s1(pool1);
        REQUIRE(s1.is_open());
        REQUIRE(s1.create_rule(make_rule("rule-1", "survives-reopen")));
        REQUIRE(s1.insert_event(make_event("evt-1", "rule-1", "agent-A")));
        REQUIRE(s1.rule_count() == 1);
        REQUIRE(s1.event_count() == 1);
    }

    {
        PgPool pool2{{.conninfo = db.dsn(), .size = 4}};
        GuaranteedStateStore s2(pool2);
        REQUIRE(s2.is_open());
        CHECK(s2.rule_count() == 1);
        CHECK(s2.event_count() == 1);

        auto r = s2.get_rule("rule-1");
        REQUIRE(r.has_value());
        REQUIRE(r->has_value());
        CHECK((*r)->name == "survives-reopen");

        REQUIRE(s2.insert_event(make_event("evt-2", "rule-1", "agent-B")));
        CHECK(s2.event_count() == 2);
    }
}

// ── #452 §7 — batch insert_events ────────────────────────────────────────

TEST_CASE("GuaranteedStateStore: batch insert writes all rows transactionally",
          "[pg][guaranteed_state_store][events][batch]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    std::vector<GuaranteedStateEventRow> batch;
    for (int i = 0; i < 50; ++i) {
        batch.push_back(make_event("evt-" + std::to_string(i), "rule-1", "agent-A"));
    }

    auto n = store.insert_events(batch);
    REQUIRE(n.has_value());
    CHECK(*n == 50);
    CHECK(store.event_count() == 50);
    CHECK(store.events_written_total() == 50);
}

TEST_CASE("GuaranteedStateStore: batch insert with duplicate rolls back whole batch",
          "[pg][guaranteed_state_store][events][batch][conflict]") {
    // Confirm the transactional contract: any failing row invalidates the
    // whole batch, so REST handlers never have to reason about partial
    // commits. First write a row that will collide with the batch.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.insert_event(make_event("evt-collision", "rule-1", "agent-A")));
    CHECK(store.event_count() == 1);

    std::vector<GuaranteedStateEventRow> batch = {
        make_event("evt-new-1", "rule-1", "agent-A"),
        make_event("evt-new-2", "rule-1", "agent-A"),
        make_event("evt-collision", "rule-1", "agent-B"),  // conflict
        make_event("evt-new-3", "rule-1", "agent-A"),
    };

    auto r = store.insert_events(batch);
    REQUIRE_FALSE(r.has_value());
    CHECK(is_conflict_error(r.error()));
    // None of the batch's new IDs should have landed.
    CHECK(store.event_count() == 1);
    CHECK(store.events_written_total() == 1);

    // Regression guard for the B1 transaction-safety fix: a rolled-back batch must
    // NOT leave the connection wedged in an open transaction. A subsequent batch
    // (which issues its own BEGIN) must succeed — before the SqliteTxn RAII owner,
    // a failure/exception between BEGIN and COMMIT could strand the transaction and
    // make the next BEGIN fail (and a still-open stmt make sqlite3_close BUSY-leak).
    auto after = store.insert_events({make_event("evt-after-rollback", "rule-1", "agent-A")});
    REQUIRE(after.has_value());
    CHECK(store.event_count() == 2);
}

TEST_CASE("GuaranteedStateStore: batch insert of empty vector is a no-op",
          "[pg][guaranteed_state_store][events][batch]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    auto r = store.insert_events({});
    REQUIRE(r.has_value());
    CHECK(*r == 0);
    CHECK(store.event_count() == 0);
}

TEST_CASE("GuaranteedStateStore: insert_events batch projects only observations",
          "[pg][guaranteed_state_store][events][dex]") {
    // Governance qa-B1: the batch path also projects ruleless observations into
    // guardian_observations. A mixed batch (drift + observations) must project
    // exactly the observation rows — and a projection failure must NOT roll back
    // the batch (degrade-don't-destroy, UP-1).
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    std::vector<GuaranteedStateEventRow> batch;
    auto obs = [](const std::string& id, const std::string& proc) {
        GuaranteedStateEventRow e;
        e.event_id = id;
        e.rule_id = "__observation__";
        e.agent_id = "agent-A";
        e.event_type = "process.crashed";
        e.severity = "info";
        e.detail_json = R"({"subject":")" + proc + R"(","reason":"0xC0000005","platform":"windows"})";
        e.timestamp = "2026-06-09T10:00:00Z";
        return e;
    };
    batch.push_back(make_event("d1", "rule-1", "agent-A")); // drift — must NOT project
    batch.push_back(obs("o1", "chrome.exe"));
    batch.push_back(obs("o2", "Teams.exe"));
    auto n = store.insert_events(batch);
    REQUIRE(n.has_value());
    CHECK(*n == 3);
    auto rows = store.query_observations();
    REQUIRE(rows.size() == 2); // only the two observations projected
    CHECK(rows[0].subject != rows[1].subject);
    for (const auto& r : rows)
        CHECK((r.subject == "chrome.exe" || r.subject == "Teams.exe"));
}

TEST_CASE("GuaranteedStateStore: batch ingest never pollutes the census with the sentinel",
          "[pg][guaranteed_state_store][events][dex][security]") {
    // Adversarial-review F1: the batch insert_events path (no production caller today) must apply the SAME sentinel guard as the
    // single-row path — a batch carrying rule_id="__observation__" with a
    // census-mapping event_type (drift.detected) must NOT mint a phantom
    // (agent, __observation__) census row (§24). Enforce server-side, never trust
    // the agent to pair the sentinel with a non-census event_type.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    // The reserved-id rule row exists on purpose: the census foreign key would otherwise
    // refuse the sentinel row on its own and hide the store's reserved-id skip.
    create_rules(store, {"rule-real", "__observation__"});
    std::vector<GuaranteedStateEventRow> batch;
    // A real rule's drift (SHOULD create a census row) + a hostile sentinel row
    // with a census-mapping event_type (must NOT) in the same batch.
    batch.push_back(make_event("real-1", "rule-real", "agent-A")); // event_type drift.detected
    GuaranteedStateEventRow abuse;
    abuse.event_id = "abuse-1";
    abuse.rule_id = "__observation__";
    abuse.agent_id = "agent-A";
    abuse.event_type = "drift.detected"; // maps to a census state — the attack
    abuse.severity = "high";
    abuse.timestamp = "2026-06-09T10:00:00Z";
    batch.push_back(abuse);
    auto n = store.insert_events(batch);
    REQUIRE(n.has_value());
    CHECK(*n == 2); // both events recorded (the sentinel event itself is valid)
    // The real rule got its census row…
    auto census_real = store.agent_rule_statuses("rule-real");
    REQUIRE(census_real.has_value());
    CHECK(census_real->size() == 1);
    // …but the sentinel minted NONE (this is the F1 regression assertion).
    auto census_sentinel = store.agent_rule_statuses("__observation__");
    REQUIRE(census_sentinel.has_value());
    CHECK(census_sentinel->empty());
}

TEST_CASE("GuaranteedStateStore: projected fields are length-clamped (server-side)",
          "[pg][guaranteed_state_store][dex][security]") {
    // Governance sec-M1: the server must not trust an enrolled agent to clip —
    // an oversized subject is clamped (256 B) so it cannot bloat the projection
    // or the dashboard. UTF-8-safe so the clamp never tears a codepoint.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    const std::string huge(5000, 'A');
    GuaranteedStateEventRow c;
    c.event_id = "big-1";
    c.rule_id = "__observation__";
    c.agent_id = "agent-A";
    c.event_type = "process.crashed";
    c.severity = "info";
    c.detail_json = R"({"subject":")" + huge + R"(","reason":"0xC0000005","platform":"windows"})";
    c.timestamp = "2026-06-09T10:00:00Z";
    REQUIRE(store.insert_event(c));
    auto obs = store.query_observations();
    REQUIRE(obs.size() == 1);
    CHECK(obs[0].subject.size() <= 256);
}

TEST_CASE("GuaranteedStateStore: reap_expired reaps observations in lockstep with events",
          "[pg][guaranteed_state_store][dex][retention]") {
    // Governance qa-B2, ported to reap_expired()'s #2496 gc_sweep shape
    // (ADR-0038): a stale observation (projected via insert_event, so it
    // carries the parent event's ttl) is reaped in the SAME guarded pass as
    // its parent event; a fresh one survives. Ages both rows via a second
    // connection (the real projection sets both ttl_expires_at columns
    // identically at insert; this simulates wall-clock passing, not a
    // production code path) then calls the real reap_expired().
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    anchor_guard(store, db.dsn()); // consume the #2579 bootstrap decline before seeding
    auto obs = [&](const std::string& id) {
        GuaranteedStateEventRow e;
        e.event_id = id;
        e.rule_id = "__observation__";
        e.agent_id = "agent-A";
        e.event_type = "process.crashed";
        e.severity = "info";
        e.detail_json = R"({"subject":"chrome.exe","reason":"0xC0000005","platform":"windows"})";
        e.timestamp = "2026-06-09T10:00:00Z";
        REQUIRE(store.insert_event(e));
    };
    obs("fresh");
    obs("stale");
    REQUIRE(store.query_observations().size() == 2);

    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        // Age BOTH the event and its observation projection — the lockstep
        // invariant means reap_expired()'s probe/decline decision reads the
        // EVENTS table, so only the event's ttl actually gates the sweep; the
        // observation row is aged too for parity with how the real projection
        // always writes them equal.
        auto r1 = pg::exec_params(
            conn.get(),
            "UPDATE guaranteed_state_store.guaranteed_state_events SET ttl_expires_at = 1 "
            "WHERE event_id = 'stale'",
            std::vector<std::string>{});
        REQUIRE(r1.status() == PGRES_COMMAND_OK);
        auto r2 = pg::exec_params(
            conn.get(),
            "UPDATE guaranteed_state_store.guardian_observations SET ttl_expires_at = 1 "
            "WHERE event_id = 'stale'",
            std::vector<std::string>{});
        REQUIRE(r2.status() == PGRES_COMMAND_OK);
    }

    store.reap_expired();
    CHECK(store.events_reaped_total() == 1);
    CHECK(store.observations_reaped_total() == 1);
    auto survivors = store.query_observations();
    REQUIRE(survivors.size() == 1);
    CHECK(survivors[0].event_id == "fresh");
}

// ── #452 §5 — retention reaper ────────────────────────────────────────────

TEST_CASE("GuaranteedStateStore: retention_days=0 disables TTL",
          "[pg][guaranteed_state_store][retention]") {
    // Sentinel contract: non-positive retention parks ttl_expires_at at 0
    // so the reaper's partial index and WHERE predicate skip every row.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/0);
    for (int i = 0; i < 5; ++i) {
        REQUIRE(store.insert_event(make_event("evt-" + std::to_string(i), "r", "a")));
    }
    // Explicit reap pass (ADR-0038: reap_expired() replaces the old background
    // cleanup thread's start_cleanup()/stop_cleanup()): nothing eligible
    // (ttl_expires_at parked at 0), event_count stays put.
    store.reap_expired();
    CHECK(store.event_count() == 5);
    CHECK(store.events_reaped_total() == 0);
}

// Quality-engineer gap (governance): the test above can't discriminate a
// broken `retention_window_secs` guard, because every row IT seeds gets
// ttl_expires_at=0 via compute_ttl_epoch()'s OWN, separate, unmodified
// `retention_days_ <= 0` sentinel — excluded from the reap probe's
// `ttl_expires_at > 0` predicate regardless of the horizon value, so
// `retention_window_secs`'s identically-shaped guard is never exercised.
// This test seeds rows with POSITIVE ttl_expires_at directly via SQL
// (bypassing compute_ttl_epoch entirely) under a NEGATIVE retention_days_ —
// legitimate input: the guard's own `<= 0` shape treats 0 and negative
// identically, so a negative value pins the same branch a future caller
// could reach. If the horizon guard were ever removed
// (`retention_window_secs = retention_days_ * 86400` unconditionally),
// -5 * 86400 would push `datable_horizon` into the PAST, wrongly excluding
// "future-live" from `datable` and turning a clean partial-expiry drain into
// a false `would_wipe` decline.
TEST_CASE("GuaranteedStateStore: negative retention_days computes the same "
          "zero-window reap horizon as zero",
          "[pg][guaranteed_state_store][retention][clock-guard]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/-5);
    anchor_guard(store, db.dsn());

    REQUIRE(store.insert_event(make_event("old-expired", "r", "a")));
    REQUIRE(store.insert_event(make_event("future-live", "r", "a")));
    exec_sql(db.dsn(),
            "UPDATE guaranteed_state_store.guaranteed_state_events SET ttl_expires_at = "
            "(EXTRACT(EPOCH FROM clock_timestamp())::bigint - 500000) WHERE event_id = "
            "'old-expired'"); // ~5.8 days past — deeply expired regardless of horizon
    exec_sql(db.dsn(),
            "UPDATE guaranteed_state_store.guaranteed_state_events SET ttl_expires_at = "
            "(EXTRACT(EPOCH FROM clock_timestamp())::bigint + 100) WHERE event_id = "
            "'future-live'"); // barely in the future — inside a correct (0d+2d slack) horizon,
                              // outside a broken (negative-window) one

    store.reap_expired();
    CHECK(store.events_reaped_total() == 1); // clean partial-expiry drain, not a would_wipe decline
    CHECK(store.event_count() == 1);
    CHECK(query_scalar(db.dsn(), "SELECT event_id FROM guaranteed_state_store."
                                 "guaranteed_state_events") == "future-live");
}

TEST_CASE("GuaranteedStateStore: reap_expired deletes rows past ttl_expires_at, keeps fresh ones",
          "[pg][guaranteed_state_store][retention]") {
    // Ported to reap_expired()'s #2496 gc_sweep shape (ADR-0038) — a real PG
    // database so a second connection can poke ttl_expires_at directly and
    // exercise the same DELETE the guarded pass issues, without relying on a
    // wall-clock sleep or a background thread (reap_expired() is synchronous
    // now — no start_cleanup()/stop_cleanup() to drain).
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    anchor_guard(store, db.dsn()); // consume the #2579 bootstrap decline before seeding

    for (int i = 0; i < 3; ++i)
        REQUIRE(store.insert_event(make_event("fresh-" + std::to_string(i), "r", "a")));
    for (int i = 0; i < 3; ++i)
        REQUIRE(store.insert_event(make_event("stale-" + std::to_string(i), "r", "a")));
    CHECK(store.event_count() == 6);

    // Age only the "stale-*" rows via a second connection — mirrors the
    // sqlite3-second-handle trick the original test used, ported to libpq.
    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto r = pg::exec_params(
            conn.get(),
            "UPDATE guaranteed_state_store.guaranteed_state_events SET ttl_expires_at = 1 "
            "WHERE event_id LIKE 'stale-%'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }

    // expiring(3) < datable(6): not would_wipe — a clean pass drains immediately.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 3);
    CHECK(store.event_count() == 3); // only the three "fresh" survivors
    auto out = store.query_events();
    for (const auto& e : out)
        CHECK(e.event_id.starts_with("fresh-"));
}

// reap_expired would_wipe decline-once (#2496 shape, mirrors ResultSetStore's
// gc_sweep test of the same name): when EVERY datable row is expired, part 1's
// would_wipe classifier trips — the pass reports the anomaly, records it in
// gc_meta, and declines to delete anything. An identical next pass (same fact
// set) is a suppressed repeat: the report is skipped, but the (capped) drain
// proceeds — a legitimately all-expired table still ages out, one pass later.
TEST_CASE("GuaranteedStateStore: reap_expired declines once on an all-expired "
          "(would_wipe) table, then drains",
          "[pg][guaranteed_state_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    // Anchored first: without this, pass 1's fact set carries no_anchor=true
    // (#2579 — a decline in its own right, would_wipe outranks it so the
    // decline reason is unaffected) but SETTLES the bootstrap marker, so pass
    // 2's fact set differs from pass 1's in that one field alone and is no
    // longer a suppressed repeat — it declines a second time instead of
    // draining. Anchoring first keeps this test's decline-once contract intact.
    anchor_guard(store, db.dsn());

    for (int i = 0; i < 3; ++i)
        REQUIRE(store.insert_event(make_event("wipe-" + std::to_string(i), "r", "a")));

    // Every row in the table is aged into the past — no live row survives, so
    // expiring == datable (would_wipe: expiring >= datable).
    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto r = pg::exec_params(
            conn.get(),
            "UPDATE guaranteed_state_store.guaranteed_state_events SET ttl_expires_at = 1",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }

    auto gc_meta_anomaly_count = [&]() -> std::string {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto r = pg::exec_params(
            conn.get(),
            "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key = "
            "'last_anomaly_facts'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return std::string(PQgetvalue(r.get(), 0, 0));
    };

    // First pass: declines (would_wipe) — nothing reaped, the anomaly recorded.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 0);
    CHECK(store.event_count() == 3); // still present — the decline held
    CHECK(gc_meta_anomaly_count() == "1");
    // The metric label itself, not just the functional decline (governance
    // gap): a regression mapping Wipe to declined_no_anchor would pass every
    // check above while silently firing the WRONG alert.
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total", {{"result", "declined"}})
              .value() == 1.0);
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total",
                          {{"result", "declined_no_anchor"}})
              .value() == 0.0);

    // Second pass: suppressed repeat (same fact set) — drains, capped.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 3);
    CHECK(store.event_count() == 0);
    // The anomaly-dedup row is NOT cleared by a suppressed-repeat drain — it
    // is cleared only by a genuinely clean pass (asserted next), same as
    // ResultSetStore's gc_sweep test.
    CHECK(gc_meta_anomaly_count() == "1");

    REQUIRE(store.insert_event(make_event("fresh", "r", "a")));
    store.reap_expired(); // clean pass: nothing expired
    CHECK(store.events_reaped_total() == 3); // unchanged — nothing new reaped
    CHECK(gc_meta_anomaly_count() == "0");   // consumed/cleared
}

// fjarvis's PR #2663 review, "still open": no test seeded an honest OLD
// last_pass_now and advanced real elapsed time past kReapBigStepSecs to prove
// the Step anomaly actually fires — the would_wipe test above covers a
// DIFFERENT detector, and a regression that broke big_step construction (e.g.
// #2663's own pg_now switch getting the comparison backwards) would go
// uncaught. Seeds gc_meta directly (bootstrap already settled, a stale
// last_pass_now 2 days back — comfortably past the 1-day kReapBigStepSecs)
// rather than via anchor_guard(), which would always stamp a FRESH reading.
TEST_CASE("GuaranteedStateStore: reap_expired declines once on a big forward clock step, "
          "then drains",
          "[pg][guaranteed_state_store][retention][clock-guard]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    const int64_t real_now = pg_now(db.dsn());
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    exec_sql(db.dsn(),
             "INSERT INTO guaranteed_state_store.gc_meta (key, value) VALUES "
             "('bootstrap_settled', '1'), ('last_pass_now', '" +
                 std::to_string(real_now - 2 * 86400) + "')");

    REQUIRE(store.insert_event(make_event("expired", "r", "a")));
    REQUIRE(store.insert_event(make_event("survivor", "r", "a"))); // keeps this out of would_wipe
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_events SET "
                       "ttl_expires_at = 1 WHERE event_id = 'expired'");

    // First pass: has_expired (partial — "survivor" keeps would_wipe false),
    // big_step (2 days > kReapBigStepSecs's 1 day) — declines, nothing reaped.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 0);
    CHECK(store.event_count() == 2); // both still present — the decline held
    CHECK(query_scalar(db.dsn(), "SELECT value FROM guaranteed_state_store.gc_meta WHERE key = "
                                 "'last_anomaly_facts'") == "e-s--");
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total", {{"result", "declined"}})
              .value() == 1.0);

    // Second pass: re-anchored by the first pass's own (unconditional) stamp,
    // so the delta collapses to ~0 — no longer a big step. Drains, capped.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 1);
    CHECK(store.event_count() == 1); // only "survivor" remains
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_anomaly_facts'") == "0"); // consumed/cleared
}

// #2579's missing-anchor trigger, ported: the disclosed shape, end to end. A
// fresh PG deploy — no `gc_meta` row exists yet — whose host clock is
// forward-skewed at the very first guarded pass. Some rows are already
// expired (written before the skew), one is still inside the window (written
// after it), so `0 < expiring < datable`: neither `would_wipe` nor `big_step`
// (no prior reading to compare against) trips. Before this fix, every
// detector was false, so the pass classified `Anomaly::None` and deleted with
// no decline, no anomaly record, and no counter — this is the review's own
// falsifier for the #2663 blocking finding. Deliberately NOT anchored first:
// the absence of a stored reading IS the input under test.
TEST_CASE("GuaranteedStateStore #2579: no stored reading + partial expiry declines, once",
          "[pg][guaranteed_state_store][retention][clock-guard]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    REQUIRE(store.insert_event(make_event("anchor-expired", "r", "a")));
    REQUIRE(store.insert_event(make_event("anchor-live", "r", "a"))); // 30d-ahead ttl, survives
    // Only one of the two rows is aged into the past — expiring (1) < datable
    // (2), so would_wipe does NOT trip. That is the shape #2579 closes: before
    // it, nothing else would have declined either.
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_events SET "
                       "ttl_expires_at = 1 WHERE event_id = 'anchor-expired'");
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_pass_now'") == "0"); // fresh deploy: no anchor yet

    // First pass: declines (NoAnchor) — nothing reaped, the anomaly recorded,
    // the bootstrap marker settled (so the trigger cannot be spent twice).
    store.reap_expired();
    CHECK(store.events_reaped_total() == 0);
    CHECK(store.event_count() == 2); // both rows still present — the decline held
    CHECK(query_scalar(db.dsn(), "SELECT value FROM guaranteed_state_store.gc_meta WHERE key = "
                                 "'last_anomaly_facts'") == "e---b");
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'bootstrap_settled'") == "1");
    // The operator-facing metric label, not just the functional decline: a
    // regression mapping NoAnchor back to generic "declined" would still pass
    // every check above while silently breaking the documented alert
    // (increase(...{result="declined_no_anchor"}[24h]) > 1, metrics.md).
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total",
                          {{"result", "declined_no_anchor"}})
              .value() == 1.0);
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total", {{"result", "declined"}})
              .value() == 0.0);

    // Second pass: re-anchored (bootstrap_settled from pass 1), so this is a
    // genuinely CLEAN pass (Anomaly::None) — drains the one expired row,
    // capped as always, and clears the dedup row.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 1);
    CHECK(store.event_count() == 1); // only "anchor-live" survives
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_anomaly_facts'") == "0"); // consumed/cleared
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total", {{"result", "swept"}})
              .value() == 1.0);

    // Once, not forever: a third pass against an already-settled bootstrap
    // marker does not decline again — nothing left to reap, clean no-op.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 1); // unchanged
    // The bootstrap decline never recurs, no matter how many passes follow.
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total",
                          {{"result", "declined_no_anchor"}})
              .value() == 1.0);
}

// Adversarial-review blocker (#2663, found independently by both reviewers):
// a FIXED "implausibly ahead" horizon cannot exceed every accepted
// `guardian_event_retention_days` configuration (no maximum is enforced at
// any ingress), so a long-retention deployment's own honest, live TTLs get
// excluded from `datable` and a partial-expiry pass misclassifies as a false
// `would_wipe` decline. This falsifier uses a 500-day retention — comfortably
// past the old fixed 400-day bound, comfortably short of anything else this
// test needs to worry about — with one genuinely expired row and one live
// row carrying that config's own honest ~500-day TTL. Anchored first so the
// #2579 no_anchor trigger (a different, already-covered decline path) can't
// also explain a decline here.
TEST_CASE("GuaranteedStateStore: reap_expired's datable horizon covers a long retention window",
          "[pg][guaranteed_state_store][retention][clock-guard]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/500);
    REQUIRE(store.is_open());
    anchor_guard(store, db.dsn());

    REQUIRE(store.insert_event(make_event("long-expired", "r", "a")));
    REQUIRE(store.insert_event(make_event("long-live", "r", "a"))); // ~500d-ahead ttl
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_events SET "
                       "ttl_expires_at = 1 WHERE event_id = 'long-expired'");

    // expiring(1) < datable(2): a clean partial-expiry pass, PROVIDED the
    // probe horizon actually covers "long-live"'s ~500-day TTL. A fixed
    // 400-day horizon would exclude it from datable, making expiring(1) >=
    // datable(0..1) and falsely declining would_wipe instead.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 1);
    CHECK(store.event_count() == 1); // only "long-live" survives — drained, not declined
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_anomaly_facts'") == "0"); // no anomaly recorded
}

// The upper-bound clock sanitiser (#2663 review should-fix): the PRE-TXN
// plausibility check still reads reap_expired()'s own process clock (the
// actual retention DECISION reads PostgreSQL's own clock since the #2663
// fjarvis-review fix, same as AuditStore's cleanup_once(now)), so exercising
// the kMaxPlausibleNow branch needs the now_fn test seam — the ctor's third
// parameter, unset in every other test here and never wired from production
// (see the ctor doc comment).
TEST_CASE("GuaranteedStateStore: reap_expired declines an implausibly large clock reading",
          "[pg][guaranteed_state_store][retention][clock-guard]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    // Comfortably past kMaxPlausibleNow (INT64_MAX / 4) without itself risking
    // overflow in the test's own arithmetic.
    const int64_t implausible_now = std::numeric_limits<int64_t>::max() / 2;
    GuaranteedStateStore store(pool, /*retention_days=*/30,
                               [implausible_now] { return implausible_now; });
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    REQUIRE(store.insert_event(make_event("evt", "r", "a")));
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_events SET "
                       "ttl_expires_at = 1 WHERE event_id = 'evt'");

    store.reap_expired();
    CHECK(store.events_reaped_total() == 0);
    CHECK(store.event_count() == 1); // declined before it ever reached the probe
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_pass_now'") == "0"); // never reached the stamp
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'bootstrap_settled'") == "0"); // rolled back, trigger stays armed
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total", {{"result", "failed"}})
              .value() == 1.0);
}

// fjarvis's PR #2663 review (2026-08-07): reap_expired() decided against its
// own PROCESS clock (now_fn_/now_epoch()), not Postgres's. Two replicas whose
// process clocks disagree write the SAME shared gc_meta.last_pass_now row, and
// the probe itself compares ttl_expires_at against each replica's OWN `now` —
// so a replica running merely an hour fast (well under kReapBigStepSecs, 1
// day) reads a row that is still LIVE by every other clock as already
// expired. classify()'s existing detectors do not catch this: `has_expired`
// alone with no other trigger derives `Anomaly::None` — an ordinary clean
// sweep, zero anomaly recorded. This is the "one additional untraced failure
// mode (a consistently-fast replica could delete early with zero anomaly
// flagged)" the earlier governance run's `arch-M1` adjudication NAMED and then
// left unproven, capping it at MEDIUM/E6 on the (disproven) premise that
// multi-replica is not a supported deployment shape — the schema comment at
// gc_meta's own CREATE TABLE and ADR-0038's "Considered and rejected" section
// both say otherwise. Mirrors AuditStore's `#2360/1d`
// ("a skewed process clock cannot change the verdict") regression exactly.
TEST_CASE("GuaranteedStateStore #2663 fjarvis H1: a fast replica cannot sweep a row that is "
          "still live by Postgres's own clock",
          "[pg][guaranteed_state_store][retention][clock-guard]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    const int64_t real_now = pg_now(db.dsn());
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore replica_a(pool, /*retention_days=*/30);
    REQUIRE(replica_a.is_open());
    anchor_guard(replica_a, db.dsn());

    REQUIRE(replica_a.insert_event(make_event("still-live", "r", "a")));
    // 30 minutes in the FUTURE by the real clock.
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_events SET ttl_expires_at "
                       "= " + std::to_string(real_now + 1800) + " WHERE event_id = 'still-live'");
    // A second row, further out, so this is a PARTIAL expiry (0 < expiring <
    // datable) under replica B's clock, not a would_wipe — a single-row table
    // makes expiring==datable trivially, which the existing Wipe detector
    // already declines and would mask the defect this test is isolating.
    REQUIRE(replica_a.insert_event(make_event("far-live", "r", "a")));
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_events SET ttl_expires_at "
                       "= " + std::to_string(real_now + 5000) + " WHERE event_id = 'far-live'");

    // Replica B's process clock is an hour FAST — comfortably under
    // kReapBigStepSecs (1 day), so big_step never fires either.
    GuaranteedStateStore replica_b(pool, /*retention_days=*/30,
                                   [real_now] { return real_now + 3600; });
    REQUIRE(replica_b.is_open());
    yuzu::MetricsRegistry metrics;
    replica_b.set_metrics(&metrics);
    replica_b.reap_expired();

    // FIXED: replica B's own clock cannot move the verdict — "still-live" is
    // still live by PostgreSQL's own clock, so both rows survive and the pass
    // is a clean no-op, not a silent sweep.
    CHECK(replica_a.event_count() == 2);
    CHECK(metrics.counter("yuzu_server_guardian_reap_passes_total", {{"result", "swept"}})
              .value() == 0.0);

    // The shared ANCHOR itself must reflect PG's clock, not replica B's own
    // skewed reading (quality-engineer, Gate 8: gc_meta is "the transmission
    // medium" per the fix's own comment — a hypothetical partial revert of
    // only the stamp line would still pass the checks above while poisoning
    // this row for the next replica's prev-comparison). Tolerance is wide
    // (60s) purely for test-execution latency, nowhere near replica B's
    // 3600s skew.
    const int64_t stamped =
        std::stoll(query_scalar(db.dsn(), "SELECT value FROM guaranteed_state_store.gc_meta "
                                          "WHERE key = 'last_pass_now'"));
    CHECK(std::abs(stamped - pg_now(db.dsn())) < 60);
}

TEST_CASE("GuaranteedStateStore: reap_expired is a no-op on a closed store",
          "[guaranteed_state_store][retention]") {
    // ADR-0038: reap_expired() replaces the old background-thread start_cleanup()/
    // stop_cleanup(); it must be safe to call directly on a closed store (guarded
    // by is_open() at its own top, same as every other method) — an unroutable
    // DSN closed-store condition, same as the bad-path test above.
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    GuaranteedStateStore bad(bad_pool);
    REQUIRE_FALSE(bad.is_open());
    bad.reap_expired();
    SUCCEED();
}

// gc_sweep cap (mirrors ResultSetStore's "GC sweep caps a large expired batch
// at kGcSweepCapPerPass"): bulk-insert kReapCapPerPass(10000)+1 expired,
// DISTINCT-ttl events (+ their observation projections, for lockstep parity)
// directly via SQL — looping insert_event() 10001 times would make this test
// the slow part of the whole suite. A `cap-live` (unexpired) row seeded
// alongside keeps datable (10002) strictly greater than expiring (10001) so
// part 1's would_wipe classifier (expiring >= datable) does NOT trip — that
// shape is covered separately below. Anchored first (`anchor_guard`) so the
// #2579 missing-anchor trigger doesn't decline this pass instead — with the
// bootstrap marker already settled and no prior gc_meta reading to trip
// big_step, this pass classifies clean (Anomaly::None) and the unconditional
// per-pass cap is the only thing bounding the delete on EACH of the two
// lockstep DELETEs — exactly what this test pins. Contract note:
// reap_expired() returns void — the cap is observed via the cumulative
// events_reaped_total()/observations_reaped_total() counters, not a return
// value (unlike ResultSetStore::gc_sweep(), which returns the per-call count
// directly).
TEST_CASE("GuaranteedStateStore: reap_expired caps a large expired batch at kReapCapPerPass",
          "[pg][guaranteed_state_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    anchor_guard(store, db.dsn()); // consume the #2579 bootstrap decline before seeding

    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        // 10001 events, each with its OWN ttl_expires_at (1..10001, all
        // strictly in the past) — distinct ttls so the cap boundary, not a
        // tie, decides which rows land in the first pass's LIMIT.
        auto ev = pg::exec_params(
            conn.get(),
            "INSERT INTO guaranteed_state_store.guaranteed_state_events "
            "(event_id, rule_id, agent_id, event_type, severity, timestamp, ttl_expires_at) "
            "SELECT 'cap-evt-' || lpad(g::text, 6, '0'), 'r', 'a', 'drift.remediated', 'high', "
            "'2026-04-19T12:00:00Z', g "
            "FROM generate_series(1, 10001) AS g",
            std::vector<std::string>{});
        REQUIRE(ev.status() == PGRES_COMMAND_OK);
        auto obs = pg::exec_params(
            conn.get(),
            "INSERT INTO guaranteed_state_store.guardian_observations "
            "(event_id, agent_id, observed_at, obs_type, ttl_expires_at) "
            "SELECT 'cap-evt-' || lpad(g::text, 6, '0'), 'a', '2026-04-19T12:00:00Z', "
            "'process.crashed', g "
            "FROM generate_series(1, 10001) AS g",
            std::vector<std::string>{});
        REQUIRE(obs.status() == PGRES_COMMAND_OK);
    }
    REQUIRE(store.insert_event(make_event("cap-live", "r", "a"))); // 30d-ahead ttl, avoids would_wipe

    store.reap_expired();
    CHECK(store.events_reaped_total() == 10000);        // capped exactly at kReapCapPerPass
    CHECK(store.observations_reaped_total() == 10000);   // lockstep: same cap, same outcome

    store.reap_expired();
    CHECK(store.events_reaped_total() == 10001);          // second pass drains the single remainder
    CHECK(store.observations_reaped_total() == 10001);

    CHECK(store.event_count() == 1); // only "cap-live" survives
}

// gc_sweep advisory-lock skip (mirrors ResultSetStore's "GC sweep skips
// quietly when a sibling holds the advisory lock"): a sibling replica
// already sweeping holds the fleet-wide try-advisory-xact-lock, so this pass
// must skip quietly and never even reach the gc_meta read/stamp (which run
// only after the try-lock succeeds), never mind the delete.
TEST_CASE("GuaranteedStateStore: reap_expired skips quietly when a sibling holds the advisory "
          "lock",
          "[pg][guaranteed_state_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());

    REQUIRE(store.insert_event(make_event("locked-evt", "r", "a")));
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_events SET "
                       "ttl_expires_at = 1 WHERE event_id = 'locked-evt'");
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_pass_now'") == "0");

    pg::PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    {
        pg::PgResult begin{PQexec(locker.get(), "BEGIN")};
        REQUIRE(begin.status() == PGRES_COMMAND_OK);
        pg::PgResult lock{PQexec(
            locker.get(),
            "SELECT pg_advisory_xact_lock(hashtextextended('guaranteed_state_store:reap', 0))")};
        REQUIRE(lock.status() == PGRES_TUPLES_OK);
    }

    store.reap_expired();
    CHECK(store.events_reaped_total() == 0);
    CHECK(store.event_count() == 1); // nothing deleted — the sibling held the lock
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_pass_now'") == "0"); // never reached the stamp

    pg::PgResult rollback{PQexec(locker.get(), "ROLLBACK")};
    REQUIRE(rollback.status() == PGRES_COMMAND_OK);
}

// gc_sweep clock anomaly / prev_unusable (mirrors ResultSetStore's "GC sweep
// declines once on a clock reading ahead of now"). CONTRACT SURPRISE vs. a
// naive "same facts -> suppressed repeat" expectation: reap_expired() stamps
// a FRESH, honest last_pass_now on EVERY pass (including a declining one)
// BEFORE it even evaluates the anomaly (see the .cpp: the meta stamp runs
// ahead of the probe/classify block) — so the poisoned reading is self-healed
// by the very first call. Pass 2 reads pass 1's (now-valid) stamp,
// prev_unusable comes back false, and the second pass is a genuinely CLEAN
// pass (Anomaly::None), not a suppressed repeat of BadState — it still
// drains, just via a different path than the would_wipe test above.
TEST_CASE("GuaranteedStateStore: reap_expired declines once on a clock reading ahead of now",
          "[pg][guaranteed_state_store][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());

    REQUIRE(store.insert_event(make_event("clock-a", "r", "a")));
    REQUIRE(store.insert_event(make_event("clock-b", "r", "a")));
    REQUIRE(store.insert_event(make_event("clock-live", "r", "a"))); // avoids would_wipe
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guaranteed_state_events SET "
                       "ttl_expires_at = 1 WHERE event_id IN ('clock-a', 'clock-b')");
    // Poison gc_meta with a wildly-future last_pass_now — no C++-side wall
    // clock read needed, computed server-side from clock_timestamp().
    exec_sql(db.dsn(),
            "INSERT INTO guaranteed_state_store.gc_meta (key, value) VALUES ('last_pass_now', "
            "(EXTRACT(EPOCH FROM clock_timestamp())::bigint + 999999)::text) "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value");

    store.reap_expired();
    CHECK(store.events_reaped_total() == 0); // declined: prev_unusable (BadState)
    CHECK(store.event_count() == 3);
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_anomaly_facts'") == "1");

    // Self-healed: the stamp reap_expired() just wrote is an honest reading,
    // so this pass is clean, drains both expired rows, and clears the dedup
    // row.
    store.reap_expired();
    CHECK(store.events_reaped_total() == 2);
    CHECK(store.event_count() == 1);
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.gc_meta WHERE key "
                                 "= 'last_anomaly_facts'") == "0"); // consumed/cleared
}

// UP-1 tiebreaker: events and observations are reaped via TWO independently-
// executed, independently-capped DELETEs, each ordered by (ttl_expires_at,
// event_id) — a cohort sharing ONE tied ttl_expires_at second is exactly the
// case where two separate ORDER BY/LIMIT statements could disagree on which
// rows fall inside the limit unless the tiebreak column (event_id) makes the
// order identical between the two tables. Forcing the cap boundary itself to
// land INSIDE a tied group would need >kReapCapPerPass (10000) tied rows,
// which the cap constant does not expose as injectable — this instead pins
// the ordering GUARANTEE on a sub-cap tied cohort (the whole cohort drains in
// one pass): every reaped event's observation is gone, and the untied,
// unexpired survivor's observation is untouched.
TEST_CASE("GuaranteedStateStore: reap_expired reaps a tied-ttl cohort of events and their "
          "observations as one set (UP-1 tiebreaker)",
          "[pg][guaranteed_state_store][dex][retention]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool, /*retention_days=*/30);
    REQUIRE(store.is_open());
    anchor_guard(store, db.dsn()); // consume the #2579 bootstrap decline before seeding

    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        auto ev = pg::exec_params(
            conn.get(),
            "INSERT INTO guaranteed_state_store.guaranteed_state_events "
            "(event_id, rule_id, agent_id, event_type, severity, timestamp, ttl_expires_at) "
            "SELECT 'tied-evt-' || lpad(g::text, 4, '0'), 'r', 'a', 'drift.remediated', 'high', "
            "'2026-04-19T12:00:00Z', 1 " // ALL 25 rows share ttl_expires_at = 1 (tied second)
            "FROM generate_series(1, 25) AS g",
            std::vector<std::string>{});
        REQUIRE(ev.status() == PGRES_COMMAND_OK);
        auto obs = pg::exec_params(
            conn.get(),
            "INSERT INTO guaranteed_state_store.guardian_observations "
            "(event_id, agent_id, observed_at, obs_type, ttl_expires_at) "
            "SELECT 'tied-evt-' || lpad(g::text, 4, '0'), 'a', '2026-04-19T12:00:00Z', "
            "'process.crashed', 1 "
            "FROM generate_series(1, 25) AS g",
            std::vector<std::string>{});
        REQUIRE(obs.status() == PGRES_COMMAND_OK);
        // Untied, unexpired survivor pair — a distinct future ttl so it
        // never competes with the tied cohort's ORDER BY position.
        auto ev_live = pg::exec_params(
            conn.get(),
            "INSERT INTO guaranteed_state_store.guaranteed_state_events "
            "(event_id, rule_id, agent_id, event_type, severity, timestamp, ttl_expires_at) "
            "VALUES ('tied-survivor', 'r', 'a', 'drift.remediated', 'high', "
            "'2026-04-19T12:00:00Z', (EXTRACT(EPOCH FROM clock_timestamp())::bigint + 100000))",
            std::vector<std::string>{});
        REQUIRE(ev_live.status() == PGRES_COMMAND_OK);
        auto obs_live = pg::exec_params(
            conn.get(),
            "INSERT INTO guaranteed_state_store.guardian_observations "
            "(event_id, agent_id, observed_at, obs_type, ttl_expires_at) "
            "VALUES ('tied-survivor', 'a', '2026-04-19T12:00:00Z', 'process.crashed', "
            "(EXTRACT(EPOCH FROM clock_timestamp())::bigint + 100000))",
            std::vector<std::string>{});
        REQUIRE(obs_live.status() == PGRES_COMMAND_OK);
    }

    store.reap_expired();
    CHECK(store.events_reaped_total() == 25);
    CHECK(store.observations_reaped_total() == 25);
    CHECK(store.event_count() == 1); // only "tied-survivor" left

    auto survivors = store.query_observations();
    REQUIRE(survivors.size() == 1);
    CHECK(survivors[0].event_id == "tied-survivor");
}

TEST_CASE("GuaranteedStateStore: overview aggregations", "[pg][guaranteed_state_store][overview]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store{pool, /*retention_days=*/30};
    REQUIRE(store.is_open());

    auto ev = [&](std::string id, std::string rule, std::string agent, std::string type,
                  std::string ts) {
        auto e = make_event(std::move(id), std::move(rule), std::move(agent), "high", std::move(ts));
        e.event_type = std::move(type);
        e.agent_ns = yuzu::test::iso8601_to_ns(e.timestamp);
        return e;
    };
    // Insertion order == rowid order, so the LAST event per (agent,rule) is "latest".
    REQUIRE(store.insert_event(ev("e1", "r1", "a1", "drift.detected", "2026-06-04T10:00:00Z")).has_value());
    REQUIRE(store.insert_event(ev("e2", "r1", "a1", "drift.remediated", "2026-06-04T10:01:00Z")).has_value());
    REQUIRE(store.insert_event(ev("e3", "r1", "a2", "drift.detected", "2026-06-04T10:02:00Z")).has_value());
    REQUIRE(store.insert_event(ev("e4", "r2", "a1", "remediation.failed", "2026-06-04T10:03:00Z")).has_value());

    SECTION("rule_activity: per-rule window counts") {
        std::map<std::string, GuardianRuleActivity> m;
        for (auto& a : store.rule_activity("")) m[a.rule_id] = a;
        REQUIRE(m.count("r1"));
        CHECK(m["r1"].detected == 2);
        CHECK(m["r1"].remediated == 1);
        CHECK(m["r1"].failed == 0);
        CHECK(m["r1"].distinct_agents == 2);
        CHECK(m["r1"].last_activity == "2026-06-04T10:02:00Z");
        CHECK(m["r2"].failed == 1);
        CHECK(m["r2"].distinct_agents == 1);
    }
    SECTION("daily_remediations: per-day fixed/failed") {
        auto days = store.daily_remediations("");
        REQUIRE(days.size() == 1);
        CHECK(days[0].day == "2026-06-04");
        CHECK(days[0].remediated == 1);
        CHECK(days[0].failed == 1);
    }
    SECTION("since cutoff excludes earlier events") {
        std::map<std::string, GuardianRuleActivity> m;
        for (auto& a : store.rule_activity("2026-06-04T10:02:30Z")) m[a.rule_id] = a;
        CHECK(m.count("r1") == 0);  // all r1 events precede the cutoff
        CHECK(m["r2"].failed == 1);
    }
}

TEST_CASE("GuaranteedStateStore: per-(agent,rule) compliance census (Slice B)",
          "[pg][guaranteed_state_store][census]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store{pool, /*retention_days=*/30};
    REQUIRE(store.is_open());

    auto ev = [&](std::string id, std::string rule, std::string agent, std::string type,
                  std::string ts) {
        auto e = make_event(std::move(id), std::move(rule), std::move(agent), "high", std::move(ts));
        e.event_type = std::move(type);
        e.agent_ns = yuzu::test::iso8601_to_ns(e.timestamp);
        return e;
    };
    // agent_rule_statuses is now type-distinguishable (ADR-0038 catastrophic-
    // read set) — REQUIRE the outer expected here; a degrade is a genuine
    // test-infra failure, not a scenario under test.
    auto census = [&] {
        std::map<std::pair<std::string, std::string>, std::string> m;
        auto rows = store.agent_rule_statuses();
        REQUIRE(rows.has_value());
        for (auto& s : *rows)
            m[{s.agent_id, s.rule_id}] = s.state;
        return m;
    };

    create_rules(store, {"r1", "r2", "r3", "r5"});
    // (a1,r1): compliant → drift → remediated  ⇒ final "compliant".
    REQUIRE(store.insert_event(ev("c1", "r1", "a1", "guard.compliant", "2026-06-04T10:00:00Z")));
    REQUIRE(store.insert_event(ev("c2", "r1", "a1", "drift.detected", "2026-06-04T10:01:00Z")));
    REQUIRE(store.insert_event(ev("c3", "r1", "a1", "drift.remediated", "2026-06-04T10:02:00Z")));
    // (a2,r1): drift only ⇒ "drifted".
    REQUIRE(store.insert_event(ev("c4", "r1", "a2", "drift.detected", "2026-06-04T10:00:30Z")));
    // (a1,r2): unhealthy ⇒ "errored".
    REQUIRE(store.insert_event(ev("c5", "r2", "a1", "guard.unhealthy", "2026-06-04T10:00:00Z")));
    // guard.armed carries no verdict ⇒ no census row.
    REQUIRE(store.insert_event(ev("c6", "r3", "a9", "guard.armed", "2026-06-04T10:00:00Z")));

    {
        auto m = census();
        CHECK(m[{"a1", "r1"}] == "compliant");
        CHECK(m[{"a2", "r1"}] == "drifted");
        CHECK(m[{"a1", "r2"}] == "errored");
        CHECK(m.count({"a9", "r3"}) == 0); // guard.armed left no census row
    }

    SECTION("a late-arriving OLDER event does not regress a newer state") {
        // a1/r1 is compliant as of 10:02; replay an older 10:01 drift — must be ignored.
        REQUIRE(store.insert_event(ev("c7", "r1", "a1", "drift.detected", "2026-06-04T10:01:00Z")));
        CHECK(census()[{"a1", "r1"}] == "compliant");
    }
    SECTION("a newer event updates the state") {
        REQUIRE(store.insert_event(ev("c8", "r1", "a1", "drift.detected", "2026-06-04T10:05:00Z")));
        CHECK(census()[{"a1", "r1"}] == "drifted");
    }
    SECTION("batch ingest maintains the census transactionally") {
        std::vector<GuaranteedStateEventRow> batch = {
            ev("b1", "r5", "a5", "guard.compliant", "2026-06-04T11:00:00Z"),
            ev("b2", "r5", "a5", "drift.detected", "2026-06-04T11:01:00Z"),
        };
        REQUIRE(store.insert_events(batch));
        CHECK(census()[{"a5", "r5"}] == "drifted"); // latest in the batch wins
    }
    SECTION("rule-filtered status returns only that guard's per-device rows (Slice C drill-down)") {
        auto r1 = store.agent_rule_statuses("r1");
        REQUIRE(r1.has_value());
        CHECK(r1->size() == 2); // a1 + a2
        for (const auto& s : *r1)
            CHECK(s.rule_id == "r1");
        auto r2 = store.agent_rule_statuses("r2");
        REQUIRE(r2.has_value());
        CHECK(r2->size() == 1); // a1 only
        auto nope = store.agent_rule_statuses("nope");
        REQUIRE(nope.has_value());
        CHECK(nope->empty()); // unknown rule
        auto all = store.agent_rule_statuses();
        REQUIRE(all.has_value());
        CHECK(all->size() == 3); // unfiltered = whole fleet
    }
    SECTION("deleting a rule drops its status rows (no orphan census inflation)") {
        // r1 and r2 exist (created above) and r1 has a1/a2 status rows.
        REQUIRE(census().count({"a1", "r1"}) == 1);

        REQUIRE(store.delete_rule("r1"));
        auto m = census();
        CHECK(m.count({"a1", "r1"}) == 0); // gone with the rule
        CHECK(m.count({"a2", "r1"}) == 0);
        CHECK(m.count({"a1", "r2"}) == 1); // an unrelated rule's status is untouched
    }
}

TEST_CASE("GuaranteedStateStore: guard.errored maps to the errored census state (C-1)",
          "[pg][guaranteed_state_store][census]") {
    // guard.errored is the #2818 spark subscription-death detach lifecycle event. It
    // must set the per-(agent, rule) census state to "errored" exactly as
    // guard.unhealthy does. The census is ordered by the (key, ingest_seq) tuple, with the agent
    // stamp as the key (equal timestamps overwrite), so D4 characterises that existing tie
    // behaviour.
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store{pool, /*retention_days=*/30};
    REQUIRE(store.is_open());

    auto ev = [&](std::string id, std::string rule, std::string agent, std::string type,
                  std::string ts) {
        auto e = make_event(std::move(id), std::move(rule), std::move(agent), "high", std::move(ts));
        e.event_type = std::move(type);
        e.agent_ns = yuzu::test::iso8601_to_ns(e.timestamp);
        return e;
    };
    auto census = [&] {
        std::map<std::pair<std::string, std::string>, std::string> m;
        auto rows = store.agent_rule_statuses();
        REQUIRE(rows.has_value());
        for (auto& s : *rows)
            m[{s.agent_id, s.rule_id}] = s.state;
        return m;
    };
    create_rules(store, {"r1", "r2"});

    SECTION("D1: a later guard.errored replaces a compliant verdict") {
        REQUIRE(store.insert_event(ev("d1a", "r1", "a1", "guard.compliant", "2026-06-04T10:00:00Z")));
        REQUIRE(store.insert_event(ev("d1b", "r1", "a1", "guard.errored", "2026-06-04T10:01:00Z")));
        CHECK(census()[{"a1", "r1"}] == "errored");
    }
    SECTION("D2: a later guard.compliant recovers an errored pair") {
        REQUIRE(store.insert_event(ev("d2a", "r1", "a1", "guard.errored", "2026-06-04T10:00:00Z")));
        CHECK(census()[{"a1", "r1"}] == "errored");
        REQUIRE(store.insert_event(ev("d2b", "r1", "a1", "guard.compliant", "2026-06-04T10:01:00Z")));
        CHECK(census()[{"a1", "r1"}] == "compliant");
    }
    SECTION("D3: an OLDER guard.errored does not regress a newer compliant verdict") {
        REQUIRE(store.insert_event(ev("d3a", "r1", "a1", "guard.compliant", "2026-06-04T10:02:00Z")));
        REQUIRE(store.insert_event(ev("d3b", "r1", "a1", "guard.errored", "2026-06-04T10:01:00Z")));
        CHECK(census()[{"a1", "r1"}] == "compliant");
    }
    SECTION("D4: equal timestamps, distinct event ids: the later arrival wins (and the pair is "
            "flagged, #5690)") {
        REQUIRE(store.insert_event(ev("d4a", "r1", "a1", "guard.compliant", "2026-06-04T10:00:00Z")));
        REQUIRE(store.insert_event(ev("d4b", "r1", "a1", "guard.errored", "2026-06-04T10:00:00Z")));
        CHECK(census()[{"a1", "r1"}] == "errored");

        REQUIRE(store.insert_event(ev("d4c", "r2", "a1", "guard.errored", "2026-06-04T10:00:00Z")));
        REQUIRE(store.insert_event(ev("d4d", "r2", "a1", "guard.compliant", "2026-06-04T10:00:00Z")));
        CHECK(census()[{"a1", "r2"}] == "compliant");
    }
    SECTION("D5: an exact redelivery of the errored event never reaches the census write") {
        // Equal timestamps (compliant arrives after errored, so it wins the same-key tie by
        // arrival, and the pair is flagged, #5690): had the redelivery reached the upsert, the tie
        // would flip the row to errored, so the final census assertion can observe a reached census
        // write.
        const auto errored = ev("d5x", "r1", "a1", "guard.errored", "2026-06-04T10:00:00Z");
        CHECK(store.insert_event_classified(errored).outcome == EventInsertOutcome::Inserted);
        REQUIRE(store.insert_event(ev("d5y", "r1", "a1", "guard.compliant", "2026-06-04T10:00:00Z")));
        CHECK(census()[{"a1", "r1"}] == "compliant");
        CHECK(store.insert_event_classified(errored).outcome == EventInsertOutcome::Redelivered);
        CHECK(census()[{"a1", "r1"}] == "compliant");
    }
    SECTION("D6: the batch path applies the mapping inside its transaction") {
        std::vector<GuaranteedStateEventRow> batch = {
            ev("d6a", "r1", "a1", "guard.compliant", "2026-06-04T11:00:00Z"),
            ev("d6b", "r1", "a1", "guard.errored", "2026-06-04T11:01:00Z"),
        };
        REQUIRE(store.insert_events(batch));
        CHECK(census()[{"a1", "r1"}] == "errored");
    }
    SECTION("D7: the reserved ruleless sentinel never gets a census row from guard.errored") {
        REQUIRE(store.insert_event(
            ev("d7a", "__observation__", "a1", "guard.errored", "2026-06-04T10:00:00Z")));
        std::vector<GuaranteedStateEventRow> batch = {
            ev("d7b", "__observation__", "a2", "guard.errored", "2026-06-04T10:00:00Z"),
        };
        REQUIRE(store.insert_events(batch));
        auto sentinel = store.agent_rule_statuses("__observation__");
        REQUIRE(sentinel.has_value());
        CHECK(sentinel->empty());
        CHECK(census().empty());
    }
    SECTION("D8: guard.armed, guard.disarmed and guard.healthy remain no-census-change") {
        REQUIRE(store.insert_event(ev("d8a", "r1", "a1", "guard.armed", "2026-06-04T10:00:00Z")));
        REQUIRE(store.insert_event(ev("d8b", "r2", "a1", "guard.disarmed", "2026-06-04T10:00:00Z")));
        REQUIRE(store.insert_event(ev("d8c", "r3", "a1", "guard.healthy", "2026-06-04T10:00:00Z")));
        CHECK(census().empty());
    }
}

TEST_CASE("GuaranteedStateStore::errored_rule_count — ADR-0017 INV-3 SQL-level confinement",
          "[pg][guaranteed_state_store][adr0017]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store{pool, /*retention_days=*/30};
    REQUIRE(store.is_open());

    auto make_rule = [](const std::string& rule_id) {
        GuaranteedStateRuleRow r;
        r.rule_id = rule_id;
        r.name = rule_id + "-name";
        r.yaml_source = "x";
        r.enforcement_mode = "audit";
        r.severity = "high";
        r.created_at = "2026-06-04T09:00:00Z";
        r.updated_at = r.created_at;
        return r;
    };
    REQUIRE(store.create_rule(make_rule("r1")));
    REQUIRE(store.create_rule(make_rule("r2")));

    auto ev = [&](std::string id, std::string rule, std::string agent, std::string type) {
        auto e = make_event(std::move(id), std::move(rule), std::move(agent), "high",
                            "2026-06-04T10:00:00Z");
        e.event_type = std::move(type);
        return e;
    };
    // r1 errored on a1 AND a2 (counted once — DISTINCT rule_id); r2 errored on a1 only.
    REQUIRE(store.insert_event(ev("e1", "r1", "a1", "guard.unhealthy")));
    REQUIRE(store.insert_event(ev("e2", "r1", "a2", "guard.unhealthy")));
    REQUIRE(store.insert_event(ev("e3", "r2", "a1", "guard.unhealthy")));
    // r-orphan was never created as a rule: the foreign key refuses its census write, so
    // the event is stored but no census row exists, and the counts below must not include
    // it. (The SQL JOIN against guaranteed_state_rules is the second line of defence; the
    // route-level test with the key removed exercises that.)
    REQUIRE(store.insert_event(ev("e4", "r-orphan", "a1", "guard.unhealthy")));
    // r1 also compliant on a3 — must not contribute.
    REQUIRE(store.insert_event(ev("e5", "r1", "a3", "guard.compliant")));

    SECTION("nullopt scope: unfiltered fleet-wide count") {
        auto n = store.errored_rule_count(std::nullopt);
        REQUIRE(n.has_value());
        CHECK(*n == 2); // r1 (once) + r2; r-orphan excluded by the catalogue JOIN
    }

    SECTION("engaged scope: agent_id = ANY($1::text[]) applied before the aggregate") {
        auto n = store.errored_rule_count(std::vector<std::string>{"a1"});
        REQUIRE(n.has_value());
        CHECK(*n == 2); // a1 alone reports both r1 and r2 as errored

        auto n2 = store.errored_rule_count(std::vector<std::string>{"a2"});
        REQUIRE(n2.has_value());
        CHECK(*n2 == 1); // a2 only reports r1
    }

    SECTION("engaged-empty scope: zero without issuing a query (INV-2)") {
        auto n = store.errored_rule_count(std::vector<std::string>{});
        REQUIRE(n.has_value());
        CHECK(*n == 0);
    }

    SECTION("a scope naming an agent with no errored rows counts nothing") {
        auto n = store.errored_rule_count(std::vector<std::string>{"a3"});
        REQUIRE(n.has_value());
        CHECK(*n == 0); // a3's only row is compliant, not errored
    }
}

// ── #5674 — the census write is atomic with the event, and tied to the rule ────

namespace {

// A trigger on the census table that raises a non-foreign-key error (SQLSTATE XX000) for any
// row whose state is 'drifted'. The public API cannot produce such a failure on its own.
void install_census_failure_trigger(const std::string& dsn) {
    exec_sql(dsn,
             "CREATE FUNCTION guaranteed_state_store.yuzu_test_census_fail() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN "
             "IF NEW.state = 'drifted' THEN "
             "RAISE EXCEPTION 'forced census failure' USING ERRCODE = 'XX000'; END IF; "
             "RETURN NEW; END $$");
    exec_sql(dsn,
             "CREATE TRIGGER yuzu_test_census_fail BEFORE INSERT OR UPDATE ON "
             "guaranteed_state_store.guardian_agent_rule_status FOR EACH ROW "
             "EXECUTE FUNCTION guaranteed_state_store.yuzu_test_census_fail()");
}

GuaranteedStateEventRow make_drift(std::string event_id, std::string rule_id, std::string agent_id,
                                   std::string timestamp) {
    auto e = make_event(std::move(event_id), std::move(rule_id), std::move(agent_id), "high",
                        std::move(timestamp));
    e.event_type = "drift.detected"; // census state 'drifted'
    return e;
}

std::string census_state(const std::string& dsn, const std::string& agent, const std::string& rule) {
    return query_scalar(dsn, "SELECT state FROM guaranteed_state_store.guardian_agent_rule_status "
                             "WHERE agent_id = '" + agent + "' AND rule_id = '" + rule + "'");
}

std::string census_count(const std::string& dsn) {
    return query_scalar(dsn,
                        "SELECT COUNT(*) FROM guaranteed_state_store.guardian_agent_rule_status");
}

} // namespace

TEST_CASE("GuaranteedStateStore: delete_rule removes the rule's census rows with it",
          "[pg][guaranteed_state_store][rules][census]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    REQUIRE(store.create_rule(make_rule("r2", "guard-two")));
    REQUIRE(store.insert_event(make_event("e1", "r1", "agent-A")));
    REQUIRE(store.insert_event(make_event("e2", "r1", "agent-B")));
    REQUIRE(store.insert_event(make_event("e3", "r2", "agent-A")));
    REQUIRE(census_count(db.dsn()) == "3");

    REQUIRE(store.delete_rule("r1"));
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store.guaranteed_state_rules "
                                 "WHERE rule_id = 'r1'") == "0");
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store."
                                 "guardian_agent_rule_status WHERE rule_id = 'r1'") == "0");
    CHECK(census_state(db.dsn(), "agent-A", "r2") == "compliant");
    // The event log is an audit stream: it outlives the rule.
    CHECK(store.event_count() == 3);

    // A delete of a rule that is not there keeps its existing error and touches nothing.
    auto again = store.delete_rule("r1");
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error().starts_with("not found"));
    CHECK(census_count(db.dsn()) == "1");
}

TEST_CASE("GuaranteedStateStore: the census foreign key cascades a rule deleted out of band",
          "[pg][guaranteed_state_store][rules][census]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    REQUIRE(store.insert_event(make_event("e1", "r1", "agent-A")));
    REQUIRE(census_count(db.dsn()) == "1");
    exec_sql(db.dsn(), "DELETE FROM guaranteed_state_store.guaranteed_state_rules WHERE rule_id = 'r1'");
    CHECK(census_count(db.dsn()) == "0");
}

TEST_CASE("GuaranteedStateStore: a census write for a deleted rule keeps the event and is not a fault",
          "[pg][guaranteed_state_store][events][census]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);

    SECTION("single event") {
        const auto r = store.insert_event_classified(make_event("e1", "no-such-rule", "agent-A"));
        CHECK(r.outcome == EventInsertOutcome::Inserted);
        CHECK(store.event_count() == 1);
        CHECK(census_count(db.dsn()) == "0");
        CHECK(store.census_proj_failures_total() == 0);
        CHECK(store.events_ingest_errors_total() == 0);
    }

    SECTION("batch") {
        REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
        auto n = store.insert_events({make_event("e1", "r1", "agent-A"),
                                      make_event("e2", "no-such-rule", "agent-A"),
                                      make_event("e3", "r1", "agent-B")});
        REQUIRE(n.has_value());
        CHECK(*n == 3);
        CHECK(store.event_count() == 3);
        // Only the rows whose rule exists reached the census; the refused one did not
        // take the batch with it.
        CHECK(census_count(db.dsn()) == "2");
        CHECK(store.census_proj_failures_total() == 0);
    }
}

TEST_CASE("GuaranteedStateStore: a failed census write keeps a single event, is counted once, and "
          "leaves the old census row and the transaction intact",
          "[pg][guaranteed_state_store][events][census]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    REQUIRE(store.insert_event(make_event("e1", "r1", "agent-A", "high", "2026-04-19T12:00:00Z")));
    REQUIRE(census_state(db.dsn(), "agent-A", "r1") == "compliant");
    install_census_failure_trigger(db.dsn());

    SECTION("single event") {
        const auto r = store.insert_event_classified(
            make_drift("e2", "r1", "agent-A", "2026-04-19T12:05:00Z"));
        CHECK(r.outcome == EventInsertOutcome::Inserted);
        CHECK(store.event_count() == 2); // the event committed although the census write failed
        CHECK(store.census_proj_failures_total() == 1);
        CHECK(store.events_ingest_errors_total() == 0);
        CHECK(census_state(db.dsn(), "agent-A", "r1") == "compliant");
        CHECK(query_scalar(db.dsn(), "SELECT updated_at FROM guaranteed_state_store."
                                     "guardian_agent_rule_status WHERE agent_id = 'agent-A'") ==
              "2026-04-19T12:00:00Z");

        // The connection pool still serves a working store afterwards.
        REQUIRE(store.insert_event(make_event("e3", "r1", "agent-A", "high", "2026-04-19T12:10:00Z")));
        CHECK(store.census_proj_failures_total() == 1);
        CHECK(query_scalar(db.dsn(), "SELECT updated_at FROM guaranteed_state_store."
                                     "guardian_agent_rule_status WHERE agent_id = 'agent-A'") ==
              "2026-04-19T12:10:00Z");
    }

    SECTION("batch: a failed census write rolls the whole batch back") {
        // The batch path records no pending evidence, so it never stores an event whose census
        // write failed: the rows before and after the failed one are rolled back with it.
        auto n = store.insert_events({make_event("b1", "r1", "agent-B", "high", "2026-04-19T12:01:00Z"),
                                      make_drift("b2", "r1", "agent-A", "2026-04-19T12:06:00Z"),
                                      make_event("b3", "r1", "agent-C", "high", "2026-04-19T12:02:00Z")});
        REQUIRE_FALSE(n.has_value());
        CHECK(n.error().find("batch rolled back") != std::string::npos);
        CHECK(store.event_count() == 1);
        CHECK(store.census_proj_failures_total() == 1);
        CHECK(census_state(db.dsn(), "agent-A", "r1") == "compliant");
        CHECK(census_count(db.dsn()) == "1"); // agent-B's row from b1 was rolled back; agent-C never ran
    }
}

TEST_CASE("GuaranteedStateStore: an abandoned census savepoint stores nothing, is an ingest error "
          "and logs the census error",
          "[pg][guaranteed_state_store][events][census]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    REQUIRE(store.insert_event(make_event("e1", "r1", "agent-A", "high", "2026-04-19T12:00:00Z")));
    // A drifted census row ends the writing backend, so the census statement fails and the
    // ROLLBACK TO and RELEASE that follow cannot run: the Abandoned outcome.
    exec_sql(db.dsn(),
             "CREATE FUNCTION guaranteed_state_store.yuzu_test_census_kill() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN "
             "IF NEW.state = 'drifted' THEN "
             "PERFORM pg_terminate_backend(pg_backend_pid()); PERFORM pg_sleep(5); END IF; "
             "RETURN NEW; END $$");
    exec_sql(db.dsn(),
             "CREATE TRIGGER yuzu_test_census_kill BEFORE INSERT OR UPDATE ON "
             "guaranteed_state_store.guardian_agent_rule_status FOR EACH ROW "
             "EXECUTE FUNCTION guaranteed_state_store.yuzu_test_census_kill()");

    yuzu::test::LogCapture cap(spdlog::level::err);
    const auto r = store.insert_event_classified(
        make_drift("e2", "r1", "agent-A", "2026-04-19T12:05:00Z"));
    cap.stop();

    CHECK(r.outcome == EventInsertOutcome::Error);
    // The caller reports the failure and does not go on to commit.
    CHECK(r.error.find("census savepoint failed") != std::string::npos);
    CHECK(store.events_ingest_errors_total() == 1);
    CHECK(store.census_proj_failures_total() == 0);
    // Nothing of the abandoned transaction was committed: not the event, not the census row.
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM guaranteed_state_store."
                                 "guaranteed_state_events") == "1");
    CHECK(census_state(db.dsn(), "agent-A", "r1") == "compliant");
    // The census error that started it is logged with the event, agent and rule.
    CHECK(cap.text().find("census write abandoned") != std::string::npos);
    CHECK(cap.text().find("savepoint could not be rolled back and released") !=
          std::string::npos);
    // ... and so is the error of the census statement itself, not only the control statement's:
    // the line ends in the libpq text, whatever its wording on this libpq version.
    {
        const std::string log = cap.text();
        const std::string tail_key = "rule_id=r1: ";
        const auto at = log.find(tail_key);
        REQUIRE(at != std::string::npos);
        CHECK(log.size() > at + tail_key.size());
    }
    CHECK(cap.text().find("event_id=e2") != std::string::npos);
    CHECK(cap.text().find("rule_id=r1") != std::string::npos);

    // The pool serves a working store afterwards.
    exec_sql(db.dsn(), "DROP TRIGGER yuzu_test_census_kill ON "
                       "guaranteed_state_store.guardian_agent_rule_status");
    REQUIRE(store.insert_event(make_drift("e3", "r1", "agent-A", "2026-04-19T12:10:00Z")));
    CHECK(census_state(db.dsn(), "agent-A", "r1") == "drifted");
}

TEST_CASE("GuaranteedStateStore: redelivery returns before the census write and repairs nothing",
          "[pg][guaranteed_state_store][events][census]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
    const auto ev = make_event("e1", "r1", "agent-A");
    REQUIRE(store.insert_event_classified(ev).outcome == EventInsertOutcome::Inserted);
    exec_sql(db.dsn(), "UPDATE guaranteed_state_store.guardian_agent_rule_status "
                       "SET state = 'errored' WHERE agent_id = 'agent-A'");

    CHECK(store.insert_event_classified(ev).outcome == EventInsertOutcome::Redelivered);
    CHECK(census_state(db.dsn(), "agent-A", "r1") == "errored");
    CHECK(store.census_proj_failures_total() == 0);
}

TEST_CASE("GuaranteedStateStore: migration v3 deletes orphan census rows and adds the cascade key",
          "[pg][guaranteed_state_store][db][census]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
        REQUIRE(store.create_rule(make_rule("r1", "guard-one")));
        REQUIRE(store.insert_event(make_event("e1", "r1", "agent-A")));
    }
    // Put the database back to its pre-v3 shape: no key, an orphan row, version 2.
    exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                       "DROP CONSTRAINT guardian_agent_rule_status_rule_fk");
    exec_sql(db.dsn(), "INSERT INTO guaranteed_state_store.guardian_agent_rule_status "
                       "(agent_id, rule_id, state, updated_at) "
                       "VALUES ('agent-A', 'gone', 'drifted', '2026-04-19T12:00:00Z')");
    exec_sql(db.dsn(), "UPDATE public.schema_meta SET version = 2 "
                       "WHERE store = 'guaranteed_state_store'");

    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    CHECK(query_scalar(db.dsn(), "SELECT version FROM public.schema_meta "
                                 "WHERE store = 'guaranteed_state_store'") == "5");
    CHECK(census_count(db.dsn()) == "1");
    CHECK(census_state(db.dsn(), "agent-A", "r1") == "compliant");
    CHECK(query_scalar(db.dsn(), "SELECT confdeltype FROM pg_constraint WHERE conname = "
                                 "'guardian_agent_rule_status_rule_fk'") == "c");
}

TEST_CASE("GuaranteedStateStore: migration v3 text is safe to run again over an existing key",
          "[pg][guaranteed_state_store][db][census]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
    }
    exec_sql(db.dsn(), "UPDATE public.schema_meta SET version = 2 "
                       "WHERE store = 'guaranteed_state_store'");
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    CHECK(store.is_open());
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM pg_constraint WHERE conname = "
                                 "'guardian_agent_rule_status_rule_fk'") == "1");
}

TEST_CASE("GuaranteedStateStore: a database carrying a different schema v3 is refused, not opened",
          "[pg][guaranteed_state_store][db][census]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
    }

    SECTION("the discarded design: census-order columns and no cascade key") {
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "ADD COLUMN updated_at_ns BIGINT");
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guaranteed_state_events "
                           "ADD COLUMN census_order_ns BIGINT");
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "DROP CONSTRAINT guardian_agent_rule_status_rule_fk");
    }
    SECTION("no cascade key although the version row reads 3") {
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "DROP CONSTRAINT guardian_agent_rule_status_rule_fk");
    }
    SECTION("a cascade key on the wrong column") {
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "DROP CONSTRAINT guardian_agent_rule_status_rule_fk");
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "ADD CONSTRAINT guardian_agent_rule_status_rule_fk "
                           "FOREIGN KEY (agent_id) REFERENCES "
                           "guaranteed_state_store.guaranteed_state_rules(rule_id) "
                           "ON DELETE CASCADE");
    }
    SECTION("a deferrable cascade key") {
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "DROP CONSTRAINT guardian_agent_rule_status_rule_fk");
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "ADD CONSTRAINT guardian_agent_rule_status_rule_fk "
                           "FOREIGN KEY (rule_id) REFERENCES "
                           "guaranteed_state_store.guaranteed_state_rules(rule_id) "
                           "ON DELETE CASCADE DEFERRABLE");
    }

    yuzu::test::LogCapture cap(spdlog::level::err);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    cap.stop();
    CHECK_FALSE(store.is_open());
    // The refusal names its cause and says the server will not start (the operator sees
    // only this line before the generic "Refusing to start" one).
    CHECK(cap.text().find("unsupported schema, refusing to start") != std::string::npos);
    CHECK(cap.text().find("no ON DELETE CASCADE foreign key") != std::string::npos);
}

TEST_CASE("GuaranteedStateStore: the documented remedy reopens a database with a wrong-shaped key",
          "[pg][guaranteed_state_store][db][census]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
    }
    exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                       "DROP CONSTRAINT guardian_agent_rule_status_rule_fk");
    SECTION("a deferrable key") {
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "ADD CONSTRAINT guardian_agent_rule_status_rule_fk "
                           "FOREIGN KEY (rule_id) REFERENCES "
                           "guaranteed_state_store.guaranteed_state_rules(rule_id) "
                           "ON DELETE CASCADE DEFERRABLE");
    }
    SECTION("a key on the wrong column") {
        exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                           "ADD CONSTRAINT guardian_agent_rule_status_rule_fk "
                           "FOREIGN KEY (agent_id) REFERENCES "
                           "guaranteed_state_store.guaranteed_state_rules(rule_id) "
                           "ON DELETE CASCADE");
    }
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE_FALSE(store.is_open());
    }
    // The two statements the refusal names, in the order it names them.
    exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                       "DROP CONSTRAINT IF EXISTS guardian_agent_rule_status_rule_fk");
    exec_sql(db.dsn(), "UPDATE public.schema_meta SET version = 2 "
                       "WHERE store = 'guaranteed_state_store'");
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    CHECK(query_scalar(db.dsn(), "SELECT condeferrable FROM pg_constraint WHERE conname = "
                                 "'guardian_agent_rule_status_rule_fk'") == "f");
    CHECK(query_scalar(db.dsn(), "SELECT a.attname FROM pg_constraint c JOIN pg_attribute a ON "
                                 "a.attrelid = c.conrelid AND a.attnum = c.conkey[1] WHERE "
                                 "c.conname = 'guardian_agent_rule_status_rule_fk'") == "rule_id");
}

TEST_CASE("GuaranteedStateStore: columns a later schema version adds do not stop the store opening",
          "[pg][guaranteed_state_store][db][census]") {
    // The boot check looks only at the cascade key, so a later migration can add columns to
    // the census and event tables (the locked ordering work does) without this schema's
    // check refusing the database it produced.
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
    }
    exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guardian_agent_rule_status "
                       "ADD COLUMN updated_at_ns BIGINT");
    exec_sql(db.dsn(), "ALTER TABLE guaranteed_state_store.guaranteed_state_events "
                       "ADD COLUMN census_order_ns BIGINT");
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    CHECK(store.is_open());
}

// ── #5718: census pins for the resync emit_verdicts push ─────────────────────────────────────
//
// A census resync makes each agent send a fresh, stamped verdict (guard.compliant or
// drift.detected) for every healthy rule, with a higher pair in the agent's current epoch than
// any verdict it sent before. These cases pin what the server's census does with such an
// event. They PASS on the tree that introduced them: they are characterisation pins of the
// comparator (YUZU_CENSUS_PAIR_APPLY_ and YUZU_AGENT_ORDER_MODE_ in guaranteed_state_store.cpp),
// written so a later change to it cannot silently break the resync, not red-first tests of new
// server behaviour. The server is not changed by #5718.
//
// Each case asserts the whole row (state, order_uncertain flag and the stored pair), never only
// that a row exists. Needs Postgres: with YUZU_TEST_POSTGRES_DSN unset each case reports SKIPPED
// through `YUZU_REQUIRE_PG_DB_TPL` (a visible skip, not a pass), so a run without it proves
// nothing (the evidence step must show them run and none skipped).
//
// Two more cases at the end pin the same-state resync, the verdict the runbook's verify step
// reads: a resync verdict equal in state to the row it replaces still applies at a higher pair,
// and `updated_at` advances.

namespace {

constexpr std::int64_t kResyncBase = 1'700'000'000'000'000'000LL; // a plausible receipt instant, ns
constexpr std::int64_t kResyncSec = 1'000'000'000LL;

// A census-bearing event for agent "a" stamped `ts_s` seconds after kResyncBase and received at
// the same instant, so the receipt skew bound never caps the stamp. epoch 0 = an unpaired event.
GuaranteedStateEventRow resync_event(const std::string& id, const std::string& rule,
                                     const char* type, std::int64_t ts_s, std::int64_t epoch,
                                     std::int64_t seq) {
    GuaranteedStateEventRow e = make_event(id, rule, "a", "high", "2026-04-19T12:00:00Z");
    e.event_type = type;
    e.agent_ns = kResyncBase + ts_s * kResyncSec;
    e.received_ns = kResyncBase + ts_s * kResyncSec;
    if (epoch != 0) {
        e.boot_epoch = epoch;
        e.emit_seq = seq;
    }
    return e;
}

// "<verdict initial> <F when order_uncertain, else -> <epoch>/<emit_seq>" of the census row of
// agent "a" and the rule ("-/-" = an unpaired verdict), or "absent" when the row does not exist.
std::string resync_row(const std::string& dsn, const std::string& rule) {
    const std::string v = query_scalar(
        dsn, "SELECT upper(left(state, 1)) || ' ' || CASE WHEN order_uncertain THEN 'F' ELSE '-' "
             "END || ' ' || COALESCE(boot_epoch::text, '-') || '/' || COALESCE(emit_seq::text, "
             "'-') FROM guaranteed_state_store.guardian_agent_rule_status WHERE agent_id = 'a' "
             "AND rule_id = '" + rule + "'");
    return v.empty() ? "absent" : v;
}

// Models the server's census state being lost while the agent keeps running: the census row goes,
// and optionally the agent's pair clock with it (a database restored from before the agent first
// reported).
void lose_census_state(const std::string& dsn, const std::string& rule, bool also_pair_clock) {
    exec_sql(dsn, "DELETE FROM guaranteed_state_store.guardian_agent_rule_status WHERE agent_id = "
                  "'a' AND rule_id = '" + rule + "'");
    if (also_pair_clock)
        exec_sql(dsn, "DELETE FROM guaranteed_state_store.guardian_agent_order WHERE agent_id = "
                      "'a'");
}

} // namespace

TEST_CASE("GuaranteedStateStore #5718: a lost census row is written again by a paired "
          "guard.compliant with a higher pair",
          "[pg][guaranteed_state_store][db][census][5718]") {
    for (const bool also_pair_clock : {false, true}) {
        INFO("pair clock lost too: " << also_pair_clock);
        YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
        create_rules(store, {"r1"});

        // The verdict the server held before the loss: drifted at pair 5/1.
        REQUIRE(store.insert_event_classified(resync_event("e1", "r1", "drift.detected", 1, 5, 1))
                    .outcome == EventInsertOutcome::Inserted);
        REQUIRE(resync_row(db.dsn(), "r1") == "D - 5/1");

        lose_census_state(db.dsn(), "r1", also_pair_clock);
        REQUIRE(resync_row(db.dsn(), "r1") == "absent");

        // The resync verdict: the same epoch, a higher sequence.
        REQUIRE(store.insert_event_classified(resync_event("e2", "r1", "guard.compliant", 2, 5, 2))
                    .outcome == EventInsertOutcome::Inserted);
        CHECK(resync_row(db.dsn(), "r1") == "C - 5/2");
    }
}

TEST_CASE("GuaranteedStateStore #5718: a lost census row is written again by a paired "
          "drift.detected with a higher pair",
          "[pg][guaranteed_state_store][db][census][5718]") {
    for (const bool also_pair_clock : {false, true}) {
        INFO("pair clock lost too: " << also_pair_clock);
        YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
        create_rules(store, {"r1"});

        REQUIRE(store.insert_event_classified(resync_event("e1", "r1", "guard.compliant", 1, 5, 1))
                    .outcome == EventInsertOutcome::Inserted);
        REQUIRE(resync_row(db.dsn(), "r1") == "C - 5/1");

        lose_census_state(db.dsn(), "r1", also_pair_clock);
        REQUIRE(resync_row(db.dsn(), "r1") == "absent");

        REQUIRE(store.insert_event_classified(resync_event("e2", "r1", "drift.detected", 2, 5, 2))
                    .outcome == EventInsertOutcome::Inserted);
        CHECK(resync_row(db.dsn(), "r1") == "D - 5/2");
    }
}

TEST_CASE("GuaranteedStateStore #5718: a row holding an older pair of the same epoch and the "
          "opposite verdict is replaced by the resync verdict",
          "[pg][guaranteed_state_store][db][census][5718]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    create_rules(store, {"r1"});

    // Drifted at 5/1, then compliant at 5/2, then drifted again at 5/3: each is the opposite
    // verdict of the row it replaces and carries the next sequence of the same epoch.
    REQUIRE(store.insert_event_classified(resync_event("e1", "r1", "drift.detected", 1, 5, 1))
                .outcome == EventInsertOutcome::Inserted);
    REQUIRE(resync_row(db.dsn(), "r1") == "D - 5/1");
    REQUIRE(store.insert_event_classified(resync_event("e2", "r1", "guard.compliant", 2, 5, 2))
                .outcome == EventInsertOutcome::Inserted);
    CHECK(resync_row(db.dsn(), "r1") == "C - 5/2");
    REQUIRE(store.insert_event_classified(resync_event("e3", "r1", "drift.detected", 3, 5, 3))
                .outcome == EventInsertOutcome::Inserted);
    CHECK(resync_row(db.dsn(), "r1") == "D - 5/3");
}

TEST_CASE("GuaranteedStateStore #5718: a row of an older epoch is replaced by a verdict of a "
          "higher epoch, whatever its sequence",
          "[pg][guaranteed_state_store][db][census][5718]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    create_rules(store, {"r1"});

    REQUIRE(store.insert_event_classified(resync_event("e1", "r1", "drift.detected", 1, 5, 90))
                .outcome == EventInsertOutcome::Inserted);
    REQUIRE(resync_row(db.dsn(), "r1") == "D - 5/90");
    // The agent restarted: epoch 6, sequence restarts at 1, far below the old row's 90.
    REQUIRE(store.insert_event_classified(resync_event("e2", "r1", "guard.compliant", 2, 6, 1))
                .outcome == EventInsertOutcome::Inserted);
    CHECK(resync_row(db.dsn(), "r1") == "C - 6/1");
}

TEST_CASE("GuaranteedStateStore #5718: a straggler below the row's sequence in the same epoch "
          "is refused and the row is flagged",
          "[pg][guaranteed_state_store][db][census][5718]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    create_rules(store, {"r1"});

    REQUIRE(store.insert_event_classified(resync_event("e1", "r1", "guard.compliant", 1, 5, 5))
                .outcome == EventInsertOutcome::Inserted);
    REQUIRE(resync_row(db.dsn(), "r1") == "C - 5/5");
    // An older verdict (sequence 3) arriving after sequence 5, while the agent's pair clock is
    // fresh: it must not replace the newer verdict, and the row says its order is in doubt.
    REQUIRE(store.insert_event_classified(resync_event("e2", "r1", "drift.detected", 2, 5, 3))
                .outcome == EventInsertOutcome::Inserted);
    CHECK(resync_row(db.dsn(), "r1") == "C F 5/5");
}

TEST_CASE("GuaranteedStateStore #5718: an unpaired event over a fresh paired row is held, not "
          "applied (the epoch-0 limit)",
          "[pg][guaranteed_state_store][db][census][5718]") {
    YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    create_rules(store, {"r1"});

    REQUIRE(store.insert_event_classified(resync_event("e1", "r1", "guard.compliant", 1, 5, 2))
                .outcome == EventInsertOutcome::Inserted);
    REQUIRE(resync_row(db.dsn(), "r1") == "C - 5/2");
    // The same agent, a moment later, sends a drift verdict with no pair (epoch 0). While the
    // agent's pair clock is fresh the paired verdict stands. A resync verdict that arrived
    // unpaired could therefore not replace a fresh paired row.
    REQUIRE(store.insert_event_classified(resync_event("e2", "r1", "drift.detected", 2, 0, 0))
                .outcome == EventInsertOutcome::Inserted);
    CHECK(resync_row(db.dsn(), "r1") == "C F 5/2");
}

// The runbook's verify step reads `updated_at`: a healthy rule whose resync verdict says the same
// thing as the row (compliant over compliant, drifted over drifted) must still be applied at a
// higher pair, or the row would never show that the agent answered. YUZU_CENSUS_PAIR_APPLY_ has
// no state-equality term, so it is. An equal or lower pair of the same state is refused.
namespace {

// The stored `updated_at` text of the census row of agent "a" and the rule.
std::string resync_updated_at(const std::string& dsn, const std::string& rule) {
    return query_scalar(dsn, "SELECT updated_at FROM "
                             "guaranteed_state_store.guardian_agent_rule_status WHERE agent_id = "
                             "'a' AND rule_id = '" + rule + "'");
}

GuaranteedStateEventRow resync_event_at(const std::string& id, const std::string& rule,
                                        const char* type, std::int64_t ts_s, std::int64_t epoch,
                                        std::int64_t seq, const char* iso) {
    GuaranteedStateEventRow e = resync_event(id, rule, type, ts_s, epoch, seq);
    e.timestamp = iso;
    return e;
}

} // namespace

TEST_CASE("GuaranteedStateStore #5718: a same-state resync verdict at a higher pair is applied "
          "and updated_at advances; an equal or lower pair of the same state is refused",
          "[pg][guaranteed_state_store][db][census][5718]") {
    struct Variant {
        const char* type;
        const char* state_initial;
    };
    for (const Variant v : {Variant{"guard.compliant", "C"}, Variant{"drift.detected", "D"}}) {
        INFO("verdict: " << v.type);
        YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
        create_rules(store, {"r1"});
        const std::string tag = v.state_initial;

        // The row already holds this verdict at pair 5/2.
        REQUIRE(store.insert_event_classified(
                            resync_event_at("e1", "r1", v.type, 2, 5, 2, "2026-04-19T12:00:00Z"))
                    .outcome == EventInsertOutcome::Inserted);
        REQUIRE(resync_row(db.dsn(), "r1") == tag + " - 5/2");
        const std::string t0 = resync_updated_at(db.dsn(), "r1");
        REQUIRE(t0 == "2026-04-19T12:00:00Z");

        // Control: the same verdict at a LOWER pair (5/1) is a straggler. Refused: the pair and
        // updated_at stay, and the row says its order is in doubt.
        REQUIRE(store.insert_event_classified(
                            resync_event_at("e2", "r1", v.type, 3, 5, 1, "2026-04-19T12:05:00Z"))
                    .outcome == EventInsertOutcome::Inserted);
        CHECK(resync_row(db.dsn(), "r1") == tag + " F 5/2");
        CHECK(resync_updated_at(db.dsn(), "r1") == t0);

        // Control: the same verdict at an EQUAL pair (5/2) from a different event is refused:
        // the pair and updated_at stay.
        REQUIRE(store.insert_event_classified(
                            resync_event_at("e3", "r1", v.type, 4, 5, 2, "2026-04-19T12:06:00Z"))
                    .outcome == EventInsertOutcome::Inserted);
        CHECK(resync_row(db.dsn(), "r1").substr(0, 1) == tag);
        CHECK(resync_row(db.dsn(), "r1").substr(4) == "5/2");
        CHECK(resync_updated_at(db.dsn(), "r1") == t0);

        // The resync verdict: the same state at a HIGHER pair (5/3) in the same epoch. Applied:
        // the pair moves and updated_at advances to the new event's time. The state is unchanged.
        REQUIRE(store.insert_event_classified(
                            resync_event_at("e4", "r1", v.type, 5, 5, 3, "2026-04-19T12:10:00Z"))
                    .outcome == EventInsertOutcome::Inserted);
        CHECK(resync_row(db.dsn(), "r1").substr(0, 1) == tag);
        CHECK(resync_row(db.dsn(), "r1").substr(4) == "5/3");
        CHECK(resync_updated_at(db.dsn(), "r1") == "2026-04-19T12:10:00Z");
    }
}

TEST_CASE("GuaranteedStateStore #5718: a same-state resync verdict of a higher epoch is applied "
          "and updated_at advances",
          "[pg][guaranteed_state_store][db][census][5718]") {
    for (const char* type : {"guard.compliant", "drift.detected"}) {
        INFO("verdict: " << type);
        YUZU_REQUIRE_PG_DB_TPL(db, guardianstate_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        GuaranteedStateStore store(pool);
        REQUIRE(store.is_open());
        create_rules(store, {"r1"});
        const std::string tag = std::string(1, type[0] == 'g' ? 'C' : 'D');

        REQUIRE(store.insert_event_classified(
                            resync_event_at("e1", "r1", type, 1, 5, 90, "2026-04-19T12:00:00Z"))
                    .outcome == EventInsertOutcome::Inserted);
        REQUIRE(resync_row(db.dsn(), "r1") == tag + " - 5/90");
        // The agent restarted (epoch 6, sequence 1) and its resync repeats the same verdict.
        REQUIRE(store.insert_event_classified(
                            resync_event_at("e2", "r1", type, 2, 6, 1, "2026-04-19T12:10:00Z"))
                    .outcome == EventInsertOutcome::Inserted);
        CHECK(resync_row(db.dsn(), "r1") == tag + " - 6/1");
        CHECK(resync_updated_at(db.dsn(), "r1") == "2026-04-19T12:10:00Z");
    }
}
