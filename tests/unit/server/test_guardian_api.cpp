/**
 * test_guardian_api.cpp — the NINTH per-family in-process API seam for the
 * presentation/core/engine split (ADR-0031, WS-A4). `LocalGuardianApi`
 * (guardian_api.cpp) is a thin wrap of `GuaranteedStateStore::list_rules`/
 * `get_rule`/`query_events` and the five shared `guardian_model.hpp`
 * functions — each wrapped call's own behaviour is already covered by
 * `test_guaranteed_state_store.cpp`/`test_baseline_store.cpp` (the store
 * layer) and `test_guardian_routes.cpp`/`test_rest_guaranteed_state.cpp`
 * (the model-function computation), so this file proves only the WIRING:
 * that the seam forwards each call unmodified and returns the underlying
 * result unmodified, through the public `GuardianApi` interface —
 * `LocalGuardianApi` is deliberately private to guardian_api.cpp, so this
 * file uses only `make_local_guardian_api`, matching how a real
 * presentation/MCP caller will use it.
 */

#include "guardian_api_local.hpp"
#include "guardian_model.hpp" // guardian_online_scope
#include "guardian_ingest.hpp"
#include "guardian_order_json.hpp"

#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "test_events_table_lock.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <libpq-fe.h>

#include <format>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using yuzu::server::BaselineStore;
using yuzu::server::GuaranteedStateEventQuery;
using yuzu::server::GuaranteedStateEventRow;
using yuzu::server::GuaranteedStateRuleRow;
using yuzu::server::GuaranteedStateStore;
using yuzu::server::GuardianReadFault;
using yuzu::server::make_local_guardian_api;
using yuzu::server::pg::PgPool;

namespace {

// #7553: for cases that do not care who is online: nobody is, so `errored_rules` reads 0.
std::optional<std::vector<std::string>> no_online_agents() {
    return std::vector<std::string>{};
}

// Pre-migrated templates (see PgTestTemplate in test_helpers.hpp) — SAME
// shared keys ("guardianstate"/"baselinestore") and setup-callback shape as
// test_guaranteed_state_store.cpp / test_baseline_store.cpp /
// test_rest_guaranteed_state.cpp, so the shared-key replay verification
// passes rather than failing on a divergent setup callback for the same key.
// GuaranteedStateStore and BaselineStore are independent schemas — SEPARATE
// clones/pools, mirroring test_rest_guaranteed_state.cpp's RestGsHarness.
yuzu::test::PgTestTemplate guardianstate_tpl{"guardianstate", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardianstate template: store failed to migrate");
}};

yuzu::test::PgTestTemplate baselinestore_tpl{"baselinestore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    BaselineStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("baselinestore template: store failed to migrate");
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
    r.created_at = "2026-04-19T12:00:00Z";
    r.updated_at = "2026-04-19T12:00:00Z";
    r.created_by = "alice";
    r.updated_by = "alice";
    return r;
}

GuaranteedStateEventRow make_event(std::string event_id, std::string rule_id,
                                   std::string agent_id) {
    GuaranteedStateEventRow e;
    e.event_id = std::move(event_id);
    e.rule_id = std::move(rule_id);
    e.agent_id = std::move(agent_id);
    e.event_type = "drift.detected";
    e.severity = "high";
    e.guard_type = "registry";
    e.guard_category = "event";
    e.timestamp = "2026-04-19T12:00:00Z";
    return e;
}

// ── #7217 helpers: raw rows, a deployed Baseline, and a table lock for the timeout arm ──

constexpr const char* kGsSchema = "guaranteed_state_store";

void exec_sql(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

// A retained pending event with NO census row: written raw so nothing projects it.
void raw_pending(const std::string& dsn, const std::string& agent, const std::string& rule) {
    exec_sql(dsn, std::format("INSERT INTO {}.guaranteed_state_events (event_id, rule_id, agent_id, "
                              "event_type, severity, timestamp, proj_key, projection_pending) "
                              "VALUES ('up-{}-{}', '{}', '{}', 'guard.compliant', 'high', 't', 100, "
                              "true)",
                              kGsSchema, agent, rule, rule, agent));
}

// The census row a repair would have written for the pair (idempotent).
void raw_census(const std::string& dsn, const std::string& agent, const std::string& rule) {
    exec_sql(dsn, std::format("INSERT INTO {}.guardian_agent_rule_status (agent_id, rule_id, state, "
                              "updated_at) VALUES ('{}', '{}', 'compliant', 't') "
                              "ON CONFLICT (agent_id, rule_id) DO NOTHING",
                              kGsSchema, agent, rule));
}

// Create a deployed Baseline whose snapshot is exactly `member_rule_ids`.
void make_deployed_baseline(BaselineStore& baseline_store, const std::string& name,
                            const std::vector<std::string>& member_rule_ids) {
    yuzu::server::Baseline b;
    b.name = name;
    auto bid = baseline_store.create_baseline(b);
    REQUIRE(bid.has_value());
    REQUIRE(baseline_store.set_members(*bid, member_rule_ids).has_value());
    auto deployed = *baseline_store.get_baseline(*bid);
    std::string snap = "[";
    for (std::size_t i = 0; i < member_rule_ids.size(); ++i)
        snap += (i ? ",\"" : "\"") + member_rule_ids[i] + "\"";
    snap += "]";
    deployed.deployed_snapshot = snap;
    deployed.lifecycle = yuzu::server::kBaselineDeployed;
    REQUIRE(baseline_store.update_baseline(deployed).has_value());
}

} // namespace

TEST_CASE("GuardianApi::list_rules: forwards an empty catalogue and returns an honest-empty result",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    auto rows = api->list_rules();
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
}

TEST_CASE("GuardianApi::list_rules / get_rule: a created rule round-trips unmodified through the seam",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    REQUIRE(store.create_rule(make_rule("rule-1", "match-me")).has_value());

    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    auto rows = api->list_rules();
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK(rows->at(0).name == "match-me");

    auto found = api->get_rule("rule-1");
    REQUIRE(found.has_value());
    REQUIRE(found->has_value());
    CHECK((*found)->name == "match-me");

    // get_rule is three-state (ADR-0038): a genuinely-absent id is a
    // non-nullopt-carrying, but empty-valued, success — never an error.
    auto missing = api->get_rule("does-not-exist");
    REQUIRE(missing.has_value());
    CHECK_FALSE(missing->has_value());
}

TEST_CASE("GuardianApi::status: forwards the fleet rollup unmodified on an empty catalogue",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    auto rollup = api->status(std::nullopt);
    REQUIRE(rollup.has_value());
    CHECK(rollup->total_rules == 0);
    CHECK(rollup->errored_rules == 0);
}

TEST_CASE("GuardianApi::agent_status / device_guards: an agent with no census rows is an honest "
          "all-zero result, not an error",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    auto agent_status = api->agent_status("no-such-agent");
    REQUIRE(agent_status.has_value());
    CHECK(agent_status->total_rules == 0);

    GuardianReadFault fault = GuardianReadFault::kTransient; // non-default: a no-op wrap cannot fake kNone
    auto guards = api->device_guards("no-such-agent", &fault);
    CHECK(fault == GuardianReadFault::kNone);
    REQUIRE(guards.has_value());
    CHECK(guards->guards.empty());
    CHECK(guards->unrepresented_pending_guards == 0);
    CHECK(guards->unrepresented_pending_rule_ids.empty());
}

TEST_CASE("GuardianApi::rule_status: an unknown rule_id is an honest empty census, not an error",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    auto rows = api->rule_status("does-not-exist");
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
}

TEST_CASE("GuardianApi::device_compliance: an unknown baseline name is a genuine miss "
          "(store_degraded stays false), not a store fault",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    bool store_degraded = true; // pre-seed non-default so a no-op wrap can't fake false
    bool pii_access_began = true;
    GuardianReadFault fault = GuardianReadFault::kTransient;
    auto rollup = api->device_compliance("No Such Baseline", "agent-1", &store_degraded,
                                         &pii_access_began, &fault);
    CHECK_FALSE(rollup.has_value());
    CHECK_FALSE(store_degraded);
    CHECK(fault == GuardianReadFault::kNone); // a genuine miss is not a fault of any kind
}

TEST_CASE("GuardianApi::list_events: forwards an empty, plain-vector, non-optional result — the "
          "ADR-0038 \"deferred widening\" asymmetry this seam preserves verbatim",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    std::vector<GuaranteedStateEventRow> rows = api->list_events(GuaranteedStateEventQuery{});
    CHECK(rows.empty());
}

TEST_CASE("GuardianApi::list_events: a real event round-trips unmodified through the seam",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    REQUIRE(store.insert_event(make_event("evt-1", "rule-1", "agent-1")).has_value());

    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    auto rows = api->list_events(GuaranteedStateEventQuery{});
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].event_id == "evt-1");
    CHECK(rows[0].rule_id == "rule-1");
    CHECK(rows[0].agent_id == "agent-1");
}

TEST_CASE("GuardianApi: a null baseline_store degrades ONLY device_compliance — the other seven "
          "methods need no baseline_store at all and stay fully functional",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    REQUIRE(store.create_rule(make_rule("rule-1", "match-me")).has_value());
    REQUIRE(store.insert_event(make_event("evt-1", "rule-1", "agent-1")).has_value());

    auto api = make_local_guardian_api(&store, /*baseline_store=*/nullptr, no_online_agents);

    // All seven store-only methods, each asserted functional — a stray
    // baseline_store null-check added to any one of them fails here.
    auto rows = api->list_rules();
    REQUIRE(rows.has_value());
    CHECK(rows->size() == 1);

    auto found = api->get_rule("rule-1");
    REQUIRE(found.has_value());
    CHECK(found->has_value());

    CHECK(api->status(std::nullopt).has_value());
    CHECK(api->agent_status("agent-1").has_value());
    CHECK(api->rule_status("rule-1").has_value());
    GuardianReadFault guards_fault = GuardianReadFault::kTransient;
    CHECK(api->device_guards("agent-1", &guards_fault).has_value());
    CHECK(guards_fault == GuardianReadFault::kNone);
    CHECK(api->list_events(GuaranteedStateEventQuery{}).size() == 1);

    bool store_degraded = false;
    bool pii_access_began = true; // pre-seed non-default so a no-op wrap can't fake false
    GuardianReadFault fault = GuardianReadFault::kNone;
    auto rollup = api->device_compliance("Any Baseline", "agent-1", &store_degraded,
                                         &pii_access_began, &fault);
    CHECK_FALSE(rollup.has_value());
    CHECK(store_degraded);
    CHECK_FALSE(pii_access_began);
    CHECK(fault == GuardianReadFault::kTransient);
}

TEST_CASE("GuardianApi: a null guaranteed_state_store degrades every method to its own "
          "unavailable shape (unexpected / nullopt / empty vector)",
          "[guardian_api]") {
    auto api = make_local_guardian_api(/*store=*/nullptr, /*baseline_store=*/nullptr, no_online_agents);

    CHECK_FALSE(api->list_rules().has_value());
    CHECK_FALSE(api->get_rule("any").has_value());
    CHECK_FALSE(api->status(std::nullopt).has_value());
    CHECK_FALSE(api->agent_status("any").has_value());
    CHECK_FALSE(api->rule_status("any").has_value());
    GuardianReadFault fault = GuardianReadFault::kNone;
    CHECK_FALSE(api->device_guards("any", &fault).has_value());
    CHECK(fault == GuardianReadFault::kTransient);
    CHECK(api->list_events(GuaranteedStateEventQuery{}).empty());

    bool store_degraded = false;
    bool pii_access_began = true;
    fault = GuardianReadFault::kNone;
    CHECK_FALSE(api->device_compliance("any", "any", &store_degraded, &pii_access_began, &fault)
                    .has_value());
    CHECK(store_degraded);
    CHECK_FALSE(pii_access_began);
    CHECK(fault == GuardianReadFault::kTransient);
}

TEST_CASE("GuardianApi: a null guaranteed_state_store with a LIVE baseline_store still degrades "
          "device_compliance — it needs both stores",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};

    auto api = make_local_guardian_api(/*store=*/nullptr, &baseline_store, no_online_agents);

    bool store_degraded = false;
    bool pii_access_began = true; // pre-seed non-default so a no-op wrap can't fake false
    GuardianReadFault fault = GuardianReadFault::kNone;
    auto rollup = api->device_compliance("Any Baseline", "agent-1", &store_degraded,
                                         &pii_access_began, &fault);
    CHECK_FALSE(rollup.has_value());
    CHECK(store_degraded);
    CHECK_FALSE(pii_access_began);
    CHECK(fault == GuardianReadFault::kTransient);
}

// ── #7217: read order and degrade kinds ──────────────────────────────────────

// The unrepresented read is issued BEFORE the census read (#7217). The fault seam fires at
// the start of the unrepresented read, so a side effect there that writes the pair's census row
// lands between "before the unrepresented read" and "before the census read" only if the census
// read comes AFTER it: census-first would read no row, then the repair would make the pair
// represented, and the pair would be in NEITHER category.
TEST_CASE("GuardianApi::device_guards: the unrepresented read precedes the census read, so a pair "
          "repaired in between is in guards[] and never in neither",
          "[pg][guardian_api][ordering]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    REQUIRE(store.create_rule(make_rule("r1", "Guard one")).has_value());
    raw_pending(gs_db.dsn(), "agent-1", "r1");
    const std::string dsn = gs_db.dsn();
    store.set_unrepresented_pending_fault_for_test([dsn] {
        raw_census(dsn, "agent-1", "r1"); // the repair
        return false;                      // not a fault: the read proceeds
    });
    auto api = make_local_guardian_api(&store, /*baseline_store=*/nullptr, no_online_agents);

    GuardianReadFault fault = GuardianReadFault::kTransient;
    auto report = api->device_guards("agent-1", &fault);
    REQUIRE(report.has_value());
    CHECK(fault == GuardianReadFault::kNone);
    REQUIRE(report->guards.size() == 1);
    CHECK(report->guards[0].rule_id == "r1");
    CHECK(report->unrepresented_pending_guards == 0); // the pair is now represented
    CHECK(report->unrepresented_pending_rule_ids.empty());
}

TEST_CASE("GuardianApi::device_compliance: the unrepresented read precedes the census read, so a "
          "pair repaired in between is in guards[] and never in neither",
          "[pg][guardian_api][ordering]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    REQUIRE(store.create_rule(make_rule("r1", "Guard one")).has_value());
    make_deployed_baseline(baseline_store, "B", {"r1"});
    raw_pending(gs_db.dsn(), "agent-1", "r1");
    const std::string dsn = gs_db.dsn();
    store.set_unrepresented_pending_fault_for_test([dsn] {
        raw_census(dsn, "agent-1", "r1");
        return false;
    });
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    bool store_degraded = true;
    bool pii_access_began = false;
    GuardianReadFault fault = GuardianReadFault::kTransient;
    auto rollup = api->device_compliance("B", "agent-1", &store_degraded, &pii_access_began, &fault);
    REQUIRE(rollup.has_value());
    CHECK_FALSE(store_degraded);
    CHECK(fault == GuardianReadFault::kNone);
    CHECK(rollup->total_guards == 1);
    REQUIRE(rollup->guards.size() == 1);
    CHECK(rollup->guards[0].rule_id == "r1");
    CHECK(rollup->unrepresented_pending_guards == 0);
}

TEST_CASE("GuardianApi: a failed unrepresented read is kTransient on both reads, and the compliance "
          "audit obligation (pii_access_began) is unchanged",
          "[pg][guardian_api][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    REQUIRE(store.create_rule(make_rule("r1", "Guard one")).has_value());
    make_deployed_baseline(baseline_store, "B", {"r1"});
    store.set_unrepresented_pending_fault_for_test([] { return true; });
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    GuardianReadFault fault = GuardianReadFault::kNone;
    CHECK_FALSE(api->device_guards("agent-1", &fault).has_value());
    CHECK(fault == GuardianReadFault::kTransient);

    bool store_degraded = false;
    bool pii_access_began = false;
    fault = GuardianReadFault::kNone;
    CHECK_FALSE(api->device_compliance("B", "agent-1", &store_degraded, &pii_access_began, &fault)
                    .has_value());
    CHECK(store_degraded);
    CHECK(pii_access_began); // the Baseline was found before the failed read: audit "failure"
    CHECK(fault == GuardianReadFault::kTransient);

    // A null fault pointer is tolerated (the degrade is still reported through the other signals).
    CHECK_FALSE(api->device_guards("agent-1", nullptr).has_value());
    store_degraded = false;
    CHECK_FALSE(
        api->device_compliance("B", "agent-1", &store_degraded, &pii_access_began, nullptr)
            .has_value());
    CHECK(store_degraded);
}

// SQLSTATE 57014 end to end through the model and the seam: the table lock holds the read past a
// 50 ms budget. The lock is released afterwards and the same store answers a follow-up read, so the
// timeout leaves the pool intact.
TEST_CASE("GuardianApi: a statement timeout of the unrepresented read is kStatementTimeout on both "
          "reads, then the store recovers",
          "[pg][guardian_api][fault][timeout]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    REQUIRE(store.create_rule(make_rule("r1", "Guard one")).has_value());
    make_deployed_baseline(baseline_store, "B", {"r1"});
    store.set_unrepresented_pending_timeout_ms_for_test(50);
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    {
        yuzu::test::EventsTableLock lock{gs_db.dsn()};

        GuardianReadFault fault = GuardianReadFault::kNone;
        CHECK_FALSE(api->device_guards("agent-1", &fault).has_value());
        CHECK(fault == GuardianReadFault::kStatementTimeout);

        bool store_degraded = false;
        bool pii_access_began = false;
        fault = GuardianReadFault::kNone;
        CHECK_FALSE(
            api->device_compliance("B", "agent-1", &store_degraded, &pii_access_began, &fault)
                .has_value());
        CHECK(store_degraded);
        CHECK(pii_access_began);
        CHECK(fault == GuardianReadFault::kStatementTimeout);
    } // lock released

    // Restore the production budget before the follow-up read.
    store.set_unrepresented_pending_timeout_ms_for_test(5000);
    GuardianReadFault fault = GuardianReadFault::kTransient;
    auto report = api->device_guards("agent-1", &fault);
    REQUIRE(report.has_value());
    CHECK(fault == GuardianReadFault::kNone);
}

// ── UP-14 server PR A5a: the stored per-agent ordering state on the device view, the fleet rollup
// and the sweep gauge. The seam forwards the store's reads (`agent_order_for_agent`,
// `unordered_agents`); what is pinned here is the wiring, the scope, the cap, the degrade and the
// shared JSON rendering. ──

namespace {

using yuzu::server::GuardianAgentOrder;
using yuzu::server::kUnorderedAgentIdCap;

// One census-bearing event for (agent, "r1"). `pair` set = a paired event, unset = unpaired. `n`
// makes the event id and the agent stamp unique so every call is a first delivery.
void send_event(GuaranteedStateStore& store, int n, const std::string& agent,
                std::optional<std::pair<std::int64_t, std::int64_t>> pair = std::nullopt) {
    GuaranteedStateEventRow e = make_event("ord-" + std::to_string(n), "r1", agent);
    e.agent_ns = yuzu::test::iso8601_to_ns("2026-04-19T12:00:00Z") + n * 1'000'000'000LL;
    if (pair) {
        e.boot_epoch = pair->first;
        e.emit_seq = pair->second;
    }
    const auto r = store.insert_event_classified(e);
    REQUIRE(r.outcome == yuzu::server::EventInsertOutcome::Inserted);
}

} // namespace

TEST_CASE("guardian order json: every key is present, unset columns are null and "
          "currently_unordered follows the pair clock",
          "[guardian_api][ordering][pair]") {
    using yuzu::server::render_guardian_agent_order_json;
    GuardianAgentOrder o;
    o.agent_id = "a";

    SECTION("a row with nothing set renders nulls, zero counters and not unordered") {
        const auto j = nlohmann::json::parse(render_guardian_agent_order_json(o));
        for (const char* k : {"epoch", "emit_seq_hwm", "epoch_recv_ns", "retired_epoch",
                              "unpaired_recv_ns"}) {
            INFO(k);
            REQUIRE(j.contains(k));
            CHECK(j[k].is_null());
        }
        for (const char* k : {"unpaired_events", "unpaired_held", "pair_regressions",
                              "pair_stragglers", "pair_recoveries", "pair_duplicates",
                              "retired_events"}) {
            INFO(k);
            REQUIRE(j.contains(k));
            CHECK(j[k] == 0);
        }
        REQUIRE(j.contains("currently_unordered"));
        CHECK(j["currently_unordered"] == false);
        CHECK(j.size() == 13);
    }
    SECTION("every column maps to its own key") {
        o.epoch = 5;
        o.emit_seq_hwm = 10;
        o.epoch_recv_ns = 1'700'000'000'000'000'000LL;
        o.retired_epoch = 3;
        o.unpaired_recv_ns = 1'700'000'000'000'000'001LL;
        o.unpaired_events = 1;
        o.unpaired_held = 2;
        o.pair_regressions = 3;
        o.pair_stragglers = 4;
        o.pair_recoveries = 5;
        o.pair_duplicates = 6;
        o.retired_events = 7;
        o.currently_unordered = true; // the store decides it; the helper renders it
        const auto j = nlohmann::json::parse(render_guardian_agent_order_json(o));
        CHECK(j["epoch"] == 5);
        CHECK(j["emit_seq_hwm"] == 10);
        CHECK(j["epoch_recv_ns"].get<std::int64_t>() == 1'700'000'000'000'000'000LL);
        CHECK(j["retired_epoch"] == 3);
        CHECK(j["unpaired_recv_ns"].get<std::int64_t>() == 1'700'000'000'000'000'001LL);
        CHECK(j["unpaired_events"] == 1);
        CHECK(j["unpaired_held"] == 2);
        CHECK(j["pair_regressions"] == 3);
        CHECK(j["pair_stragglers"] == 4);
        CHECK(j["pair_recoveries"] == 5);
        CHECK(j["pair_duplicates"] == 6);
        CHECK(j["retired_events"] == 7);
        CHECK(j["currently_unordered"] == true); // unpaired later than the clock
    }
    SECTION("currently_unordered is rendered as the store set it, whatever the times say") {
        // The predicate (strict comparison, a NULL clock reading 0, the future-clock arm) is SQL
        // only; its cases are in test_census_pair_order.cpp. The helper derives nothing.
        o.unpaired_recv_ns = 100;
        CHECK(nlohmann::json::parse(render_guardian_agent_order_json(o))["currently_unordered"] ==
              false); // times that look unordered, flag unset
        o.epoch_recv_ns = 101;
        o.currently_unordered = true;
        CHECK(nlohmann::json::parse(render_guardian_agent_order_json(o))["currently_unordered"] ==
              true); // times that look ordered, flag set
        o.currently_unordered = false;
        CHECK(nlohmann::json::parse(render_guardian_agent_order_json(o))["currently_unordered"] ==
              false);
        o.unpaired_recv_ns.reset();
        CHECK(nlohmann::json::parse(render_guardian_agent_order_json(o))["currently_unordered"] ==
              false);
    }
}

TEST_CASE("GuardianApi::device_guards: the ordering block is the agent's order row, null when the "
          "agent has none",
          "[pg][guardian_api][ordering][pair]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    REQUIRE(store.create_rule(make_rule("r1", "Guard one")).has_value());
    send_event(store, 1, "unpaired-only");
    send_event(store, 2, "paired-only", std::pair<std::int64_t, std::int64_t>{5, 10});
    send_event(store, 3, "paired-then-unpaired", std::pair<std::int64_t, std::int64_t>{5, 10});
    send_event(store, 4, "paired-then-unpaired");
    auto api = make_local_guardian_api(&store, /*baseline_store=*/nullptr, no_online_agents);

    const auto ordering_of = [&](const char* agent) {
        GuardianReadFault fault = GuardianReadFault::kTransient;
        auto report = api->device_guards(agent, &fault);
        REQUIRE(report.has_value());
        CHECK(fault == GuardianReadFault::kNone);
        return report->ordering;
    };

    SECTION("an unpaired agent is currently unordered and has no pair clock") {
        const auto o = ordering_of("unpaired-only");
        REQUIRE(o.has_value());
        CHECK(o->agent_id == "unpaired-only");
        CHECK_FALSE(o->epoch.has_value());
        CHECK_FALSE(o->epoch_recv_ns.has_value());
        CHECK(o->unpaired_recv_ns.has_value());
        CHECK(o->unpaired_events == 1);
        CHECK(o->currently_unordered);
    }
    SECTION("a paired agent is not currently unordered") {
        const auto o = ordering_of("paired-only");
        REQUIRE(o.has_value());
        CHECK(o->epoch == std::optional<std::int64_t>{5});
        CHECK(o->emit_seq_hwm == std::optional<std::int64_t>{10});
        CHECK(o->epoch_recv_ns.has_value());
        CHECK_FALSE(o->unpaired_recv_ns.has_value());
        CHECK(o->unpaired_events == 0);
        CHECK_FALSE(o->currently_unordered);
    }
    SECTION("an unpaired event after the pair clock makes a paired agent unordered again") {
        const auto o = ordering_of("paired-then-unpaired");
        REQUIRE(o.has_value());
        CHECK(o->epoch == std::optional<std::int64_t>{5});
        CHECK(o->unpaired_events == 1);
        CHECK(o->currently_unordered);
    }
    SECTION("an agent with no order row has a null ordering and the read still answers") {
        GuardianReadFault fault = GuardianReadFault::kTransient;
        auto report = api->device_guards("nobody", &fault);
        REQUIRE(report.has_value());
        CHECK(fault == GuardianReadFault::kNone);
        CHECK(report->guards.empty());
        CHECK_FALSE(report->ordering.has_value());
    }
    SECTION("the ordering equals the store's own row") {
        const auto o = ordering_of("paired-then-unpaired");
        const auto row = store.agent_order_for_agent("paired-then-unpaired");
        REQUIRE(row.has_value());
        REQUIRE(row->has_value());
        REQUIRE(o.has_value());
        CHECK(yuzu::server::render_guardian_agent_order_json(*o) ==
              yuzu::server::render_guardian_agent_order_json(**row));
    }
}

TEST_CASE("GuardianApi::status: unordered_agents and its ids are the scoped, capped store read",
          "[pg][guardian_api][ordering][pair]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    REQUIRE(store.create_rule(make_rule("r1", "Guard one")).has_value());
    auto api = make_local_guardian_api(&store, /*baseline_store=*/nullptr, no_online_agents);
    using Scope = std::optional<std::vector<std::string>>;

    SECTION("an empty fleet answers a successful zero") {
        const auto r = api->status(Scope{});
        REQUIRE(r.has_value());
        CHECK(r->unordered_agents == 0);
        CHECK(r->unordered_agent_ids.empty());
    }
    SECTION("only currently-unordered agents count, ids in byte order") {
        send_event(store, 1, "U2");
        send_event(store, 2, "U1");
        send_event(store, 3, "P", std::pair<std::int64_t, std::int64_t>{5, 10});
        const auto r = api->status(Scope{});
        REQUIRE(r.has_value());
        CHECK(r->unordered_agents == 2);
        CHECK(r->unordered_agent_ids == std::vector<std::string>{"U1", "U2"});
    }
    SECTION("a confined scope sees only visible agents, and a hidden one never inflates the count") {
        send_event(store, 1, "VIS");
        send_event(store, 2, "HIDDEN");
        send_event(store, 3, "VIS-PAIRED", std::pair<std::int64_t, std::int64_t>{5, 10});
        const auto r = api->status(Scope{{"VIS", "VIS-PAIRED"}});
        REQUIRE(r.has_value());
        CHECK(r->unordered_agents == 1);
        CHECK(r->unordered_agent_ids == std::vector<std::string>{"VIS"});
        const auto none = api->status(Scope{{"nobody"}});
        REQUIRE(none.has_value());
        CHECK(none->unordered_agents == 0);
        CHECK(none->unordered_agent_ids.empty());
    }
    SECTION("the id list is capped and the count is exact") {
        constexpr int kAgents = 55;
        for (int i = kAgents - 1; i >= 0; --i)
            send_event(store, i + 1, std::format("ag{:03}", i));
        const auto r = api->status(Scope{});
        REQUIRE(r.has_value());
        CHECK(r->unordered_agents == kAgents);
        REQUIRE(r->unordered_agent_ids.size() == kUnorderedAgentIdCap);
        CHECK(r->unordered_agent_ids.front() == "ag000");
        CHECK(r->unordered_agent_ids.back() == "ag049");
    }
}

TEST_CASE("GuardianApi: a failed order read degrades the read, never a silent zero or null",
          "[pg][guardian_api][ordering][pair]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    REQUIRE(store.create_rule(make_rule("r1", "Guard one")).has_value());
    send_event(store, 1, "a");
    auto api = make_local_guardian_api(&store, /*baseline_store=*/nullptr, no_online_agents);
    // Every other read still works; only the order table is gone.
    exec_sql(gs_db.dsn(), "DROP TABLE guaranteed_state_store.guardian_agent_order CASCADE");
    const auto degraded = [&](const char* source) {
        return metrics
            .counter("yuzu_server_guardian_read_degrade_total",
                     {{"reason", "query_error"}, {"source", source}})
            .value();
    };

    using Scope = std::optional<std::vector<std::string>>;
    CHECK_FALSE(api->status(Scope{}).has_value());
    CHECK_FALSE(api->status(Scope{{"a"}}).has_value());
    // An engaged-empty scope is zero without a query (INV-2), so it answers even now.
    const auto empty = api->status(Scope{std::vector<std::string>{}});
    REQUIRE(empty.has_value());
    CHECK(empty->unordered_agents == 0);

    // The request-path rollup read counts on guardian_rules, twice (two failed status calls).
    CHECK(degraded("guardian_rules") == 2);
    CHECK(degraded("guardian_census_device") == 0);
    CHECK(degraded("guardian_census") == 0);

    GuardianReadFault fault = GuardianReadFault::kNone;
    CHECK_FALSE(api->device_guards("a", &fault).has_value());
    CHECK(fault == GuardianReadFault::kTransient);
    // The per-device order read counts on the per-device census source, and neither of the others.
    CHECK(degraded("guardian_census_device") == 1);
    CHECK(degraded("guardian_rules") == 2);
    CHECK(degraded("guardian_census") == 0);
}

TEST_CASE("the unordered-agents gauge is set from a successful read and never from a failed one",
          "[pg][guardian_api][ordering][pair][metrics]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    REQUIRE(store.create_rule(make_rule("r1", "Guard one")).has_value());
    yuzu::MetricsRegistry metrics;
    const auto value = [&] {
        return metrics.gauge(yuzu::server::detail::kGuardianCensusUnorderedAgentsMetric).value();
    };
    const auto sweep = [&] {
        yuzu::server::detail::publish_guardian_census_unordered_gauge(metrics, store);
    };

    send_event(store, 1, "u1");
    send_event(store, 2, "u2");
    send_event(store, 3, "p", std::pair<std::int64_t, std::int64_t>{5, 10});
    sweep();
    CHECK(value() == 2.0);

    // A paired event after the unpaired one clears that agent: the next sweep sees one.
    send_event(store, 4, "u1", std::pair<std::int64_t, std::int64_t>{7, 1});
    sweep();
    CHECK(value() == 1.0);

    // A failed read leaves the previous sample: it is not published as zero. The failure is
    // counted on the gauge's own degrade source, so a frozen gauge is visible, and not on the
    // request path's source.
    store.set_metrics(&metrics);
    exec_sql(gs_db.dsn(), "DROP TABLE guaranteed_state_store.guardian_agent_order CASCADE");
    sweep();
    CHECK(value() == 1.0);
    CHECK(metrics
              .counter("yuzu_server_guardian_read_degrade_total",
                       {{"reason", "query_error"}, {"source", "guardian_census"}})
              .value() == 1);
    CHECK(metrics
              .counter("yuzu_server_guardian_read_degrade_total",
                       {{"reason", "query_error"}, {"source", "guardian_rules"}})
              .value() == 0);
}

TEST_CASE("the unordered-agents gauge is absent until a read answers",
          "[pg][guardian_api][ordering][pair][metrics]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    exec_sql(gs_db.dsn(), "DROP TABLE guaranteed_state_store.guardian_agent_order CASCADE");
    yuzu::MetricsRegistry metrics;
    yuzu::server::detail::publish_guardian_census_unordered_gauge(metrics, store);
    CHECK(metrics.serialize().find(yuzu::server::detail::kGuardianCensusUnorderedAgentsMetric) ==
          std::string::npos);
}

// ── Baseline reads: list_baselines / get_baseline_detail ────────────────────────────────────

namespace {

void raw_census_state(const std::string& dsn, const std::string& agent, const std::string& rule,
                      const std::string& state) {
    exec_sql(dsn, std::format("INSERT INTO {}.guardian_agent_rule_status (agent_id, rule_id, state, "
                              "updated_at) VALUES ('{}', '{}', '{}', 't')",
                              kGsSchema, agent, rule, state));
}

std::string make_baseline(BaselineStore& store, const std::string& name,
                          const std::vector<std::string>& members) {
    yuzu::server::Baseline b;
    b.name = name;
    auto id = store.create_baseline(b);
    REQUIRE(id.has_value());
    REQUIRE(store.set_members(*id, members).has_value());
    return *id;
}

} // namespace

TEST_CASE("GuardianApi::list_baselines: an empty store is a successful empty list",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    auto list = api->list_baselines();
    REQUIRE(list.has_value());
    CHECK(list->items.empty());
    CHECK(list->total == 0);
    CHECK_FALSE(list->truncated);
}

TEST_CASE("GuardianApi::list_baselines: summaries carry member count, drift and assignment counts",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    // A draft, a deployed-and-unchanged baseline, and a deployed baseline whose live members
    // changed after the deploy.
    const auto draft = make_baseline(baseline_store, "c-draft", {"r1", "r2", "r3"});
    make_deployed_baseline(baseline_store, "a-clean", {"r1", "r2"});
    make_deployed_baseline(baseline_store, "b-drifted", {"r1", "r2"});
    auto drifted_id = baseline_store.list_baselines();
    std::string drifted_baseline_id;
    for (const auto& b : drifted_id)
        if (b.name == "b-drifted")
            drifted_baseline_id = b.baseline_id;
    REQUIRE_FALSE(drifted_baseline_id.empty());
    REQUIRE(baseline_store.set_members(drifted_baseline_id, {"r1", "r2", "r3"}).has_value());
    REQUIRE(baseline_store
                .set_assignment(draft, {{"g-in", yuzu::server::kAssignInclude},
                                        {"g-ex1", yuzu::server::kAssignExclude},
                                        {"g-ex2", yuzu::server::kAssignExclude}})
                .has_value());

    auto list = api->list_baselines();
    REQUIRE(list.has_value());
    CHECK(list->total == 3);
    CHECK_FALSE(list->truncated);
    REQUIRE(list->items.size() == 3);
    // ORDER BY name.
    CHECK(list->items[0].name == "a-clean");
    CHECK(list->items[1].name == "b-drifted");
    CHECK(list->items[2].name == "c-draft");

    CHECK(list->items[0].lifecycle == "deployed");
    CHECK(list->items[0].member_count == 2);
    CHECK_FALSE(list->items[0].drifted);

    CHECK(list->items[1].member_count == 3);
    CHECK(list->items[1].drifted);

    CHECK(list->items[2].lifecycle == "draft");
    CHECK(list->items[2].member_count == 3);
    CHECK_FALSE(list->items[2].drifted);
    CHECK(list->items[2].include_group_count == 1);
    CHECK(list->items[2].exclude_group_count == 2);
}

TEST_CASE("GuardianApi::list_baselines: past the cap the list is cut and says so",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    const std::size_t cap = yuzu::server::kGuardianBaselineListCap;
    auto add = [&](std::size_t i) {
        yuzu::server::Baseline b;
        b.name = std::format("bl-{:05}", i);
        REQUIRE(baseline_store.create_baseline(b).has_value());
    };

    // Exactly the cap: every row is returned and nothing is truncated.
    for (std::size_t i = 0; i < cap; ++i)
        add(i);
    {
        auto list = api->list_baselines();
        REQUIRE(list.has_value());
        CHECK(list->total == cap);
        CHECK_FALSE(list->truncated);
        CHECK(list->items.size() == cap);
        CHECK(list->items.back().name == "bl-00499");
    }

    // One past the cap: the cut drops the tail of the name order and says so.
    add(cap);
    auto list = api->list_baselines();
    REQUIRE(list.has_value());
    CHECK(list->total == cap + 1);
    CHECK(list->truncated);
    REQUIRE(list->items.size() == cap);
    CHECK(list->items.front().name == "bl-00000");
    CHECK(list->items.back().name == "bl-00499");
    for (const auto& item : list->items)
        CHECK(item.name != "bl-00500");
}

TEST_CASE("GuardianApi::list_baselines: a degraded read behind the list is an error, never a short list",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    make_baseline(baseline_store, "draft-one", {"r1"});
    make_deployed_baseline(baseline_store, "deployed-one", {"r1"});

    auto breaks = [&](const char* table, const char* renamed) {
        exec_sql(bl_db.dsn(), std::format("ALTER TABLE baseline_store.{} RENAME TO {}", table, renamed));
        auto list = api->list_baselines();
        CHECK_FALSE(list.has_value());
        exec_sql(bl_db.dsn(), std::format("ALTER TABLE baseline_store.{} RENAME TO {}", renamed, table));
    };
    SECTION("the baselines table") { breaks("baselines", "baselines_broken"); }
    SECTION("the assignment table") { breaks("baseline_groups", "groups_broken"); }
    SECTION("the member table (the members of a draft and of a deployed baseline)") {
        breaks("baseline_rules", "rules_broken");
    }

    SECTION("a null baseline store") {
        auto no_baselines = make_local_guardian_api(&store, nullptr, no_online_agents);
        CHECK_FALSE(no_baselines->list_baselines().has_value());
    }
    // Recovers once the schema is back.
    auto ok = api->list_baselines();
    REQUIRE(ok.has_value());
    CHECK(ok->items.size() == 2);
}

TEST_CASE("GuardianApi::list_baselines: with only drafts a degraded member table degrades the list, "
          "never a short list",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    // Drafts only: no row has a snapshot, so no row can be drifted, but every row (a draft
    // included) still reads its members, so a broken member table degrades the whole list.
    make_baseline(baseline_store, "draft-a", {"r1", "r2"});
    make_baseline(baseline_store, "draft-b", {"r1"});

    exec_sql(bl_db.dsn(), "ALTER TABLE baseline_store.baseline_rules RENAME TO rules_broken");
    auto list = api->list_baselines();
    CHECK_FALSE(list.has_value());
    exec_sql(bl_db.dsn(), "ALTER TABLE baseline_store.rules_broken RENAME TO baseline_rules");

    auto ok = api->list_baselines();
    REQUIRE(ok.has_value());
    REQUIRE(ok->items.size() == 2);
    CHECK(ok->items[0].member_count == 2);
    CHECK(ok->items[1].member_count == 1);
}

TEST_CASE("GuardianApi::get_baseline_detail: unknown id is a successful not-found, not an error",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    auto missing = api->get_baseline_detail("does-not-exist");
    REQUIRE(missing.has_value());
    CHECK_FALSE(missing->has_value());
}

TEST_CASE("GuardianApi::get_baseline_detail: members, snapshot, drift, assignment and raw census",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    REQUIRE(store.create_rule(make_rule("rule-1", "Disable SMBv1")).has_value());
    REQUIRE(store.create_rule(make_rule("rule-2", "Lock screen")).has_value());
    REQUIRE(store.create_rule(make_rule("rule-other", "Not in the baseline")).has_value());
    // "rule-gone" is a member whose rule is not in the catalogue.
    make_deployed_baseline(baseline_store, "ws", {"rule-1", "rule-2"});
    std::string id;
    for (const auto& b : baseline_store.list_baselines())
        id = b.baseline_id;
    // Edit after the deploy: add a member (drift) and set an assignment.
    REQUIRE(baseline_store.set_members(id, {"rule-1", "rule-2", "rule-gone"}).has_value());
    REQUIRE(baseline_store
                .set_assignment(id, {{"g-in", yuzu::server::kAssignInclude},
                                     {"g-ex", yuzu::server::kAssignExclude}})
                .has_value());

    raw_census_state(gs_db.dsn(), "agent-a", "rule-1", "compliant");
    raw_census_state(gs_db.dsn(), "agent-b", "rule-1", "drifted");
    raw_census_state(gs_db.dsn(), "agent-a", "rule-2", "errored");
    raw_census_state(gs_db.dsn(), "agent-a", "rule-other", "compliant"); // not a member

    auto got = api->get_baseline_detail(id);
    REQUIRE(got.has_value());
    REQUIRE(got->has_value());
    const auto& d = **got;

    CHECK(d.summary.name == "ws");
    CHECK(d.summary.lifecycle == "deployed");
    CHECK(d.summary.member_count == 3);
    CHECK(d.summary.drifted);
    CHECK(d.deployed_snapshot_members == std::vector<std::string>{"rule-1", "rule-2"});

    REQUIRE(d.members.size() == 3);
    CHECK(d.members[0].rule_id == "rule-1");
    CHECK(d.members[0].name == "Disable SMBv1");
    CHECK(d.members[0].severity == "high");
    CHECK(d.members[0].enforcement_mode == "enforce");
    CHECK(d.members[0].census.compliant == 1);
    CHECK(d.members[0].census.drifted == 1);
    CHECK(d.members[1].rule_id == "rule-2");
    CHECK(d.members[1].census.errored == 1);
    CHECK(d.members[2].rule_id == "rule-gone");
    CHECK_FALSE(d.members[2].rule_resolved);
    CHECK(d.members[2].name == "rule-gone");
    CHECK(d.members[2].census.total() == 0);

    CHECK(d.census.total() == 3); // rule-other is not counted
    CHECK(d.assignment.include_groups == std::vector<std::string>{"g-in"});
    CHECK(d.assignment.exclude_groups == std::vector<std::string>{"g-ex"});
}

TEST_CASE("GuardianApi::get_baseline_detail: an empty member rule id is listed with a zero census "
          "and never widens the census to other rules",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    REQUIRE(store.create_rule(make_rule("rule-1", "Disable SMBv1")).has_value());
    REQUIRE(store.create_rule(make_rule("rule-other", "Not in the baseline")).has_value());
    const auto id = make_baseline(baseline_store, "ws", {"rule-1"});
    // The schema allows an empty rule_id (NOT NULL only); write one raw, as a corrupt row would be.
    exec_sql(bl_db.dsn(), std::format("INSERT INTO baseline_store.baseline_rules(baseline_id, "
                                      "rule_id) VALUES ('{}', '')",
                                      id));
    raw_census_state(gs_db.dsn(), "agent-a", "rule-1", "compliant");
    raw_census_state(gs_db.dsn(), "agent-a", "rule-other", "drifted"); // not a member
    raw_census_state(gs_db.dsn(), "agent-b", "rule-other", "errored"); // not a member

    auto got = api->get_baseline_detail(id);
    REQUIRE(got.has_value());
    REQUIRE(got->has_value());
    const auto& d = **got;
    REQUIRE(d.members.size() == 2);
    // Sorted by rule_id, so the empty id comes first.
    CHECK(d.members[0].rule_id.empty());
    CHECK_FALSE(d.members[0].rule_resolved);
    CHECK(d.members[0].census.total() == 0);
    CHECK(d.members[1].rule_id == "rule-1");
    CHECK(d.members[1].census.compliant == 1);
    // Only the real member's row is summed: the empty id did not read every rule's rows.
    CHECK(d.census.total() == 1);
    CHECK(d.census.compliant == 1);
    CHECK(d.census.drifted == 0);
    CHECK(d.census.errored == 0);
}

TEST_CASE("GuardianApi::get_baseline_detail: a degraded read behind the detail is an error, never "
          "a not-found or a partial detail",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    REQUIRE(store.create_rule(make_rule("rule-1", "Disable SMBv1")).has_value());
    const auto id = make_baseline(baseline_store, "ws", {"rule-1"});
    raw_census_state(gs_db.dsn(), "agent-a", "rule-1", "compliant");

    auto degraded = [&](auto&& detail) {
        REQUIRE_FALSE(detail.has_value());
        CHECK(detail.error() == yuzu::server::GuaranteedStateReadError::kDegraded);
    };
    SECTION("the baseline row") {
        exec_sql(bl_db.dsn(), "ALTER TABLE baseline_store.baselines RENAME TO baselines_broken");
        degraded(api->get_baseline_detail(id));
    }
    SECTION("the member read") {
        exec_sql(bl_db.dsn(), "ALTER TABLE baseline_store.baseline_rules RENAME TO rules_broken");
        degraded(api->get_baseline_detail(id));
    }
    SECTION("the assignment read") {
        exec_sql(bl_db.dsn(), "ALTER TABLE baseline_store.baseline_groups RENAME TO groups_broken");
        degraded(api->get_baseline_detail(id));
    }
    SECTION("the rule catalogue") {
        exec_sql(gs_db.dsn(), std::format("ALTER TABLE {}.guaranteed_state_rules RENAME TO rules_broken",
                                          kGsSchema));
        degraded(api->get_baseline_detail(id));
    }
    SECTION("the status census") {
        exec_sql(gs_db.dsn(),
                 std::format("ALTER TABLE {}.guardian_agent_rule_status RENAME TO status_broken",
                             kGsSchema));
        degraded(api->get_baseline_detail(id));
    }
    SECTION("a null store") {
        degraded(make_local_guardian_api(nullptr, &baseline_store, no_online_agents)
                     ->get_baseline_detail(id));
        degraded(make_local_guardian_api(&store, nullptr, no_online_agents)->get_baseline_detail(id));
    }
}

TEST_CASE("GuardianApi baseline reads: an unreadable deployed snapshot is drifted with "
          "snapshot_state unreadable, never a quiet in-sync empty",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    const auto bad_id = make_baseline(baseline_store, "b-unreadable", {"r1"});
    const auto ok_id = make_baseline(baseline_store, "a-ok", {"r1"});
    const auto draft_id = make_baseline(baseline_store, "c-draft", {"r1"});
    auto deploy_with = [&](const std::string& id, const std::string& snapshot) {
        auto b = *baseline_store.get_baseline(id);
        b.deployed_snapshot = snapshot;
        b.lifecycle = yuzu::server::kBaselineDeployed;
        REQUIRE(baseline_store.update_baseline(b).has_value());
    };
    deploy_with(ok_id, "[\"r1\",\"r1\"]"); // a duplicate in the snapshot is not drift

    // Empty snapshot text is unreadable too (enforcement reads it as zero guards): pin both the
    // list and the detail path against it.
    for (const char* bad : {"this is not json", "", "{\"a\":1}", "[\"r1\",7]"}) {
        INFO("snapshot text: '" << bad << "'");
        deploy_with(bad_id, bad);

        auto list = api->list_baselines();
        REQUIRE(list.has_value());
        REQUIRE(list->items.size() == 3);
        CHECK(list->items[0].name == "a-ok");
        CHECK(list->items[0].snapshot_state == "ok");
        CHECK_FALSE(list->items[0].drifted);
        CHECK(list->items[1].name == "b-unreadable");
        CHECK(list->items[1].snapshot_state == "unreadable");
        CHECK(list->items[1].drifted);
        CHECK(list->items[2].name == "c-draft");
        CHECK(list->items[2].snapshot_state == "none");
        CHECK_FALSE(list->items[2].drifted);

        auto detail = api->get_baseline_detail(bad_id);
        REQUIRE(detail.has_value());
        REQUIRE(detail->has_value());
        CHECK((*detail)->summary.snapshot_state == "unreadable");
        CHECK((*detail)->summary.drifted);
        CHECK((*detail)->deployed_snapshot_members.empty());
    }
    (void)draft_id;
}

TEST_CASE("GuardianApi::get_baseline_detail: the census is tallied per member rule, each rule "
          "counting only its own rows",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    REQUIRE(store.create_rule(make_rule("rule-1", "One")).has_value());
    REQUIRE(store.create_rule(make_rule("rule-2", "Two")).has_value());
    const auto id = make_baseline(baseline_store, "ws", {"rule-1", "rule-2"});
    for (int i = 0; i < 5; ++i)
        raw_census_state(gs_db.dsn(), "agent-" + std::to_string(i), "rule-1", "compliant");
    raw_census_state(gs_db.dsn(), "agent-0", "rule-2", "drifted");
    raw_census_state(gs_db.dsn(), "agent-1", "rule-2", "something-else");

    auto got = api->get_baseline_detail(id);
    REQUIRE(got.has_value());
    REQUIRE(got->has_value());
    const auto& d = **got;
    REQUIRE(d.members.size() == 2);
    CHECK(d.members[0].census.compliant == 5);
    CHECK(d.members[0].census.total() == 5);
    CHECK(d.members[1].census.drifted == 1);
    CHECK(d.members[1].census.unknown == 1);
    CHECK(d.members[1].census.total() == 2);
    CHECK(d.census.total() == 7);
}

TEST_CASE("GuardianApi::get_baseline_detail: an order-uncertain pair and an unrecognised state are "
          "counted per member and summed, and uncertain stays out of the total",
          "[pg][guardian_api][baseline_reads]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};
    YUZU_REQUIRE_PG_DB_TPL(bl_db, baselinestore_tpl);
    PgPool bl_pool{{.conninfo = bl_db.dsn(), .size = 2}};
    BaselineStore baseline_store{bl_pool};
    auto api = make_local_guardian_api(&store, &baseline_store, no_online_agents);

    REQUIRE(store.create_rule(make_rule("rule-1", "One")).has_value());
    REQUIRE(store.create_rule(make_rule("rule-2", "Two")).has_value());
    const auto id = make_baseline(baseline_store, "ws", {"rule-1", "rule-2"});
    // rule-1: one clean compliant pair and one compliant pair flagged order_uncertain.
    raw_census_state(gs_db.dsn(), "agent-a", "rule-1", "compliant");
    exec_sql(gs_db.dsn(), std::format("INSERT INTO {}.guardian_agent_rule_status (agent_id, "
                                      "rule_id, state, updated_at, order_uncertain) VALUES "
                                      "('agent-b', 'rule-1', 'compliant', 't', true)",
                                      kGsSchema));
    // rule-2: one pair in a state the census does not recognise.
    raw_census_state(gs_db.dsn(), "agent-a", "rule-2", "something-else");

    auto got = api->get_baseline_detail(id);
    REQUIRE(got.has_value());
    REQUIRE(got->has_value());
    const auto& d = **got;
    REQUIRE(d.members.size() == 2);
    CHECK(d.members[0].census.compliant == 2);
    CHECK(d.members[0].census.uncertain == 1);
    CHECK(d.members[0].census.unknown == 0);
    CHECK(d.members[0].census.total() == 2); // uncertain is not a bucket
    CHECK(d.members[1].census.unknown == 1);
    CHECK(d.members[1].census.uncertain == 0);
    CHECK(d.members[1].census.total() == 1);
    // The summed census carries the same values.
    CHECK(d.census.compliant == 2);
    CHECK(d.census.uncertain == 1);
    CHECK(d.census.unknown == 1);
    CHECK(d.census.total() == 3);
}

// ── #7553: errored_rules counts online agents only ──

TEST_CASE("guardian_online_scope: no scope is the online list; a scope is intersected and an "
          "empty result stays empty",
          "[guardian_api]") {
    using yuzu::server::guardian_online_scope;
    const std::vector<std::string> online{"a", "b"};
    CHECK(guardian_online_scope(std::nullopt, online) == online);
    CHECK(guardian_online_scope(std::nullopt, {}).empty());
    CHECK(guardian_online_scope(std::vector<std::string>{"b", "c"}, online) ==
          std::vector<std::string>{"b"});
    CHECK(guardian_online_scope(std::vector<std::string>{"c"}, online).empty());
    CHECK(guardian_online_scope(std::vector<std::string>{}, online).empty());
    CHECK(guardian_online_scope(std::vector<std::string>{"a"}, {}).empty());
}

TEST_CASE("GuardianApi::status: a retained errored row follows the agent's liveness, with no new "
          "event when it comes back",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};

    REQUIRE(store.create_rule(make_rule("r1", "one")).has_value());
    auto event = make_event("e1", "r1", "WS-1");
    event.event_type = "guard.errored";
    REQUIRE(store.insert_event(event).has_value());

    std::optional<std::vector<std::string>> online{std::vector<std::string>{}};
    auto api = make_local_guardian_api(&store, nullptr, [&online] { return online; });

    auto offline = api->status(std::nullopt);
    REQUIRE(offline.has_value());
    CHECK(offline->errored_rules == 0);
    CHECK(offline->offline_errored_rules == 1);
    auto device = api->agent_status("WS-1");
    REQUIRE(device.has_value());
    CHECK(device->errored_rules == 1); // last reported state, kept
    CHECK_FALSE(device->agent_online);

    // The same agent_id registers again: the census is keyed by (agent, rule), so the retained
    // errored state counts again until a newer event replaces it.
    online = std::vector<std::string>{"WS-1"};
    auto back = api->status(std::nullopt);
    REQUIRE(back.has_value());
    CHECK(back->errored_rules == 1);
    CHECK(back->offline_errored_rules == 0);
    CHECK(api->agent_status("WS-1")->agent_online);

    // Unreadable presence degrades both reads; it never counts against a partial list.
    online = std::nullopt;
    CHECK_FALSE(api->status(std::nullopt).has_value());
    CHECK_FALSE(api->agent_status("WS-1").has_value());

    // No provider wired at all is unreadable too, not an empty online list.
    auto unwired = make_local_guardian_api(&store, nullptr, {});
    CHECK_FALSE(unwired->status(std::nullopt).has_value());
    CHECK_FALSE(unwired->agent_status("WS-1").has_value());
}

TEST_CASE("GuardianApi::status: a rule errored on one online and one offline agent counts once, "
          "as online; a fleet-sized online list is applied in SQL",
          "[pg][guardian_api]") {
    YUZU_REQUIRE_PG_DB_TPL(gs_db, guardianstate_tpl);
    PgPool gs_pool{{.conninfo = gs_db.dsn(), .size = 2}};
    GuaranteedStateStore store{gs_pool};

    for (const char* id : {"r1", "r2"})
        REQUIRE(store.create_rule(make_rule(id, id)).has_value());
    const auto errored = [&](const char* event_id, const char* rule, const char* agent) {
        auto event = make_event(event_id, rule, agent);
        event.event_type = "guard.errored";
        REQUIRE(store.insert_event(event).has_value());
    };
    errored("e1", "r1", "WS-on");
    errored("e2", "r1", "WS-off");
    errored("e3", "r2", "WS-off");

    std::vector<std::string> online{"WS-on"};
    for (int i = 0; i < 6000; ++i)
        online.push_back(std::format("filler-{}", i));
    auto api = make_local_guardian_api(&store, nullptr,
                                       [online] { return std::optional{online}; });

    auto rollup = api->status(std::nullopt);
    REQUIRE(rollup.has_value());
    CHECK(rollup->errored_rules == 1);         // r1
    CHECK(rollup->offline_errored_rules == 1); // r2
}
