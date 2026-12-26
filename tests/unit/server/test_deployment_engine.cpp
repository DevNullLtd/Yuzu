// Deployment engine advance() over the real store: the stage→execute state machine,
// out-of-scope skip (re-authorization), and execute-once across repeated advances.
// PG-gated (drives the real DeploymentRunStore); the parse layer is covered
// separately in test_deployment_parse.cpp.

#include <catch2/catch_test_macros.hpp>

#include "deployment_engine.hpp"
#include "deployment_run_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "response_store.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <functional>
#include <optional>

#include <chrono>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::deployment;
using yuzu::server::pg::PgPool;
using yuzu::server::preflight::PreflightTarget;

namespace {

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): shared key
// with test_deployment_run_store.cpp (identical setup — first build wins).
yuzu::test::PgTestTemplate deprun_tpl{"deprun", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    DeploymentRunStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("deprun template: store failed to migrate");
}};

std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

PreflightTarget tgt(const std::string& aid) { return {aid, "host-" + aid, "windows"}; }

std::string step_of(DeploymentRunStore& s, const std::string& id, const std::string& agent) {
    for (const auto& d : s.get_devices(id))
        if (d.agent_id == agent)
            return d.step;
    return "<absent>";
}

// A test harness: real store + programmable poll responses + a dispatch recorder.
struct Harness {
    DeploymentRunStore& store;
    // poll state: execution_id → (agent → response)
    std::unordered_map<std::string, std::unordered_map<std::string, AgentResponse>> poll;
    // recorded dispatches: (action, agent_ids)
    std::vector<std::pair<std::string, std::vector<std::string>>> dispatched;
    // The DispatchCaller each dispatch call actually received — the
    // production-wiring assertion below reads this, not `dispatched`.
    std::vector<yuzu::server::DispatchCaller> dispatch_callers;

    EngineDeps deps() {
        EngineDeps d;
        d.store = &store;
        d.poll_fn = [this](const std::string& eid) {
            auto it = poll.find(eid);
            return it == poll.end() ? std::unordered_map<std::string, AgentResponse>{} : it->second;
        };
        d.dispatch_fn = [this](const std::string&, const std::string& action,
                               const std::vector<std::string>& agents, const std::string&,
                               const std::unordered_map<std::string, std::string>&,
                               const std::string&,
                               const yuzu::server::DispatchCaller& caller)
            -> yuzu::server::ConfinedDispatchOutcome {
            if (before_send)
                before_send();
            dispatched.push_back({action, agents});
            dispatch_callers.push_back(caller);
            // deny_dispatch mirrors a chokepoint refusal: dispatch_confined
            // returns {command_id, 0} on a denial (the command_id is minted
            // before classification), so a denied and a zero-reach dispatch
            // are indistinguishable to the engine — which is exactly why the
            // engine must settle the claim on ANY zero-sent outcome.
            if (gate_unreadable)
                return {.sent = 0, .command_id = "cmd", .containment_unreadable = true};
            if (send_denial) {
                yuzu::server::ConfinedDispatchOutcome refused;
                refused.command_id = "cmd";
                refused.denied = yuzu::server::detail::DispatchDenial{
                    *send_denial, {}, yuzu::server::authz::Operation::Execute};
                return refused;
            }
            // #5294: refused before targeting -- sent == 0, no per-id sets.
            if (os_gate_unreadable) {
                yuzu::server::ConfinedDispatchOutcome refused;
                refused.command_id = "cmd";
                refused.os_gate_unreadable = true;
                return refused;
            }
            // WS-4 4.2b Task D fix (#3424/#3511 under-count): `route_unreadable`
            // is NOT `containment_unreadable`'s shape. A fail-closed containment
            // gate withholds every id BEFORE its send, forcing `sent == 0` — the
            // early return above. A degraded GatewayRouteStore directory read
            // does NOT: the arm walk still runs, so this flag is folded into the
            // NORMAL outcome below (alongside `offline_agents`/`not_sent`, etc.)
            // rather than short-circuiting the whole batch — a locally-connected
            // agent in the SAME call can still land in `sent`.
            // Mirrors dispatch_confined_arms.hpp's own `filter_to_scope`
            // pre-loop drop: an id outside the caller's exec_visible set
            // never enters the arm walk at all, so it lands in NONE of
            // sent/quarantined/withheld/offline -- exactly like production.
            std::vector<std::string> quarantined;
            std::vector<std::string> withheld;
            std::vector<std::string> os_withheld;
            std::vector<std::string> offline;
            int out_of_scope_count = 0;
            for (const auto& a : agents) {
                if (out_of_exec_scope_agents.count(a)) {
                    ++out_of_scope_count;
                    continue;
                }
                // Mirrors dispatch_confined_arms.hpp's own priority: a
                // quarantined-and-plugin-absent agent reports quarantined,
                // the stronger fact -- checked first here too, so a test
                // can put one agent id in BOTH sets to exercise that.
                if (denied_quarantined_agents.count(a))
                    quarantined.push_back(a);
                else if (kill_switched_os_agents.count(a))
                    os_withheld.push_back(a);
                else if (unknown_plugin_agents.count(a))
                    withheld.push_back(a);
                else if (offline_agents.count(a))
                    offline.push_back(a);
            }
            const int reached = deny_dispatch ? 0
                                              : static_cast<int>(agents.size()) - out_of_scope_count -
                                                    static_cast<int>(quarantined.size()) -
                                                    static_cast<int>(withheld.size()) -
                                                    static_cast<int>(os_withheld.size()) -
                                                    static_cast<int>(offline.size());
            return {.sent = reached,
                   .denied_quarantined = quarantined,
                   .denied_quarantined_count = quarantined.size(),
                   .command_id = "cmd",
                   .not_sent = offline,
                   .unknown_plugin = withheld,
                   .unknown_plugin_count = withheld.size(),
                   .kill_switched_os = os_withheld,
                   .kill_switched_os_count = os_withheld.size(),
                   .route_unreadable = route_unreadable};
        };
        return d;
    }

    bool deny_dispatch{false};
    bool gate_unreadable{false};
    // Four-eyes P2: the send-time chokepoint refuses with this reason (dispatch_confined returns
    // {command_id, denied} before any targeting, so nothing is sent).
    std::optional<yuzu::server::detail::DispatchDenialReason> send_denial;
    bool route_unreadable{false};
    bool os_gate_unreadable{false};
    /// Run inside the dispatch, after the claim committed and before the engine settles it.
    std::function<void()> before_send;
    std::unordered_set<std::string> kill_switched_os_agents;
    std::unordered_set<std::string> unknown_plugin_agents;
    std::unordered_set<std::string> offline_agents;
    std::unordered_set<std::string> denied_quarantined_agents;
    std::unordered_set<std::string> out_of_exec_scope_agents;

    int dispatch_count(const std::string& action, const std::string& agent) const {
        int n = 0;
        for (const auto& [act, agents] : dispatched)
            if (act == action)
                for (const auto& a : agents)
                    if (a == agent)
                        ++n;
        return n;
    }
};

// The caller every test below advances with, unless a test deliberately
// wants a different one (the production-wiring case just below).
yuzu::server::DispatchCaller test_caller() {
    return yuzu::server::DispatchCaller{.principal = "deploy-op", .principal_role = "Administrator"};
}

DeploymentRow make_dep(const std::string& id) {
    DeploymentRow d;
    d.deployment_id = id;
    d.created_by = "alice";
    d.artifact_filename = "pkg.msi";
    d.artifact_sha256 = std::string(64, 'a');
    d.status = "running";
    d.created_at_ms = now_ms();
    return d;
}

} // namespace

TEST_CASE("best_response_per_agent picks terminal > running, then output, then latest",
          "[deployment][engine]") {
    auto mk = [](const std::string& agent, int status, const std::string& out, std::int64_t ts) {
        StoredResponse r;
        r.agent_id = agent;
        r.status = status;
        r.output = out;
        r.received_at_ms = ts;
        return r;
    };
    std::vector<StoredResponse> rows = {
        mk("a", 0, "", 100),               // running, no output
        mk("a", 1, "status|ok", 90),       // terminal + output (earlier) → wins over running
        mk("b", 2, "", 50),                // terminal, no output
        mk("b", 2, "error|x", 60),         // terminal + output (later) → wins
        mk("c", 0, "", 10),                // only a running row → still surfaced
    };
    auto best = best_response_per_agent(rows);
    REQUIRE(best.size() == 3);
    CHECK(best["a"].status == 1);
    CHECK(best["a"].output == "status|ok");
    CHECK(best["b"].output == "error|x");
    CHECK(best["c"].status == 0); // a not-yet-terminal agent is still represented
}

TEST_CASE("deployment engine drives stage→execute, skips out-of-scope, runs once",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e1";
    // Cohort a1,a2 in scope; a3 OUT of scope (operator lost it after pre-flight).
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2"), tgt("a3")}));

    Harness h{store};
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), "/qn"};
    const std::unordered_set<std::string> authorized{"a1", "a2"}; // a3 not authorized

    const std::string stage_eid = stage_execution_id(id);
    const std::string exec_eid = exec_execution_id(id);

    // ── Tick 1: stage dispatched to the authorized pending devices; a3 skipped ──
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(step_of(store, id, "a1") == "staging");
    CHECK(step_of(store, id, "a2") == "staging");
    CHECK(step_of(store, id, "a3") == "skipped"); // re-authorization boundary
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(h.dispatch_count("stage", "a3") == 0); // never dispatched out of scope

    // ── Tick 2: a1 stages OK → executes; a2 stage FAILS ──
    h.poll[stage_eid] = {{"a1", {1, "status|ok\nstaged_path|/p"}},
                         {"a2", {2, "error|hash mismatch"}}};
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(step_of(store, id, "a1") == "executing");
    CHECK(step_of(store, id, "a2") == "failed");
    CHECK(h.dispatch_count("execute_staged", "a1") == 1);
    CHECK(h.dispatch_count("execute_staged", "a2") == 0); // a stage failure never executes

    // ── Tick 3: a1 execute returns exit 0 → succeeded; deployment completes ──
    h.poll[exec_eid] = {{"a1", {1, "status|ok\nexit_code|0"}}};
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(step_of(store, id, "a1") == "succeeded");
    auto dep = store.get_deployment(id);
    REQUIRE(dep);
    CHECK(dep->status == "complete"); // a1 succeeded, a2 failed, a3 skipped → all settled
    CHECK(dep->succeeded == 1);
    CHECK(dep->failed == 1);
    CHECK(dep->skipped == 1);

    // ── Execute-once: extra advances never re-dispatch the installer to a1 ──
    (void)advance(deps, id, cfg, authorized, test_caller());
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("execute_staged", "a1") == 1); // still exactly one
}

// #3133 round-2 review MEDIUM (falsifier): a caller the chokepoint refuses —
// e.g. holding SoftwareDeployment:Execute but not the Write that
// content_dist.stage is classified as — used to leave every claimed device
// stuck in 'staging' forever: the CAS claim ran BEFORE the dispatch outcome
// was known and the {command_id, 0} refusal was discarded. The rows must
// settle to a terminal step instead of wedging in an active one, and the
// engine must not livelock re-claiming and re-denying on every tick.
TEST_CASE("deployment engine settles a claim to failed when the dispatch is refused, "
          "instead of wedging it in staging",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e-denied";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2")}));

    Harness h{store};
    h.deny_dispatch = true; // every dispatch answers {command_id, 0} — a refusal
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1", "a2"};

    // Tick 1: both devices are claimed, the dispatch is refused, and the rows
    // settle to terminal 'failed' — never left in 'staging'.
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(step_of(store, id, "a1") == "failed");
    CHECK(step_of(store, id, "a2") == "failed");

    // The error names the refusal, so an operator reading the grid sees why
    // nothing ran rather than a bare failure.
    for (const auto& d : store.get_devices(id))
        CHECK(d.error.find("refused or reached no agents") != std::string::npos);

    // Ticks 2-3: terminal rows are never re-claimed or re-dispatched — no
    // deny-livelock, and the deployment itself settles rather than running
    // forever.
    (void)advance(deps, id, cfg, authorized, test_caller());
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1); // still exactly one
    auto dep = store.get_deployment(id);
    REQUIRE(dep);
    CHECK(dep->failed == 2);
}

TEST_CASE("deployment engine retries after a transient containment-gate failure instead of "
          "permanently failing the claim (PR #3939 review, finding 2a)",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e-gate-unreadable";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1")}));

    Harness h{store};
    h.gate_unreadable = true;
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1"};

    // Tick 1: the device is claimed into 'staging', the gate itself is
    // unreadable — a systemic, typically-transient condition, not a fact
    // about this device — so the claim must be UNDONE (back to 'pending'),
    // never settled to a permanent 'failed'.
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(step_of(store, id, "a1") == "pending");

    // Tick 2: the gate recovers — the device is reclaimed (a SECOND stage
    // dispatch, since the first was never actually delivered) and this
    // time reaches the agent.
    h.gate_unreadable = false;
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 2);
    CHECK(step_of(store, id, "a1") == "staging");
}

TEST_CASE("deployment engine reverts the whole claim on os_gate_unreadable (#5294)",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};

    // os_gate_unreadable: presence could not be read while a per-OS switch is
    // OFF, so the dispatch was refused before targeting. A transient systemic
    // fact -- the claim is undone, never settled to a permanent 'failed'.
    const std::string id1 = "e-os-gate-unreadable";
    REQUIRE(store.create_deployment(make_dep(id1), {tgt("a1")}));
    Harness h{store};
    h.os_gate_unreadable = true;
    auto deps = h.deps();
    (void)advance(deps, id1, cfg, {"a1"}, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(step_of(store, id1, "a1") == "pending");
    h.os_gate_unreadable = false;
    (void)advance(deps, id1, cfg, {"a1"}, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 2);
    CHECK(step_of(store, id1, "a1") == "staging");

}

TEST_CASE("deployment engine fails a kill-switched device in a mixed batch instead of leaving "
          "it claimed forever (#5294)",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};

    // sent > 0: the withheld device is named, so it settles to 'failed'.
    const std::string id2 = "e-os-killed-mixed";
    REQUIRE(store.create_deployment(make_dep(id2), {tgt("b1"), tgt("b2")}));
    Harness h2{store};
    h2.kill_switched_os_agents = {"b2"};
    auto deps2 = h2.deps();
    (void)advance(deps2, id2, cfg, {"b1", "b2"}, test_caller());
    CHECK(step_of(store, id2, "b1") == "staging");
    CHECK(step_of(store, id2, "b2") == "failed");
    for (const auto& d : store.get_devices(id2))
        if (d.agent_id == "b2")
            CHECK(d.error.find("per-OS kill switch") != std::string::npos);

    // sent == 0, every id named: the whole batch is accounted for, so each
    // device settles to 'failed' with the per-OS text. Without the named-id
    // handling the residual rule would fail them with the generic text, so
    // the error-text CHECK below is what pins this behaviour.
    const std::string id3 = "e-os-killed-all";
    auto dep3 = make_dep(id3);
    dep3.source_run_id = "run-all-killed"; // one running deployment per source run
    REQUIRE(store.create_deployment(dep3, {tgt("c1"), tgt("c2")}));
    Harness h3{store};
    h3.kill_switched_os_agents = {"c1", "c2"};
    auto deps3 = h3.deps();
    (void)advance(deps3, id3, cfg, {"c1", "c2"}, test_caller());
    CHECK(step_of(store, id3, "c1") == "failed");
    CHECK(step_of(store, id3, "c2") == "failed");
    for (const auto& d : store.get_devices(id3))
        CHECK(d.error.find("per-OS kill switch") != std::string::npos);
}

TEST_CASE("deployment engine retries after a transient GatewayRouteStore directory-read "
          "failure that this device could not be routed through, instead of permanently "
          "failing the claim (WS-4 4.2b Task D, #3424/#3511 under-count)",
          "[pg][deployment][engine]") {
    // UNLIKE the containment-gate-unreadable test immediately above,
    // `route_unreadable` (WS-4 4.2b Task C) is NOT the same shape as
    // `containment_unreadable` — see settle_claimed_batch's own comment. A
    // fail-closed containment gate withholds EVERY id before its send,
    // forcing `sent == 0` for the whole batch; a degraded GatewayRouteStore
    // directory read does not, so a device the walk actually reaches still
    // lands in `sent`. This single-device case exercises the sibling where
    // the one device in the batch could NOT be routed (offline_agents) while
    // the directory read was also degraded — it reverts INDIVIDUALLY via
    // the ordinary `not_sent` path (see the mixed two-device case below for
    // the case this individual-vs-whole-batch distinction actually matters:
    // a genuinely-reached sibling must NOT be reverted alongside it).
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e-route-unreadable";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1")}));

    Harness h{store};
    h.route_unreadable = true;
    h.offline_agents = {"a1"}; // the directory could not resolve a route for it
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1"};

    // Tick 1: the device is claimed into 'staging', the route directory
    // read itself is unreadable and this device could not be routed — not a
    // permanent fact about this device — so the claim must be UNDONE (back
    // to 'pending'), never settled to a permanent 'failed'.
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(step_of(store, id, "a1") == "pending");

    // Tick 2: the directory read recovers — the device is reclaimed (a
    // SECOND stage dispatch, since the first was never actually delivered)
    // and this time reaches the agent.
    h.route_unreadable = false;
    h.offline_agents.clear();
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 2);
    CHECK(step_of(store, id, "a1") == "staging");
}

TEST_CASE("deployment engine reverts ONLY the route-degraded device in a MIXED "
          "route_unreadable execute-phase batch, leaving the genuinely-reached sibling "
          "in flight instead of double-executing it (WS-4 4.2b Task D fix regression, "
          "UP-1 HIGH — settle_claimed_batch's `containment_unreadable || route_unreadable` "
          "whole-batch revert was REMOVED because reverting an already-EXECUTING device "
          "lets a later tick's claim_for_exec re-claim and re-dispatch it under a FRESH "
          "command_id, which the agent's command_id dedup (WS-0) does NOT absorb — a "
          "double-execution of the installer)",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e-mixed-route-unreadable-exec";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2")}));

    Harness h{store};
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1", "a2"};

    // Tick 1: both devices claimed + dispatched into 'staging'.
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(step_of(store, id, "a1") == "staging");
    CHECK(step_of(store, id, "a2") == "staging");

    // Tick 2: both stage OK — response-derived transition moves them to
    // 'staged' at the TOP of this same tick, so the fresh re-read below
    // immediately claims + dispatches EXECUTE for both in the SAME tick.
    // Configure the EXECUTE-phase outcome the fake dispatch_fn will now
    // return: a1 is genuinely reached (sent); a2's route lookup degraded
    // and it lands in not_sent — a MIXED batch under a single degraded
    // directory read, exactly the shape settle_claimed_batch must not
    // whole-batch-revert.
    h.poll[stage_execution_id(id)] = {{"a1", {1, "status|ok\nstaged_path|/p"}},
                                      {"a2", {1, "status|ok\nstaged_path|/p"}}};
    h.route_unreadable = true;
    h.offline_agents = {"a2"};
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("execute_staged", "a1") == 1);
    CHECK(h.dispatch_count("execute_staged", "a2") == 1); // claimed + dispatched, in the SAME call

    // a1 was genuinely SENT (part of outcome.sent) — it must be LEFT ALONE
    // in 'executing', awaiting its real agent response. Reverting it here
    // (the pre-fix whole-batch behaviour) would let a LATER tick's
    // claim_for_exec re-claim and re-dispatch it under a fresh command_id —
    // a second, unintended execution of the installer on a1.
    CHECK(step_of(store, id, "a1") == "executing");
    // a2 was route-degraded (in outcome.not_sent) — reverted INDIVIDUALLY
    // back to 'staged' so a later tick's own candidate scan reclaims it,
    // never permanently 'failed' (the directory read is typically
    // transient) and never left stuck (the pre-fix under-count this PR's
    // routed concern names).
    CHECK(step_of(store, id, "a2") == "staged");

    // A repeated advance() with the directory read STILL degraded must not
    // re-touch a1 (still genuinely in flight, unresolved, not a candidate
    // for claim_for_exec) — proving a1's 'executing' step is stable, not an
    // accidental one-tick snapshot. a2, back in 'staged' from the revert
    // above, IS a fresh candidate and is reclaimed + re-dispatched again
    // (a SECOND execute_staged call for it — the first was never actually
    // delivered) — and, the directory read still being degraded, reverts to
    // 'staged' again for a further retry, symmetric with the single-device
    // case above.
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("execute_staged", "a1") == 1); // still exactly one
    CHECK(step_of(store, id, "a1") == "executing");
    CHECK(h.dispatch_count("execute_staged", "a2") == 2);
    CHECK(step_of(store, id, "a2") == "staged");

    // Once the directory read recovers, a2 is reclaimed a THIRD time and
    // this time reaches the agent, while a1 remains untouched throughout.
    h.route_unreadable = false;
    h.offline_agents.clear();
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("execute_staged", "a2") == 3);
    CHECK(step_of(store, id, "a2") == "executing");
    CHECK(h.dispatch_count("execute_staged", "a1") == 1); // still exactly one -- no double-execution
    CHECK(step_of(store, id, "a1") == "executing");
}

TEST_CASE("deployment engine fails a quarantined device in a mixed batch the same way it "
          "fails a plugin-absent one (quality-engineer, Gate 3: settle_claimed_batch's "
          "denied_quarantined branch had no test at this layer)",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e-mixed-quarantined";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2")}));

    Harness h{store};
    h.denied_quarantined_agents = {"a2"};
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1", "a2"};

    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(step_of(store, id, "a1") == "staging");
    CHECK(step_of(store, id, "a2") == "failed");
    for (const auto& d : store.get_devices(id))
        if (d.agent_id == "a2")
            CHECK(d.error.find("quarantined") != std::string::npos);
}

TEST_CASE("deployment engine fails only the plugin-absent device in a mixed batch, leaving "
          "the reached device in flight (PR #3939 review, finding 2b — was an unconditional "
          "hang: sent>0 skipped rollback entirely, so the withheld row never left 'staging')",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e-mixed-plugin-absent";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2")}));

    Harness h{store};
    h.unknown_plugin_agents = {"a2"}; // a1 reaches; a2 is withheld, individually
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1", "a2"};

    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1);
    // a2 was NAMED withheld — settled straight to 'failed', not stuck.
    CHECK(step_of(store, id, "a2") == "failed");
    for (const auto& d : store.get_devices(id))
        if (d.agent_id == "a2")
            CHECK(d.error.find("plugin not found") != std::string::npos);
    // a1 was actually reached (part of `outcome.sent`) — stays claimed,
    // awaiting its real response, exactly like any other in-flight device.
    CHECK(step_of(store, id, "a1") == "staging");

    // A repeated advance() must not re-claim or re-dispatch a1 (still
    // in-flight, unresolved) or re-touch a2 (already terminal) — and the
    // deployment does NOT complete while a1 remains in 'staging', which is
    // exactly the wedge this fix closes for the WITHHELD row, without
    // fabricating a resolution for the genuinely in-flight one.
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(step_of(store, id, "a2") == "failed");  // still terminal, not re-touched
    for (const auto& d : store.get_devices(id))
        if (d.agent_id == "a2")
            CHECK(d.error.find("plugin not found") != std::string::npos);  // unchanged
    auto dep = store.get_deployment(id);
    REQUIRE(dep);
    CHECK(dep->status == "running");
}

TEST_CASE("deployment engine reverts (not fails) a device whose send simply failed, leaving "
          "reached/withheld siblings unaffected (PR #3939 review, security-guardian finding: "
          "outcome.not_sent -- an ordinary offline device -- was silently unaccounted for, "
          "so it stayed claimed forever exactly like the finding-2b wedge)",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e-not-sent-offline";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2"), tgt("a3")}));

    Harness h{store};
    h.offline_agents = {"a2"};           // survives containment/plugin checks, send fails
    h.unknown_plugin_agents = {"a3"};    // named-withheld, permanent
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1", "a2", "a3"};

    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(step_of(store, id, "a1") == "staging");   // reached — in flight, unchanged
    CHECK(step_of(store, id, "a3") == "failed");    // named-permanent — unchanged
    // a2: NOT stuck in 'staging' forever (the confirmed gap), NOT permanently
    // failed either (an offline device may reconnect) — reverted to 'pending'
    // so the next tick's own candidate scan reclaims it.
    CHECK(step_of(store, id, "a2") == "pending");
    for (const auto& d : store.get_devices(id))
        if (d.agent_id == "a2")
            CHECK(d.error.empty());  // not a failure -- no error attached to a revert

    // Tick 2: a2 comes back online — reclaimed (a SECOND stage dispatch,
    // since the first was never delivered) and reaches this time. a1/a3 are
    // untouched (source-step-guarded: a1 is 'staging' not 'pending', a3 is
    // terminal).
    h.offline_agents.clear();
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("stage", "a1") == 1);   // still exactly once
    CHECK(h.dispatch_count("stage", "a2") == 2);   // reclaimed and redispatched
    CHECK(step_of(store, id, "a2") == "staging");
    CHECK(step_of(store, id, "a3") == "failed");   // still untouched
}

TEST_CASE("deployment engine skips (not fails, not wedges) a device dropped by "
          "exec_visible while a sibling is reached (Gate 4 happy-path finding, PR #3939 "
          "review round 3: an id outside the caller's Execution:Execute-visible set is "
          "silently absent from EVERY outcome bucket -- sent, denied_quarantined, "
          "unknown_plugin, not_sent -- because dispatch_confined_arms.hpp's Ids-arm walk "
          "drops it via filter_to_scope before the loop ever runs; the residual catch-all "
          "was gated on outcome.sent == 0, so it never fired once ANY other device in the "
          "same batch was reached, reproducing the mixed-batch wedge under an entirely "
          "ordinary least-privilege RBAC layout)",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e-exec-visible-narrowed";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2")}));

    Harness h{store};
    // a2 is in the frozen go-cohort and in `authorized` (Infrastructure:Read /
    // devices_fn) -- it gets CLAIMED -- but the caller's separate
    // Execution:Execute-derived exec_visible set has since narrowed to admit
    // only a1 (e.g. a management-group-scoped grant), so the dispatch
    // chokepoint's own arm walk drops a2 silently. `out_of_exec_scope_agents`
    // mirrors the fake dispatch_fn's own view of that same narrowing; the
    // caller passed to `advance()` below carries the real `exec_visible` so
    // `settle_claimed_batch`'s own `authz::in_scope` recomputation sees it.
    h.out_of_exec_scope_agents = {"a2"};
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1", "a2"};
    auto narrowed_caller = test_caller();
    narrowed_caller.exec_visible = authz::VisibleSet{std::unordered_set<std::string>{"a1"}};

    (void)advance(deps, id, cfg, authorized, narrowed_caller);
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(h.dispatch_count("stage", "a2") == 1); // claimed and dispatched — just filtered inside
    CHECK(step_of(store, id, "a1") == "staging"); // reached — in flight, unchanged
    // a2: NOT stuck in 'staging' forever (the confirmed gap) — terminal
    // 'skipped', same semantic as the pre-claim mark_skipped path, so
    // complete_deployment is never permanently blocked by it.
    CHECK(step_of(store, id, "a2") == "skipped");
    for (const auto& d : store.get_devices(id))
        if (d.agent_id == "a2")
            CHECK(d.error == "out of scope at dispatch");

    // Tick 2: a1's stage response lands; deployment completes despite a2's
    // terminal 'skipped' row — it no longer blocks completion.
    h.poll[stage_execution_id(id)] = {{"a1", {1, "status|ok\nstaged_path|/p"}}};
    (void)advance(deps, id, cfg, authorized, narrowed_caller); // a1 staged → executing
    h.poll[exec_execution_id(id)] = {{"a1", {2, "status|ok\nexit_code|0"}}};
    (void)advance(deps, id, cfg, authorized, narrowed_caller); // a1 executing → succeeded
    CHECK(step_of(store, id, "a1") == "succeeded");
    CHECK(step_of(store, id, "a2") == "skipped"); // still untouched
    CHECK(store.get_deployment(id)->status == "complete");
}

TEST_CASE("deployment engine records a non-zero installer exit as failed",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "e2";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("z1")}));
    Harness h{store};
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"z1"};

    (void)advance(deps, id, cfg, authorized, test_caller()); // stage dispatched
    h.poll[stage_execution_id(id)] = {{"z1", {1, "status|ok\nstaged_path|/p"}}};
    (void)advance(deps, id, cfg, authorized, test_caller()); // staged → executing
    h.poll[exec_execution_id(id)] = {{"z1", {2, "status|error\nexit_code|1603"}}};
    (void)advance(deps, id, cfg, authorized, test_caller()); // executing → failed

    auto devs = store.get_devices(id);
    REQUIRE(devs.size() == 1);
    CHECK(devs[0].step == "failed");
    CHECK(devs[0].exit_code == 1603);
    CHECK(store.get_deployment(id)->status == "complete");
}

// ── H1 production-wiring regression ───────────────────────────────────────
//
// Review finding (post-origin/dev-merge adversarial round): `advance()` had
// no caller parameter at all, so `DeploymentRoutes` fed the shared
// BACKGROUND dispatch closure (`command_dispatch_fn`, `DispatchCaller{.system
// = true}`) to every deploy tick. The chokepoint's `caller.system`
// early-return (`agent_registry.hpp`) admits a system caller unconditionally,
// so `content_dist.stage` — declared `SoftwareDeployment:Write` — dispatched
// under system authority regardless of what the triggering OPERATOR actually
// held. A role with `SoftwareDeployment:Execute` but not `Write` should be
// refused by the chokepoint; under the old wiring it never reached the
// chokepoint's authorization check as itself at all.
//
// This proves the half of the fix reachable from this test binary: that
// `advance()` now threads the CALLER it is given, verbatim, to `dispatch_fn`
// — never silently substituting a system caller. `DeploymentRoutes` itself
// is registered on the raw `httplib::Server&` (not yet migrated onto the
// `HttpRouteSink` seam `RestApiV1`/`WorkflowRoutes` use), so it has no route-
// level test harness in this repo. `caller_from_session` there populates
// `principal`/`principal_role`/`exec_visible` from an injected `ExecVisibleFn`
// (a governance-round follow-up fix: it originally omitted `exec_visible`,
// defaulting it to `nullopt`/unfiltered — the exact shape `dispatch_caller.hpp`
// reserves for a genuine `.system = true` background dispatcher, not an
// operator-triggered one — which made the chokepoint's per-target
// `Execution:Execute` intersection a silent no-op for every deployment
// dispatch; `devices_fn(viewer)∩cohort` above is a DIFFERENT authorization
// dimension, `Infrastructure:Read`/flat group-membership, and does not
// substitute for it). It now matches the sibling pattern
// (rest_api_v1.cpp et al.) field-for-field, unverified at the route level for
// the same route-level-harness-gap reason as the rest of this comment. The
// chokepoint's own enforcement of `SoftwareDeployment:Write` — that
// Execute-without-Write is actually refused — is exhaustively covered
// independently in test_dispatch_chokepoint.cpp for every declared
// capability, unchanged by this fix; what THAT coverage could not see,
// because the parameter did not exist, is proven here.
TEST_CASE("H1: advance() threads the caller it is given to dispatch_fn, never a "
          "system substitute",
          "[pg][deployment][engine][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "h1";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("w1")}));

    Harness h{store};
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"w1"};

    // A non-Administrator caller a real operator session would carry —
    // deliberately NOT the shared test_caller() helper, so this test does
    // not depend on that helper's own choices.
    const yuzu::server::DispatchCaller live_caller{.principal = "carol",
                                                    .principal_role = "PlatformEngineer"};
    (void)advance(deps, id, cfg, authorized, live_caller);

    REQUIRE_FALSE(h.dispatch_callers.empty());
    const auto& reached = h.dispatch_callers.front();
    // The exact regression: this must be `false` and non-empty. Before the
    // fix there was no parameter to assert on at all — `command_dispatch_fn`
    // was hardcoded at the call site with `.system = true` and an empty
    // principal, so a caller-identity assertion here could not even be
    // expressed against production wiring.
    CHECK_FALSE(reached.system);
    CHECK(reached.principal == "carol");
    CHECK(reached.principal_role == "PlatformEngineer");
}

// #1398: content_dist.{stage,execute_staged} are role-gated content, so their
// compiled dispatch-chokepoint gate is ExecuteGate::AdminOrApproval. Without
// this stamp, a non-admin operator's `/auto` Deploy advance would be denied
// ApprovalRequired at the chokepoint despite the pipeline's own governance
// (creator-authority go-cohort, guarded transitions, execute-once CAS,
// per-tick re-authorization) already being the accepted substitute control
// (design doc Decision 5) — proving THAT admission end-to-end is
// test_dispatch_chokepoint.cpp's job (the pure decision, gate x provenance
// matrix); this test proves advance() actually produces the stamp the
// chokepoint needs to admit a non-admin caller in the first place.
TEST_CASE("#1398: advance() stamps GovernedPipeline provenance on every content_dist dispatch, "
          "for a non-admin caller",
          "[pg][deployment][engine][security][1398]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());

    const std::string id = "gov-pipeline-1398";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("w1")}));

    Harness h{store};
    auto deps = h.deps();
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"w1"};

    // Deliberately non-admin, no ticket, no other provenance — the ONLY
    // thing that should let a role-gated content_dist dispatch through the
    // chokepoint for this caller is the stamp advance() adds.
    const yuzu::server::DispatchCaller non_admin_caller{
        .principal = "dana", .principal_role = "PlatformEngineer", .principal_is_admin = false};
    (void)advance(deps, id, cfg, authorized, non_admin_caller);

    REQUIRE_FALSE(h.dispatch_callers.empty());
    const auto& reached = h.dispatch_callers.front();
    CHECK(reached.principal == "dana");
    CHECK_FALSE(reached.principal_is_admin);
    CHECK(reached.approval_provenance == yuzu::server::ApprovalProvenance::GovernedPipeline);
}

// Four-eyes P2 (ADR-1009, owner ruling OD-19): while four-eyes refuses content_dist, neither the
// stage nor the execute claim is taken and nothing is sent; the rows stay as they were, the
// responses to commands sent before are still settled, and the run resumes once it stops refusing.
TEST_CASE("deployment engine: four-eyes P2 holds the stage and execute claims, sends nothing and "
          "leaves the rows as they are; it resumes when four-eyes stops refusing",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    using Reason = yuzu::server::detail::DispatchDenialReason;

    const std::string id = "e-4eyes";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2")}));
    Harness h{store};
    std::optional<Reason> answer = Reason::SecondPersonRequired;
    std::vector<std::string> asked;
    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.four_eyes_refusal = [&](const std::string& plugin, const std::string& action) {
        asked.push_back(plugin + "." + action);
        return answer;
    };
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1", "a2"};

    // Tick 1, refusing: no stage claim, nothing sent, the rows stay pending.
    auto r = advance(deps, id, cfg, authorized, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(*r.four_eyes == Reason::SecondPersonRequired);
    CHECK(h.dispatched.empty());
    CHECK(step_of(store, id, "a1") == "pending");
    CHECK(step_of(store, id, "a2") == "pending");
    CHECK(asked.front() == "content_dist.stage");
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "deployment"}, {"reason", "second_person_required"}})
              .value() == 1.0);

    // Not refusing: stage goes out.
    answer.reset();
    r = advance(deps, id, cfg, authorized, test_caller());
    CHECK_FALSE(r.four_eyes.has_value());
    CHECK(h.dispatch_count("stage", "a1") == 1);
    CHECK(step_of(store, id, "a1") == "staging");

    // Refusing again while the stage answer arrives: the response is settled (staging ->
    // staged), but no execute claim is taken and no execute_staged is sent.
    answer = Reason::SecondPersonRequired;
    h.poll[stage_execution_id(id)] = {{"a1", {1, "status|ok\nstaged_path|/p"}},
                                      {"a2", {1, "status|ok\nstaged_path|/p"}}};
    r = advance(deps, id, cfg, authorized, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(step_of(store, id, "a1") == "staged");
    CHECK(step_of(store, id, "a2") == "staged");
    CHECK(h.dispatch_count("execute_staged", "a1") == 0);
    auto dep = store.get_deployment(id);
    REQUIRE(dep);
    CHECK(dep->status == "running"); // held, never failed or completed

    // An unreadable state holds the same way.
    answer = Reason::FourEyesStateUnknown;
    r = advance(deps, id, cfg, authorized, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(*r.four_eyes == Reason::FourEyesStateUnknown);
    CHECK(h.dispatch_count("execute_staged", "a1") == 0);

    // Resumed: the execute-once CAS claims each staged row once.
    answer.reset();
    (void)advance(deps, id, cfg, authorized, test_caller());
    (void)advance(deps, id, cfg, authorized, test_caller());
    CHECK(h.dispatch_count("execute_staged", "a1") == 1);
    CHECK(h.dispatch_count("execute_staged", "a2") == 1);
}

TEST_CASE("deployment engine: four-eyes P2 asks about execute_staged on its own: a refusal of the "
          "execute alone holds the whole run, stage included",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const std::string id = "e-4eyes-exec";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1")}));
    Harness h{store};
    std::vector<std::string> asked;
    auto deps = h.deps();
    deps.four_eyes_refusal = [&](const std::string& plugin,
                                 const std::string& action) -> std::optional<Reason> {
        asked.push_back(plugin + "." + action);
        if (plugin == "content_dist" && action == "execute_staged")
            return Reason::SecondPersonRequired;
        return std::nullopt;
    };
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const auto r = advance(deps, id, cfg, {"a1"}, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(*r.four_eyes == Reason::SecondPersonRequired);
    CHECK(asked == std::vector<std::string>{"content_dist.stage", "content_dist.execute_staged"});
    CHECK(h.dispatched.empty()); // the stage is not sent either: one run is one decision
    CHECK(step_of(store, id, "a1") == "pending");
}

TEST_CASE("deployment engine: four-eyes P2 is not asked when nothing is left to claim",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    const std::string id = "e-4eyes-none";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1")}));
    Harness h{store};
    int asked = 0;
    auto deps = h.deps();
    deps.four_eyes_refusal = [&](const std::string&, const std::string&) {
        ++asked;
        return std::optional<yuzu::server::detail::DispatchDenialReason>{
            yuzu::server::detail::DispatchDenialReason::SecondPersonRequired};
    };
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    // a1 is not authorized: it is skipped, nothing is claimable, and four-eyes is never asked.
    const auto r = advance(deps, id, cfg, {}, test_caller());
    CHECK_FALSE(r.four_eyes.has_value());
    CHECK(asked == 0);
    CHECK(step_of(store, id, "a1") == "skipped");
}

// Four-eyes P2 adversarial review (C2/K8): four-eyes passes advance()'s hold check but the
// send-time chokepoint refuses (the state went unreadable, or enforcing began, in between). The
// unsent claim is undone, the run is held for this poll, and it resumes later; a refusal for any
// other reason fails the devices.
TEST_CASE("deployment engine: a four-eyes refusal at send time undoes the unsent claim and holds "
          "the run; other send-time refusals still fail the devices",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const std::string id = "e-4eyes-late";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("a1"), tgt("a2")}));
    Harness h{store};
    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.four_eyes_refusal = [](const std::string&, const std::string&) {
        return std::optional<Reason>{};
    };
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"a1", "a2"};
    const auto refused_count = [&](const char* reason) {
        return metrics
            .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                     {{"automation", "deployment"}, {"reason", reason}})
            .value();
    };

    // Stage refused at send time: back to pending, held, counted once.
    h.send_denial = Reason::FourEyesStateUnknown;
    auto r = advance(deps, id, cfg, authorized, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(*r.four_eyes == Reason::FourEyesStateUnknown);
    CHECK(step_of(store, id, "a1") == "pending");
    CHECK(step_of(store, id, "a2") == "pending");
    CHECK(refused_count("four_eyes_state_unknown") == 1.0);
    CHECK(h.dispatch_count("execute_staged", "a1") == 0);

    // Stage goes out, then execute is refused at send time: back to staged, not failed.
    h.send_denial.reset();
    (void)advance(deps, id, cfg, authorized, test_caller());
    h.poll[stage_execution_id(id)] = {{"a1", {1, "status|ok\nstaged_path|/p"}},
                                      {"a2", {1, "status|ok\nstaged_path|/p"}}};
    h.send_denial = Reason::SecondPersonRequired;
    r = advance(deps, id, cfg, authorized, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(*r.four_eyes == Reason::SecondPersonRequired);
    CHECK(step_of(store, id, "a1") == "staged");
    CHECK(step_of(store, id, "a2") == "staged");
    CHECK(refused_count("second_person_required") == 1.0);
    auto dep = store.get_deployment(id);
    REQUIRE(dep);
    CHECK(dep->status == "running");

    // Resumed: the execute-once claim takes each staged row once more (the refused call above
    // reached the recorder but sent nothing).
    const int a1_before = h.dispatch_count("execute_staged", "a1");
    const int a2_before = h.dispatch_count("execute_staged", "a2");
    h.send_denial.reset();
    r = advance(deps, id, cfg, authorized, test_caller());
    CHECK_FALSE(r.four_eyes.has_value());
    CHECK(h.dispatch_count("execute_staged", "a1") == a1_before + 1);
    CHECK(h.dispatch_count("execute_staged", "a2") == a2_before + 1);
    CHECK(step_of(store, id, "a1") == "executing");
}

// PR #10923 review: the send refuses for four-eyes, nothing is sent, and the store cannot write
// the revert of the claim. The revert is owed and the next advance applies it, so the devices go
// back to waiting instead of staying in 'staging' with no response ever to arrive.
TEST_CASE("deployment engine: a four-eyes refusal whose claim revert fails is reverted on the "
          "next advance",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const std::string id = "e-4eyes-revert-fails";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("c1"), tgt("c2")}));
    Harness h{store};
    OwedClaimReverts owed;
    auto deps = h.deps();
    deps.owed_reverts = &owed;
    deps.four_eyes_refusal = [](const std::string&, const std::string&) {
        return std::optional<Reason>{};
    };
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"c1", "c2"};
    const auto exec_sql = [&](const std::string& sql) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res =
            yuzu::server::pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
        INFO(PQresultErrorMessage(res.get()));
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    };
    // After the claim commits, any move back to 'pending' fails, so the revert write fails.
    exec_sql("CREATE FUNCTION deployment_run_store.refuse_revert() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'revert refused by test'; END $$");
    bool trigger_made = false; // once: the closure never resets itself while it runs
    h.before_send = [&] {
        if (trigger_made)
            return;
        trigger_made = true;
        exec_sql("CREATE TRIGGER refuse_revert BEFORE UPDATE ON "
                 "deployment_run_store.deployment_device FOR EACH ROW WHEN (NEW.step = 'pending') "
                 "EXECUTE FUNCTION deployment_run_store.refuse_revert()");
    };
    h.send_denial = Reason::SecondPersonRequired;
    auto r = advance(deps, id, cfg, authorized, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(step_of(store, id, "c1") == "staging"); // the revert could not be written
    CHECK(step_of(store, id, "c2") == "staging");

    // The fault clears; the next advance applies the owed revert before its candidate scan,
    // which then claims the rows again (still refused here, so they end back in 'pending').
    exec_sql("DROP TRIGGER refuse_revert ON deployment_run_store.deployment_device");
    r = advance(deps, id, cfg, authorized, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(step_of(store, id, "c1") == "pending");
    CHECK(step_of(store, id, "c2") == "pending");
    CHECK(owed.take(id).empty());
    CHECK(h.dispatch_count("execute_staged", "c1") == 0);

    // Not refused: the reclaimed rows are staged once.
    h.send_denial.reset();
    r = advance(deps, id, cfg, authorized, test_caller());
    CHECK_FALSE(r.four_eyes.has_value());
    CHECK(step_of(store, id, "c1") == "staging");
}

// PR #10923 review (security): an owed revert is bound to the claim it undoes. If the failed
// revert write had in fact committed and another poll then claimed the row again and sent it,
// the owed revert must not move that row back (which would let a later poll send it again).
TEST_CASE("deployment engine: an owed claim revert never undoes a later claim of the same device",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    const std::string id = "e-4eyes-owed-aba";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("d1")}));

    // The first claim, and its revert, which committed although the engine saw it fail.
    std::int64_t first = 0;
    REQUIRE(store.claim_for_stage(id, {"d1"}, &first) == std::vector<std::string>{"d1"});
    REQUIRE(first > 0);
    const DeviceTransition undo_first{
        .agent_id = "d1", .from_step = "staging", .to_step = "pending", .claim_token = first};
    REQUIRE(store.apply_results(id, {undo_first}));
    REQUIRE(step_of(store, id, "d1") == "pending");

    // Another poll claims the device again (and sends it): a new token.
    std::int64_t second = 0;
    REQUIRE(store.claim_for_stage(id, {"d1"}, &second) == std::vector<std::string>{"d1"});
    CHECK(second > first);

    Harness h{store};
    OwedClaimReverts owed;
    owed.owe(id, {undo_first});
    auto deps = h.deps();
    deps.owed_reverts = &owed;
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const auto r = advance(deps, id, cfg, {"d1"}, test_caller());
    CHECK_FALSE(r.four_eyes.has_value());
    // The owed revert matched nothing: the device stays with the later claim and is not sent
    // the stage again by this poll.
    CHECK(step_of(store, id, "d1") == "staging");
    CHECK(h.dispatch_count("stage", "d1") == 0);
    CHECK(owed.take(id).empty()); // applied (to no row), not owed again

    // The same transition with the live token does move it: the guard is the token, not the step.
    const DeviceTransition undo_second{
        .agent_id = "d1", .from_step = "staging", .to_step = "pending", .claim_token = second};
    REQUIRE(store.apply_results(id, {undo_second}));
    CHECK(step_of(store, id, "d1") == "pending");
}

// PR #10923 governance: a device the send did not deliver (offline) is reverted on its own. If
// that write fails, it is owed like a whole-claim revert, so the device is claimed and sent again
// on the next advance instead of staying in 'staging' for good.
TEST_CASE("deployment engine: a not-delivered device whose revert cannot be written is reverted on "
          "the next advance",
          "[pg][deployment][engine]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    const std::string id = "e-notsent-revert-fails";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("n1"), tgt("n2")}));
    Harness h{store};
    OwedClaimReverts owed;
    auto deps = h.deps();
    deps.owed_reverts = &owed;
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const std::unordered_set<std::string> authorized{"n1", "n2"};
    const auto exec_sql = [&](const std::string& sql) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res =
            yuzu::server::pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
        INFO(PQresultErrorMessage(res.get()));
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    };
    exec_sql("CREATE FUNCTION deployment_run_store.refuse_revert() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'revert refused by test'; END $$");
    exec_sql("CREATE TRIGGER refuse_revert BEFORE UPDATE ON "
             "deployment_run_store.deployment_device FOR EACH ROW WHEN (NEW.step = 'pending') "
             "EXECUTE FUNCTION deployment_run_store.refuse_revert()");
    h.offline_agents = {"n2"};
    advance(deps, id, cfg, authorized, test_caller());
    CHECK(step_of(store, id, "n1") == "staging"); // sent
    CHECK(step_of(store, id, "n2") == "staging"); // not delivered; the revert could not be written

    exec_sql("DROP TRIGGER refuse_revert ON deployment_run_store.deployment_device");
    h.offline_agents.clear();
    advance(deps, id, cfg, authorized, test_caller());
    CHECK(owed.take(id).empty());
    CHECK(step_of(store, id, "n2") == "staging"); // reverted, then claimed and sent again
    CHECK(h.dispatch_count("stage", "n2") == 2);
    CHECK(h.dispatch_count("stage", "n1") == 1);
}

// PR #10923 governance: the execute claim carries its own token, and an execute claim refused
// for four-eyes whose revert cannot be written is owed with that token and applied next advance.
TEST_CASE("deployment engine: a refused execute claim whose revert cannot be written is reverted on "
          "the next advance, under the execute claim's token",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const std::string id = "e-4eyes-exec-revert-fails";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("s1")}));
    std::int64_t stage_token = 0;
    REQUIRE(store.claim_for_stage(id, {"s1"}, &stage_token) == std::vector<std::string>{"s1"});
    REQUIRE(store.apply_results(id, {{.agent_id = "s1", .from_step = "staging", .to_step = "staged"}}));
    REQUIRE(step_of(store, id, "s1") == "staged");

    Harness h{store};
    OwedClaimReverts owed;
    auto deps = h.deps();
    deps.owed_reverts = &owed;
    deps.four_eyes_refusal = [](const std::string&, const std::string&) {
        return std::optional<Reason>{};
    };
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const auto exec_sql = [&](const std::string& sql) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res =
            yuzu::server::pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
        INFO(PQresultErrorMessage(res.get()));
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    };
    exec_sql("CREATE FUNCTION deployment_run_store.refuse_revert() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'revert refused by test'; END $$");
    exec_sql("CREATE TRIGGER refuse_revert BEFORE UPDATE ON "
             "deployment_run_store.deployment_device FOR EACH ROW WHEN (NEW.step = 'staged') "
             "EXECUTE FUNCTION deployment_run_store.refuse_revert()");
    h.send_denial = Reason::SecondPersonRequired;
    auto r = advance(deps, id, cfg, {"s1"}, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(step_of(store, id, "s1") == "executing");
    auto held = owed.take(id);
    REQUIRE(held.size() == 1);
    CHECK(held[0].from_step == "executing");
    CHECK(held[0].to_step == "staged");
    CHECK(held[0].claim_token > stage_token); // the execute claim's own token
    owed.owe(id, std::move(held));

    exec_sql("DROP TRIGGER refuse_revert ON deployment_run_store.deployment_device");
    r = advance(deps, id, cfg, {"s1"}, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(step_of(store, id, "s1") == "staged");
    CHECK(owed.take(id).empty());
}

// PR #10923 governance: a claim whose token cannot be read is never retried, because without the
// token the retry could match a row a later claim took.
TEST_CASE("deployment engine: a failed revert of a claim with no token is not owed",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const std::string id = "e-4eyes-no-token";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("z1")}));
    Harness h{store};
    OwedClaimReverts owed;
    auto deps = h.deps();
    deps.owed_reverts = &owed;
    deps.four_eyes_refusal = [](const std::string&, const std::string&) {
        return std::optional<Reason>{};
    };
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    const auto exec_sql = [&](const std::string& sql) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res =
            yuzu::server::pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
        INFO(PQresultErrorMessage(res.get()));
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    };
    // The claim's token is forced to 0, and the revert is refused.
    exec_sql("CREATE FUNCTION deployment_run_store.zero_token() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN NEW.claim_token := 0; RETURN NEW; END $$");
    exec_sql("CREATE TRIGGER zero_token BEFORE UPDATE ON deployment_run_store.deployment_device "
             "FOR EACH ROW WHEN (NEW.step = 'staging') "
             "EXECUTE FUNCTION deployment_run_store.zero_token()");
    exec_sql("CREATE FUNCTION deployment_run_store.refuse_revert() RETURNS trigger "
             "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'revert refused by test'; END $$");
    exec_sql("CREATE TRIGGER refuse_revert BEFORE UPDATE ON "
             "deployment_run_store.deployment_device FOR EACH ROW WHEN (NEW.step = 'pending') "
             "EXECUTE FUNCTION deployment_run_store.refuse_revert()");
    h.send_denial = Reason::SecondPersonRequired;
    const auto r = advance(deps, id, cfg, {"z1"}, test_caller());
    REQUIRE(r.four_eyes.has_value());
    CHECK(step_of(store, id, "z1") == "staging");
    CHECK(owed.take(id).empty());
}

// PR #10923 governance: the store's claim token, at the store seam.
TEST_CASE("deployment run store: each claim stamps a fresh token and a move made under it clears it",
          "[pg][deployment][store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    const std::string id = "s-claim-token";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("t1"), tgt("t2")}));
    const auto exec_sql = [&](const std::string& sql) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res =
            yuzu::server::pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
        INFO(PQresultErrorMessage(res.get()));
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    };

    std::int64_t a = 0;
    REQUIRE(store.claim_for_stage(id, {"t1", "t2"}, &a).size() == 2);
    REQUIRE(a > 0);
    // A wrong token moves nothing; the claim's own token moves its rows.
    CHECK(store.apply_results(
        id, {{.agent_id = "t1", .from_step = "staging", .to_step = "pending", .claim_token = a + 1}}));
    CHECK(step_of(store, id, "t1") == "staging");
    const DeviceTransition undo_t1{
        .agent_id = "t1", .from_step = "staging", .to_step = "pending", .claim_token = a};
    REQUIRE(store.apply_results(id, {undo_t1}));
    CHECK(step_of(store, id, "t1") == "pending");

    // A result transition (token 0) still applies under a later claim.
    std::int64_t b = 0;
    REQUIRE(store.claim_for_stage(id, {"t1"}, &b) == std::vector<std::string>{"t1"});
    CHECK(b > a);
    REQUIRE(store.apply_results(id, {{.agent_id = "t1", .from_step = "staging", .to_step = "staged"}}));
    CHECK(step_of(store, id, "t1") == "staged");

    // A claim written without a token (a server that does not stamp one) leaves the row's token
    // as it was. The revert above cleared it, so that revert, retried now, matches nothing.
    REQUIRE(store.apply_results(id, {{.agent_id = "t2", .from_step = "staging", .to_step = "pending",
                                      .claim_token = a}}));
    exec_sql("UPDATE deployment_run_store.deployment_device SET step = 'staging' "
             "WHERE deployment_id = 's-claim-token' AND agent_id = 't2'");
    REQUIRE(store.apply_results(id, {{.agent_id = "t2", .from_step = "staging", .to_step = "pending",
                                      .claim_token = a}}));
    CHECK(step_of(store, id, "t2") == "staging");
}

TEST_CASE("deployment engine: owed claim settlements are kept per deployment", "[deployment][engine]") {
    OwedClaimReverts owed;
    owed.owe("dep-a", {{.agent_id = "x", .from_step = "staging", .to_step = "pending", .claim_token = 7}});
    CHECK(owed.take("dep-b").empty());
    owed.owe("dep-a", {{.agent_id = "y", .from_step = "staging", .to_step = "pending", .claim_token = 7}});
    const auto a = owed.take("dep-a");
    REQUIRE(a.size() == 2);
    CHECK(a[0].agent_id == "x");
    CHECK(a[1].agent_id == "y");
    CHECK(owed.take("dep-a").empty());
}

TEST_CASE("deployment engine: a send-time refusal for a reason other than four-eyes still fails "
          "the unsent devices",
          "[pg][deployment][engine][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, deprun_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    DeploymentRunStore store{pool};
    REQUIRE(store.is_open());
    using Reason = yuzu::server::detail::DispatchDenialReason;
    const std::string id = "e-4eyes-late-other";
    REQUIRE(store.create_deployment(make_dep(id), {tgt("b1")}));
    Harness h{store};
    auto deps = h.deps();
    deps.four_eyes_refusal = [](const std::string&, const std::string&) {
        return std::optional<Reason>{};
    };
    DeploymentConfig cfg{"https://repo.lan/pkg.msi", "pkg.msi", std::string(64, 'a'), ""};
    h.send_denial = Reason::Forbidden;
    const auto r = advance(deps, id, cfg, {"b1"}, test_caller());
    CHECK_FALSE(r.four_eyes.has_value());
    CHECK(step_of(store, id, "b1") == "failed");
}
