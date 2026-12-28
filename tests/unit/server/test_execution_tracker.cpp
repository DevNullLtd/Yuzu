/**
 * test_execution_tracker.cpp — Unit tests for ExecutionTracker
 *
 * Covers: create, get, query filters, agent status transitions, summary,
 *         refresh_counts, parent-child hierarchy, rerun, mark cancelled.
 */

#include "execution_tracker.hpp"
#include "execution_scope_rules.hpp" // confined_projection
#include "execution_model.hpp"       // execution_coverage_json
#include "gateway_delivery_failure.hpp"
#include "execution_mutation.hpp" // #2146: make_tracker_mutation_ports against a real tracker
#include "command_outbox_store.hpp" // #4982 Part B: reap_stuck_running_executions' cross-schema tests
#include "execution_event_bus.hpp"
#include "sweep_audit_queue.hpp"
#include "recount_coalescer.hpp"
#include "dispatch_announcement.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "test_execution_tracker_pg_helper.hpp"
#include "source_scan.hpp" // #3834: wiring pin for the server.cpp seed call
#include "test_principal_lock_gate.hpp" // yuzu::test::SqlFault, TargetReadTimeoutFault

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <yuzu/metrics.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <deque>
#include <expected>
#include <functional>
#include <latch>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;

// ── Helpers ─────────────────────────────────────────────────────────────────

static Execution make_execution(const std::string& definition_id = "def-001",
                                const std::string& scope = "ostype = 'windows'",
                                const std::string& dispatched_by = "admin") {
    Execution exec;
    exec.definition_id = definition_id;
    exec.scope_expression = scope;
    exec.dispatched_by = dispatched_by;
    exec.status = "running";
    return exec;
}


// #4990: the dispatch record is (command_id -> plugin, action, execution_id). These two helpers keep the
// pre-existing execution-id cases readable: they record under a fixed ordinary plugin and read the
// execution id back; "no record" and "recorded with no execution id" are both reported as the
// empty/absent execution id here, and the provenance cases below read the whole record.
static bool record_cmd(ExecutionTracker& t, const std::string& command_id,
                       const std::string& execution_id) {
    return t.record_command_dispatch(command_id, "echo", "", execution_id);
}
static std::optional<std::string> lookup_exec(const ExecutionTracker& t,
                                              const std::string& command_id) {
    auto rec = t.lookup_command_record(command_id);
    if (!rec)
        return std::nullopt;
    return rec->execution_id;
}

// ── Lifecycle ──────────────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: construction migrates and opens the store",
          "[pg][execution_tracker][db]") {
    // The fixture's own constructor already REQUIREs is_open() — this test
    // exists so a construction failure surfaces here by name rather than as
    // an opaque fixture assertion inside the first unrelated test that
    // happens to run.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    REQUIRE(tracker_bundle->is_open());
}

// ── Create Execution ───────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: create execution", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto result = tracker.create_execution(make_execution());
    REQUIRE(result.has_value());
    CHECK(!result->empty());
}

TEST_CASE("ExecutionTracker: create execution with parameter_values", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto exec = make_execution();
    exec.parameter_values = R"({"timeout": 30, "force": true})";
    auto result = tracker.create_execution(exec);
    REQUIRE(result.has_value());

    auto fetched = tracker.get_execution(*result);
    REQUIRE(fetched.has_value());
    CHECK(fetched->parameter_values == exec.parameter_values);
}

// ── Get Execution ──────────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: get execution", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto result =
        tracker.create_execution(make_execution("def-hostname", "ostype = 'windows'", "operator1"));
    REQUIRE(result.has_value());

    auto exec = tracker.get_execution(*result);
    REQUIRE(exec.has_value());
    CHECK(exec->definition_id == "def-hostname");
    CHECK(exec->scope_expression == "ostype = 'windows'");
    CHECK(exec->dispatched_by == "operator1");
    CHECK(exec->status == "running");
}

TEST_CASE("ExecutionTracker: get nonexistent returns empty", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto result = tracker.get_execution("nonexistent-id");
    CHECK(!result.has_value());
}

// ── Query with Filters ─────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: query all executions", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    tracker.create_execution(make_execution("def-1"));
    tracker.create_execution(make_execution("def-2"));
    tracker.create_execution(make_execution("def-3"));

    auto results = tracker.query_executions();
    REQUIRE(results.size() == 3);
}

TEST_CASE("ExecutionTracker: query by definition_id", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    tracker.create_execution(make_execution("def-alpha"));
    tracker.create_execution(make_execution("def-beta"));
    tracker.create_execution(make_execution("def-alpha"));

    ExecutionQuery q;
    q.definition_id = "def-alpha";
    auto results = tracker.query_executions(q);
    REQUIRE(results.size() == 2);
}

TEST_CASE("ExecutionTracker: query by status", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id1_result = tracker.create_execution(make_execution());
    auto id2_result = tracker.create_execution(make_execution());
    REQUIRE(id1_result.has_value());
    REQUIRE(id2_result.has_value());
    REQUIRE(tracker.mark_cancelled(*id1_result, "admin"));

    ExecutionQuery q;
    q.status = "cancelled";
    auto results = tracker.query_executions(q);
    REQUIRE(results.size() == 1);
    CHECK(results[0].id == *id1_result);
}

TEST_CASE("ExecutionTracker: query with limit", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    for (int i = 0; i < 10; ++i) {
        tracker.create_execution(make_execution("def-" + std::to_string(i)));
    }

    ExecutionQuery q;
    q.limit = 5;
    auto results = tracker.query_executions(q);
    REQUIRE(results.size() == 5);
}

// ── #3789: query_executions_checked / SQL scope pushdown ──────────────────

TEST_CASE("ExecutionTracker: query_executions_checked with no scope matches query_executions",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    REQUIRE(tracker.create_execution(make_execution("def-a")).has_value());
    REQUIRE(tracker.create_execution(make_execution("def-b")).has_value());

    auto checked = tracker.query_executions_checked(ExecutionQuery{}, std::nullopt);
    REQUIRE(checked.has_value());
    CHECK(checked->size() == 2);
}

TEST_CASE("ExecutionTracker: query_executions_checked scope admits the owner's own "
          "dispatch before any agent has responded",
          "[pg][execution_tracker]") {
    // #3789 finding: agent_exec_status is response-arrival seeded, so a
    // just-dispatched execution has zero status rows. Without the owner
    // disjunct, this execution would be invisible to its own dispatcher
    // under an engaged scope.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution("def-owner", "scope", "bob"));
    REQUIRE(id.has_value());

    ExecutionListScope scope;
    scope.owner = "bob";
    // visible_agents deliberately empty — no agent has reported yet.
    auto checked = tracker.query_executions_checked(ExecutionQuery{}, scope);
    REQUIRE(checked.has_value());
    REQUIRE(checked->size() == 1);
    CHECK((*checked)[0].id == *id);
}

TEST_CASE("ExecutionTracker: query_executions_checked scope admits via a visible "
          "agent's status row even when the caller is not the dispatcher",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution("def-teammate", "scope", "alice"));
    REQUIRE(id.has_value());
    AgentExecStatus as;
    as.agent_id = "bob-agent";
    as.status = "success";
    tracker.update_agent_status(*id, as);

    ExecutionListScope scope;
    scope.owner = "bob"; // not the dispatcher
    scope.visible_agents = {"bob-agent"};
    auto checked = tracker.query_executions_checked(ExecutionQuery{}, scope);
    REQUIRE(checked.has_value());
    REQUIRE(checked->size() == 1);
    CHECK((*checked)[0].id == *id);
}

TEST_CASE("ExecutionTracker: query_executions_checked scope excludes an execution "
          "neither dispatched by the owner nor reported by a visible agent",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution("def-hidden", "scope", "alice"));
    REQUIRE(id.has_value());
    AgentExecStatus as;
    as.agent_id = "alice-agent";
    as.status = "success";
    tracker.update_agent_status(*id, as);

    ExecutionListScope scope;
    scope.owner = "bob";
    scope.visible_agents = {"bob-agent"}; // does not include alice-agent
    auto checked = tracker.query_executions_checked(ExecutionQuery{}, scope);
    REQUIRE(checked.has_value());
    CHECK(checked->empty());
}

TEST_CASE("ExecutionTracker: query_executions_checked engaged-empty scope (no owner, "
          "no visible agents) excludes every row",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    REQUIRE(tracker.create_execution(make_execution()).has_value());

    ExecutionListScope scope; // owner empty, visible_agents empty
    auto checked = tracker.query_executions_checked(ExecutionQuery{}, scope);
    REQUIRE(checked.has_value());
    CHECK(checked->empty());
}

TEST_CASE("ExecutionTracker: query_executions_checked scope pushdown respects "
          "LIMIT ordering (INV-3) — a hidden newer execution must not consume the "
          "page while an older visible one exists",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    // Older, visible (dispatched by bob).
    Execution visible_exec = make_execution("def-visible", "scope", "bob");
    visible_exec.dispatched_at = 1000;
    REQUIRE(tracker.create_execution(visible_exec).has_value());
    // Newer, hidden (dispatched by someone else, no visible-agent row).
    Execution hidden_exec = make_execution("def-hidden", "scope", "alice");
    hidden_exec.dispatched_at = 2000;
    REQUIRE(tracker.create_execution(hidden_exec).has_value());

    ExecutionListScope scope;
    scope.owner = "bob";
    ExecutionQuery q;
    q.limit = 1; // if the scope were applied AFTER LIMIT, the hidden newer
                 // row would consume the only slot and the visible one
                 // would never be returned.
    auto checked = tracker.query_executions_checked(q, scope);
    REQUIRE(checked.has_value());
    REQUIRE(checked->size() == 1);
    CHECK((*checked)[0].definition_id == "def-visible");
}

TEST_CASE("ExecutionTracker: get_execution_checked distinguishes absent from present",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto absent = tracker.get_execution_checked("no-such-execution");
    REQUIRE(absent.has_value()); // not degraded
    CHECK_FALSE(absent->has_value()); // genuinely absent

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    auto present = tracker.get_execution_checked(*id);
    REQUIRE(present.has_value());
    REQUIRE(present->has_value());
    CHECK((*present)->id == *id);
}

TEST_CASE("ExecutionTracker: get_agent_statuses_for_executions_checked groups by "
          "execution id and short-circuits on empty input without degrading",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_a = tracker.create_execution(make_execution("def-a"));
    auto id_b = tracker.create_execution(make_execution("def-b"));
    REQUIRE(id_a.has_value());
    REQUIRE(id_b.has_value());
    AgentExecStatus a1;
    a1.agent_id = "agent-1";
    a1.status = "success";
    tracker.update_agent_status(*id_a, a1);

    auto checked = tracker.get_agent_statuses_for_executions_checked({*id_a, *id_b});
    REQUIRE(checked.has_value());
    CHECK(checked->at(*id_a).size() == 1);
    CHECK(checked->find(*id_b) == checked->end()); // no rows -> no key, not degrade

    auto empty_result = tracker.get_agent_statuses_for_executions_checked({});
    REQUIRE(empty_result.has_value());
    CHECK(empty_result->empty());
}

// The agent filter bounds the READ in SQL (a confined caller must not pull every agent row
// of a wide execution). The returned vector size is the observable: dropping the
// `agent_id = ANY(...)` predicate returns all 5 rows here, not 2.
TEST_CASE("ExecutionTracker: the visible-agents filter bounds the status read in SQL "
          "(batched and single)",
          "[pg][execution_tracker][confinement]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_a = tracker.create_execution(make_execution("def-a"));
    auto id_b = tracker.create_execution(make_execution("def-b"));
    REQUIRE(id_a.has_value());
    REQUIRE(id_b.has_value());
    for (const char* agent : {"in-1", "in-2", "out-1", "out-2", "out-3"}) {
        AgentExecStatus a;
        a.agent_id = agent;
        a.status = "success";
        tracker.update_agent_status(*id_a, a);
    }
    AgentExecStatus only_out;
    only_out.agent_id = "out-1";
    only_out.status = "success";
    tracker.update_agent_status(*id_b, only_out);

    const std::optional<std::vector<std::string>> visible{{"in-1", "in-2"}};

    // Unfiltered (default): every row, byte-unchanged behaviour for existing callers.
    auto all = tracker.get_agent_statuses_for_executions_checked({*id_a, *id_b});
    REQUIRE(all.has_value());
    CHECK(all->at(*id_a).size() == 5);
    CHECK(all->at(*id_b).size() == 1);

    // Filtered: only in-scope rows; an execution with only out-of-scope rows has no key.
    auto scoped = tracker.get_agent_statuses_for_executions_checked({*id_a, *id_b}, visible);
    REQUIRE(scoped.has_value());
    REQUIRE(scoped->find(*id_a) != scoped->end());
    CHECK(scoped->at(*id_a).size() == 2);
    CHECK(scoped->at(*id_a)[0].agent_id == "in-1");
    CHECK(scoped->at(*id_a)[1].agent_id == "in-2");
    CHECK(scoped->find(*id_b) == scoped->end());

    // Engaged-empty is deny-all (zero rows, success), NOT unfiltered.
    auto none = tracker.get_agent_statuses_for_executions_checked(
        {*id_a}, std::optional<std::vector<std::string>>{std::vector<std::string>{}});
    REQUIRE(none.has_value());
    CHECK(none->empty());

    // Single-execution twin.
    auto single_all = tracker.get_agent_statuses_checked(*id_a);
    REQUIRE(single_all.has_value());
    CHECK(single_all->size() == 5);
    auto single_scoped = tracker.get_agent_statuses_checked(*id_a, visible);
    REQUIRE(single_scoped.has_value());
    CHECK(single_scoped->size() == 2);
    auto single_none = tracker.get_agent_statuses_checked(
        *id_a, std::optional<std::vector<std::string>>{std::vector<std::string>{}});
    REQUIRE(single_none.has_value());
    CHECK(single_none->empty());
}

// The visible set is bound as ONE Postgres array literal (pg::to_text_array); an id carrying
// the literal's own metacharacters (double quote, backslash, comma, brace) or a space must
// round-trip as a single element and match exactly its row, never split, truncate or widen.
TEST_CASE("ExecutionTracker: the visible-agents filter matches ids carrying array-literal "
          "metacharacters exactly",
          "[pg][execution_tracker][confinement]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution("def-meta"));
    REQUIRE(id.has_value());
    const std::vector<std::string> nasty = {"q\"uote", "back\\slash", "com,ma", "br{ace}",
                                            "sp ace"};
    for (const auto& agent : nasty) {
        AgentExecStatus a;
        a.agent_id = agent;
        a.status = "success";
        tracker.update_agent_status(*id, a);
    }
    for (const char* agent : {"plain", "q", "com", "ma", "sp"}) { // fragments must NOT match
        AgentExecStatus a;
        a.agent_id = agent;
        a.status = "success";
        tracker.update_agent_status(*id, a);
    }

    auto agent_ids = [](const std::vector<AgentExecStatus>& rows) {
        std::vector<std::string> out;
        for (const auto& r : rows)
            out.push_back(r.agent_id);
        std::sort(out.begin(), out.end());
        return out;
    };
    auto want = nasty;
    std::sort(want.begin(), want.end());

    auto single = tracker.get_agent_statuses_checked(*id, std::optional<std::vector<std::string>>{nasty});
    REQUIRE(single.has_value());
    CHECK(agent_ids(*single) == want);

    auto batched = tracker.get_agent_statuses_for_executions_checked(
        {*id}, std::optional<std::vector<std::string>>{nasty});
    REQUIRE(batched.has_value());
    REQUIRE(batched->find(*id) != batched->end());
    CHECK(agent_ids(batched->at(*id)) == want);

    // The same literal in the list-scope EXISTS predicate.
    ExecutionListScope scope;
    scope.visible_agents = nasty;
    auto listed = tracker.query_executions_checked(ExecutionQuery{}, scope);
    REQUIRE(listed.has_value());
    REQUIRE(listed->size() == 1);
    CHECK((*listed)[0].id == *id);

    // A single nasty id alone selects only its own row.
    auto one = tracker.get_agent_statuses_checked(
        *id, std::optional<std::vector<std::string>>{std::vector<std::string>{"com,ma"}});
    REQUIRE(one.has_value());
    REQUIRE(one->size() == 1);
    CHECK((*one)[0].agent_id == "com,ma");
}

// A service-scoped session has no owner disjunct (the fragment clears it): empty owner with a
// non-empty visible set must admit ONLY via the visible-agent EXISTS, never as an owner match on
// an empty dispatched_by, and never as a no-filter.
TEST_CASE("ExecutionTracker: query_executions_checked scope with no owner and a visible set "
          "admits only through the visible agents",
          "[pg][execution_tracker][confinement]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto via_agent = tracker.create_execution(make_execution("def-via", "scope", "minter"));
    auto other_agent = tracker.create_execution(make_execution("def-other", "scope", "minter"));
    auto no_rows = tracker.create_execution(make_execution("def-none", "scope", "minter"));
    auto empty_owner_row = tracker.create_execution(make_execution("def-eo", "scope", ""));
    REQUIRE(via_agent.has_value());
    REQUIRE(other_agent.has_value());
    REQUIRE(no_rows.has_value());
    REQUIRE(empty_owner_row.has_value());
    AgentExecStatus in;
    in.agent_id = "agent-in";
    in.status = "success";
    tracker.update_agent_status(*via_agent, in);
    AgentExecStatus out;
    out.agent_id = "agent-out";
    out.status = "success";
    tracker.update_agent_status(*other_agent, out);

    ExecutionListScope scope; // owner deliberately empty
    scope.visible_agents = {"agent-in"};
    auto checked = tracker.query_executions_checked(ExecutionQuery{}, scope);
    REQUIRE(checked.has_value());
    REQUIRE(checked->size() == 1);
    CHECK((*checked)[0].id == *via_agent);
}

TEST_CASE("ExecutionTracker: get_children_checked distinguishes genuinely-no-children "
          "from a degraded read",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    auto checked = tracker.get_children_checked(*id, std::nullopt);
    REQUIRE(checked.has_value());       // not degraded
    CHECK(checked->children.empty());   // genuinely no children
    CHECK_FALSE(checked->truncated);
}

// ── Update Agent Status ────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: update_agent_status dispatched -> running -> success",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    // dispatched
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "dispatched";
    as.dispatched_at = 1000;
    tracker.update_agent_status(*id_result, as);

    // running (first response)
    as.status = "running";
    as.first_response_at = 1001;
    tracker.update_agent_status(*id_result, as);

    // success (terminal)
    as.status = "success";
    as.completed_at = 1002;
    as.exit_code = 0;
    tracker.update_agent_status(*id_result, as);

    auto statuses = tracker.get_agent_statuses(*id_result);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].agent_id == "agent-1");
    CHECK(statuses[0].status == "success");
    CHECK(statuses[0].exit_code == 0);
}

TEST_CASE("ExecutionTracker: a stale 'running' update arriving AFTER a terminal status does not "
          "regress the row (CHAOS-TTL-1 keepalive hardening)",
          "[pg][execution_tracker][concurrency][adr1007]") {
    // security-guardian finding on the CHAOS-TTL-1 agent-core keepalive: the
    // keepalive thread's periodic snapshot-then-write of in_flight_ids_ has
    // no re-check against a command that completes mid-sweep — an ordinary
    // race, no attacker required — so a stale keepalive 'running' response
    // can legitimately arrive at the server strictly AFTER the command's own
    // real terminal response. Without this guard, the unconditional
    // ON CONFLICT upsert would flip an already-terminal row back to
    // status='running', completed_at=0, silently corrupting the executions
    // drawer / SSE / per-agent KPI surface with no self-healing signal ever
    // arriving afterward (agents do not re-send a terminal status).
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    AgentExecStatus terminal;
    terminal.agent_id = "agent-1";
    terminal.status = "success";
    terminal.dispatched_at = 1000;
    terminal.first_response_at = 1001;
    terminal.completed_at = 1002;
    terminal.exit_code = 0;
    tracker.update_agent_status(*id_result, terminal);

    // A stale keepalive ping, reordered to arrive strictly after the
    // terminal write — same shape as ExecutionTracker::renew_concurrency_
    // claim's caller (notify_exec_tracker's RUNNING case), different
    // (larger, nonzero) exit_code/error_detail to prove these columns are
    // untouched too, not just `status`.
    AgentExecStatus stale_running;
    stale_running.agent_id = "agent-1";
    stale_running.status = "running";
    stale_running.first_response_at = 1050; // later than the real one — must NOT move it either
    stale_running.completed_at = 0;
    stale_running.exit_code = 99;
    stale_running.error_detail = "should never be visible";
    tracker.update_agent_status(*id_result, stale_running);

    auto statuses = tracker.get_agent_statuses(*id_result);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].status == "success");
    CHECK(statuses[0].completed_at == 1002);
    CHECK(statuses[0].exit_code == 0);
    CHECK(statuses[0].error_detail.empty());
    // first_response_at's own "only fill if zero" rule already protects this
    // column independently of the terminal guard — confirm both hold together.
    CHECK(statuses[0].first_response_at == 1001);

    // #2673: the FIRST final result stands. A second, different terminal write is
    // refused too (an HA WS-0 redelivery replays the original outcome, so a
    // differing one is not a normal redelivery).
    AgentExecStatus second_terminal;
    second_terminal.agent_id = "agent-1";
    second_terminal.status = "failure";
    second_terminal.completed_at = 2000;
    second_terminal.exit_code = 1;
    second_terminal.error_detail = "redelivered as failure";
    tracker.update_agent_status(*id_result, second_terminal);

    auto restatuses = tracker.get_agent_statuses(*id_result);
    REQUIRE(restatuses.size() == 1);
    CHECK(restatuses[0].status == "success");
    CHECK(restatuses[0].completed_at == 1002);
    CHECK(restatuses[0].exit_code == 0);
    CHECK(restatuses[0].error_detail.empty());
}

TEST_CASE("ExecutionTracker: update_agent_status failure with error_detail",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "failure";
    as.dispatched_at = 1000;
    as.completed_at = 1005;
    as.exit_code = 1;
    as.error_detail = "plugin timeout";
    tracker.update_agent_status(*id_result, as);

    auto statuses = tracker.get_agent_statuses(*id_result);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].status == "failure");
    CHECK(statuses[0].exit_code == 1);
    CHECK(statuses[0].error_detail == "plugin timeout");
}

TEST_CASE("ExecutionTracker: get_agent_statuses multiple agents", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    for (int i = 0; i < 4; ++i) {
        AgentExecStatus as;
        as.agent_id = "agent-" + std::to_string(i);
        as.status = (i < 3) ? "success" : "failure";
        as.dispatched_at = 1000;
        as.completed_at = 1005;
        as.exit_code = (i < 3) ? 0 : 1;
        tracker.update_agent_status(*id_result, as);
    }

    auto statuses = tracker.get_agent_statuses(*id_result);
    REQUIRE(statuses.size() == 4);
}

TEST_CASE("ExecutionTracker: update_agent_status on unknown execution_id is a no-op",
          "[pg][execution_tracker][issue872]") {
    // Out-of-band dispatches that bypass the workflow-routes create path
    // (CLI / direct gRPC / re-mapped command_id) can reach
    // update_agent_status with an execution_id that has no row in the
    // `executions` table. The mutator must tolerate this — no crash, no
    // SQL constraint violation. The chained refresh_counts must likewise
    // return cleanly when there is nothing to aggregate.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    AgentExecStatus as;
    as.agent_id = "agent-ghost";
    as.status = "success";
    as.dispatched_at = 1000;
    as.completed_at = 1005;
    as.exit_code = 0;
    // Must not throw, must not abort the test process.
    tracker.update_agent_status("exec-does-not-exist", as);

    // No parent execution row was created; querying it returns empty.
    auto fetched = tracker.get_execution("exec-does-not-exist");
    CHECK_FALSE(fetched.has_value());

    // The agent_exec_status schema has NO foreign-key constraint on
    // execution_id (no `FOREIGN KEY(execution_id) REFERENCES executions(id)`
    // at execution_tracker.cpp lines 105-115), so the orphan row IS written.
    // Pin this as the canonical behaviour — if a future migration adds FK
    // enforcement (so the upsert silently no-ops or sqlite3_step returns
    // SQLITE_CONSTRAINT), this test will flip to size==0 and force a
    // conscious decision about the new contract. Without an explicit size
    // assertion the test would silently pass on either path, masking the
    // schema regression.
    auto statuses = tracker.get_agent_statuses("exec-does-not-exist");
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].agent_id == "agent-ghost");
    CHECK(statuses[0].status == "success");
}

TEST_CASE("ExecutionTracker: update_agent_status alone advances parent aggregates "
          "(chain invariant)",
          "[pg][execution_tracker][issue872]") {
    // UAT 2026-05-06 fix 18e8766 chained refresh_counts inside
    // update_agent_status so callers no longer need an explicit refresh.
    // The `test_rest_api_t2.cpp` cleanup in PR #1068 dropped 7 redundant
    // explicit calls based on this chain. If a future refactor breaks the
    // chain (e.g. moves refresh behind a flag or an async queue),
    // test_rest_api_t2.cpp's lower-bound assertions (>= 2) would still
    // pass with stale aggregates — only the workflow_routes terminal-
    // threshold test would bite. This case pins the chain at the mutator
    // itself so any chain-break fails ONE focused test with a clear name.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto exec = make_execution();
    exec.agents_targeted = 1;
    auto id_result = tracker.create_execution(exec);
    REQUIRE(id_result.has_value());

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.dispatched_at = 1000;
    as.completed_at = 1005;
    as.exit_code = 0;
    // Single call, no explicit refresh_counts. The chain inside
    // update_agent_status MUST recompute aggregates and advance status.
    tracker.update_agent_status(*id_result, as);

    auto summary = tracker.get_summary(*id_result);
    CHECK(summary.agents_responded == 1);
    CHECK(summary.agents_success == 1);
    CHECK(summary.agents_failure == 0);
}

// ── Summary ────────────────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: get_summary", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto exec = make_execution();
    exec.agents_targeted = 4;
    auto id_result = tracker.create_execution(exec);
    REQUIRE(id_result.has_value());

    auto summary = tracker.get_summary(*id_result);
    CHECK(summary.id == *id_result);
    CHECK(summary.agents_targeted == 4);
}

TEST_CASE("ExecutionTracker: summary after refresh_counts", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto exec = make_execution();
    exec.agents_targeted = 3;
    auto id_result = tracker.create_execution(exec);
    REQUIRE(id_result.has_value());

    // Add agent statuses
    AgentExecStatus s1;
    s1.agent_id = "a1";
    s1.status = "success";
    tracker.update_agent_status(*id_result, s1);

    AgentExecStatus s2;
    s2.agent_id = "a2";
    s2.status = "success";
    tracker.update_agent_status(*id_result, s2);

    AgentExecStatus s3;
    s3.agent_id = "a3";
    s3.status = "failure";
    s3.exit_code = 1;
    tracker.update_agent_status(*id_result, s3);

    // Refresh aggregate counts from agent_exec_status rows
    tracker.refresh_counts(*id_result);

    auto summary = tracker.get_summary(*id_result);
    CHECK(summary.agents_responded == 3);
    CHECK(summary.agents_success == 2);
    CHECK(summary.agents_failure == 1);
    CHECK(summary.progress_pct > 0);
}

TEST_CASE("ExecutionTracker: refresh_counts retries and recovers from transient row-lock "
          "contention instead of wedging the execution (governance adversarial review "
          "2026-08-31, CHAOS-01)",
          "[pg][execution_tracker][chaos]") {
    // Reproduces UP-1: the pre-migration SQLite recursive_mutex blocked
    // UNBOUNDEDLY on contention (never dropped an update, only queued); the
    // Postgres port's bounded lock_timeout can cancel a queued
    // refresh_counts call instead, and pre-fix that failure was silent and
    // final — the execution stayed "running" forever. This test proves the
    // fix's single retry recovers once the contending transaction releases,
    // which it reliably does well inside a real lock_timeout window.
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);

    // lock_timeout wide enough to be robust to CI scheduling jitter
    // (governance PR review, 2026-08-31, Doomgoose: the original 100ms/150ms
    // pair left only a ~50ms margin on each side, and a mutant that broke the
    // retry was observed to false-green under a loaded run). Attempt 2 gets
    // its OWN fresh lock_timeout window starting when attempt 1 fails
    // (~kLockTimeout after t=0), so the safe range for the release delay is
    // strictly between kLockTimeout and 2*kLockTimeout — kReleaseDelay sits
    // centered in that range with a wide (150ms) margin on both sides.
    constexpr auto kLockTimeout = std::chrono::milliseconds{300};
    constexpr auto kReleaseDelay = std::chrono::milliseconds{450};
    yuzu::server::pg::PgPool store_pool{
        {.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = static_cast<int>(kLockTimeout.count())}};
    REQUIRE(store_pool.valid());
    ExecutionTracker tracker{store_pool};
    REQUIRE(tracker.is_open());

    auto exec = make_execution();
    exec.agents_targeted = 1;
    auto id_result = tracker.create_execution(exec);
    REQUIRE(id_result.has_value());
    const std::string execution_id = *id_result;

    // A second, independent connection holds an exclusive row lock on the
    // execution for longer than store_pool's lock_timeout, so the FIRST
    // refresh_counts attempt (chained inside update_agent_status) is
    // guaranteed to be cancelled and abandoned.
    yuzu::server::pg::PgPool locker_pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(locker_pool.valid());
    auto locker_lease = locker_pool.try_acquire_for(std::chrono::milliseconds{2000});
    REQUIRE(locker_lease);
    auto begin = pg::exec_params(locker_lease.get(), "BEGIN", std::vector<std::string>{});
    REQUIRE(begin.status() == PGRES_COMMAND_OK);
    auto lock = pg::exec_params(
        locker_lease.get(), "SELECT 1 FROM execution_tracker.executions WHERE id=$1 FOR UPDATE",
        std::vector<std::string>{execution_id});
    REQUIRE(lock.status() == PGRES_TUPLES_OK);

    // Releases the lock partway through the store's retry window — well
    // after kLockTimeout has already cancelled attempt 1, well before a
    // human would notice anything.
    std::thread releaser([&] {
        std::this_thread::sleep_for(kReleaseDelay);
        auto rollback =
            pg::exec_params(locker_lease.get(), "ROLLBACK", std::vector<std::string>{});
        CHECK(rollback.status() == PGRES_COMMAND_OK);
    });

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.dispatched_at = 1000;
    as.completed_at = 1005;
    as.exit_code = 0;
    auto before = std::chrono::steady_clock::now();
    tracker.update_agent_status(execution_id, as);
    auto elapsed = std::chrono::steady_clock::now() - before;

    releaser.join();

    // Proves attempt 1 actually got cancelled rather than the test passing
    // by luck (e.g. the lock happening to already be free) — the call must
    // have blocked for at least one full lock_timeout window before the
    // retry could succeed. No log-capture seam exists in this file, so a
    // coarse wall-clock floor is the cheapest reliable proof (governance PR
    // review, 2026-08-31, Doomgoose: "never asserts attempt 1 was
    // cancelled").
    CHECK(elapsed >= kLockTimeout);

    // Pre-fix: this would be stuck at "running" with stale (zero) aggregate
    // counts — attempt 1 was cancelled and nothing ever retried it.
    auto summary = tracker.get_summary(execution_id);
    CHECK(summary.agents_responded == 1);
    CHECK(summary.agents_success == 1);
    auto row = tracker.get_execution(execution_id);
    REQUIRE(row.has_value());
    CHECK(row->status == "succeeded");
}

// ── Parent-Child Hierarchy ─────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: parent-child relationship", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto parent_result = tracker.create_execution(make_execution());
    REQUIRE(parent_result.has_value());

    Execution child = make_execution();
    child.parent_id = *parent_result;
    auto child_result = tracker.create_execution(child);
    REQUIRE(child_result.has_value());

    auto children = tracker.get_children(*parent_result);
    REQUIRE(children.size() == 1);
    CHECK(children[0].parent_id == *parent_result);
}

TEST_CASE("ExecutionTracker: multiple children", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto parent_result = tracker.create_execution(make_execution());
    REQUIRE(parent_result.has_value());

    for (int i = 0; i < 3; ++i) {
        Execution child = make_execution();
        child.parent_id = *parent_result;
        tracker.create_execution(child);
    }

    auto children = tracker.get_children(*parent_result);
    REQUIRE(children.size() == 3);
}

TEST_CASE("ExecutionTracker: get_children empty for execution without children",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    auto children = tracker.get_children(*id_result);
    CHECK(children.empty());
}

// #2146 A2-R1 governance re-review (blocking): get_children_checked's query
// had NO LIMIT at all before this fix -- kExecutionChildrenCap
// (execution_tracker.cpp) queries one row PAST the cap so a parent with
// EXACTLY the cap's worth of children is never misreported as truncated
// (same +1-row sentinel idiom as ScheduleEngine::query_schedules_checked's
// own boundary tests, test_schedule_engine.cpp). Unrestricted (nullopt)
// scope -- the cap value dropped 500->100 in the #2146 A2-R1 Gate 8
// re-review (Astra opinion: ScheduleEngine's fixed no-param kScheduleListCap
// is the closer analogue), but the RAW, unscoped shape this test exercises
// is otherwise unchanged.
TEST_CASE("ExecutionTracker: get_children_checked at exactly the cap is not "
          "misreported as truncated (#2146 A2-R1 boundary)",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto parent_result = tracker.create_execution(make_execution());
    REQUIRE(parent_result.has_value());

    for (int i = 0; i < 100; ++i) {
        Execution child = make_execution("def-child-" + std::to_string(i));
        child.parent_id = *parent_result;
        REQUIRE(tracker.create_execution(child).has_value());
    }

    auto checked = tracker.get_children_checked(*parent_result, std::nullopt);
    REQUIRE(checked.has_value());
    CHECK(checked->children.size() == 100);
    CHECK_FALSE(checked->truncated);
}

// Sibling of the exact-cap test above: one child OVER the cap must come back
// capped at 100 rows WITH result.truncated == true -- the honest signal REST
// v1, the legacy route, and MCP all surface as result_truncated_by_cap.
// Before this fix there was no cap at all, so this scenario could not be
// distinguished from "the parent genuinely has 101 children" either --
// worse, an unbounded read.
TEST_CASE("ExecutionTracker: get_children_checked truncates and flags a parent one "
          "over the cap (#2146 A2-R1 boundary)",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto parent_result = tracker.create_execution(make_execution());
    REQUIRE(parent_result.has_value());

    for (int i = 0; i < 101; ++i) {
        Execution child = make_execution("def-child-" + std::to_string(i));
        child.parent_id = *parent_result;
        REQUIRE(tracker.create_execution(child).has_value());
    }

    auto checked = tracker.get_children_checked(*parent_result, std::nullopt);
    REQUIRE(checked.has_value());
    CHECK(checked->children.size() == 100);
    CHECK(checked->truncated);
}

// #2146 A2-R1 Gate 8 re-review fix: the exact bug this fold closes -- the
// cap used to apply to the RAW row set BEFORE the caller-side confinement
// filter, so a caller's own visible child could be displaced entirely out
// of the capped window by invisible siblings dispatched more recently
// (dispatched_at DESC). 105 invisible children (dispatched strictly AFTER
// the visible one, so they occupy the top of the DESC-ordered window) plus
// one visible child; a confined scope naming only the visible child's
// dispatcher must still return it, and truncated must be false (the
// caller's OWN visible row set -- one row -- is nowhere near the cap).
TEST_CASE("ExecutionTracker: get_children_checked pushes the scope into SQL "
          "before the cap -- an invisible sibling cannot displace a visible "
          "child out of the capped window (#2146 A2-R1 Gate 8 fix)",
          "[pg][execution_tracker][security]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto parent_result = tracker.create_execution(make_execution());
    REQUIRE(parent_result.has_value());

    Execution visible_child = make_execution("def-visible", "", "someone-else");
    visible_child.parent_id = *parent_result;
    visible_child.dispatched_at = 1000;
    auto visible_id = tracker.create_execution(visible_child);
    REQUIRE(visible_id.has_value());
    AgentExecStatus visible_status;
    visible_status.agent_id = "agent-visible";
    visible_status.status = "success";
    tracker.update_agent_status(*visible_id, visible_status);

    for (int i = 0; i < 105; ++i) {
        Execution invisible_child = make_execution("def-invisible-" + std::to_string(i), "",
                                                    "someone-else");
        invisible_child.parent_id = *parent_result;
        // Strictly newer than the visible child -> every one of these sorts
        // ahead of it in the dispatched_at DESC window the old, unscoped cap
        // used to apply.
        invisible_child.dispatched_at = 2000 + i;
        auto invisible_id = tracker.create_execution(invisible_child);
        REQUIRE(invisible_id.has_value());
        AgentExecStatus invisible_status;
        invisible_status.agent_id = "agent-invisible-" + std::to_string(i);
        invisible_status.status = "success";
        tracker.update_agent_status(*invisible_id, invisible_status);
    }

    yuzu::server::ExecutionListScope scope;
    scope.owner = "nobody-owns-these"; // not the dispatcher of any child here
    scope.visible_agents = {"agent-visible"};

    auto checked = tracker.get_children_checked(*parent_result, scope);
    REQUIRE(checked.has_value());
    REQUIRE(checked->children.size() == 1);
    CHECK(checked->children[0].id == *visible_id);
    CHECK_FALSE(checked->truncated);
}

// At-cap boundary for the SCOPED (visible) count, not the raw count: exactly
// 100 vs 101 children visible to the caller, each mixed in among invisible
// siblings so the boundary genuinely exercises the scoped SQL path rather
// than degenerating into the unscoped test above.
TEST_CASE("ExecutionTracker: get_children_checked's cap boundary is the "
          "caller's VISIBLE child count -- not the raw row count "
          "(#2146 A2-R1 Gate 8 fix)",
          "[pg][execution_tracker][security]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto make_visible_batch = [&](const std::string& parent_id, int count) {
        for (int i = 0; i < count; ++i) {
            Execution child = make_execution("def-vis-" + std::to_string(i), "", "someone-else");
            child.parent_id = parent_id;
            child.dispatched_at = 1000 + i;
            auto id = tracker.create_execution(child);
            REQUIRE(id.has_value());
            AgentExecStatus s;
            s.agent_id = "agent-visible";
            s.status = "success";
            tracker.update_agent_status(*id, s);
        }
    };
    auto make_invisible_batch = [&](const std::string& parent_id, int count) {
        for (int i = 0; i < count; ++i) {
            Execution child = make_execution("def-inv-" + std::to_string(i), "", "someone-else");
            child.parent_id = parent_id;
            child.dispatched_at = 5000 + i;
            auto id = tracker.create_execution(child);
            REQUIRE(id.has_value());
            AgentExecStatus s;
            s.agent_id = "agent-invisible-" + std::to_string(i);
            s.status = "success";
            tracker.update_agent_status(*id, s);
        }
    };

    yuzu::server::ExecutionListScope scope;
    scope.owner = "nobody-owns-these";
    scope.visible_agents = {"agent-visible"};

    SECTION("exactly 100 visible children, plus invisible noise, is not truncated") {
        auto parent_result = tracker.create_execution(make_execution());
        REQUIRE(parent_result.has_value());
        make_visible_batch(*parent_result, 100);
        make_invisible_batch(*parent_result, 20);

        auto checked = tracker.get_children_checked(*parent_result, scope);
        REQUIRE(checked.has_value());
        CHECK(checked->children.size() == 100);
        CHECK_FALSE(checked->truncated);
    }

    SECTION("101 visible children, plus invisible noise, is truncated at 100") {
        auto parent_result = tracker.create_execution(make_execution());
        REQUIRE(parent_result.has_value());
        make_visible_batch(*parent_result, 101);
        make_invisible_batch(*parent_result, 20);

        auto checked = tracker.get_children_checked(*parent_result, scope);
        REQUIRE(checked.has_value());
        CHECK(checked->children.size() == 100);
        CHECK(checked->truncated);
    }
}

// #2146 A2-R1 Gate 8 review round: a migration adding a supporting index on
// executions(parent_id) was authored and then removed before this PR merged
// (adversarial review found it a docs/postgres-store-playbook.md
// non-transactional-migration policy-floor violation on an already-non-empty
// table -- see execution_tracker.cpp's trailing comment inside kMigrations,
// after the v5 entry, and #4624). get_children_checked's query is therefore
// a deliberate, disclosed sequential scan today; the test below pins its
// statement_timeout bound instead of an index-presence assertion.

// #2146 A2-R1 Gate 8 fix: get_children_checked's query ran under the pool's
// 30s default statement_timeout, vastly exceeding the ~1.5s acquire budget
// every other reader of this shared pool assumes (rbac_store included). Hold
// an ACCESS EXCLUSIVE lock on `executions` from a SEPARATE side connection
// (never the tracker's own pool, so the tracker stays "open" and this is a
// genuine single-statement stall, not a pool/connection outage) and confirm
// get_children_checked returns degraded (nullopt) at roughly the SET LOCAL
// statement_timeout (~1.5s), never blocking anywhere near the pool's 30s
// default or the connection-level 10s lock_timeout (pg_pool.hpp) -- both of
// which are strictly larger, so the SET LOCAL override must be the one that
// actually fires.
TEST_CASE("ExecutionTracker: get_children_checked's statement_timeout fires "
          "well under the pool's 30s default (#2146 A2-R1 Gate 8 fix)",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto parent_result = tracker.create_execution(make_execution());
    REQUIRE(parent_result.has_value());

    pg::PgConn locker{PQconnectdb(tracker_bundle.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    {
        pg::PgResult begin = pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{});
        REQUIRE(begin.status() == PGRES_COMMAND_OK);
        pg::PgResult lock = pg::exec_params(
            locker.get(), "LOCK TABLE execution_tracker.executions IN ACCESS EXCLUSIVE MODE",
            std::vector<std::string>{});
        REQUIRE(lock.status() == PGRES_COMMAND_OK);
    }

    const auto t0 = std::chrono::steady_clock::now();
    auto checked = tracker.get_children_checked(*parent_result, std::nullopt);
    const auto elapsed = std::chrono::steady_clock::now() - t0;

    // Release the lock regardless of the assertion outcome below.
    pg::PgResult rollback =
        pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{});
    (void)rollback;

    CHECK_FALSE(checked.has_value());
    CHECK(elapsed < std::chrono::seconds(8));
}

// ── Rerun ──────────────────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: create_rerun all agents", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    // Simulate agent statuses
    AgentExecStatus s1;
    s1.agent_id = "a1";
    s1.status = "success";
    tracker.update_agent_status(*id_result, s1);

    AgentExecStatus s2;
    s2.agent_id = "a2";
    s2.status = "failure";
    s2.exit_code = 1;
    tracker.update_agent_status(*id_result, s2);

    auto rerun_result = tracker.create_rerun(*id_result, "admin", false);
    REQUIRE(rerun_result.has_value());

    auto rerun = tracker.get_execution(*rerun_result);
    REQUIRE(rerun.has_value());
    CHECK(rerun->rerun_of == *id_result);
    CHECK(rerun->definition_id == "def-001");
}

TEST_CASE("ExecutionTracker: create_rerun failed_only", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    AgentExecStatus s1;
    s1.agent_id = "a1";
    s1.status = "success";
    tracker.update_agent_status(*id_result, s1);

    AgentExecStatus s2;
    s2.agent_id = "a2";
    s2.status = "failure";
    s2.exit_code = 1;
    tracker.update_agent_status(*id_result, s2);

    AgentExecStatus s3;
    s3.agent_id = "a3";
    s3.status = "failure";
    s3.exit_code = 2;
    tracker.update_agent_status(*id_result, s3);

    auto rerun_result = tracker.create_rerun(*id_result, "admin", true);
    REQUIRE(rerun_result.has_value());

    auto rerun = tracker.get_execution(*rerun_result);
    REQUIRE(rerun.has_value());
    CHECK(rerun->rerun_of == *id_result);
}

TEST_CASE("ExecutionTracker: create_rerun nonexistent fails", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto rerun_result = tracker.create_rerun("nonexistent-id", "admin", false);
    CHECK(!rerun_result.has_value());
}

// ── Mark Cancelled ─────────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: mark_cancelled", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    CHECK(tracker.mark_cancelled(*id_result, "admin"));

    auto exec = tracker.get_execution(*id_result);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
    CHECK(exec->completed_at > 0);
}

TEST_CASE("ExecutionTracker: mark_cancelled sets completed_at", "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    auto before = tracker.get_execution(*id_result);
    REQUIRE(before.has_value());
    CHECK(before->completed_at == 0);

    CHECK(tracker.mark_cancelled(*id_result, "operator1"));

    auto after = tracker.get_execution(*id_result);
    REQUIRE(after.has_value());
    CHECK(after->completed_at > 0);
}

// ── CC-07 typed plugin result status (PR1.1 finding F11) ───────────────────
//
// update_agent_status binds plugin_result_status into agent_exec_status and
// get_agent_statuses reads it back, but no test set it to anything but the
// 0/UNDECLARED default — so binding a literal 0, or dropping the column from
// the ON CONFLICT update list, would have left the suite green while the
// executions drawer silently lost every plugin-reported status. Values mirror
// YuzuResultStatus in sdk/include/yuzu/plugin.h (4 = CONSTRAINED, 2 =
// UNAVAILABLE), chosen distinct from exit_code so a crossed bind is caught.

TEST_CASE("ExecutionTracker: plugin_result_status round-trips through update/get (CC-07)",
          "[pg][execution_tracker][cc07]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    AgentExecStatus s;
    s.agent_id = "agent-1";
    s.status = "success";
    s.exit_code = 0;
    s.plugin_result_status = 4; // CONSTRAINED
    tracker.update_agent_status(*id_result, s);

    // An agent whose plugin reported nothing stays honestly undeclared.
    AgentExecStatus silent;
    silent.agent_id = "agent-2";
    silent.status = "success";
    tracker.update_agent_status(*id_result, silent);

    auto statuses = tracker.get_agent_statuses(*id_result);
    REQUIRE(statuses.size() == 2);
    int seen = 0;
    for (const auto& st : statuses) {
        if (st.agent_id == "agent-1") {
            CHECK(st.plugin_result_status == 4);
            ++seen;
        } else if (st.agent_id == "agent-2") {
            CHECK(st.plugin_result_status == 0);
            ++seen;
        }
    }
    CHECK(seen == 2);
}

TEST_CASE("ExecutionTracker: response_dropped is counted and is sticky",
          "[pg][execution_tracker][response_dropped]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    AgentExecStatus kept;
    kept.agent_id = "agent-kept";
    kept.status = "success";
    // True once the row is written: notify_exec_tracker forgets an unverified-frame record only
    // then, and records a lost answer itself when it is false.
    CHECK(tracker.update_agent_status(*id_result, kept));

    // A terminal write that reports a lost answer still counts as responded; the dropped count says
    // its answer is missing.
    AgentExecStatus lost;
    lost.agent_id = "agent-lost";
    lost.status = "success";
    lost.response_dropped = true;
    CHECK(tracker.update_agent_status(*id_result, lost));

    auto summary = tracker.get_summary(*id_result);
    CHECK(summary.agents_responded == 2);
    CHECK(tracker.count_response_dropped(*id_result) == 1);

    // No later write clears it: a stale running frame, nor a redelivered terminal one whose
    // response was stored.
    AgentExecStatus stale;
    stale.agent_id = "agent-lost";
    stale.status = "running";
    tracker.update_agent_status(*id_result, stale);
    CHECK(tracker.count_response_dropped(*id_result) == 1);

    AgentExecStatus redelivered;
    redelivered.agent_id = "agent-lost";
    redelivered.status = "success";
    tracker.update_agent_status(*id_result, redelivered);
    CHECK(tracker.count_response_dropped(*id_result) == 1);
}

TEST_CASE("ExecutionTracker: a lost streaming frame survives the agent's terminal write",
          "[pg][execution_tracker][response_dropped]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    // A RUNNING frame the store did not keep, then more RUNNING frames that were stored.
    AgentExecStatus running;
    running.agent_id = "agent-stream";
    running.status = "running";
    running.response_dropped = true;
    tracker.update_agent_status(*id_result, running);
    CHECK(tracker.count_response_dropped(*id_result) == 1);

    running.response_dropped = false;
    tracker.update_agent_status(*id_result, running);
    CHECK(tracker.count_response_dropped(*id_result) == 1);

    // The terminal write carries a stored answer; the flag still holds, because the stored
    // terminal row cannot restore the lost frame.
    AgentExecStatus terminal;
    terminal.agent_id = "agent-stream";
    terminal.status = "success";
    tracker.update_agent_status(*id_result, terminal);
    auto summary = tracker.get_summary(*id_result);
    CHECK(summary.agents_responded == 1);
    CHECK(tracker.count_response_dropped(*id_result) == 1);

    // An agent whose frames were all kept is unaffected.
    AgentExecStatus clean;
    clean.agent_id = "agent-clean";
    clean.status = "success";
    tracker.update_agent_status(*id_result, clean);
    CHECK(tracker.count_response_dropped(*id_result) == 1);
}

// The dropped count is exact: zero for an execution whose agents all had their answers kept,
// and one per agent whose answer was not (never a floor or a "not known" stand-in).
TEST_CASE("ExecutionTracker: count_response_dropped is exact per execution",
          "[pg][execution_tracker][response_dropped]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto clean_exec = tracker.create_execution(make_execution());
    auto lossy_exec = tracker.create_execution(make_execution());
    REQUIRE(clean_exec.has_value());
    REQUIRE(lossy_exec.has_value());

    // No agent rows yet: zero, not "unknown".
    CHECK(tracker.count_response_dropped(*clean_exec) == 0);

    AgentExecStatus kept;
    kept.agent_id = "agent-kept";
    kept.status = "success";
    tracker.update_agent_status(*clean_exec, kept);
    AgentExecStatus clean;
    clean.agent_id = "agent-clean";
    clean.status = "failure";
    tracker.update_agent_status(*clean_exec, clean);
    CHECK(tracker.count_response_dropped(*clean_exec) == 0);

    AgentExecStatus lost;
    lost.agent_id = "agent-lost";
    lost.status = "success";
    lost.response_dropped = true;
    tracker.update_agent_status(*lossy_exec, lost);
    tracker.update_agent_status(*lossy_exec, kept);
    CHECK(tracker.count_response_dropped(*lossy_exec) == 1);
    // The other execution is unaffected by this one's lost answer.
    CHECK(tracker.count_response_dropped(*clean_exec) == 0);
}

// Migration v10 adds response_dropped. Roll the recorded version back to 9 and drop the column, as
// a database last opened by the previous build would be, then open the tracker twice: the first
// open applies v10 and reads the old row as not dropped, the second applies nothing and keeps the
// flag written after the first. A migration-in-substance case, so it takes the migration macro.
TEST_CASE("ExecutionTracker: migration v10 applies on a v9 database and old rows read not dropped",
          "[pg][execution_tracker][migration][response_dropped]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    const auto scalar = [&db](const std::string& sql) {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        INFO(PQresultErrorMessage(r.get()));
        REQUIRE(r.ok());
        return PQntuples(r.get()) > 0 ? std::string(PQgetvalue(r.get(), 0, 0)) : std::string();
    };
    std::string exec_id;
    {
        pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        ExecutionTracker tracker{pool};
        REQUIRE(tracker.is_open());
        auto id = tracker.create_execution(make_execution());
        REQUIRE(id.has_value());
        exec_id = *id;
        AgentExecStatus old_row;
        old_row.agent_id = "agent-old";
        old_row.status = "success";
        tracker.update_agent_status(exec_id, old_row);
    }
    scalar("ALTER TABLE execution_tracker.agent_exec_status DROP COLUMN response_dropped");
    scalar("UPDATE public.schema_meta SET version = 9 WHERE store = 'execution_tracker'");
    const std::string column_count_sql =
        "SELECT count(*) FROM information_schema.columns WHERE table_schema = "
        "'execution_tracker' AND table_name = 'agent_exec_status' AND column_name = "
        "'response_dropped'";
    REQUIRE(scalar(column_count_sql) == "0");

    for (int open = 0; open < 2; ++open) {
        INFO("open " << open);
        pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        ExecutionTracker tracker{pool};
        REQUIRE(tracker.is_open());
        CHECK(scalar(column_count_sql) == "1");
        CHECK(scalar("SELECT version FROM public.schema_meta WHERE store = "
                     "'execution_tracker'") == "13");
        CHECK(scalar("SELECT response_dropped::text FROM execution_tracker.agent_exec_status "
                     "WHERE agent_id = 'agent-old'") == "false");
        if (open == 0) {
            CHECK(tracker.count_response_dropped(exec_id) == 0);
            AgentExecStatus lost;
            lost.agent_id = "agent-new";
            lost.status = "success";
            lost.response_dropped = true;
            tracker.update_agent_status(exec_id, lost);
        }
        CHECK(tracker.count_response_dropped(exec_id) == 1);
    }
}

TEST_CASE("ExecutionTracker: a later frame overwrites the typed status via ON CONFLICT (CC-07)",
          "[pg][execution_tracker][cc07]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id_result = tracker.create_execution(make_execution());
    REQUIRE(id_result.has_value());

    AgentExecStatus running;
    running.agent_id = "agent-1";
    running.status = "running";
    running.plugin_result_status = 0; // nothing reported yet
    tracker.update_agent_status(*id_result, running);

    AgentExecStatus terminal;
    terminal.agent_id = "agent-1";
    terminal.status = "failure";
    terminal.exit_code = 1;
    terminal.plugin_result_status = 2; // UNAVAILABLE
    tracker.update_agent_status(*id_result, terminal);

    auto statuses = tracker.get_agent_statuses(*id_result);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].status == "failure");
    CHECK(statuses[0].plugin_result_status == 2);
}

TEST_CASE("ExecutionTracker: a store bound to an unreachable pool degrades every method, "
          "never crashes",
          "[execution_tracker]") {
    // A store that never opened, ported to Postgres (ADR-0065): an unreachable
    // port fails construction's own connect attempt deterministically
    // (test_engine_principal_store.cpp's #2456 precedent) — no live database
    // needed, so this test carries no [pg] tag. Mirrors
    // test_approval_manager.cpp's equivalent closed-store coverage.
    pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                            .size = 1,
                            .connect_timeout_s = 1}};
    REQUIRE(unreachable.valid()); // conninfo parses; the host is just unreachable
    ExecutionTracker closed(unreachable);
    REQUIRE(!closed.is_open());

    CHECK(closed.query_executions(ExecutionQuery{}).empty());
    CHECK_FALSE(closed.get_execution("exec-1").has_value());
    CHECK(closed.get_summary("exec-1").id == "exec-1"); // id echoed, everything else defaulted
    CHECK(closed.get_agent_statuses("exec-1").empty());

    // #3789: the checked twins must fail closed (nullopt/unexpected), not
    // collapse to the plain methods' empty-on-degrade shape — a caller that
    // drops rows or writes `denied` audit rows off these results must be
    // able to tell "degraded" from "genuinely nothing here".
    CHECK_FALSE(closed.query_executions_checked(ExecutionQuery{}, std::nullopt).has_value());
    auto exec_checked = closed.get_execution_checked("exec-1");
    REQUIRE_FALSE(exec_checked.has_value());
    CHECK(exec_checked.error() == "execution tracker not open");
    CHECK_FALSE(closed.get_children_checked("exec-1", std::nullopt).has_value());
    CHECK_FALSE(
        closed.get_agent_statuses_for_executions_checked({"exec-1"}).has_value());
    // Engaged-empty still short-circuits on a closed store — zero requested
    // ids is a success-empty outcome, not a degrade, regardless of whether
    // the store could otherwise serve the request.
    auto empty_ids_result = closed.get_agent_statuses_for_executions_checked({});
    REQUIRE(empty_ids_result.has_value());
    CHECK(empty_ids_result->empty());

    auto created = closed.create_execution(make_execution());
    REQUIRE_FALSE(created.has_value());
    CHECK(created.error() == "database not open");

    // Mutations on a closed store are no-ops, not crashes — and the two
    // that report success/failure (governance PR review, 2026-08-31) must
    // honestly report failure rather than silently claiming success.
    AgentExecStatus status;
    status.agent_id = "agent-1";
    status.status = "running";
    CHECK_FALSE(closed.update_agent_status("exec-1", status)); // nothing written
    closed.refresh_counts("exec-1");
    CHECK_FALSE(closed.mark_cancelled("exec-1", "tester"));
    CHECK_FALSE(closed.set_agents_targeted("exec-1", 1));

    // #4644: a closed tracker is a degraded statistics read even for a present-empty (deny-all)
    // visible set -- the deny-all fast path must not turn "store not open" into an honest empty.
    CHECK_FALSE(closed.try_get_agent_statistics().has_value());
    ExecutionStatsQuery deny_all;
    deny_all.visible_agents = std::vector<std::string>{};
    CHECK_FALSE(closed.try_get_agent_statistics(deny_all).has_value());
}

// "v2 probe stamps straight through..."/"v2 probe does not silently skip
// v1's CREATE INDEX..."/"v2 probe refuses to stamp when only SOME of v1's
// indexes are present" (UP-12/A-5/D4(a)/CDX-P1-04) are DELETED, not ported
// (ADR-0065) — they pinned SQLite-era migration-probe logic (a hand-rolled
// pre-migration check reconciling a partially-hand-surgeried schema against
// schema_meta before running MigrationRunner) that has no equivalent once
// the v1+v2 ladder folds into one PG v1 DDL created fresh on an empty
// schema: there is no "column pre-exists but the index doesn't" state a
// fresh Postgres schema can ever be in. See test_approval_manager.cpp's
// equivalent deletions for the same reasoning applied to that store's own
// SQLite migration-ladder-specific tests.

// ── Command <-> execution correlation (HA WS-1(1b), ADR-2002 section 5) ────
//
// WS-9 failover scenario: proves the cross-instance property this migration
// exists to deliver — a mapping written through one ExecutionTracker
// instance (dispatch, "replica A") is resolvable through a SEPARATE
// ExecutionTracker instance pointed at the same database ("replica B").
// The former in-process map could never pass this: it was populated only
// in the writer's own process memory.

TEST_CASE("ExecutionTracker: record/lookup command_execution round-trips",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    CHECK_FALSE(lookup_exec(*tracker_bundle, "cmd-unknown").has_value());

    REQUIRE(record_cmd(*tracker_bundle, "cmd-1", "exec-1"));
    auto looked_up = lookup_exec(*tracker_bundle, "cmd-1");
    REQUIRE(looked_up.has_value());
    CHECK(*looked_up == "exec-1");

    // Last-write-wins on a repeated command_id (mirrors the former map's
    // operator[]= semantics).
    REQUIRE(record_cmd(*tracker_bundle, "cmd-1", "exec-2"));
    looked_up = lookup_exec(*tracker_bundle, "cmd-1");
    REQUIRE(looked_up.has_value());
    CHECK(*looked_up == "exec-2");

    // An empty execution_id never erases the recorded one (a re-drive that does not carry it).
    REQUIRE(record_cmd(*tracker_bundle, "cmd-1", ""));
    looked_up = lookup_exec(*tracker_bundle, "cmd-1");
    REQUIRE(looked_up.has_value());
    CHECK(*looked_up == "exec-2");
}

TEST_CASE("ExecutionTracker: lookup is non-destructive across a multi-agent "
          "fan-out (HF-1)",
          "[pg][execution_tracker]") {
    // One command_id dispatched to N agents; each sends its own terminal
    // response against the SAME command_id. A lookup must never consume the
    // mapping, or agents 2..N would find nothing to stamp.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    REQUIRE(record_cmd(*tracker_bundle, "cmd-fanout", "exec-fanout"));

    for (int i = 0; i < 5; ++i) {
        auto looked_up = lookup_exec(*tracker_bundle, "cmd-fanout");
        REQUIRE(looked_up.has_value());
        CHECK(*looked_up == "exec-fanout");
    }
}

TEST_CASE("ExecutionTracker: the dispatch record carries the action; plugin and action are both "
          "immutable once recorded (#9219)",
          "[pg][execution_tracker][forensics_tier]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    SECTION("round trip: plugin, action and execution id") {
        REQUIRE(tracker.record_command_dispatch("echo-0101", "echo", "sql", "exec-1"));
        const auto rec = tracker.lookup_command_record("echo-0101");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "echo");
        CHECK(rec->action == "sql");
        CHECK(rec->execution_id == "exec-1");
    }
    SECTION("an empty action is accepted and stored as the empty string") {
        REQUIRE(tracker.record_command_dispatch("echo-0102", "echo", "", "exec-1"));
        const auto rec = tracker.lookup_command_record("echo-0102");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "echo");
        CHECK(rec->action.empty());
    }
    SECTION("first writer wins for BOTH plugin and action on a conflicting re-record") {
        REQUIRE(tracker.record_command_dispatch("cmd-a1", "echo", "sql", "exec-1"));
        REQUIRE(tracker.record_command_dispatch("cmd-a1", "shell_exec", "status", "exec-2"));
        const auto rec = tracker.lookup_command_record("cmd-a1");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "echo");
        CHECK(rec->action == "sql");
        CHECK(rec->execution_id == "exec-2"); // a non-empty execution id still replaces
    }
    SECTION("a later empty action neither erases nor replaces the first action") {
        REQUIRE(tracker.record_command_dispatch("cmd-a2", "echo", "sql", ""));
        REQUIRE(tracker.record_command_dispatch("cmd-a2", "echo", "", ""));
        const auto rec = tracker.lookup_command_record("cmd-a2");
        REQUIRE(rec.has_value());
        CHECK(rec->action == "sql");
    }
    SECTION("a later non-empty action does not fill in an action first recorded empty") {
        REQUIRE(tracker.record_command_dispatch("cmd-a3", "echo", "", ""));
        REQUIRE(tracker.record_command_dispatch("cmd-a3", "echo", "sql", ""));
        const auto rec = tracker.lookup_command_record("cmd-a3");
        REQUIRE(rec.has_value());
        CHECK(rec->action.empty());
    }
    SECTION("a row written without an action (the migration default) reads back empty") {
        {
            auto lease = tracker_bundle.pool().acquire();
            REQUIRE(lease);
            REQUIRE(pg::exec_params(lease.get(),
                                    "INSERT INTO execution_tracker.command_execution "
                                    "(command_id, plugin, execution_id, created_at) "
                                    "VALUES ('cmd-legacy', 'echo', 'exec-1', 1)",
                                    std::vector<std::string>{})
                        .status() == PGRES_COMMAND_OK);
        }
        const auto rec = tracker.lookup_command_record("cmd-legacy");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "echo");
        CHECK(rec->action.empty());
    }
}

TEST_CASE("ExecutionTracker: the dispatch record carries the owner; the owner is immutable once "
          "recorded and a conflicting owner changes nothing (#9163)",
          "[pg][execution_tracker][forensics_tier][owner_key]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    // One scalar read straight off the table, so a test can see what a refused write left behind.
    const auto cell = [&tracker_bundle](const std::string& column, const std::string& id) {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        const std::string sql = "SELECT " + column +
                                "::text FROM execution_tracker.command_execution "
                                "WHERE command_id = $1";
        pg::PgResult r = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{id});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(r.get()) == 1);
        return std::string(PQgetvalue(r.get(), 0, 0));
    };

    SECTION("round trip: the record carries the owner and lookup returns it") {
        bool conflict = true;
        REQUIRE(tracker.record_command_dispatch("echo-0201", "echo", "sql", "exec-1", std::nullopt,
                                                "owner-a", &conflict));
        CHECK_FALSE(conflict);
        const auto rec = tracker.lookup_command_record("echo-0201");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "echo");
        CHECK(rec->action == "sql");
        CHECK(rec->execution_id == "exec-1");
        CHECK(rec->owner_key == "owner-a");
    }
    SECTION("a dispatch recorded without an owner reads back an empty owner") {
        REQUIRE(tracker.record_command_dispatch("echo-0202", "echo", "sql", "exec-1"));
        const auto rec = tracker.lookup_command_record("echo-0202");
        REQUIRE(rec.has_value());
        CHECK(rec->owner_key.empty());
    }
    SECTION("a row written before the column existed (the migration default) reads back empty") {
        {
            auto lease = tracker_bundle.pool().acquire();
            REQUIRE(lease);
            REQUIRE(pg::exec_params(lease.get(),
                                    "INSERT INTO execution_tracker.command_execution "
                                    "(command_id, plugin, execution_id, created_at) "
                                    "VALUES ('cmd-legacy-owner', 'echo', 'exec-1', 1)",
                                    std::vector<std::string>{})
                        .status() == PGRES_COMMAND_OK);
        }
        const auto rec = tracker.lookup_command_record("cmd-legacy-owner");
        REQUIRE(rec.has_value());
        CHECK(rec->owner_key.empty());
    }
    SECTION("the same owner re-recording refreshes the record as before and is no conflict") {
        REQUIRE(tracker.record_command_dispatch("cmd-o1", "echo", "sql", "exec-1", std::nullopt,
                                                "owner-a"));
        bool conflict = true;
        REQUIRE(tracker.record_command_dispatch("cmd-o1", "echo", "sql", "exec-2", std::nullopt,
                                                "owner-a", &conflict));
        CHECK_FALSE(conflict);
        const auto rec = tracker.lookup_command_record("cmd-o1");
        REQUIRE(rec.has_value());
        CHECK(rec->owner_key == "owner-a");
        CHECK(rec->execution_id == "exec-2"); // a non-empty execution id still replaces
    }
    SECTION("an incoming empty owner never erases a recorded one and is no conflict") {
        REQUIRE(tracker.record_command_dispatch("cmd-o2", "echo", "sql", "exec-1", std::nullopt,
                                                "owner-a"));
        bool conflict = true;
        REQUIRE(tracker.record_command_dispatch("cmd-o2", "echo", "sql", "exec-2", std::nullopt,
                                                "", &conflict));
        CHECK_FALSE(conflict);
        const auto rec = tracker.lookup_command_record("cmd-o2");
        REQUIRE(rec.has_value());
        CHECK(rec->owner_key == "owner-a");
        CHECK(rec->execution_id == "exec-2"); // the ordinary re-record semantics are unchanged
    }
    SECTION("an owner recorded empty first stays empty: first writer wins, an owner never fills in") {
        REQUIRE(tracker.record_command_dispatch("cmd-o3", "echo", "sql", "exec-1"));
        bool conflict = true;
        REQUIRE(tracker.record_command_dispatch("cmd-o3", "echo", "sql", "exec-2", std::nullopt,
                                                "owner-a", &conflict));
        CHECK_FALSE(conflict); // an empty stored owner is not an owner to conflict with
        const auto rec = tracker.lookup_command_record("cmd-o3");
        REQUIRE(rec.has_value());
        CHECK(rec->owner_key.empty());
    }
    SECTION("a different owner is a conflict: reported, and NOTHING about the record changes") {
        REQUIRE(tracker.record_command_dispatch("cmd-o4", "echo", "sql", "exec-1", std::nullopt,
                                                "owner-a"));
        {
            // Age the record so a refreshed created_at would be visible.
            auto lease = tracker_bundle.pool().acquire();
            REQUIRE(lease);
            REQUIRE(pg::exec_params(lease.get(),
                                    "UPDATE execution_tracker.command_execution "
                                    "SET created_at = 1234 WHERE command_id = 'cmd-o4'",
                                    std::vector<std::string>{})
                        .status() == PGRES_COMMAND_OK);
        }
        bool conflict = false;
        CHECK_FALSE(tracker.record_command_dispatch("cmd-o4", "shell_exec", "status", "exec-2",
                                                    std::nullopt, "owner-b", &conflict));
        CHECK(conflict);
        CHECK(cell("owner_key", "cmd-o4") == "owner-a");
        CHECK(cell("plugin", "cmd-o4") == "echo");
        CHECK(cell("action", "cmd-o4") == "sql");
        CHECK(cell("execution_id", "cmd-o4") == "exec-1");
        CHECK(cell("created_at", "cmd-o4") == "1234");
    }
    SECTION("a conflict is reported only through the out parameter; a caller that passes none "
            "still sees the ordinary false") {
        REQUIRE(tracker.record_command_dispatch("cmd-o5", "echo", "sql", "exec-1", std::nullopt,
                                                "owner-a"));
        CHECK_FALSE(tracker.record_command_dispatch("cmd-o5", "echo", "sql", "exec-2", std::nullopt,
                                                    "owner-b"));
        const auto rec = tracker.lookup_command_record("cmd-o5");
        REQUIRE(rec.has_value());
        CHECK(rec->owner_key == "owner-a");
        CHECK(rec->execution_id == "exec-1");
    }
    SECTION("the out parameter is cleared on every call, including a refused one") {
        bool conflict = true;
        CHECK_FALSE(tracker.record_command_dispatch("cmd-o6", "", "sql", "exec-1", std::nullopt,
                                                    "owner-a", &conflict)); // empty plugin refused
        CHECK_FALSE(conflict);
    }
    SECTION("a refused conflict does not stop the right owner from re-recording afterwards") {
        REQUIRE(tracker.record_command_dispatch("cmd-o7", "echo", "sql", "exec-1", std::nullopt,
                                                "owner-a"));
        CHECK_FALSE(tracker.record_command_dispatch("cmd-o7", "echo", "sql", "exec-9", std::nullopt,
                                                    "owner-b"));
        REQUIRE(tracker.record_command_dispatch("cmd-o7", "echo", "sql", "exec-2", std::nullopt,
                                                "owner-a"));
        CHECK(cell("execution_id", "cmd-o7") == "exec-2");
    }
}

// Migration v13 adds command_execution.owner_key. Roll the recorded version back to 12 and drop the
// column, as a database last opened by the previous build would be, then open the tracker twice: the
// first open applies v13 and a pre-migration row reads an empty owner (which owns nothing), the
// second applies nothing and keeps an owner written after the first.
TEST_CASE("ExecutionTracker: migration v13 applies on a v12 database and old rows read an empty "
          "owner (#9163)",
          "[pg][execution_tracker][migration][owner_key]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    const auto scalar = [&db](const std::string& sql) {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(), sql.c_str())};
        INFO(PQresultErrorMessage(r.get()));
        REQUIRE(r.ok());
        return PQntuples(r.get()) > 0 ? std::string(PQgetvalue(r.get(), 0, 0)) : std::string();
    };
    {
        pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        ExecutionTracker tracker{pool};
        REQUIRE(tracker.is_open());
        REQUIRE(tracker.record_command_dispatch("cmd-old", "echo", "sql", "exec-old"));
    }
    scalar("ALTER TABLE execution_tracker.command_execution DROP COLUMN owner_key");
    scalar("UPDATE public.schema_meta SET version = 12 WHERE store = 'execution_tracker'");
    const std::string column_count_sql =
        "SELECT count(*) FROM information_schema.columns WHERE table_schema = "
        "'execution_tracker' AND table_name = 'command_execution' AND column_name = 'owner_key'";
    REQUIRE(scalar(column_count_sql) == "0");

    for (int open = 0; open < 2; ++open) {
        INFO("open " << open);
        pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        ExecutionTracker tracker{pool};
        REQUIRE(tracker.is_open());
        CHECK(scalar(column_count_sql) == "1");
        CHECK(scalar("SELECT version FROM public.schema_meta WHERE store = "
                     "'execution_tracker'") == "13");
        const auto old_rec = tracker.lookup_command_record("cmd-old");
        REQUIRE(old_rec.has_value());
        CHECK(old_rec->plugin == "echo");
        CHECK(old_rec->action == "sql");
        CHECK(old_rec->owner_key.empty());
        if (open == 0) {
            REQUIRE(tracker.record_command_dispatch("cmd-new", "echo", "sql", "exec-new",
                                                    std::nullopt, "owner-a"));
        }
        const auto new_rec = tracker.lookup_command_record("cmd-new");
        REQUIRE(new_rec.has_value());
        CHECK(new_rec->owner_key == "owner-a");
    }
}

TEST_CASE("ExecutionTracker: the dispatch record carries the plugin; the plugin is immutable "
          "once recorded and an empty execution id keeps the stored one (#4990)",
          "[pg][execution_tracker][forensics_tier]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    SECTION("round trip: plugin and execution id") {
        REQUIRE(tracker.record_command_dispatch("echo-0001", "echo", "", "exec-1"));
        const auto rec = tracker.lookup_command_record("echo-0001");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "echo");
        CHECK(rec->execution_id == "exec-1");
    }
    SECTION("an untracked dispatch records the plugin with an empty execution id") {
        REQUIRE(tracker.record_command_dispatch("hardware-0002", "hardware", "", ""));
        const auto rec = tracker.lookup_command_record("hardware-0002");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "hardware");
        CHECK(rec->execution_id.empty());
    }
    SECTION("the first writer's plugin wins: a later write cannot relabel a recorded command") {
        REQUIRE(tracker.record_command_dispatch("cmd-1", "echo", "", "exec-1"));
        REQUIRE(tracker.record_command_dispatch("cmd-1", "shell_exec", "", "exec-2"));
        const auto rec = tracker.lookup_command_record("cmd-1");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "echo");
        CHECK(rec->execution_id == "exec-2"); // a non-empty execution id still replaces
    }
    SECTION("an empty execution id on a repeat keeps the stored one, and refreshes the clock") {
        REQUIRE(tracker.record_command_dispatch("cmd-2", "echo", "", "exec-1"));
        {
            auto lease = tracker_bundle.pool().acquire();
            REQUIRE(lease);
            REQUIRE(pg::exec_params(lease.get(),
                                    "UPDATE execution_tracker.command_execution "
                                    "SET created_at = created_at - 90000 WHERE command_id = 'cmd-2'",
                                    std::vector<std::string>{})
                        .status() == PGRES_COMMAND_OK);
        }
        REQUIRE(tracker.record_command_dispatch("cmd-2", "echo", "", ""));
        const auto rec = tracker.lookup_command_record("cmd-2");
        REQUIRE(rec.has_value());
        CHECK(rec->execution_id == "exec-1");
        // The re-drive refreshed created_at, so the 24h sweep does not take it from under a
        // live dispatch.
        auto first = tracker.reap_command_execution_mappings();
        REQUIRE(first.has_value());
        CHECK(first->deleted == 0);
    }
    SECTION("every dispatch record advances the SHARED dispatch sequence, monotonically (#3678)") {
        const auto p0 = tracker.current_dispatch_position();
        REQUIRE(p0.has_value());
        CHECK(p0->shared == 0); // nothing recorded yet on a fresh database: "none issued", not unreadable
        CHECK(p0->unrecorded == 0);

        REQUIRE(tracker.record_command_dispatch("seq-a", "echo", "", ""));
        const auto p1 = tracker.current_dispatch_position();
        REQUIRE(p1.has_value());
        CHECK(p1->shared == p0->shared + 1);

        REQUIRE(tracker.record_command_dispatch("seq-b", "echo", "", ""));
        const auto p2 = tracker.current_dispatch_position();
        REQUIRE(p2.has_value());
        CHECK(p2->shared > p1->shared);

        // A re-record of the SAME id also advances it: that only over-counts (the outbox horizon
        // trips earlier, never later), which is the safe direction.
        REQUIRE(tracker.record_command_dispatch("seq-a", "echo", "", ""));
        const auto p3 = tracker.current_dispatch_position();
        REQUIRE(p3.has_value());
        CHECK(p3->shared > p2->shared);

        // A refused record (no plugin) must NOT consume a sequence value.
        CHECK_FALSE(tracker.record_command_dispatch("seq-c", "", "", ""));
        const auto p4 = tracker.current_dispatch_position();
        REQUIRE(p4.has_value());
        CHECK(p4->shared == p3->shared);
        CHECK(p4->unrecorded == 0); // the tracker does not count its own refusals; the caller does
    }
    SECTION("an unrecorded dispatch is counted in its OWN term and never summed into the shared "
            "sequence (#3678)") {
        const auto p0 = tracker.current_dispatch_position();
        REQUIRE(p0.has_value());
        tracker.note_unrecorded_dispatch();
        tracker.note_unrecorded_dispatch();
        const auto p1 = tracker.current_dispatch_position();
        REQUIRE(p1.has_value());
        CHECK(p1->unrecorded == p0->unrecorded + 2);
        CHECK(p1->shared == p0->shared); // the shared term is untouched: it lives in the database
        // A recorded dispatch moves only the shared term.
        REQUIRE(tracker.record_command_dispatch("seq-d", "echo", "", ""));
        const auto p2 = tracker.current_dispatch_position();
        REQUIRE(p2.has_value());
        CHECK(p2->shared == p1->shared + 1);
        CHECK(p2->unrecorded == p1->unrecorded);
    }
    SECTION("a record without a plugin, or without a command id, is refused") {
        CHECK_FALSE(tracker.record_command_dispatch("cmd-3", "", "", "exec-1"));
        CHECK_FALSE(tracker.record_command_dispatch("", "echo", "", "exec-1"));
        CHECK_FALSE(tracker.lookup_command_record("cmd-3").has_value());
    }
    SECTION("an unknown command id is a genuine miss, not a degrade") {
        std::string degrade;
        CHECK_FALSE(tracker.lookup_command_record("cmd-unknown", &degrade).has_value());
        CHECK(degrade.empty());
    }
}

TEST_CASE("ExecutionTracker: the 24h sweep takes at most 50000 expired dispatch records per pass "
          "(#4990 retention re-decision)",
          "[pg][execution_tracker][forensics_tier]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        // 50,010 records aged past the window: more than one pass may take.
        auto ins = pg::exec_params(
            lease.get(),
            "INSERT INTO execution_tracker.command_execution "
            "(command_id, plugin, execution_id, created_at) "
            "SELECT 'aged-' || g, 'echo', '', extract(epoch FROM now())::bigint - 100000 "
            "FROM generate_series(1, 50010) g",
            std::vector<std::string>{});
        REQUIRE(ins.status() == PGRES_COMMAND_OK);
    }
    auto first = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(first.has_value());
    CHECK(first->deleted == 50000);
    auto second = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 10);
}

TEST_CASE("ExecutionTracker: the 24h sweep does not delete a record a live dispatch refreshes while "
          "the sweep is running (#4990)",
          "[pg][execution_tracker][forensics_tier]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    pg::PgPool& pool = tracker_bundle.pool();

    REQUIRE(tracker.record_command_dispatch("old-a", "echo", "", ""));
    REQUIRE(tracker.record_command_dispatch("old-b", "echo", "", ""));
    REQUIRE(tracker.record_command_dispatch("refreshed", "echo", "", ""));
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        REQUIRE(pg::exec_params(lease.get(),
                                "UPDATE execution_tracker.command_execution "
                                "SET created_at = created_at - 90000",
                                std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }

    // A concurrent writer refreshes one record (the re-drive of `record_command_dispatch`) and
    // holds its transaction open, so the sweep's DELETE reaches the row version it already chose
    // and has to wait for the lock. When the writer commits, the sweep must re-test the age on the
    // refreshed version and leave the row alone.
    auto writer = pool.acquire();
    REQUIRE(writer);
    REQUIRE(pg::exec_params(writer.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(writer.get(),
                            "UPDATE execution_tracker.command_execution "
                            "SET created_at = extract(epoch FROM now())::bigint "
                            "WHERE command_id = 'refreshed'",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    std::optional<std::expected<CommandExecutionReapOutcome, std::string>> reaped;
    std::thread sweeper([&] { reaped = tracker.reap_command_execution_mappings(); });
    // A failed REQUIRE below throws while the sweeper is joinable (and blocked on the writer's
    // row lock): destroying a joinable std::thread calls std::terminate and would abort the whole
    // test binary. Release the lock and join on every exit path instead.
    yuzu::test::ScopeExit sweeper_cleanup{[&] {
        if (sweeper.joinable()) {
            (void)pg::exec_params(writer.get(), "ROLLBACK", std::vector<std::string>{});
            sweeper.join();
        }
    }};

    // Wait (bounded) until the sweep is blocked on the writer's row lock.
    bool blocked = false;
    for (int i = 0; i < 200 && !blocked; ++i) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto r = pg::exec_params(lease.get(),
                                 "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                                 "AND datname = current_database()",
                                 std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        blocked = std::string(PQgetvalue(r.get(), 0, 0)) != "0";
        if (!blocked)
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    REQUIRE(blocked);
    REQUIRE(pg::exec_params(writer.get(), "COMMIT", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    sweeper.join();

    REQUIRE(reaped.has_value());
    REQUIRE(reaped->has_value());
    CHECK((*reaped)->deleted == 2); // old-a and old-b only
    CHECK_FALSE(lookup_exec(tracker, "old-a").has_value());
    CHECK_FALSE(lookup_exec(tracker, "old-b").has_value());
    CHECK(tracker.lookup_command_record("refreshed").has_value());
}

TEST_CASE("ExecutionTracker: a command_execution mapping written on one "
          "instance resolves on a SEPARATE instance against the same "
          "database (WS-9 failover scenario)",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle; // "replica A" — dispatches

    REQUIRE(record_cmd(*tracker_bundle, "cmd-cross-replica", "exec-cross-replica"));

    // "replica B" — a second pool AND a second ExecutionTracker instance
    // against the SAME database, sharing no process memory with A. The
    // in-process map this migration replaces could never resolve this: it
    // was populated only in A's own memory.
    pg::PgPool pool_b{{.conninfo = tracker_bundle.dsn(), .size = 2}};
    ExecutionTracker tracker_b{pool_b};
    REQUIRE(tracker_b.is_open());

    auto looked_up = lookup_exec(tracker_b, "cmd-cross-replica");
    REQUIRE(looked_up.has_value());
    CHECK(*looked_up == "exec-cross-replica");
}

TEST_CASE("ExecutionTracker: a store bound to an unreachable pool degrades "
          "command_execution methods without crashing",
          "[execution_tracker]") {
    pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                            .size = 1,
                            .connect_timeout_s = 1}};
    ExecutionTracker closed(unreachable);
    REQUIRE(!closed.is_open());

    CHECK_FALSE(record_cmd(closed, "cmd-1", "exec-1")); // no-op, not a crash
    CHECK_FALSE(lookup_exec(closed, "cmd-1").has_value());
    auto reaped = closed.reap_command_execution_mappings();
    REQUIRE_FALSE(reaped.has_value());
    CHECK(reaped.error() == "execution tracker not open");

    // #3678: an unreadable sequence is nullopt, NEVER 0 -- the outbox holds on nullopt, and a
    // 0 would read as "no dispatches yet" and let a stale stamp look young. Counting an
    // unrecorded dispatch on a closed store must not make it readable either.
    closed.note_unrecorded_dispatch();
    CHECK_FALSE(closed.current_dispatch_position().has_value());
}

TEST_CASE("ExecutionTracker: reap_command_execution_mappings deletes only "
          "aged-out rows, is capped, and is clock-guarded",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    REQUIRE(record_cmd(*tracker_bundle, "cmd-fresh", "exec-fresh"));
    REQUIRE(lookup_exec(*tracker_bundle, "cmd-fresh").has_value());

    // First pass: no anchor yet, nothing aged out (the fresh row's
    // created_at is "now", far inside the 24h retention window) — proceeds
    // (missing-anchor PROCEED decision) but deletes 0 rows.
    auto first = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(first.has_value());
    CHECK(first->deleted == 0);
    CHECK_FALSE(first->clock_anomaly);
    CHECK(lookup_exec(*tracker_bundle, "cmd-fresh").has_value());

    // Directly age the row past the retention window by rewriting
    // created_at through a second connection on the same pool (the public
    // API has no "backdate" hook by design — this is the test-only path,
    // mirroring how test_session_store.cpp pokes session_meta directly).
    {
        pg::PgPool& pool = tracker_bundle.pool();
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.command_execution SET created_at = created_at - 90000 "
            "WHERE command_id = 'cmd-fresh'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    } // lease released here, before the reap below acquires its own

    auto second = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 1);
    CHECK_FALSE(second->clock_anomaly);
    CHECK_FALSE(lookup_exec(*tracker_bundle, "cmd-fresh").has_value());
}

TEST_CASE("ExecutionTracker: reap declines on an implausibly-forward "
          "anchor gap (forward-skew decline)",
          "[pg][execution_tracker]") {
    // Governance Gate 4/5/6 finding (consistency-auditor + chaos-injector
    // CH-4): the forward/backward anomaly-decline branches were previously
    // untested for this reap, unlike SessionStore's equivalent guard.
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    // Establish a real anchor via one ordinary pass.
    auto first = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    // Rewrite the persisted anchor to look implausibly far in the PAST
    // relative to the real DB clock — from the next pass's point of view,
    // now_s reads as far ahead of the anchor, exactly the forward-skew
    // shape a poisoned or stale anchor produces.
    {
        pg::PgPool& pool = tracker_bundle.pool();
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "(value::bigint - 200000)::text WHERE key = 'cmd_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto second = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 0);
    CHECK(second->clock_anomaly);
}

TEST_CASE("ExecutionTracker: reap declines on a backward-stepped clock "
          "(backward-anomaly decline)",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    auto first = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    // Rewrite the persisted anchor to look far in the FUTURE relative to
    // the real DB clock — the next pass's now_s reads as BEHIND the
    // anchor, the backward-clock-movement shape (a rewound host clock, or
    // an earlier forward-skewed pass that poisoned the anchor).
    {
        pg::PgPool& pool = tracker_bundle.pool();
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "(value::bigint + 200000)::text WHERE key = 'cmd_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto second = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 0);
    CHECK(second->clock_anomaly);
}

TEST_CASE("ExecutionTracker: reap declines on an unparseable persisted "
          "anchor (adversarial review Blocker, PR #3780)",
          "[pg][execution_tracker]") {
    // CLAUDE.md's clock-guarded-retention part 3: "SANITISE that reading
    // (ahead-of-now / negative / unparseable = anomaly, never a quiet
    // reset)". A bad migration, a manual reap_meta repair, or storage
    // corruption can write anything into this plain key/value table — the
    // parse must REJECT junk, never silently truncate/coerce it via an
    // unchecked strtoll (the finding this test locks: `to_i64`'s prior
    // zero-validation parse would have accepted "123junk" as 123, with no
    // rejection and no counted anomaly).
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    auto first = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    {
        pg::PgPool& pool = tracker_bundle.pool();
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = '123junk' "
            "WHERE key = 'cmd_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto second = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 0);
    CHECK(second->clock_anomaly);
}

TEST_CASE("ExecutionTracker: reap declines on a negative persisted anchor "
          "(adversarial review Blocker, PR #3780)",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    auto first = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    {
        pg::PgPool& pool = tracker_bundle.pool();
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(lease.get(),
                                   "UPDATE execution_tracker.reap_meta SET value = '-1' "
                                   "WHERE key = 'cmd_exec_reap_anchor'",
                                   std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto second = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 0);
    CHECK(second->clock_anomaly);
}

TEST_CASE("ExecutionTracker: reap declines on an overflowed persisted "
          "anchor (adversarial review Blocker, PR #3780)",
          "[pg][execution_tracker]") {
    // A value strtoll cannot represent (beyond int64_t range) must be
    // rejected via the errno==ERANGE check, not wrapped/clamped by
    // static_cast<int64_t> on an already-saturated `long long`.
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    auto first = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    {
        pg::PgPool& pool = tracker_bundle.pool();
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "'99999999999999999999999999' WHERE key = 'cmd_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto second = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 0);
    CHECK(second->clock_anomaly);
}

TEST_CASE("ExecutionTracker: reap does not overflow on a legitimately-parsed "
          "INT64_MAX anchor (adversarial review Blocker round 2, PR #3780)",
          "[pg][execution_tracker]") {
    // Distinct from the "overflowed" test above: that one exercises a
    // string strtoll cannot even PARSE (rejected by parse_reap_i64 itself,
    // via errno==ERANGE). THIS value parses cleanly and is >= 0, so it
    // passes parse_reap_i64 -- the residual defect was in the CONSUMING
    // arithmetic (`anchor + kMaxPlausibleSkewSecs`), not the parse. Under
    // UBSan this specific value reproduces "signed integer overflow:
    // 9223372036854775807 + 86400 cannot be represented in type 'long
    // int'" against the pre-fix comparison. The fixed comparison
    // (`now_s - anchor > kMaxPlausibleSkewSecs`, both operands already
    // non-negative) must decline this as a forward-skew anomaly without
    // invoking UB.
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    auto first = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    {
        pg::PgPool& pool = tracker_bundle.pool();
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "'9223372036854775807' WHERE key = 'cmd_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto second = tracker_bundle->reap_command_execution_mappings();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 0);
    CHECK(second->clock_anomaly);
}

TEST_CASE("ExecutionTracker: the four non-tracked correlation-id VALUES "
          "round-trip opaquely through the PG-backed store",
          "[pg][execution_tracker]") {
    // Governance Gate 4 consistency-auditor finding / chaos-injector CH-5,
    // corrected per Gate 8 quality-engineer re-review: polchk-/bundle-/
    // preflight-/deployment- are minted as the execution_id VALUE (by
    // PolicyEvaluator/BundleOrchestrator/PreflightRunner/the deployment
    // engine), never as the command_id KEY — the ORIGINAL version of this
    // test looked up an unwritten prefixed STRING AS A KEY, which is
    // vacuously nullopt for any string and proved nothing (a false-green
    // policy-floor finding, caught before merge). The real property: the
    // store must treat these values as opaque data, storing and returning
    // them byte-for-byte under an ordinary command_id key — the
    // PREFIX-SKIP decision itself lives in AgentServiceImpl::
    // notify_exec_tracker (see the companion test in
    // test_agent_service_impl.cpp), not in the store.
    yuzu::test::ExecutionTrackerPg tracker_bundle;

    for (const std::string execution_id :
         {"polchk-abc123", "bundle-def456", "preflight-run1-check2", "deployment-xyz-stage"}) {
        CAPTURE(execution_id);
        const std::string command_id = "plugin-cmd-" + execution_id;
        REQUIRE(record_cmd(*tracker_bundle, command_id, execution_id));
        auto looked_up = lookup_exec(*tracker_bundle, command_id);
        REQUIRE(looked_up.has_value());
        CHECK(*looked_up == execution_id);
    }
}

// ── Per-device concurrency claims (ADR-1007) ────────────────────────────────

TEST_CASE("ExecutionTracker: claim_concurrency_slots wins an uncontested claim",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto claimed = tracker.claim_concurrency_slots("def-conc-1", "exec-1", "cmd-test-1", {"agent-a", "agent-b"},
                                                    /*expires_at=*/9999999999);
    CHECK(claimed.size() == 2);
    CHECK(std::find(claimed.begin(), claimed.end(), "agent-a") != claimed.end());
    CHECK(std::find(claimed.begin(), claimed.end(), "agent-b") != claimed.end());
}

TEST_CASE("ExecutionTracker: claim_concurrency_slots refuses an agent already claimed for the "
          "SAME definition_id",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto first =
        tracker.claim_concurrency_slots("def-conc-2", "exec-1", "cmd-test-2", {"agent-a"}, 9999999999);
    REQUIRE(first.size() == 1);

    // Same definition, same agent, a DIFFERENT execution — this is exactly
    // the same-device-double-dispatch scenario the whole mechanism exists
    // to prevent. The partial unique index (ux_concurrency_claims_open), not
    // any timing, is what makes this deterministic — a plain sequential
    // second call already exercises the constraint that a real concurrent
    // race would also hit; see the dedicated race test below for genuine
    // thread contention on the same claim.
    auto second =
        tracker.claim_concurrency_slots("def-conc-2", "exec-2", "cmd-test-3", {"agent-a"}, 9999999999);
    CHECK(second.empty());
}

TEST_CASE("ExecutionTracker: claim_concurrency_slots does NOT block a DIFFERENT definition_id "
          "on the same agent",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    // Real duplicate-(plugin,action) definitions exist in shipped content
    // (antivirus/status, filesystem/replace, filesystem/get_version_info) —
    // the claim is keyed on definition_id, never (plugin,action), and this
    // proves two DIFFERENT definitions never cross-block each other even
    // when they would resolve to the same agent plugin call.
    auto first = tracker.claim_concurrency_slots("def-conc-A", "exec-1", "cmd-test-4", {"agent-a"}, 9999999999);
    auto second =
        tracker.claim_concurrency_slots("def-conc-B", "exec-2", "cmd-test-5", {"agent-a"}, 9999999999);
    CHECK(first.size() == 1);
    CHECK(second.size() == 1);
}

TEST_CASE("ExecutionTracker: two threads racing the SAME (definition_id, agent_id) — exactly "
          "one wins",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    // Genuine concurrent contention (not just the sequential-call proof
    // above) — the pool hands each thread its own connection, and the
    // partial unique index is what actually serializes the two INSERTs.
    // Gate 3 quality-engineer SHOULD: correctness here holds regardless of
    // true overlap (a single atomic INSERT...ON CONFLICT can't leak a
    // second winner even if the two calls happen to run sequentially), but
    // a rendezvous barrier makes this an actual concurrency stress test
    // rather than a restatement of the sequential proof above — both
    // threads submit at the same instant instead of whichever the OS
    // scheduler happens to run first.
    std::latch start_gate{2};
    std::atomic<int> won{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 2; ++i) {
        threads.emplace_back([&] {
            start_gate.arrive_and_wait();
            auto claimed = tracker.claim_concurrency_slots("def-conc-race", "exec-race", "cmd-test-6",
                                                            {"agent-race"}, 9999999999);
            if (!claimed.empty())
                won.fetch_add(1, std::memory_order_relaxed);
        });
    }
    for (auto& t : threads)
        t.join();
    CHECK(won.load() == 1);
}

TEST_CASE("ExecutionTracker: release_concurrency_claim frees the slot for a new claim",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto first =
        tracker.claim_concurrency_slots("def-conc-3", "exec-1", "cmd-test-7", {"agent-a"}, 9999999999);
    REQUIRE(first.size() == 1);
    tracker.release_concurrency_claim("def-conc-3", "exec-1", "agent-a");

    auto second =
        tracker.claim_concurrency_slots("def-conc-3", "exec-2", "cmd-test-8", {"agent-a"}, 9999999999);
    CHECK(second.size() == 1);
}

TEST_CASE("ExecutionTracker: release_concurrency_claim/s do NOT cross-release a different "
          "definition's open claim when execution_id collides (Gate 2 security-guardian "
          "finding, PR #3784 fix round)",
          "[pg][execution_tracker][concurrency][adr1007]") {
    // Every workflow-step dispatch (workflow_routes.cpp) shares the literal
    // empty string as execution_id across EVERY definition it dispatches
    // (CONSIST-2/sec-M2, pending real correlation) — so two DIFFERENT
    // per-device definitions can each hold a genuinely open claim on the
    // same agent under the SAME (empty) execution_id at the same time.
    // Releasing/renewing by (execution_id, agent_id) alone would therefore
    // touch BOTH definitions' rows on a release meant for only one —
    // reopening the exact double-dispatch race this feature exists to
    // prevent for whichever definition's claim got released early.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    const std::string shared_exec_id; // the empty-string collision, verbatim

    auto claim_x =
        tracker.claim_concurrency_slots("def-conc-collide-x", shared_exec_id, "cmd-test-9", {"agent-a"},
                                        9999999999);
    REQUIRE(claim_x.size() == 1);
    auto claim_y =
        tracker.claim_concurrency_slots("def-conc-collide-y", shared_exec_id, "cmd-test-10", {"agent-a"},
                                        9999999999);
    REQUIRE(claim_y.size() == 1); // different definition_id — NOT blocked by X's claim

    // Release Y's claim only. X must stay open.
    tracker.release_concurrency_claim("def-conc-collide-y", shared_exec_id, "agent-a");

    auto x_still_open = tracker.claim_concurrency_slots("def-conc-collide-x", "exec-other", "cmd-test-11",
                                                         {"agent-a"}, 9999999999);
    CHECK(x_still_open.empty()); // still held by the original claim — NOT released

    auto y_now_free = tracker.claim_concurrency_slots("def-conc-collide-y", "exec-other", "cmd-test-12",
                                                       {"agent-a"}, 9999999999);
    REQUIRE(y_now_free.size() == 1); // Y's release worked correctly
    // Release this probe claim too, or the batched re-claim below (a
    // DIFFERENT execution_id) legitimately fails — Y would still be held.
    tracker.release_concurrency_claim("def-conc-collide-y", "exec-other", "agent-a");

    // Batched sibling: re-claim Y, then release it via release_concurrency_claims
    // alongside an id that was never claimed at all — same collision shape.
    auto claim_y2 = tracker.claim_concurrency_slots("def-conc-collide-y", shared_exec_id, "cmd-test-13",
                                                     {"agent-a"}, 9999999999);
    REQUIRE(claim_y2.size() == 1);
    tracker.release_concurrency_claims("def-conc-collide-y", shared_exec_id, {"agent-a"});

    auto x_still_open2 = tracker.claim_concurrency_slots("def-conc-collide-x", "exec-other2", "cmd-test-14",
                                                          {"agent-a"}, 9999999999);
    CHECK(x_still_open2.empty()); // X's claim survives the batched release too
}

TEST_CASE("ExecutionTracker: renew_concurrency_claim does NOT touch a different definition's "
          "open claim when execution_id collides (Gate 3 quality-engineer finding, PR #3784 "
          "fix round)",
          "[pg][execution_tracker][concurrency][adr1007]") {
    // Sibling gap to the release_concurrency_claim/s test above — renew_concurrency_claim
    // shares the identical unscoped-match hazard (fixed with the identical definition_id
    // parameter, same fix round) but had no direct regression test of its own; the only
    // test that reaches it (the CHAOS-TTL-1 renewal test) uses a single definition_id, so
    // it cannot detect a dropped/misordered definition_id filter in renew's WHERE clause.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    const std::string shared_exec_id; // the empty-string collision, verbatim
    const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();

    // X claims with a short TTL (about to expire); Y claims with a long one.
    auto claim_x = tracker.claim_concurrency_slots("def-conc-renew-x", shared_exec_id, "cmd-test-15",
                                                    {"agent-a"}, /*expires_at=*/now + 2);
    REQUIRE(claim_x.size() == 1);
    auto claim_y = tracker.claim_concurrency_slots("def-conc-renew-y", shared_exec_id, "cmd-test-16",
                                                    {"agent-a"}, /*expires_at=*/now + 2);
    REQUIRE(claim_y.size() == 1); // different definition_id — NOT blocked by X's claim

    // Renew ONLY Y. If renew_concurrency_claim's WHERE clause lost its
    // definition_id scoping, this UPDATE would touch BOTH rows (same
    // execution_id, same agent_id) and X's claim would be renewed too —
    // silently reopening this fix's own hazard on the renewal side.
    tracker.renew_concurrency_claim("def-conc-renew-y", shared_exec_id, "agent-a");

    // Prime the reconciler anchor, then advance past X's ORIGINAL (unrenewed)
    // expiry. X must be force-released; Y must NOT be — proving the renewal
    // only ever touched Y's row.
    REQUIRE(tracker.reconcile_stale_concurrency_claims(now) == 0);
    auto released = tracker.reconcile_stale_concurrency_claims(now + 5);
    CHECK(released == 1); // only X's claim was past its (unrenewed) expiry

    auto x_free = tracker.claim_concurrency_slots("def-conc-renew-x", "exec-other", "cmd-test-17",
                                                   {"agent-a"}, 9999999999);
    CHECK(x_free.size() == 1); // X force-released — never renewed by Y's call

    auto y_still_open = tracker.claim_concurrency_slots("def-conc-renew-y", "exec-other", "cmd-test-18",
                                                         {"agent-a"}, 9999999999);
    CHECK(y_still_open.empty()); // Y's claim survived — it WAS correctly renewed
}

TEST_CASE("ExecutionTracker: update_agent_status releases the claim on a terminal status, NOT "
          "on 'running'",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto exec_id = tracker.create_execution(make_execution("def-conc-4"));
    REQUIRE(exec_id.has_value());
    auto first =
        tracker.claim_concurrency_slots("def-conc-4", *exec_id, "cmd-test-19", {"agent-a"}, 9999999999);
    REQUIRE(first.size() == 1);

    AgentExecStatus running;
    running.agent_id = "agent-a";
    running.status = "running";
    tracker.update_agent_status(*exec_id, running);

    // Still held — 'running' is not terminal.
    auto still_busy =
        tracker.claim_concurrency_slots("def-conc-4", "exec-other", "cmd-test-20", {"agent-a"}, 9999999999);
    CHECK(still_busy.empty());

    AgentExecStatus success;
    success.agent_id = "agent-a";
    success.status = "success";
    tracker.update_agent_status(*exec_id, success);

    // Released now.
    auto now_free =
        tracker.claim_concurrency_slots("def-conc-4", "exec-other", "cmd-test-21", {"agent-a"}, 9999999999);
    CHECK(now_free.size() == 1);
}

TEST_CASE("ExecutionTracker: mark_cancelled does NOT release open claims — cancel is server "
          "bookkeeping only, the agent may still be executing",
          "[pg][execution_tracker][concurrency]") {
    // ADR-1007 correctness fix (Gate 4 unhappy-path UP-1): there is no
    // gRPC cancel/kill RPC to the agent, so releasing the claim here would
    // let a duplicate dispatch land on a still-executing agent — the exact
    // race per-device enforcement exists to prevent. Claims release only
    // via a genuine terminal agent response or the stale-claim reconciler.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto exec_id = tracker.create_execution(make_execution("def-conc-5"));
    REQUIRE(exec_id.has_value());
    auto claimed = tracker.claim_concurrency_slots("def-conc-5", *exec_id, "cmd-test-22",
                                                    {"agent-a", "agent-b"}, 9999999999);
    REQUIRE(claimed.size() == 2);

    REQUIRE(tracker.mark_cancelled(*exec_id, "tester"));

    // Still held — cancelling server-side bookkeeping proves nothing about
    // whether the agent actually stopped.
    auto still_a =
        tracker.claim_concurrency_slots("def-conc-5", "exec-other", "cmd-test-23", {"agent-a"}, 9999999999);
    auto still_b =
        tracker.claim_concurrency_slots("def-conc-5", "exec-other", "cmd-test-24", {"agent-b"}, 9999999999);
    CHECK(still_a.empty());
    CHECK(still_b.empty());

    // A genuine terminal response DOES release it, cancel notwithstanding.
    AgentExecStatus done;
    done.agent_id = "agent-a";
    done.status = "success";
    tracker.update_agent_status(*exec_id, done);
    CHECK(tracker.claim_concurrency_slots("def-conc-5", "exec-other", "cmd-test-25", {"agent-a"}, 9999999999)
              .size() == 1);
}

TEST_CASE("ExecutionTracker: reconcile_stale_concurrency_claims force-releases a claim past its "
          "own expires_at",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    const int64_t now = 2000000000;
    // Prime the persisted anchor first — a reconcile pass with an expired
    // claim but NO prior anchor correctly declines as Anomaly::NoAnchor
    // (audit_retention_rules.hpp's documented behavior: a fresh process
    // with something already expired and no comparison point must not
    // assume its own clock is trustworthy). This priming call has nothing
    // expired yet, so it short-circuits to None and just stamps the anchor.
    REQUIRE(tracker.reconcile_stale_concurrency_claims(now) == 0);

    auto claimed =
        tracker.claim_concurrency_slots("def-conc-6", "exec-1", "cmd-test-26", {"agent-a"}, /*expires_at=*/now - 100);
    REQUIRE(claimed.size() == 1);

    // Still open pre-reconcile.
    CHECK(tracker.claim_concurrency_slots("def-conc-6", "exec-other", "cmd-test-27", {"agent-a"}, now + 100)
              .empty());

    auto released = tracker.reconcile_stale_concurrency_claims(now);
    CHECK(released == 1);

    // Free after reconcile.
    CHECK(tracker.claim_concurrency_slots("def-conc-6", "exec-other", "cmd-test-28", {"agent-a"}, now + 100)
              .size() == 1);
}

TEST_CASE("ExecutionTracker: a 'running' status renews the claim's expires_at, so the reconciler "
          "does not force-release a still-progressing execution (CHAOS-TTL-1)",
          "[pg][execution_tracker][concurrency][adr1007]") {
    // Gate 5 chaos finding, PR #3784 fix round (CHAOS-TTL-1): a flat TTL
    // with no renewal force-releases a claim for a command that legitimately
    // runs longer than one TTL window, admitting a genuine concurrent
    // second dispatch. This test proves the SERVER-SIDE renewal mechanism
    // given a 'running' update; the RELIABLE real-world trigger for that
    // update — the agent-core keepalive thread, independent of plugin
    // cooperation — is proven separately in
    // test_agent_service_impl.cpp's "__keepalive__" test and agent-side in
    // agents/core/src/agent.cpp. See ADR-1007's "CLOSED (agent-core
    // keepalive)" section for the full closure story, including why
    // plugin-cooperation signals (output-buffer auto-flush,
    // yuzu_ctx_report_progress) were tried and found unreliable first.
    // renew_concurrency_claim uses real wall-clock time internally
    // (now_epoch()), unlike claim_concurrency_slots/reconcile_stale_
    // concurrency_claims elsewhere in this file which take a caller-supplied
    // synthetic `now` — so this test anchors on real time throughout rather
    // than the far-future 2000000000 constant used above.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    const int64_t now0 = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
    REQUIRE(tracker.reconcile_stale_concurrency_claims(now0) == 0); // prime the anchor

    auto exec_id = tracker.create_execution(make_execution("def-conc-ttl-renew"));
    REQUIRE(exec_id.has_value());
    auto claimed = tracker.claim_concurrency_slots("def-conc-ttl-renew", *exec_id, "cmd-test-29", {"agent-a"},
                                                    /*expires_at=*/now0 + 2);
    REQUIRE(claimed.size() == 1);

    AgentExecStatus progress;
    progress.agent_id = "agent-a";
    progress.status = "running";
    tracker.update_agent_status(*exec_id, progress); // renews to ~now0 + kConcurrencyClaimDefaultTtlSeconds

    // Walk `now` forward in steps well under the reconciler's own 1h
    // big-step anomaly floor (kConcurrencyReconcileBigStepFloorSeconds) —
    // a single jump straight to ~now0+3600 would itself look like a clock
    // anomaly and decline instead of force-releasing, which would prove
    // nothing about the renewal.
    //
    // Past the ORIGINAL expires_at (now0+2) but nowhere near the renewed
    // one (~now0+3600) — must NOT force-release.
    CHECK(tracker.reconcile_stale_concurrency_claims(now0 + 5) == 0);
    CHECK(tracker.claim_concurrency_slots("def-conc-ttl-renew", "exec-other", "cmd-test-30", {"agent-a"},
                                          now0 + 100)
              .empty());
    CHECK(tracker.reconcile_stale_concurrency_claims(now0 + 1800) == 0);
    CHECK(tracker.claim_concurrency_slots("def-conc-ttl-renew", "exec-other", "cmd-test-31", {"agent-a"},
                                          now0 + 100)
              .empty());
    CHECK(tracker.reconcile_stale_concurrency_claims(now0 + 3200) == 0);
    CHECK(tracker.claim_concurrency_slots("def-conc-ttl-renew", "exec-other", "cmd-test-32", {"agent-a"},
                                          now0 + 100)
              .empty());

    // Past the RENEWED expires_at too — the reconciler still eventually
    // reclaims a claim with no further progress signal at all.
    CHECK(tracker.reconcile_stale_concurrency_claims(now0 + 3700) == 1);
    CHECK(tracker.claim_concurrency_slots("def-conc-ttl-renew", "exec-other", "cmd-test-33", {"agent-a"},
                                          now0 + 100)
              .size() == 1);
}

TEST_CASE("ExecutionTracker: release_concurrency_claim_by_command / "
          "renew_concurrency_claim_by_command restore claim release/renewal when the "
          "execution_id correlation is lost (UP-1, unhappy-path Gate 4 finding, PR #3784 "
          "fix round)",
          "[pg][execution_tracker][concurrency][adr1007]") {
    // These *_by_command methods are the fallback notify_exec_tracker falls
    // back to whenever it can't resolve execution_id via the PG-backed
    // command_id -> execution_id correlation table (HA WS-1(1b),
    // ExecutionTracker::lookup_command_record) -- genuinely, today: a
    // workflow-step dispatch (execution_id is always empty for those,
    // CONSIST-2/sec-M2), a correlation-table write/read degrade, or the
    // correlation table's own 24h-window entry aging out from under a
    // legitimately still-running command (reap_command_execution_mappings).
    // command_id alone (no definition_id scoping) is a safe match key
    // because command_id is minted fresh per dispatch
    // (plugin + "-" + random_bytes(16), server.cpp) and can never collide
    // the way the empty-string execution_id does for workflow-step
    // dispatch.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    const int64_t now0 = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
    REQUIRE(tracker.reconcile_stale_concurrency_claims(now0) == 0); // prime the anchor

    auto claimed = tracker.claim_concurrency_slots("def-conc-by-cmd", "exec-lost", "cmd-restart-1",
                                                    {"agent-a"}, /*expires_at=*/now0 + 2);
    REQUIRE(claimed.size() == 1);

    // Renew purely by (command_id, agent_id) — as notify_exec_tracker's
    // fallback does on a post-restart keepalive it can no longer resolve
    // to an execution_id. Must extend well past the original short TTL.
    tracker.renew_concurrency_claim_by_command("cmd-restart-1", "agent-a");
    CHECK(tracker.reconcile_stale_concurrency_claims(now0 + 5) == 0); // past original TTL, not renewed one
    CHECK(tracker.claim_concurrency_slots("def-conc-by-cmd", "exec-other", "cmd-test-34", {"agent-a"},
                                          now0 + 100)
              .empty()); // still held — the renewal worked

    // A DIFFERENT command_id/agent must not be touched by either call —
    // scoping sanity, even though command_id is generated globally-unique
    // in production.
    auto unrelated = tracker.claim_concurrency_slots("def-conc-by-cmd-2", "exec-other-2",
                                                      "cmd-unrelated", {"agent-b"}, now0 + 2);
    REQUIRE(unrelated.size() == 1);
    tracker.release_concurrency_claim_by_command("cmd-restart-1", "agent-a");
    CHECK(tracker.claim_concurrency_slots("def-conc-by-cmd-2", "exec-other-3", "cmd-test-35",
                                          {"agent-b"}, now0 + 100)
              .empty()); // agent-b's claim under a different command_id survives untouched

    // Release purely by (command_id, agent_id) — as notify_exec_tracker's
    // fallback does on a post-restart terminal response. The original
    // claim must now be free.
    CHECK(tracker.claim_concurrency_slots("def-conc-by-cmd", "exec-other-4", "cmd-test-36", {"agent-a"},
                                          now0 + 100)
              .size() == 1);

    // No-op sanity: a command_id/agent_id pair with no open claim at all
    // (ordinary out-of-band dispatch that never took one) must not error
    // or touch anything.
    tracker.release_concurrency_claim_by_command("cmd-never-claimed", "agent-z");
    tracker.renew_concurrency_claim_by_command("cmd-never-claimed", "agent-z");
}

TEST_CASE("ExecutionTracker: release_concurrency_claim_by_command discriminates by command_id "
          "for the SAME agent, not just by agent_id (Fable adversarial-review finding, PR #3784 "
          "fix round)",
          "[pg][execution_tracker][concurrency][adr1007]") {
    // The by-command match key is (command_id, agent_id) — sibling tests
    // proved the agent_id half; this proves the command_id half. A SINGLE
    // agent legitimately holds two open claims for two different
    // definitions at once (per-device enforcement is per-definition, not a
    // global agent lock) — releasing one by its command_id must not touch
    // the other.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto claim_1 = tracker.claim_concurrency_slots("def-conc-by-cmd-disc-1", "exec-1",
                                                    "cmd-disc-1", {"agent-shared"}, 9999999999);
    REQUIRE(claim_1.size() == 1);
    auto claim_2 = tracker.claim_concurrency_slots("def-conc-by-cmd-disc-2", "exec-2",
                                                    "cmd-disc-2", {"agent-shared"}, 9999999999);
    REQUIRE(claim_2.size() == 1); // different definition_id — not blocked by claim_1

    tracker.release_concurrency_claim_by_command("cmd-disc-1", "agent-shared");

    CHECK(tracker.claim_concurrency_slots("def-conc-by-cmd-disc-1", "exec-other", "cmd-probe-1",
                                          {"agent-shared"}, 9999999999)
              .size() == 1); // claim_1 released
    CHECK(tracker.claim_concurrency_slots("def-conc-by-cmd-disc-2", "exec-other", "cmd-probe-2",
                                          {"agent-shared"}, 9999999999)
              .empty()); // claim_2 untouched — still held
}

TEST_CASE("ExecutionTracker: claim_concurrency_slots fails a candidate CLOSED on a "
          "(command_id, agent_id) reuse, rather than silently taking a second claim (Sol/Fable "
          "adversarial-review finding, PR #3784 fix round)",
          "[pg][execution_tracker][concurrency][adr1007]") {
    // command_id is minted fresh per dispatch (128 random bits,
    // server.cpp) and no legitimate caller reuses one — but that was
    // previously an assumption, not a schema guarantee. This proves the
    // NEW `ux_concurrency_claims_command` unique index actually enforces
    // it: a second INSERT reusing the same (command_id, agent_id), even
    // for a DIFFERENT definition_id/execution_id, must be excluded from
    // `RETURNING` (fail closed) rather than silently succeeding — which
    // would otherwise let a later single-command_id release/renew touch
    // two unrelated definitions' claims at once.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto first = tracker.claim_concurrency_slots("def-conc-reuse-1", "exec-1", "cmd-reused",
                                                  {"agent-a"}, 9999999999);
    REQUIRE(first.size() == 1);

    // Same command_id, same agent_id, but a DIFFERENT definition_id/
    // execution_id — must NOT win a second claim.
    auto second = tracker.claim_concurrency_slots("def-conc-reuse-2", "exec-2", "cmd-reused",
                                                   {"agent-a"}, 9999999999);
    CHECK(second.empty());

    // The first claim is unaffected by the failed second attempt.
    CHECK(tracker.claim_concurrency_slots("def-conc-reuse-1", "exec-other", "cmd-reuse-probe",
                                          {"agent-a"}, 9999999999)
              .empty()); // still held by the original claim
}

TEST_CASE("ExecutionTracker: update_agent_status gates release/renew on the ACTUALLY-PERSISTED "
          "status, not the caller-supplied one — a stale reordered 'running' does not renew a "
          "claim whose row is already terminal (UP-2, unhappy-path Gate 4 finding, PR #3784 fix "
          "round)",
          "[pg][execution_tracker][concurrency][adr1007]") {
    // upsert_agent_status_once's sticky-terminal CASE (CHAOS-TTL-1
    // hardening) keeps agent_exec_status.status terminal when a stale
    // 'running' write arrives after a real terminal one — but the OUTER
    // release/renew decision used to branch on the caller's literal
    // s.status ("running") instead of what was actually persisted. This
    // proves the decision now follows the persisted value: a stale
    // 'running' delivered for an execution_id whose row is already
    // terminal must take the RELEASE branch (a no-op/self-heal on an
    // already-released claim), never the RENEW branch (which would
    // wrongly extend a claim that has nothing left to renew for).
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto exec_id = tracker.create_execution(make_execution("def-conc-stale-running"));
    REQUIRE(exec_id.has_value());

    auto claimed = tracker.claim_concurrency_slots("def-conc-stale-running", *exec_id, "cmd-test-37",
                                                    {"agent-a"}, 9999999999);
    REQUIRE(claimed.size() == 1);

    AgentExecStatus success;
    success.agent_id = "agent-a";
    success.status = "success";
    tracker.update_agent_status(*exec_id, success);
    // Terminal write releases the claim — confirmed free.
    REQUIRE(tracker.claim_concurrency_slots("def-conc-stale-running", "exec-other", "cmd-test-38",
                                            {"agent-a"}, 9999999999)
                .size() == 1);
    // Release the probe claim so the SAME execution_id can be re-claimed
    // below without the earlier fix's cross-definition-leak guard tests'
    // pattern getting in the way.
    tracker.release_concurrency_claim("def-conc-stale-running", "exec-other", "agent-a");

    // Re-claim under the SAME (already-terminal) execution_id with a short
    // TTL — standing in for a claim a stale 'running' for this execution_id
    // could reach via the (execution_id, agent_id) match key, so the test
    // can observe which branch the decision actually takes.
    const int64_t now0 = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
    auto reclaimed = tracker.claim_concurrency_slots("def-conc-stale-running", *exec_id, "cmd-test-2",
                                                      {"agent-a"}, /*expires_at=*/now0 + 3600);
    REQUIRE(reclaimed.size() == 1);

    // The stale, reordered 'running' — agent_exec_status[*exec_id] is
    // ALREADY 'success' (sticky CASE keeps it there; this write is a no-op
    // on the row itself). The pre-fix code branched on this literal
    // "running" and would have called renew_concurrency_claim, leaving the
    // re-claimed row open with an extended expires_at. The fix must
    // instead see the persisted 'success' and call release_concurrency_claim.
    AgentExecStatus stale_running;
    stale_running.agent_id = "agent-a";
    stale_running.status = "running";
    tracker.update_agent_status(*exec_id, stale_running);

    // Proves RELEASE, not RENEW, ran: the re-claimed row is free again.
    CHECK(tracker.claim_concurrency_slots("def-conc-stale-running", "exec-other-2", "cmd-test-39",
                                          {"agent-a"}, 9999999999)
              .size() == 1);
}

TEST_CASE("ExecutionTracker: reconcile_stale_concurrency_claims declines on a backward clock "
          "jump",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    const int64_t now1 = 2000000000;
    // First pass just stamps the persisted anchor at now1 — no open claims
    // yet, so the release count is 0 regardless.
    CHECK(tracker.reconcile_stale_concurrency_claims(now1) == 0);

    // BEFORE the persisted anchor, and past the big-step floor (1h) — a
    // sub-floor drift (ordinary NTP correction) must NOT trigger this; only
    // a jump exceeding the floor does (moved_at_least is direction-agnostic).
    const int64_t now2 = now1 - 7200;
    auto claimed = tracker.claim_concurrency_slots("def-conc-7", "exec-1", "cmd-test-40", {"agent-a"},
                                                    /*expires_at=*/now2 - 100);
    REQUIRE(claimed.size() == 1);

    // A pass whose `now` has moved past the floor from the persisted anchor
    // — in either direction — must DECLINE (release nothing), even though
    // this claim is nominally past its own expires_at relative to now2.
    CHECK(tracker.reconcile_stale_concurrency_claims(now2) == 0);

    // Still held — the decline means the claim was NOT force-released.
    CHECK(tracker.claim_concurrency_slots("def-conc-7", "exec-2", "cmd-test-41", {"agent-a"}, now1 + 100)
              .empty());
}

TEST_CASE("ExecutionTracker: reconcile_stale_concurrency_claims declines on the very first pass "
          "when something is already expired and there is no prior anchor",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    // No priming call — this IS the first-ever pass against this store,
    // exactly the boot-with-an-already-wrong-clock scenario
    // audit_retention_rules.hpp's Anomaly::NoAnchor exists for (#2579's
    // fix, adopted here via the shared classify() rather than reimplemented).
    const int64_t now = 2000000000;
    auto claimed =
        tracker.claim_concurrency_slots("def-conc-8", "exec-1", "cmd-test-42", {"agent-a"}, /*expires_at=*/now - 100);
    REQUIRE(claimed.size() == 1);

    CHECK(tracker.reconcile_stale_concurrency_claims(now) == 0); // declined, not released
    CHECK(tracker.claim_concurrency_slots("def-conc-8", "exec-other", "cmd-test-43", {"agent-a"}, now + 100)
              .empty()); // still held

    // The SECOND pass now has a comparison point (the anchor the first
    // pass stamped) and proceeds normally.
    CHECK(tracker.reconcile_stale_concurrency_claims(now) == 1);
    CHECK(tracker.claim_concurrency_slots("def-conc-8", "exec-other", "cmd-test-44", {"agent-a"}, now + 100)
              .size() == 1);
}

TEST_CASE("ExecutionTracker: reconcile_stale_concurrency_claims caps the number released per "
          "pass",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    // Below the cap (5000) — this only proves the cap parameter is wired,
    // not that 5000+ claims behave correctly (that volume is unrealistic
    // for this table and not worth the test runtime); see the reconciler's
    // own doc comment for the "generous headroom, not a routine limit"
    // rationale.
    const int64_t now = 2000000000;
    REQUIRE(tracker.reconcile_stale_concurrency_claims(now) == 0); // prime the anchor
    for (int i = 0; i < 10; ++i) {
        auto claimed = tracker.claim_concurrency_slots(
            "def-conc-cap", "exec-" + std::to_string(i), "cmd-test-45",
            {"agent-" + std::to_string(i)}, now - 100);
        REQUIRE(claimed.size() == 1);
    }
    CHECK(tracker.reconcile_stale_concurrency_claims(now) == 10);
}

namespace {

// One claim row, read on a fresh lease: whether it is still open, and its two timestamps.
struct ClaimState {
    bool open{false};
    std::string released_at;
    std::string expires_at;
};

ClaimState read_claim(pg::PgPool& pool, const std::string& agent_id) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT released_at IS NULL, coalesce(released_at::text, ''), expires_at::text "
        "FROM execution_tracker.concurrency_claims WHERE agent_id = $1",
        std::vector<std::string>{agent_id});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return {std::string(PQgetvalue(r.get(), 0, 0)) == "t", PQgetvalue(r.get(), 0, 1),
            PQgetvalue(r.get(), 0, 2)};
}

// Runs `tracker.reconcile_stale_concurrency_claims(now)` while another connection holds an open
// transaction that has already run `writer_sql`, uncommitted, against a claim. The pass still sees
// the last committed version of that claim and selects it, and its UPDATE then waits on the
// writer's row lock. Once the pass is seen waiting, the writer commits and the pass finishes.
// Returns the pass's release count.
int reconcile_blocked_by(ExecutionTracker& tracker, pg::PgPool& writer_pool,
                         const std::string& writer_sql, int64_t now) {
    auto writer = writer_pool.acquire();
    REQUIRE(writer);
    REQUIRE(pg::exec_params(writer.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(
        pg::exec_params(writer.get(), writer_sql.c_str(), std::vector<std::string>{}).status() ==
        PGRES_COMMAND_OK);

    int released = -1;
    std::thread reconciler([&] { released = tracker.reconcile_stale_concurrency_claims(now); });
    // A failed REQUIRE below throws while the reconciler is joinable (and blocked on the writer's
    // row lock): destroying a joinable std::thread calls std::terminate. Release the lock and join
    // on every exit path instead.
    yuzu::test::ScopeExit reconciler_cleanup{[&] {
        if (reconciler.joinable()) {
            (void)pg::exec_params(writer.get(), "ROLLBACK", std::vector<std::string>{});
            reconciler.join();
        }
    }};

    bool blocked = false;
    for (int i = 0; i < 200 && !blocked; ++i) {
        auto lease = writer_pool.acquire();
        REQUIRE(lease);
        auto r = pg::exec_params(lease.get(),
                                 "SELECT count(*) FROM pg_stat_activity "
                                 "WHERE wait_event_type = 'Lock' AND datname = current_database()",
                                 std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        blocked = std::string(PQgetvalue(r.get(), 0, 0)) != "0";
        if (!blocked)
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    REQUIRE(blocked);
    REQUIRE(pg::exec_params(writer.get(), "COMMIT", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    reconciler.join();
    return released;
}

} // namespace

TEST_CASE("ExecutionTracker: reconcile_stale_concurrency_claims leaves a claim that was renewed or "
          "released while the pass waited for its row lock",
          "[pg][execution_tracker][concurrency]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    pg::PgPool& writer_pool = tracker_bundle.pool();

    // The tracker under test uses its own pool whose connections refuse hash and merge joins. On
    // PostgreSQL 16.10 the lost update shows when the plan is a nested loop with a Tid Scan,
    // so the setting selects that plan. On PostgreSQL 18.4 these cases pass with or without the
    // repeated condition in the statement; the source check in test_sweep_recheck_lexical.py is
    // what pins the repeat. The test database's DSN is always keyword form, so the option is
    // appended as a keyword (the same way test_pg_pool.cpp and test_outbound_connection_store.cpp
    // do).
    pg::PgPool plan_pool{{.conninfo = tracker_bundle.dsn() +
                                      " options='-c enable_hashjoin=off -c enable_mergejoin=off'",
                          .size = 2}};
    REQUIRE(plan_pool.valid());
    ExecutionTracker tracker{plan_pool};
    REQUIRE(tracker.is_open());

    const int64_t now = 2000000000;
    REQUIRE(tracker.reconcile_stale_concurrency_claims(now) == 0); // prime the anchor
    // Two claims past their expiry: the target the writer changes, and a control the pass must
    // still release (so the pass has work and the count is not trivially zero).
    REQUIRE(tracker
                .claim_concurrency_slots("def-recheck-target", "exec-t", "cmd-recheck-t",
                                         {"agent-target"}, now - 100)
                .size() == 1);
    REQUIRE(tracker
                .claim_concurrency_slots("def-recheck-control", "exec-c", "cmd-recheck-c",
                                         {"agent-control"}, now - 100)
                .size() == 1);

    SECTION("the claim is renewed: it stays open") {
        const int released = reconcile_blocked_by(
            tracker, writer_pool,
            "UPDATE execution_tracker.concurrency_claims SET expires_at = 2000001000 "
            "WHERE agent_id = 'agent-target'",
            now);
        CHECK(released == 1);
        const ClaimState target = read_claim(writer_pool, "agent-target");
        CHECK(target.open);
        CHECK(target.expires_at == "2000001000");
        const ClaimState control = read_claim(writer_pool, "agent-control");
        CHECK_FALSE(control.open);
        CHECK(control.released_at == std::to_string(now));
    }

    SECTION("the claim is released normally: it keeps the writer's release time") {
        const int released = reconcile_blocked_by(
            tracker, writer_pool,
            "UPDATE execution_tracker.concurrency_claims SET released_at = 1999999950 "
            "WHERE agent_id = 'agent-target'",
            now);
        CHECK(released == 1);
        const ClaimState target = read_claim(writer_pool, "agent-target");
        CHECK_FALSE(target.open);
        CHECK(target.released_at == "1999999950");
        const ClaimState control = read_claim(writer_pool, "agent-control");
        CHECK_FALSE(control.open);
        CHECK(control.released_at == std::to_string(now));
    }
}

// ── HA WS-2a: durable event outbox (ADR-2002 §5) ─────────────────────────────

namespace {
struct OutboxRow {
    long long event_id{0};
    std::string execution_id;
    std::string event_type;
    std::string data;
    bool is_terminal{false};
    long long created_at{0};
    unsigned long long w_xid{0};   // WS-2a-2 settle-horizon xid8
    std::string origin_replica;    // WS-2a-2 skip-own stamp
};

// Reads event_outbox rows for one execution, oldest event_id first, over a
// fresh lease on the given pool (the public API has no outbox read yet — no
// consumer until WS-2a-2).
std::vector<OutboxRow> fetch_outbox(pg::PgPool& pool, const std::string& execution_id) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "SELECT event_id, execution_id, event_type, data, is_terminal, created_at, "
        "       w_xid::text, origin_replica "
        "FROM execution_tracker.event_outbox WHERE execution_id=$1 ORDER BY event_id",
        std::vector<std::string>{execution_id});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    std::vector<OutboxRow> rows;
    for (int i = 0; i < PQntuples(r.get()); ++i) {
        OutboxRow row;
        row.event_id = std::strtoll(PQgetvalue(r.get(), i, 0), nullptr, 10);
        row.execution_id = PQgetvalue(r.get(), i, 1);
        row.event_type = PQgetvalue(r.get(), i, 2);
        row.data = PQgetvalue(r.get(), i, 3);
        row.is_terminal = std::string(PQgetvalue(r.get(), i, 4)) == "t";
        row.created_at = std::strtoll(PQgetvalue(r.get(), i, 5), nullptr, 10);
        row.w_xid = std::strtoull(PQgetvalue(r.get(), i, 6), nullptr, 10);
        row.origin_replica = PQgetvalue(r.get(), i, 7);
        rows.push_back(std::move(row));
    }
    return rows;
}

// Simulates ANOTHER replica durably appending an event: a direct autocommit
// INSERT with an explicit foreign origin_replica (so this replica's poll does
// not skip it) and the w_xid column DEFAULT filling in the insert txn's xid.
// Returns the durable event_id the poll must re-publish under.
std::uint64_t insert_other_replica_event(pg::PgPool& pool, const std::string& execution_id,
                                         const std::string& origin, const std::string& event_type,
                                         const std::string& data, bool is_terminal = false) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    pg::PgResult r = pg::exec_params(
        lease.get(),
        "INSERT INTO execution_tracker.event_outbox "
        "(execution_id, event_type, data, is_terminal, created_at, origin_replica) "
        "VALUES ($1, $2, $3, $4, extract(epoch FROM now())::bigint, $5) RETURNING event_id",
        std::vector<std::string>{execution_id, event_type, data, is_terminal ? "true" : "false",
                                 origin});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return static_cast<std::uint64_t>(std::strtoll(PQgetvalue(r.get(), 0, 0), nullptr, 10));
}

// Drives poll_event_outbox_once() until `channel` holds at least `expected`
// events, or a bounded budget elapses; returns the total re-published.
//
// The poll's settle-horizon is the SERVER-GLOBAL all-committed xmin
// (pg_snapshot_xmin) — so a CONCURRENT test's still-open transaction on the
// shared test PostgreSQL pins that horizon BELOW a just-inserted outbox row and
// the poll correctly withholds the row until that unrelated txn commits (the
// head-of-line behaviour the design documents; in production the server owns its
// PG and only its own short txns can pin it). A single poll is therefore racy
// under parallel [pg] shards even though the delivery is guaranteed to arrive —
// so the test polls until it drains. Budget generous (~15s) but the common path
// resolves in one or two iterations; it is a safety cap, not the expected wait.
int poll_until(ExecutionTracker& tracker, ExecutionEventBus& bus, const std::string& channel,
               std::size_t expected) {
    int total = 0;
    for (int attempt = 0; attempt < 150; ++attempt) {
        auto got = tracker.poll_event_outbox_once();
        REQUIRE(got.has_value());
        total += *got;
        if (bus.snapshot(channel).size() >= expected)
            return total;
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    return total;
}
} // namespace

TEST_CASE("ExecutionTracker: WS-2a a completed execution durably appends "
          "agent-transition + execution-progress + execution-completed events",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 1));

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.completed_at = 1002;
    tracker.update_agent_status(*id, as); // upsert (agent-transition) + refresh_counts (terminal)

    auto rows = fetch_outbox(tracker_bundle.pool(), *id);
    REQUIRE(rows.size() == 3);
    CHECK(rows[0].event_type == "agent-transition");
    CHECK_FALSE(rows[0].is_terminal);
    CHECK(rows[1].event_type == "execution-progress");
    CHECK(rows[1].is_terminal); // all agents responded -> the progress event is terminal-flagged
    CHECK(rows[2].event_type == "execution-completed");
    CHECK(rows[2].is_terminal);

    // event_id is a global durable MONOTONIC id — strictly increasing in
    // append order across the two separate transactions (upsert, then
    // refresh_counts).
    CHECK(rows[0].event_id < rows[1].event_id);
    CHECK(rows[1].event_id < rows[2].event_id);

    // The durable data mirrors what the in-memory bus would publish.
    CHECK(rows[2].data.find("succeeded") != std::string::npos);

    // Both-sides of invariant 1: the AUTHORITATIVE state committed in the SAME
    // transactions as its events — not the event without the state. Read via
    // the degrade-distinguishable accessor so a store error can't masquerade as
    // "no state".
    auto statuses = tracker.get_agent_statuses_checked(*id);
    REQUIRE(statuses.has_value());
    REQUIRE(statuses->size() == 1);
    CHECK((*statuses)[0].status == "success");
    auto exec = tracker.get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "succeeded");
}

TEST_CASE("ExecutionTracker: WS-2a-2 the durable append stamps origin_replica + a "
          "settle-horizon w_xid, and the live bus keeps the reconnect-safe "
          "per-channel counter id (Option A — durable id is outbox-only)",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 1));

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.completed_at = 1002;
    tracker.update_agent_status(*id, as); // agent-transition + progress + completed

    auto rows = fetch_outbox(tracker_bundle.pool(), *id);
    REQUIRE(rows.size() == 3);

    // Option A (self-adversarial K1): the LIVE bus id is the per-channel counter
    // assigned in PUBLISH order under the channel mutex (1, 2, 3 here), NOT the
    // durable outbox event_id — so buffer order == id order and a Last-Event-ID
    // reconnect is never stranded by a commit-order inversion. The durable
    // event_id lives in the outbox (rows below), for the poll cursor + slice-2
    // durable replay.
    auto published = bus.snapshot(*id);
    REQUIRE(published.size() == 3);
    CHECK(published[0].id == 1);
    CHECK(published[1].id == 2);
    CHECK(published[2].id == 3);
    // The durable outbox ids are a large fleet-wide IDENTITY sequence, NOT the
    // small per-channel counter — i.e. deliberately different from the bus ids.
    CHECK(rows[0].event_id >= 1);
    CHECK(rows[0].event_id < rows[1].event_id);
    CHECK(rows[1].event_id < rows[2].event_id);

    // skip-own: every append is stamped with this process's non-empty replica id,
    // identical across all three rows (one process). A peer replica's poll
    // excludes rows whose origin_replica != its own; this replica's poll skips
    // its own rows because they equal its id.
    REQUIRE_FALSE(rows[0].origin_replica.empty());
    CHECK(rows[0].origin_replica == rows[1].origin_replica);
    CHECK(rows[1].origin_replica == rows[2].origin_replica);

    // w_xid — the settle-horizon the cross-replica poll cursors on — is populated
    // by the column DEFAULT pg_current_xact_id() to the appending txn's xid, a
    // non-zero xid8. The two refresh_counts rows share one txn's xid; the
    // agent-transition row is a separate earlier txn, so its xid is <= theirs.
    CHECK(rows[0].w_xid > 0);
    CHECK(rows[1].w_xid > 0);
    CHECK(rows[1].w_xid == rows[2].w_xid);           // progress + completed: one txn
    CHECK(rows[0].w_xid <= rows[1].w_xid);           // transition committed first
}

TEST_CASE("ExecutionTracker: WS-2a-2 the poll re-publishes another replica's "
          "durable events onto this replica's bus, once, with a reconnect-safe "
          "local counter id (Option A)",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    // The horizon was initialized at CONSTRUCTION (C1 fix), so this first poll is
    // a real pass over an empty window — it delivers nothing because no foreign
    // event has committed yet.
    auto init = tracker.poll_event_outbox_once();
    REQUIRE(init.has_value());
    CHECK(*init == 0);

    // Another replica appends a durable event (its own foreign origin id). e1 is
    // its durable OUTBOX event_id — NOT the id it will carry on this bus.
    auto e1 = insert_other_replica_event(tracker_bundle.pool(), "exec-x", "other-replica-aaaa",
                                         "agent-transition", R"({"status":"running"})");

    CHECK(poll_until(tracker, bus, "exec-x", 1) == 1);
    auto snap = bus.snapshot("exec-x");
    REQUIRE(snap.size() == 1);
    CHECK(snap[0].id == 1); // re-published under a LOCAL per-channel counter id, not e1
    CHECK(snap[0].event_type == "agent-transition");

    // Poll again: the horizon advanced past e1 — no re-delivery (dedup by cursor).
    auto again = tracker.poll_event_outbox_once();
    REQUIRE(again.has_value());
    CHECK(*again == 0);
    CHECK(bus.snapshot("exec-x").size() == 1);

    // A NEW foreign event after the cursor advanced is still delivered.
    auto e2 = insert_other_replica_event(tracker_bundle.pool(), "exec-x", "other-replica-bbbb",
                                         "execution-completed", R"({"status":"succeeded"})",
                                         /*is_terminal=*/true);
    CHECK(poll_until(tracker, bus, "exec-x", 2) == 1);
    auto snap2 = bus.snapshot("exec-x");
    REQUIRE(snap2.size() == 2);
    CHECK(snap2[1].id == 2);            // second local counter id, monotonic on the bus
    CHECK(snap2[1].event_type == "execution-completed");
    CHECK(e2 > e1);                     // the DURABLE outbox ids are globally monotonic
}

TEST_CASE("ExecutionTracker: WS-2a-2 the poll SKIPS this replica's own rows "
          "(already published in-process) — no duplicate re-publish",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    // Init the horizon BEFORE the own-append, so the own rows fall inside the
    // poll window and are candidates the skip-own filter must exclude.
    REQUIRE(tracker.poll_event_outbox_once().has_value());

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 1));
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.completed_at = 1002;
    tracker.update_agent_status(*id, as); // in-process publish of 3 own events

    auto before = bus.snapshot(*id);
    REQUIRE(before.size() == 3);

    // A FOREIGN event appended AFTER the own rows, on a different channel. When
    // the poll delivers it, every earlier row (the own rows) is also below the
    // settle-horizon — so they were candidates the skip-own filter had to reject.
    // This is what makes the "== 3" assertion below meaningful rather than
    // vacuously true under a transiently-pinned xmin (see poll_until).
    auto foreign = insert_other_replica_event(tracker_bundle.pool(), "witness-chan",
                                              "other-replica-cccc", "agent-transition",
                                              R"({"status":"running"})");
    CHECK(poll_until(tracker, bus, "witness-chan", 1) == 1); // only the foreign row, never the 3 own
    auto wsnap = bus.snapshot("witness-chan");
    REQUIRE(wsnap.size() == 1);
    CHECK(wsnap[0].id == 1); // local counter id on this bus (foreign's durable id is outbox-only)
    CHECK(wsnap[0].event_type == "agent-transition");
    CHECK(bus.snapshot(*id).size() == 3); // own channel unchanged — skip-own held
    (void)foreign;
}

TEST_CASE("ExecutionTracker: WS-2a-2 the poll surfaces a query failure as `unexpected` "
          "(distinguishable degrade, cursor not advanced) rather than a silent no-op",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    // Establish the horizon on the healthy store first (so the degraded pass
    // exercises the main query path, not the init path).
    REQUIRE(tracker.poll_event_outbox_once().has_value());

    // Break the poll's SELECT deterministically by dropping the table it reads —
    // the same fault-injection the atomicity test uses. A degrade MUST return
    // `unexpected` (so the maint thread counts yuzu_exec_outbox_store_degrade_total
    // and, critically, does NOT advance poll_horizon_ — the window is re-read next
    // tick), never a silent `0` that reads as "nothing to deliver".
    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto drop = pg::exec_params(lease.get(), "DROP TABLE execution_tracker.event_outbox",
                                    std::vector<std::string>{});
        REQUIRE(drop.status() == PGRES_COMMAND_OK);
    }

    auto degraded = tracker.poll_event_outbox_once();
    CHECK_FALSE(degraded.has_value()); // query failure surfaced as a degrade, not swallowed
}

// ── #3844: the delivery loop's loss cases ────────────────────────────────────

namespace {
/// Distinct payloads a channel has delivered (duplicates are allowed, loss is not).
struct Collected {
    std::set<std::string> data;
    int total{0};
};
void collect(ExecutionEventBus& bus, const std::string& channel, Collected& into) {
    bus.subscribe(channel, [&into](const ExecutionEvent& ev) {
        into.data.insert(ev.data);
        ++into.total;
    });
}
void exec_ok(PGconn* conn, const char* sql) {
    pg::PgResult r = pg::exec_params(conn, sql, std::vector<std::string>{});
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE((r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK));
}
/// Waits until every row now committed for `execution_id` is below the server's xmin. Without
/// it, another test's open transaction can hold xmin down and hide a cursor set too late.
void wait_until_settled(pg::PgPool& pool, const std::string& execution_id) {
    for (int attempt = 0; attempt < 150; ++attempt) {
        {
            auto lease = pool.acquire();
            REQUIRE(lease);
            pg::PgResult r = pg::exec_params(
                lease.get(),
                "SELECT bool_and(w_xid < pg_snapshot_xmin(pg_current_snapshot())) "
                "FROM execution_tracker.event_outbox WHERE execution_id = $1",
                std::vector<std::string>{execution_id});
            REQUIRE(r.status() == PGRES_TUPLES_OK);
            if (std::string(PQgetvalue(r.get(), 0, 0)) == "t")
                return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    FAIL("the shared test database kept an older transaction open");
}
constexpr const char* kForeignInsert =
    "INSERT INTO execution_tracker.event_outbox "
    "(execution_id, event_type, data, is_terminal, created_at, origin_replica) VALUES ";
} // namespace

TEST_CASE("ExecutionTracker: #3844 a lower xid still in flight while a higher one "
          "commits is not skipped",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto slow = tracker_bundle.pool().acquire();
    REQUIRE(slow);
    exec_ok(slow.get(), "BEGIN");
    exec_ok(slow.get(), (std::string(kForeignInsert) +
                         "('exec-late', 'agent-transition', 'late', false, "
                         "extract(epoch FROM now())::bigint, 'other')")
                            .c_str());
    insert_other_replica_event(tracker_bundle.pool(), "exec-fast", "other", "agent-transition",
                               "fast");

    // The open transaction pins the horizon: neither row is delivered yet.
    auto pinned = tracker.poll_event_outbox_once();
    REQUIRE(pinned.has_value());
    CHECK(bus.snapshot("exec-late").empty());
    CHECK(bus.snapshot("exec-fast").empty());

    exec_ok(slow.get(), "COMMIT");
    poll_until(tracker, bus, "exec-fast", 1);
    poll_until(tracker, bus, "exec-late", 1);
    CHECK(bus.snapshot("exec-late").size() == 1);
    CHECK(bus.snapshot("exec-fast").size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 a backlog over the batch cap, with a 500-row "
          "transaction across the boundary, drains without loss",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);
    Collected small, big;
    collect(bus, "exec-small", small);
    collect(bus, "exec-big", big);

    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        const auto singles = [&](int from, int to) {
            for (int i = from; i < to; ++i)
                exec_ok(lease.get(), (std::string(kForeignInsert) +
                                      "('exec-small', 'agent-transition', 's" +
                                      std::to_string(i) +
                                      "', false, extract(epoch FROM now())::bigint, 'other')")
                                         .c_str());
        };
        singles(0, 100);
        // One statement, so one xid: the stuck-execution reaper's largest transaction.
        exec_ok(lease.get(),
                "INSERT INTO execution_tracker.event_outbox "
                "(execution_id, event_type, data, is_terminal, created_at, origin_replica) "
                "SELECT 'exec-big', 'agent-transition', 'b' || g, false, "
                "       extract(epoch FROM now())::bigint, 'other' "
                "FROM generate_series(1, 500) g");
        singles(100, 600);
    }
    // The whole backlog must be visible to one pass, or no batch is ever full.
    wait_until_settled(tracker_bundle.pool(), "exec-small");
    wait_until_settled(tracker_bundle.pool(), "exec-big");

    for (int attempt = 0; attempt < 150 && (small.data.size() < 600 || big.data.size() < 500);
         ++attempt) {
        REQUIRE(tracker.poll_event_outbox_once().has_value());
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    CHECK(small.data.size() == 600);
    CHECK(big.data.size() == 500);
}

TEST_CASE("ExecutionTracker: #3844 an event committed between construction and the "
          "first poll is delivered",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    insert_other_replica_event(tracker_bundle.pool(), "exec-boot", "other", "agent-transition",
                               "boot");
    // A horizon first set by the poll would now be above the row and lose it.
    wait_until_settled(tracker_bundle.pool(), "exec-boot");
    CHECK(poll_until(tracker, bus, "exec-boot", 1) == 1);
}

TEST_CASE("ExecutionTracker: #3844 after a failed boot cursor read the first good poll "
          "only sets the cursor, and the late send follows",
          "[pg][execution_tracker][outbox]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    pg::PgPool admin{{.conninfo = db.dsn(), .size = 1}};
    {
        // A function of the same name, found ahead of pg_catalog by connections opened from
        // now on, makes the cursor read fail until it is dropped.
        auto lease = admin.acquire();
        REQUIRE(lease);
        exec_ok(lease.get(), "CREATE SCHEMA shadow");
        exec_ok(lease.get(), "CREATE FUNCTION shadow.pg_current_snapshot() RETURNS pg_snapshot "
                             "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$");
        exec_ok(lease.get(),
                ("ALTER DATABASE \"" + db.db_name() + "\" SET search_path = shadow, pg_catalog")
                    .c_str());
    }
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ExecutionTracker tracker(pool);
    REQUIRE(tracker.is_open());
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    insert_other_replica_event(admin, "exec-before", "other", "agent-transition", "before");
    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);

    // While the read keeps failing, the pass reports it and sends nothing.
    auto broken = tracker.poll_event_outbox_once();
    REQUIRE_FALSE(broken.has_value());
    CHECK(broken.error().find("poll init xmin") != std::string::npos);
    CHECK(bus.snapshot(*id).empty());

    {
        auto lease = admin.acquire();
        REQUIRE(lease);
        exec_ok(lease.get(), "DROP FUNCTION shadow.pg_current_snapshot()");
    }
    wait_until_settled(admin, "exec-before");
    wait_until_settled(admin, *id);

    // The first good pass sets the cursor only: no window rows and no late send.
    auto first = tracker.poll_event_outbox_once();
    REQUIRE(first.has_value());
    CHECK(*first == 0);
    CHECK(bus.snapshot(*id).empty());

    // A later pass sends the remembered completion.
    CHECK(poll_until(tracker, bus, *id, 1) == 1);
    const auto snap = bus.snapshot(*id);
    REQUIRE(snap.size() == 1);
    CHECK(snap[0].event_type == "execution-completed");

    // A row that settled before the cursor was set is never delivered; a newer one is.
    insert_other_replica_event(admin, "exec-after", "other", "agent-transition", "after");
    CHECK(poll_until(tracker, bus, "exec-after", 1) == 1);
    CHECK(bus.snapshot("exec-before").empty());
}

TEST_CASE("ExecutionTracker: #3844 a cancel whose commit was reported failed is "
          "still published, once, by the poll",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());

    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);
    CHECK(bus.snapshot(*id).empty()); // the writer believes nothing happened

    poll_until(tracker, bus, *id, 1);
    auto snap = bus.snapshot(*id);
    REQUIRE(snap.size() == 1);
    CHECK(snap[0].event_type == "execution-completed");

    auto again = tracker.poll_event_outbox_once();
    REQUIRE(again.has_value());
    CHECK(*again == 0); // the settled xid was forgotten
    CHECK(bus.snapshot(*id).size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 the late send publishes with no pool connection held",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    // Declared before the bus: the listener below holds a reference to it, so it must outlive
    // the bus.
    std::vector<std::size_t> in_use;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);

    bus.subscribe(*id,
                  [&](const ExecutionEvent&) { in_use.push_back(tracker_bundle.pool().in_use()); });
    wait_until_settled(tracker_bundle.pool(), *id);
    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 1);
    REQUIRE(in_use.size() == 1);
    CHECK(in_use[0] == 0);
}

TEST_CASE("ExecutionTracker: #3844 a late send that gets no connection keeps its commit "
          "for the next pass and does not hold back the window",
          "[pg][execution_tracker][outbox]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    std::optional<pg::PgPool::Lease>* give_back = nullptr;
    int timeouts = 0;
    pg::PgPool::Observer observer;
    observer.on_acquire_timeout = [&] {
        ++timeouts;
        // Hand one connection back as soon as the late send has given up, so the window
        // read that follows gets it. The pool runs this hook after releasing its lock, so a
        // lease can be returned here.
        if (give_back)
            give_back->reset();
    };
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 2, .observer = observer}};
    // Declared after the pool: however the test ends, they are returned before the pool is
    // destroyed, and its destructor waits for every lease.
    std::optional<pg::PgPool::Lease> first;
    std::optional<pg::PgPool::Lease> second;
    ExecutionTracker tracker(pool);
    REQUIRE(tracker.is_open());
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);
    insert_other_replica_event(pool, "exec-window", "other", "agent-transition", "window");
    wait_until_settled(pool, *id);
    wait_until_settled(pool, "exec-window");

    first.emplace(pool.acquire());
    second.emplace(pool.acquire());
    REQUIRE(*first);
    REQUIRE(*second);
    give_back = &first;
    auto got = tracker.poll_event_outbox_once();
    give_back = nullptr;
    CHECK(timeouts == 1); // the late send only
    REQUIRE_FALSE(got.has_value());
    CHECK(got.error().find("unconfirmed commits") != std::string::npos);
    CHECK(bus.snapshot("exec-window").size() == 1);
    CHECK(bus.snapshot(*id).empty());

    second.reset();
    CHECK(poll_until(tracker, bus, *id, 1) == 1);
    const auto snap = bus.snapshot(*id);
    REQUIRE(snap.size() == 1);
    CHECK(snap[0].event_type == "execution-completed");
}

TEST_CASE("ExecutionTracker: #3844 an in-progress update whose commits were reported "
          "failed is not published late over a newer one",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 2)); // one answer does not finish the run

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "running";
    tracker.report_commits_as_failed_for_test(2); // the write and its one retry
    CHECK_FALSE(tracker.update_agent_status(*id, as));
    as.status = "success";
    as.completed_at = 1002;
    REQUIRE(tracker.update_agent_status(*id, as));
    const auto before = bus.snapshot(*id);
    REQUIRE_FALSE(before.empty());
    wait_until_settled(tracker_bundle.pool(), *id);

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 0);
    const auto after = bus.snapshot(*id);
    CHECK(after.size() == before.size()); // the old "running" rows are not re-sent
    for (const auto& ev : after)
        CHECK(ev.data.find("\"running\"") == std::string::npos);
}

TEST_CASE("ExecutionTracker: #3844 a recount whose commit was reported failed publishes "
          "the completion late, once",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.completed_at = 1002;
    REQUIRE(tracker.update_agent_status(*id, as)); // no target count yet: not finished
    REQUIRE(tracker.set_agents_targeted(*id, 1));
    const auto completed = [&] {
        int n = 0;
        for (const auto& ev : bus.snapshot(*id))
            n += ev.event_type == "execution-completed" ? 1 : 0;
        return n;
    };
    REQUIRE(completed() == 0);

    tracker.report_commits_as_failed_for_test(1);
    tracker.refresh_counts(*id); // finishes the run; the retry finds it already finished
    CHECK(completed() == 0);

    for (int attempt = 0; attempt < 150 && completed() == 0; ++attempt) {
        REQUIRE(tracker.poll_event_outbox_once().has_value());
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    REQUIRE(tracker.poll_event_outbox_once().has_value());
    CHECK(completed() == 1);
    CHECK(bus.snapshot(*id).back().event_type == "execution-completed");
}

TEST_CASE("ExecutionTracker: #3844 a device's final result whose commits were reported "
          "failed is published late while the run is unfinished",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    yuzu::MetricsRegistry metrics;
    tracker.set_event_bus(&bus);
    tracker.set_metrics(&metrics);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 2)); // one answer does not finish the run

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.completed_at = 1002;
    as.plugin_result_status = 3; // compared with the stored row when non-zero
    tracker.report_commits_as_failed_for_test(2); // the write and its one retry
    CHECK_FALSE(tracker.update_agent_status(*id, as));
    CHECK(bus.snapshot(*id).empty()); // the writer believes nothing happened
    wait_until_settled(tracker_bundle.pool(), *id);

    // Both attempts committed, so the poll holds two copies: a duplicate, never a loss.
    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 2);
    const auto snap = bus.snapshot(*id);
    REQUIRE(snap.size() == 2);
    for (const auto& ev : snap) {
        CHECK(ev.event_type == "agent-transition");
        CHECK(ev.data.find("\"success\"") != std::string::npos);
    }
    CHECK(metrics.counter("yuzu_exec_outbox_poll_published_total").value() == 2.0);
}

TEST_CASE("ExecutionTracker: #3844 a device result that has since been replaced is not "
          "published late",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 2));

    AgentExecStatus made_up;
    made_up.agent_id = "agent-1";
    made_up.status = "failure";
    made_up.exit_code = -1;
    made_up.server_outcome = "not_delivered";
    made_up.error_detail = "made-up delivery failure";
    made_up.completed_at = 1001;
    tracker.report_commits_as_failed_for_test(2);
    CHECK_FALSE(tracker.update_agent_status(*id, made_up));

    // The device's own answer replaces the made-up one. Everything but the error text is the
    // same, as when a device fails with exit code -1 in the same second.
    AgentExecStatus answer = made_up;
    answer.server_outcome.clear();
    answer.error_detail = "the device's own error";
    REQUIRE(tracker.update_agent_status(*id, answer));
    const auto before = bus.snapshot(*id);
    wait_until_settled(tracker_bundle.pool(), *id);

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 0);
    CHECK(bus.snapshot(*id).size() == before.size());
    for (const auto& ev : bus.snapshot(*id))
        CHECK(ev.data.find("made-up delivery failure") == std::string::npos);
}

TEST_CASE("ExecutionTracker: #3844 a device result is not published late once the run "
          "has finished",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 2));

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.completed_at = 1002;
    tracker.report_commits_as_failed_for_test(2);
    CHECK_FALSE(tracker.update_agent_status(*id, as));
    REQUIRE(tracker.mark_cancelled_checked(*id, "admin") ==
            ExecutionTracker::MarkCancelledOutcome::kCancelled);
    wait_until_settled(tracker_bundle.pool(), *id);

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 0);
    const auto snap = bus.snapshot(*id);
    REQUIRE(snap.size() == 1);
    CHECK(snap[0].event_type == "execution-completed");
}

TEST_CASE("ExecutionTracker: #3844 a late finish is the completion event alone, without "
          "run counts",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.completed_at = 1002;
    REQUIRE(tracker.update_agent_status(*id, as)); // no target count yet: not finished
    REQUIRE(tracker.set_agents_targeted(*id, 1));
    tracker.report_commits_as_failed_for_test(1);
    tracker.refresh_counts(*id); // finishes the run with 1 success, 0 failures

    // Extra replies after the finish move the counts, so the stored completion is stale.
    int next_agent = 2;
    for (const char* status : {"failure", "failure", "success", "failure"}) {
        AgentExecStatus extra = as;
        extra.agent_id = "agent-" + std::to_string(next_agent++);
        extra.status = status;
        REQUIRE(tracker.update_agent_status(*id, extra));
    }
    wait_until_settled(tracker_bundle.pool(), *id);

    const auto before = bus.snapshot(*id).size();
    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 1); // the completion; the terminal progress is counts and is not sent
    const auto snap = bus.snapshot(*id);
    REQUIRE(snap.size() == before + 1);
    CHECK(snap[before].event_type == "execution-completed");
    const auto completed = nlohmann::json::parse(snap[before].data);
    CHECK(completed.at("status") == "succeeded");
    for (const char* count :
         {"agents_targeted", "agents_responded", "agents_success", "agents_failure"}) {
        INFO(count);
        CHECK_FALSE(completed.contains(count));
    }
}

namespace {
AgentExecStatus failed_device_result() {
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "failure";
    as.exit_code = 3;
    as.completed_at = 1002;
    as.error_detail = "boom"; // no plugin result status: the common payload
    return as;
}
/// A new two-target run holding `as`, whose write and retry were both reported failed.
std::string run_with_unconfirmed_result(ExecutionTracker& tracker, const AgentExecStatus& as) {
    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 2));
    tracker.report_commits_as_failed_for_test(2);
    CHECK_FALSE(tracker.update_agent_status(*id, as));
    return *id;
}
/// Changes what is stored for one run, and requires that something changed.
void change_stored(pg::PgPool& pool, const std::string& sql, const std::string& execution_id) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    pg::PgResult r =
        pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{execution_id});
    INFO(sql << ": " << PQresultErrorMessage(r.get()));
    REQUIRE(r.status() == PGRES_COMMAND_OK);
    REQUIRE(std::string(PQcmdTuples(r.get())) != "0");
}
} // namespace

TEST_CASE("ExecutionTracker: #3844 a late device result is sent only while every compared "
          "value still matches",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    // 7 runs of 2 attempts each: all within one pass (kUnconfirmedXidsPerPass is 16).
    const auto unchanged = run_with_unconfirmed_result(tracker, failed_device_result());
    std::vector<std::string> changed;
    for (const char* assignment :
         {"status = 'timeout'", "exit_code = 7", "completed_at = 1003",
          "plugin_result_status = 9", "error_detail = 'other'",
          "server_outcome = 'not_delivered'"}) {
        const auto id = run_with_unconfirmed_result(tracker, failed_device_result());
        change_stored(tracker_bundle.pool(),
                      std::string("UPDATE execution_tracker.agent_exec_status SET ") +
                          assignment + " WHERE execution_id = $1",
                      id);
        changed.push_back(id);
    }
    wait_until_settled(tracker_bundle.pool(), unchanged);
    for (const auto& id : changed)
        wait_until_settled(tracker_bundle.pool(), id);

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 2); // the unchanged run's two copies and nothing else
    CHECK(bus.snapshot(unchanged).size() == 2);
    for (std::size_t i = 0; i < changed.size(); ++i) {
        INFO("changed value number " << i);
        CHECK(bus.snapshot(changed[i]).empty());
    }
}

TEST_CASE("ExecutionTracker: #3844 a late device result is compared with that device's own row",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 3)); // two answers leave the run unfinished
    AgentExecStatus other = failed_device_result();
    other.agent_id = "agent-2";
    REQUIRE(tracker.update_agent_status(*id, other));
    tracker.report_commits_as_failed_for_test(2);
    CHECK_FALSE(tracker.update_agent_status(*id, failed_device_result()));
    // Now only the other device's row matches what the late event says.
    change_stored(tracker_bundle.pool(),
                  "UPDATE execution_tracker.agent_exec_status SET exit_code = 7 "
                  "WHERE execution_id = $1 AND agent_id = 'agent-1'",
                  *id);
    wait_until_settled(tracker_bundle.pool(), *id);
    const auto before = bus.snapshot(*id).size();

    for (int pass = 0; pass < 2; ++pass) {
        INFO("pass " << pass);
        // Before the second pass the row matches again: a commit that had been kept would
        // now be sent, so this pass shows the first one forgot it.
        if (pass == 1)
            change_stored(tracker_bundle.pool(),
                          "UPDATE execution_tracker.agent_exec_status SET exit_code = 3 "
                          "WHERE execution_id = $1 AND agent_id = 'agent-1'",
                          *id);
        auto got = tracker.poll_event_outbox_once();
        REQUIRE(got.has_value());
        CHECK(*got == 0);
        CHECK(bus.snapshot(*id).size() == before);
    }
}

TEST_CASE("ExecutionTracker: #3844 no late device result for a finished run, a running or "
          "made-up result, or an unreadable payload",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    std::vector<std::pair<std::string, std::string>> silent; // what, execution id
    for (const char* status : {"succeeded", "completed", "cancelled"}) {
        const auto id = run_with_unconfirmed_result(tracker, failed_device_result());
        change_stored(tracker_bundle.pool(),
                      std::string("UPDATE execution_tracker.executions SET status = '") + status +
                          "' WHERE id = $1",
                      id);
        silent.emplace_back(status, id);
    }
    AgentExecStatus running;
    running.agent_id = "agent-1";
    running.status = "running";
    silent.emplace_back("running", run_with_unconfirmed_result(tracker, running));
    AgentExecStatus made_up = failed_device_result();
    made_up.server_outcome = "not_delivered"; // still stored when the poll looks
    silent.emplace_back("made-up", run_with_unconfirmed_result(tracker, made_up));
    const auto unreadable = run_with_unconfirmed_result(tracker, failed_device_result());
    change_stored(tracker_bundle.pool(),
                  "UPDATE execution_tracker.event_outbox SET data = 'not json' "
                  "WHERE execution_id = $1",
                  unreadable);
    silent.emplace_back("unreadable payload", unreadable);
    for (const auto& [what, id] : silent)
        wait_until_settled(tracker_bundle.pool(), id);

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 0);
    for (const auto& [what, id] : silent) {
        INFO(what);
        CHECK(bus.snapshot(id).empty());
    }
    auto again = tracker.poll_event_outbox_once();
    REQUIRE(again.has_value());
    CHECK(*again == 0);
}

TEST_CASE("ExecutionTracker: #3844 a late device result matches the reduced form of the "
          "stored error text",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    AgentExecStatus as = failed_device_result();
    as.error_detail = "forensics_error"; // what a Forensics-tier plugin's text is reduced to
    const auto id = run_with_unconfirmed_result(tracker, as);
    change_stored(tracker_bundle.pool(),
                  "UPDATE execution_tracker.agent_exec_status SET error_detail = "
                  "'a raw, unreduced error text' WHERE execution_id = $1",
                  id);
    wait_until_settled(tracker_bundle.pool(), id);

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 2);
    for (const auto& ev : bus.snapshot(id))
        CHECK(ev.data.find("raw, unreduced") == std::string::npos);
}

TEST_CASE("ExecutionTracker: #3844 a failed device result read publishes nothing and keeps "
          "every unconfirmed commit",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    // The cancel has the lower xid, so it is read before the query that fails.
    auto cancelled = tracker.create_execution(make_execution());
    REQUIRE(cancelled.has_value());
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*cancelled, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);
    const auto id = run_with_unconfirmed_result(tracker, failed_device_result());
    wait_until_settled(tracker_bundle.pool(), *cancelled);
    wait_until_settled(tracker_bundle.pool(), id);

    const auto rename = [&](const char* sql) {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        exec_ok(lease.get(), sql);
    };
    // Only the device result read uses this column.
    rename("ALTER TABLE execution_tracker.agent_exec_status RENAME COLUMN exit_code TO exit_away");
    CHECK_FALSE(tracker.poll_event_outbox_once().has_value());
    CHECK(bus.snapshot(*cancelled).empty());
    CHECK(bus.snapshot(id).empty());
    rename("ALTER TABLE execution_tracker.agent_exec_status RENAME COLUMN exit_away TO exit_code");

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 3);
    CHECK(bus.snapshot(*cancelled).size() == 1);
    CHECK(bus.snapshot(id).size() == 2);
}

TEST_CASE("ExecutionTracker: #3844 a failed poll leaves the cursor where it was",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    insert_other_replica_event(tracker_bundle.pool(), "exec-during-failure", "other",
                               "agent-transition", "f");
    // A cursor moved by the failed pass would now be above the row and lose it.
    wait_until_settled(tracker_bundle.pool(), "exec-during-failure");
    const auto rename = [&](const char* sql) {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        exec_ok(lease.get(), sql);
    };
    rename("ALTER TABLE execution_tracker.event_outbox RENAME COLUMN data TO data_away");
    CHECK_FALSE(tracker.poll_event_outbox_once().has_value());
    CHECK(bus.snapshot("exec-during-failure").empty());
    rename("ALTER TABLE execution_tracker.event_outbox RENAME COLUMN data_away TO data");

    poll_until(tracker, bus, "exec-during-failure", 1);
    CHECK(bus.snapshot("exec-during-failure").size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 a failed recovery query keeps the unconfirmed commit",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);
    wait_until_settled(tracker_bundle.pool(), *id);

    const auto rename = [&](const char* sql) {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        exec_ok(lease.get(), sql);
    };
    rename("ALTER TABLE execution_tracker.event_outbox RENAME COLUMN data TO data_away");
    CHECK_FALSE(tracker.poll_event_outbox_once().has_value());
    rename("ALTER TABLE execution_tracker.event_outbox RENAME COLUMN data_away TO data");

    poll_until(tracker, bus, *id, 1);
    CHECK(bus.snapshot(*id).size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 a failed late publish does not hold back the window",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    // Not an xid8, so the late publish's read fails on every pass.
    tracker.remember_unconfirmed_xid_for_test("not-an-xid");
    insert_other_replica_event(tracker_bundle.pool(), "exec-first", "other", "agent-transition",
                               "a");
    wait_until_settled(tracker_bundle.pool(), "exec-first");
    CHECK_FALSE(tracker.poll_event_outbox_once().has_value()); // still reported
    CHECK(bus.snapshot("exec-first").size() == 1);

    insert_other_replica_event(tracker_bundle.pool(), "exec-second", "other", "agent-transition",
                               "b");
    wait_until_settled(tracker_bundle.pool(), "exec-second");
    CHECK_FALSE(tracker.poll_event_outbox_once().has_value());
    CHECK(bus.snapshot("exec-second").size() == 1);
    CHECK(bus.snapshot("exec-first").size() == 1); // the cursor moved on
}

TEST_CASE("ExecutionTracker: #3844 settled transactions with no rows are forgotten and "
          "do not hold back later ones",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    // As after real rollbacks: a full pass's worth of settled ids that stored nothing.
    for (int i = 0; i < 16; ++i) { // kUnconfirmedXidsPerPass
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult r = pg::exec_params(lease.get(), "SELECT pg_current_xact_id()::text",
                                         std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        tracker.remember_unconfirmed_xid_for_test(PQgetvalue(r.get(), 0, 0));
    }
    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);
    wait_until_settled(tracker_bundle.pool(), *id);

    for (int expected : {0, 1, 0}) {
        auto got = tracker.poll_event_outbox_once();
        REQUIRE(got.has_value());
        CHECK(*got == expected);
    }
    CHECK(bus.snapshot(*id).size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 writers with unconfirmed commits race the poll "
          "without losing a finish event",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    yuzu::MetricsRegistry metrics;
    tracker.set_event_bus(&bus);
    tracker.set_metrics(&metrics);

    constexpr int kPerWriter = 20;
    std::vector<std::string> ids;
    for (int i = 0; i < 2 * kPerWriter; ++i) {
        auto id = tracker.create_execution(make_execution());
        REQUIRE(id.has_value());
        ids.push_back(*id);
    }
    tracker.report_commits_as_failed_for_test(1000000);
    std::atomic<int> writers_left{2};
    std::atomic<int> unexpected_outcomes{0};
    const auto writer = [&](int from) {
        for (int i = from; i < from + kPerWriter; ++i)
            if (tracker.mark_cancelled_checked(ids[static_cast<std::size_t>(i)], "admin") !=
                ExecutionTracker::MarkCancelledOutcome::kFailed)
                ++unexpected_outcomes;
        --writers_left;
    };
    std::thread first;
    std::thread second;
    yuzu::test::ScopeExit join_writers{[&] { // also on a throw before the joins below
        if (first.joinable())
            first.join();
        if (second.joinable())
            second.join();
    }};
    first = std::thread(writer, 0);
    second = std::thread(writer, kPerWriter);
    int poll_failures = 0; // this thread is the only poller
    double published = 0;
    for (int attempt = 0;
         attempt < 600 && (writers_left.load() > 0 || published < 2 * kPerWriter); ++attempt) {
        if (!tracker.poll_event_outbox_once().has_value())
            ++poll_failures;
        published = metrics.counter("yuzu_exec_outbox_poll_published_total").value();
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    first.join();
    second.join();
    tracker.report_commits_as_failed_for_test(0);

    CHECK(unexpected_outcomes.load() == 0);
    CHECK(poll_failures == 0);
    CHECK(published == 2 * kPerWriter);
    for (const auto& id : ids)
        CHECK(bus.snapshot(id).size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 only the newest 1024 unconfirmed commits are "
          "remembered",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    constexpr int kRemembered = 1024; // kMaxUnconfirmedXids
    std::vector<std::string> ids;
    for (int i = 0; i <= kRemembered; ++i) {
        auto id = tracker.create_execution(make_execution());
        REQUIRE(id.has_value());
        tracker.report_commits_as_failed_for_test(1);
        REQUIRE(tracker.mark_cancelled_checked(*id, "admin") ==
                ExecutionTracker::MarkCancelledOutcome::kFailed);
        ids.push_back(*id);
    }

    int published = 0;
    for (int attempt = 0; attempt < 300 && published < kRemembered; ++attempt) {
        auto got = tracker.poll_event_outbox_once();
        REQUIRE(got.has_value());
        published += *got;
        if (*got == 0)
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    CHECK(published == kRemembered);
    CHECK(bus.snapshot(ids.front()).empty()); // the oldest was forgotten
    CHECK(bus.snapshot(ids[1]).size() == 1);
    CHECK(bus.snapshot(ids.back()).size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 one poll pass recovers at most 16 unconfirmed "
          "commits, and later passes take the rest",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    constexpr int kPerPass = 16; // kUnconfirmedXidsPerPass
    std::vector<std::string> ids;
    for (int i = 0; i < 2 * kPerPass + 8; ++i) {
        auto id = tracker.create_execution(make_execution());
        REQUIRE(id.has_value());
        tracker.report_commits_as_failed_for_test(1);
        REQUIRE(tracker.mark_cancelled_checked(*id, "admin") ==
                ExecutionTracker::MarkCancelledOutcome::kFailed);
        ids.push_back(*id);
    }
    for (const auto& id : ids)
        wait_until_settled(tracker_bundle.pool(), id);

    for (int expected : {kPerPass, kPerPass, 8, 0}) {
        auto got = tracker.poll_event_outbox_once();
        REQUIRE(got.has_value());
        CHECK(*got == expected);
    }
    for (const auto& id : ids)
        CHECK(bus.snapshot(id).size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 unconfirmed commits that cannot settle yet do not "
          "hold back later ones",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    // As after a failover: a full pass's worth of ids far above the new primary's counter,
    // remembered before the one that can be recovered.
    for (int i = 0; i < 16; ++i) // kUnconfirmedXidsPerPass
        tracker.remember_unconfirmed_xid_for_test(std::to_string(9000000000000000000LL + i));
    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);
    wait_until_settled(tracker_bundle.pool(), *id);

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(*got == 1);
    CHECK(bus.snapshot(*id).size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 an unconfirmed commit stays remembered until it "
          "settles",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);
    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());

    // An older transaction holds xmin below the cancel's xid.
    auto older = tracker_bundle.pool().acquire();
    REQUIRE(older);
    exec_ok(older.get(), "BEGIN");
    exec_ok(older.get(), "SELECT pg_current_xact_id()");
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);

    auto pinned = tracker.poll_event_outbox_once();
    REQUIRE(pinned.has_value());
    CHECK(bus.snapshot(*id).empty());

    exec_ok(older.get(), "COMMIT");
    poll_until(tracker, bus, *id, 1);
    CHECK(bus.snapshot(*id).size() == 1);
}

TEST_CASE("ExecutionTracker: #3844 recovering an unconfirmed commit publishes only "
          "this replica's rows",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    tracker.report_commits_as_failed_for_test(1);
    CHECK(tracker.mark_cancelled_checked(*id, "admin") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);
    // Another replica's row under the SAME transaction id, as after a lossy promotion that
    // hands the id out again.
    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult r = pg::exec_params(
            lease.get(),
            "INSERT INTO execution_tracker.event_outbox "
            "(execution_id, event_type, data, is_terminal, created_at, w_xid, origin_replica) "
            "SELECT 'exec-reused', 'execution-completed', 'x', true, created_at, w_xid, 'other' "
            "FROM execution_tracker.event_outbox WHERE execution_id = $1",
            std::vector<std::string>{*id});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    wait_until_settled(tracker_bundle.pool(), "exec-reused");

    auto got = tracker.poll_event_outbox_once();
    REQUIRE(got.has_value());
    CHECK(bus.snapshot(*id).size() == 1);
    CHECK(bus.snapshot("exec-reused").size() == 1); // by the window only, not the recovery too
}

TEST_CASE("ExecutionTracker: #3844 a horizon above the database's xmin moves down and "
          "reads nothing again",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    ExecutionEventBus bus;
    yuzu::MetricsRegistry metrics;
    tracker.set_event_bus(&bus);
    tracker.set_metrics(&metrics);
    const auto rewinds = [&] {
        return metrics.counter("yuzu_exec_outbox_poll_horizon_rewind_total").value();
    };

    insert_other_replica_event(tracker_bundle.pool(), "exec-seen", "other", "agent-transition",
                               "s");
    poll_until(tracker, bus, "exec-seen", 1);
    REQUIRE(bus.snapshot("exec-seen").size() == 1);
    CHECK(rewinds() == 0.0);
    // Settled but not yet delivered when the history changes.
    insert_other_replica_event(tracker_bundle.pool(), "exec-unread", "other", "agent-transition",
                               "u");
    wait_until_settled(tracker_bundle.pool(), "exec-unread");
    // As after a restore or lossy promotion: the cursor is above the database's xmin.
    tracker.set_poll_horizon_for_test("9000000000000000000");

    auto moved = tracker.poll_event_outbox_once();
    REQUIRE(moved.has_value());
    CHECK(*moved == 0);
    CHECK(rewinds() == 1.0);

    insert_other_replica_event(tracker_bundle.pool(), "exec-later", "other", "agent-transition",
                               "l");
    poll_until(tracker, bus, "exec-later", 1);
    CHECK(bus.snapshot("exec-later").size() == 1);
    CHECK(bus.snapshot("exec-seen").size() == 1);  // nothing is delivered a second time
    CHECK(bus.snapshot("exec-unread").empty());    // and nothing earlier is read again
    CHECK(rewinds() == 1.0);
    // Window deliveries are counted: exec-seen and exec-later, once each.
    CHECK(metrics.counter("yuzu_exec_outbox_poll_published_total").value() == 2.0);
}

TEST_CASE("ExecutionTracker: #3844 two replicas deliver to each other without "
          "echoing their own events",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& a = *tracker_bundle;
    pg::PgPool pool_b{{.conninfo = tracker_bundle.dsn(), .size = 2}};
    ExecutionTracker b{pool_b};
    REQUIRE(b.is_open());
    ExecutionEventBus bus_a, bus_b;
    a.set_event_bus(&bus_a);
    b.set_event_bus(&bus_b);

    auto on_a = a.create_execution(make_execution());
    auto on_b = b.create_execution(make_execution());
    REQUIRE(on_a.has_value());
    REQUIRE(on_b.has_value());
    REQUIRE(a.set_agents_targeted(*on_a, 1));
    REQUIRE(b.set_agents_targeted(*on_b, 1));
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    as.completed_at = 1002;
    a.update_agent_status(*on_a, as);
    b.update_agent_status(*on_b, as);

    poll_until(a, bus_a, *on_b, 3);
    poll_until(b, bus_b, *on_a, 3);
    CHECK(bus_a.snapshot(*on_b).size() == 3);
    CHECK(bus_b.snapshot(*on_a).size() == 3);
    CHECK(bus_a.snapshot(*on_a).size() == 3);
    CHECK(bus_b.snapshot(*on_b).size() == 3);
}

TEST_CASE("ExecutionTracker: WS-2a the state write and its event append are "
          "ATOMIC — a failing append rolls the state write back (invariant 1)",
          "[pg][execution_tracker][outbox]") {
    // The headline WS-9 durability scenario: never state-without-event. The
    // agent_exec_status upsert and the event_outbox append share ONE
    // with_txn_for transaction, so if the append cannot commit, neither does
    // the state write. Injected by dropping event_outbox so every append
    // INSERT errors — the paired upsert must then leave no row.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());

    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(lease.get(),
                                   "DROP TABLE execution_tracker.event_outbox",
                                   std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    // The append fails, the whole txn rolls back, and the caller is told the write failed.
    CHECK_FALSE(tracker.update_agent_status(*id, as));

    // Strengthened assertion (governance quality-engineer): distinguish a
    // genuine rollback (read succeeds, zero rows) from a verification read that
    // itself errored — the plain get_agent_statuses() collapses both into an
    // empty vector via value_or({}), so it could not tell the two apart. Only
    // `event_outbox` was dropped; `agent_exec_status` is intact, so the checked
    // read MUST succeed, and its emptiness then PROVES the upsert rolled back
    // (not that the read failed).
    auto statuses = tracker.get_agent_statuses_checked(*id);
    REQUIRE(statuses.has_value());
    CHECK(statuses->empty());
}

TEST_CASE("ExecutionTracker: WS-2a mark_cancelled is atomic too — a failing "
          "append rolls the cancel back (invariant 1, all write sites)",
          "[pg][execution_tracker][outbox]") {
    // Extends the atomicity coverage beyond update_agent_status to the second
    // converted write path. mark_cancelled was a bare autocommit UPDATE before
    // the outbox existed; it is now transactional, so a failing append must
    // leave the execution NOT cancelled.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution()); // status "running"
    REQUIRE(id.has_value());

    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(lease.get(), "DROP TABLE execution_tracker.event_outbox",
                                   std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    CHECK_FALSE(tracker.mark_cancelled(*id, "admin")); // append fails -> rollback -> false

    // The cancel was rolled back with the failing append: the execution is
    // still 'running', not 'cancelled'.
    auto exec = tracker.get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running");
}

TEST_CASE("ExecutionTracker: WS-2a mark_cancelled durably appends a terminal "
          "execution-completed event",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.mark_cancelled(*id, "admin"));

    auto rows = fetch_outbox(tracker_bundle.pool(), *id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].event_type == "execution-completed");
    CHECK(rows[0].is_terminal);
    CHECK(rows[0].data.find("cancelled") != std::string::npos);
    // The MCP description and manual say this final carries neither count (#3844).
    const auto final_data = nlohmann::json::parse(rows[0].data);
    CHECK(final_data.at("status") == "cancelled");
    CHECK_FALSE(final_data.contains("agents_success"));
    CHECK_FALSE(final_data.contains("agents_failure"));
}

// #3845: `mark_cancelled_checked` is the three-way form of `mark_cancelled`. The cancel route
// maps the three outcomes to 200 / 409 / 503, so a regression that collapses kNoOp into kFailed
// (the pre-#3845 shape) would turn "unknown or already finished" back into a false "store
// degraded" 503. Pin each outcome and its side effects directly.
TEST_CASE("ExecutionTracker: #3845 mark_cancelled_checked reports kCancelled for a running "
          "execution and kNoOp (not kFailed) for an already-terminal one",
          "[pg][execution_tracker][outbox]") {
    using Outcome = ExecutionTracker::MarkCancelledOutcome;
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution()); // status "running"
    REQUIRE(id.has_value());

    CHECK(tracker.mark_cancelled_checked(*id, "admin") == Outcome::kCancelled);
    auto after_first = fetch_outbox(tracker_bundle.pool(), *id);
    REQUIRE(after_first.size() == 1);

    // Second cancel of the same (now terminal) execution: a clean no-op, not a store failure,
    // and it must not append a second, contradictory terminal frame.
    CHECK(tracker.mark_cancelled_checked(*id, "admin") == Outcome::kNoOp);
    CHECK(fetch_outbox(tracker_bundle.pool(), *id).size() == 1);

    auto exec = tracker.get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
}

TEST_CASE("ExecutionTracker: #3845 mark_cancelled_checked reports kNoOp for an unknown id and "
          "writes nothing",
          "[pg][execution_tracker][outbox]") {
    using Outcome = ExecutionTracker::MarkCancelledOutcome;
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    CHECK(tracker.mark_cancelled_checked("does-not-exist", "admin") == Outcome::kNoOp);
    // No phantom event-without-state (ADR-2002 §5 pairing).
    CHECK(fetch_outbox(tracker_bundle.pool(), "does-not-exist").empty());
}

// No [pg] tag: an unreachable port fails construction deterministically, so this needs no
// database (same construction as "a store bound to an unreachable pool degrades every method").
// It pins the `!open_` early return; it cannot tell that guard from a failing pool, which also
// yields kFailed.
TEST_CASE("ExecutionTracker: #3845 mark_cancelled_checked reports kFailed for a store that "
          "never opened",
          "[execution_tracker]") {
    using Outcome = ExecutionTracker::MarkCancelledOutcome;
    pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                            .size = 1,
                            .connect_timeout_s = 1}};
    REQUIRE(unreachable.valid());
    ExecutionTracker closed(unreachable);
    REQUIRE(!closed.is_open());
    CHECK(closed.mark_cancelled_checked("exec-1", "tester") == Outcome::kFailed);
}

TEST_CASE("ExecutionTracker: #3845 mark_cancelled_checked reports kFailed when the paired "
          "outbox append fails, and rolls the cancel back",
          "[pg][execution_tracker][outbox]") {
    using Outcome = ExecutionTracker::MarkCancelledOutcome;
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(lease.get(), "DROP TABLE execution_tracker.event_outbox",
                                   std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }
    CHECK(tracker.mark_cancelled_checked(*id, "admin") == Outcome::kFailed);
    auto exec = tracker.get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running");
}

TEST_CASE("ExecutionTracker: WS-2a events appended on one instance are durable "
          "and readable from a SEPARATE instance (WS-9 failover scenario)",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle; // "replica A" — writes
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "running";
    tracker.update_agent_status(*id, as);

    // "replica B" — a second pool against the SAME database, sharing no
    // process memory with A. The in-memory bus could never surface A's events
    // here; the durable outbox does. One update_agent_status durably appends
    // both the agent-transition and the refresh_counts execution-progress
    // event (mirroring exactly what the in-memory bus publishes per call).
    pg::PgPool pool_b{{.conninfo = tracker_bundle.dsn(), .size = 2}};
    auto rows = fetch_outbox(pool_b, *id);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].event_type == "agent-transition");
    CHECK(rows[1].event_type == "execution-progress");
}

TEST_CASE("ExecutionTracker: WS-2a reap_event_outbox deletes only aged-out "
          "rows, missing-anchor PROCEEDs, and is clock-guarded",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "running";
    tracker.update_agent_status(*id, as); // agent-transition + execution-progress

    const std::size_t appended = fetch_outbox(tracker_bundle.pool(), *id).size();
    REQUIRE(appended == 2);

    // First pass: no anchor yet — PROCEED (missing-anchor decision), delete 0
    // (the rows are fresh, far inside the 24h window), no anomaly.
    auto first = tracker.reap_event_outbox();
    REQUIRE(first.has_value());
    CHECK(first->deleted == 0);
    CHECK_FALSE(first->clock_anomaly);
    CHECK(fetch_outbox(tracker_bundle.pool(), *id).size() == appended);

    // Age the rows past the 24h window (test-only backdate, no public hook).
    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.event_outbox SET created_at = created_at - 90000 "
            "WHERE execution_id = $1",
            std::vector<std::string>{*id});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto second = tracker.reap_event_outbox();
    REQUIRE(second.has_value());
    CHECK(second->deleted == static_cast<int>(appended));
    CHECK_FALSE(second->clock_anomaly);
    CHECK(fetch_outbox(tracker_bundle.pool(), *id).empty());
}

TEST_CASE("ExecutionTracker: WS-2a reap_event_outbox declines on a "
          "forward-skewed anchor gap",
          "[pg][execution_tracker][outbox]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    // Establish a real anchor.
    REQUIRE(tracker_bundle->reap_event_outbox().has_value());
    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = (value::bigint - 200000)::text "
            "WHERE key = 'event_outbox_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }
    auto second = tracker_bundle->reap_event_outbox();
    REQUIRE(second.has_value());
    CHECK(second->deleted == 0);
    CHECK(second->clock_anomaly);
}

TEST_CASE("ExecutionTracker: WS-2a reap_event_outbox declines on a "
          "backward-stepped clock and on an unparseable anchor",
          "[pg][execution_tracker][outbox]") {
    SECTION("backward-stepped clock (anchor far in the future)") {
        yuzu::test::ExecutionTrackerPg tracker_bundle;
        REQUIRE(tracker_bundle->reap_event_outbox().has_value());
        {
            auto lease = tracker_bundle.pool().acquire();
            REQUIRE(lease);
            auto res = pg::exec_params(
                lease.get(),
                "UPDATE execution_tracker.reap_meta SET value = (value::bigint + 200000)::text "
                "WHERE key = 'event_outbox_reap_anchor'",
                std::vector<std::string>{});
            REQUIRE(res.status() == PGRES_COMMAND_OK);
        }
        auto second = tracker_bundle->reap_event_outbox();
        REQUIRE(second.has_value());
        CHECK(second->deleted == 0);
        CHECK(second->clock_anomaly);
    }

    SECTION("unparseable persisted anchor is sanitised, not coerced") {
        yuzu::test::ExecutionTrackerPg tracker_bundle;
        REQUIRE(tracker_bundle->reap_event_outbox().has_value());
        {
            auto lease = tracker_bundle.pool().acquire();
            REQUIRE(lease);
            auto res = pg::exec_params(
                lease.get(),
                "UPDATE execution_tracker.reap_meta SET value = '123junk' "
                "WHERE key = 'event_outbox_reap_anchor'",
                std::vector<std::string>{});
            REQUIRE(res.status() == PGRES_COMMAND_OK);
        }
        auto second = tracker_bundle->reap_event_outbox();
        REQUIRE(second.has_value());
        CHECK(second->deleted == 0);
        CHECK(second->clock_anomaly);
    }
}

TEST_CASE("ExecutionTracker: WS-2a reap_event_outbox on an unreachable pool "
          "degrades without crashing",
          "[execution_tracker][outbox]") {
    pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                            .size = 1,
                            .connect_timeout_s = 1}};
    ExecutionTracker closed(unreachable);
    REQUIRE(!closed.is_open());
    auto reaped = closed.reap_event_outbox();
    REQUIRE_FALSE(reaped.has_value());
    CHECK(reaped.error() == "execution tracker not open");
}

TEST_CASE("ExecutionTracker: WS-2a mark_cancelled of an UNKNOWN id is a no-op — "
          "no phantom durable event, returns false (self-adversarial C1/K6)",
          "[pg][execution_tracker][outbox]") {
    // ADR-2002 §5 event-WITHOUT-state direction: a cancel of an id that matches
    // no execution row must NOT append a durable execution-completed event.
    // (The UPDATE ... RETURNING id guard: zero rows matched -> no append, false.)
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    CHECK_FALSE(tracker.mark_cancelled("no-such-execution-id", "admin"));
    CHECK(fetch_outbox(tracker_bundle.pool(), "no-such-execution-id").empty());
}

TEST_CASE("ExecutionTracker: WS-2a mark_cancelled of an already-TERMINAL execution is a "
          "no-op — no status overwrite, no second event (PR #3842 review)",
          "[pg][execution_tracker][outbox]") {
    // The terminal-status guard: a cancel arriving after (or racing with) a
    // genuine terminal transition must NOT overwrite the true outcome back to
    // 'cancelled' NOR durably append a contradictory execution-completed frame.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 1));
    // Drive it to a genuine terminal 'succeeded'.
    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "success";
    tracker.update_agent_status(*id, as);
    {
        auto exec = tracker.get_execution(*id);
        REQUIRE(exec.has_value());
        REQUIRE(exec->status == "succeeded");
    }
    const std::size_t rows_before = fetch_outbox(tracker_bundle.pool(), *id).size();

    // Cancel must be a no-op — the execution is already terminal.
    CHECK_FALSE(tracker.mark_cancelled(*id, "admin"));

    auto exec = tracker.get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "succeeded"); // NOT overwritten to 'cancelled'
    CHECK(fetch_outbox(tracker_bundle.pool(), *id).size() == rows_before); // no second frame
}

TEST_CASE("ExecutionTracker: WS-2a refresh_counts terminal transition is atomic — "
          "a failing append rolls the transition back (self-adversarial C4c)",
          "[pg][execution_tracker][outbox]") {
    // Isolates refresh_counts_once's append-failure rollback (the third write
    // path, whose terminal transition appends 1-2 events in one txn). A responded
    // agent row is inserted directly so refresh_counts sees all-responded WITHOUT
    // going through update_agent_status (whose own append would fire first).
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution()); // status "running"
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 1));

    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto ins = pg::exec_params(
            lease.get(),
            "INSERT INTO execution_tracker.agent_exec_status "
            "(execution_id, agent_id, status, dispatched_at, first_response_at, completed_at, "
            " exit_code, error_detail, plugin_result_status) "
            "VALUES ($1, 'agent-1', 'success', 0, 0, 0, 0, '', 0)",
            std::vector<std::string>{*id});
        REQUIRE(ins.status() == PGRES_COMMAND_OK);
        auto drop = pg::exec_params(lease.get(), "DROP TABLE execution_tracker.event_outbox",
                                    std::vector<std::string>{});
        REQUIRE(drop.status() == PGRES_COMMAND_OK);
    }

    tracker.refresh_counts(*id); // recompute -> terminal transition -> append fails -> rollback

    // The terminal transition (status -> succeeded) rolled back with the failing
    // append; the execution is still 'running'.
    auto exec = tracker.get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running");
}

TEST_CASE("ExecutionTracker: WS-2a refresh_counts partial-append rollback — progress "
          "append succeeds, terminal append fails, the WHOLE txn rolls back (#3846)",
          "[pg][execution_tracker][outbox]") {
    // The sibling case above drops event_outbox, so the FIRST append (progress)
    // fails and the second is never attempted. This pins the partial sequence:
    // refresh_counts_once's `execution-progress` INSERT succeeds, then its
    // `execution-completed` INSERT fails. The already-succeeded progress row, the
    // aggregate recompute and the terminal status flip must all roll back together.
    // Injected with a CHECK constraint that rejects only the terminal event type.
    // This relies on refresh_counts_once appending execution-progress BEFORE
    // execution-completed. If that order ever changes, the test degrades to the
    // sibling's first-append case (still green, but no longer proves that an
    // earlier successful append rolls back) — revisit it then.
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;

    auto id = tracker.create_execution(make_execution()); // status "running"
    REQUIRE(id.has_value());
    REQUIRE(tracker.set_agents_targeted(*id, 1));

    // In-memory bus attached AFTER create_execution/set_agents_targeted so only
    // refresh_counts's own publishes are counted. The durable append does not
    // need a bus; this pins that a ROLLED-BACK refresh publishes nothing live.
    ExecutionEventBus bus;
    tracker.set_event_bus(&bus);

    auto run_sql = [&](const char* sql) {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(lease.get(), sql, std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    };

    {
        // A responded agent row inserted directly, so refresh_counts sees
        // all-responded WITHOUT update_agent_status (whose own append would fire).
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto ins = pg::exec_params(
            lease.get(),
            "INSERT INTO execution_tracker.agent_exec_status "
            "(execution_id, agent_id, status, dispatched_at, first_response_at, completed_at, "
            " exit_code, error_detail, plugin_result_status) "
            "VALUES ($1, 'agent-1', 'success', 0, 0, 0, 0, '', 0)",
            std::vector<std::string>{*id});
        REQUIRE(ins.status() == PGRES_COMMAND_OK);
    }

    run_sql("ALTER TABLE execution_tracker.event_outbox "
            "ADD CONSTRAINT yuzu_test_no_terminal_append "
            "CHECK (event_type <> 'execution-completed')");

    tracker.refresh_counts(*id); // progress append OK -> terminal append fails -> rollback

    {
        auto exec = tracker.get_execution(*id);
        REQUIRE(exec.has_value());
        CHECK(exec->status == "running");     // terminal transition rolled back
        CHECK(exec->agents_responded == 0);   // aggregate recompute rolled back too
    }
    // The progress row that DID insert must not survive the failed second append.
    CHECK(fetch_outbox(tracker_bundle.pool(), *id).empty());
    CHECK(bus.snapshot(*id).empty()); // nothing published for the rolled-back txn

    // Positive control: lift the injected failure. The rolled-back state is
    // retryable (not wedged) and the same call now commits both events.
    run_sql("ALTER TABLE execution_tracker.event_outbox "
            "DROP CONSTRAINT yuzu_test_no_terminal_append");
    tracker.refresh_counts(*id);

    auto exec = tracker.get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "succeeded");
    CHECK(exec->agents_responded == 1); // contrast with the rolled-back 0 above
    auto rows = fetch_outbox(tracker_bundle.pool(), *id);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].event_type == "execution-progress");
    CHECK(rows[1].event_type == "execution-completed");
    CHECK(rows[1].is_terminal);
    CHECK(bus.snapshot(*id).size() == 2); // both events published, once, after commit
}

// ── #4982 Part B: reap_stuck_running_executions ──────────────────────────────
//
// The candidate query is a cross-schema NOT EXISTS against
// command_outbox_store.outbox, so these tests need BOTH schemas migrated into
// the SAME ephemeral database — the shared execution_tracker_pg_template above
// migrates execution_tracker alone, so this uses its own dedicated template +
// fixture, mirroring test_command_outbox_delivery.cpp's local
// DeliveryPg/delivery_tpl shape.

namespace {
yuzu::test::PgTestTemplate stuck_exec_tpl{"stuckexecreap", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::ExecutionTracker et{pool};
    if (!et.is_open())
        throw std::runtime_error("stuck-exec template: execution_tracker failed to migrate");
    yuzu::server::CommandOutboxStore cos{pool};
    if (!cos.is_open())
        throw std::runtime_error("stuck-exec template: command_outbox_store failed to migrate");
}};

class StuckExecPg {
public:
    StuckExecPg() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr)
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        db_.emplace(stuck_exec_tpl);
        REQUIRE(db_->available());
        pool_.emplace(pg::PgPool::Options{.conninfo = db_->dsn(), .size = 4});
        REQUIRE(pool_->valid());
        tracker_ = std::make_unique<ExecutionTracker>(*pool_);
        REQUIRE(tracker_->is_open());
    }
    StuckExecPg(const StuckExecPg&) = delete;
    StuckExecPg& operator=(const StuckExecPg&) = delete;

    ExecutionTracker& tracker() { return *tracker_; }
    pg::PgPool& pool() { return *pool_; }
    const std::string& dsn() const { return db_->dsn(); }

private:
    std::optional<yuzu::test::PostgresTestDb> db_;
    std::optional<pg::PgPool> pool_;
    std::unique_ptr<ExecutionTracker> tracker_;
};

// Directly backdates an execution's dispatched_at (test-only path — the
// public API has no "backdate" hook by design — mirrors how the
// reap_command_execution_mappings tests above poke created_at directly).
void backdate_dispatched_at(pg::PgPool& pool, const std::string& id, std::int64_t seconds_ago) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = pg::exec_params(
        lease.get(),
        "UPDATE execution_tracker.executions SET dispatched_at = dispatched_at - $1 WHERE id = $2",
        std::vector<std::string>{std::to_string(seconds_ago), id});
    REQUIRE(res.status() == PGRES_COMMAND_OK);
}

// Inserts a minimal command_outbox_store.outbox row referencing execution_id
// in the given state — a direct INSERT rather than going through
// CommandOutboxStore's fenced claim_and_enqueue (which needs a real
// LeaderElector epoch these tests have no use for); same test-only-path
// precedent as backdate_dispatched_at above.
void insert_outbox_row(pg::PgPool& pool, const std::string& occurrence_id,
                       const std::string& execution_id, const std::string& state) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = pg::exec_params(
        lease.get(),
        "INSERT INTO command_outbox_store.outbox "
        "(occurrence_id, command_id, source, plugin, action, execution_id, state) "
        "VALUES ($1, $2, 'test', 'test-plugin', 'test-action', $3, $4)",
        std::vector<std::string>{occurrence_id, occurrence_id + "-cmd", execution_id, state});
    REQUIRE(res.status() == PGRES_COMMAND_OK);
}

// #4982 fix round 2 — TOCTOU test helper. Poll `pg_stat_activity` for a
// backend GENUINELY blocked on a Postgres row lock, rather than a blind
// `sleep_for` + assume-timing "prove a thread has started" (CLAUDE.md forbids
// sleep_for+assume-timing synchronization for correctness — unit-test-
// conventions.md / #1871 shared-runner collision risk). Copied from
// test_rbac_store.cpp's `poll_for_blocked_backend_pid` (its own doc comment
// there has the full 5+ minute live-PG debugging trace of why this MUST run
// on its own ad-hoc connection, never the lock holder's) — same simpler-than-
// a-shared-header precedent this file's own `parse_reap_i64` duplication
// already accepts.
int poll_for_blocked_backend_pid(const std::string& dsn, int own_pid, int max_attempts = 100) {
    pg::PgConn probe{PQconnectdb(dsn.c_str())};
    if (PQstatus(probe.get()) != CONNECTION_OK) {
        UNSCOPED_INFO("poll_for_blocked_backend_pid: probe connection failed, distinct from "
                      "'no lock wait observed within the bound'");
        return 0;
    }
    for (int i = 0; i < max_attempts; ++i) {
        pg::PgResult r = pg::exec_params(probe.get(),
                                         "SELECT pid FROM pg_stat_activity WHERE datname = "
                                         "current_database() AND wait_event_type = 'Lock' "
                                         "AND pid <> $1",
                                         std::vector<std::string>{std::to_string(own_pid)});
        if (r.ok() && PQntuples(r.get()) == 1)
            return std::atoi(PQgetvalue(r.get(), 0, 0));
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return 0;
}

} // namespace

TEST_CASE("ExecutionTracker: a store bound to an unreachable pool degrades "
          "reap_stuck_running_executions without crashing",
          "[execution_tracker]") {
    pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                            .size = 1,
                            .connect_timeout_s = 1}};
    ExecutionTracker closed(unreachable);
    REQUIRE(!closed.is_open());
    auto out = closed.reap_stuck_running_executions();
    REQUIRE_FALSE(out.has_value());
    CHECK(out.error() == "execution tracker not open");
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions cancels an old "
          "running/agents_targeted=0 row with no outbox involvement at all",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600); // 1h old, past the 30m window

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK(out->cancelled == 1);
    CHECK(out->not_cancelled == 0);
    CHECK_FALSE(out->clock_anomaly);
    CHECK_FALSE(out->would_wipe);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");

    // Event-publish shape matches mark_cancelled's own — the sweep reproduces
    // mark_cancelled's state/event coupling inside its own lock-held
    // transaction, rather than calling mark_cancelled itself.
    auto rows = fetch_outbox(env.pool(), *id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].event_type == "execution-completed");
    CHECK(rows[0].is_terminal);
    CHECK(rows[0].data.find("cancelled") != std::string::npos);
    // The MCP description and manual say this final carries neither count (#3844).
    const auto final_data = nlohmann::json::parse(rows[0].data);
    CHECK(final_data.at("status") == "cancelled");
    CHECK_FALSE(final_data.contains("agents_success"));
    CHECK_FALSE(final_data.contains("agents_failure"));
}

TEST_CASE("ExecutionTracker: #3844 a stuck-execution reap whose commit was reported "
          "failed is still published by the poll",
          "[pg][execution_tracker][stuck_reap][outbox]") {
    StuckExecPg env;
    ExecutionEventBus bus;
    env.tracker().set_event_bus(&bus);
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);

    env.tracker().report_commits_as_failed_for_test(1);
    CHECK_FALSE(env.tracker().reap_stuck_running_executions().has_value());
    CHECK(bus.snapshot(*id).empty());

    poll_until(env.tracker(), bus, *id, 1);
    auto snap = bus.snapshot(*id);
    REQUIRE(snap.size() == 1);
    CHECK(snap[0].event_type == "execution-completed");
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions leaves a RECENT "
          "running/agents_targeted=0 row alone (inside the window)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto id = env.tracker().create_execution(make_execution()); // dispatched_at = now
    REQUIRE(id.has_value());

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK(out->cancelled == 0);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running");
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions leaves an old row "
          "alone once agents_targeted is set (not actually stuck)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(env.tracker().set_agents_targeted(*id, 3));
    backdate_dispatched_at(env.pool(), *id, 3600);

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK(out->cancelled == 0);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running");
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions excludes a row "
          "with a PENDING outbox entry (#4982 escalation — still legitimately "
          "retried by command_outbox_delivery, not a bookkeeping failure)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);
    insert_outbox_row(env.pool(), "occ-pending-1", *id, "pending");

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK(out->cancelled == 0);
    CHECK_FALSE(out->would_wipe);
    CHECK_FALSE(out->clock_anomaly);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running"); // untouched — still legitimately in flight
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions still cancels a "
          "row once its outbox entry reached the TERMINAL 'failed' state — "
          "the exclusion is scoped to state='pending' only",
          "[pg][execution_tracker][stuck_reap]") {
    // 'failed' is a genuinely PERMANENT give-up (authority revoked / payload
    // decode failure — command_outbox_delivery.cpp's mark_failed paths): the
    // occurrence is never re-driven, and no code path ever writes
    // agents_targeted for a failed occurrence, so there is no atomicity
    // question here at all (unlike 'sent', below) — this row genuinely is
    // fair game once its outbox entry stops being 'pending'.
    StuckExecPg env;
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);
    insert_outbox_row(env.pool(), "occ-failed-1", *id, "failed");

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK(out->cancelled == 1);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
}

// #4982 round 3: the OLD version of this test file directly inserted an
// outbox row with state='sent' and agents_targeted left at 0 via raw SQL,
// then asserted the reaper CORRECTLY cancels it — locking in the exact bug
// two adversarial-review rounds found: `CommandOutboxDelivery::deliver` used
// to call `CommandOutboxStore::mark_sent` and
// `ExecutionTracker::set_agents_targeted` as two SEPARATE autocommit
// statements, so a reaper pass landing in the gap between those two commits
// would observe precisely this state — state='sent' (no longer excluded by
// the outbox NOT EXISTS clause), agents_targeted still 0 (matching the
// candidate predicate) — for a command that was, in truth, still being
// actively delivered, and force-cancel it with no kill RPC ever sent.
//
// `CommandOutboxStore::mark_sent_with_target` closes this by committing both
// writes in ONE transaction. That makes the dangerous intermediate state
// UNOBSERVABLE to any external reader (including this reaper) — not just
// absent from this test's fixed end-state. The two tests below prove BOTH
// halves of that claim by manually replicating `mark_sent_with_target`'s own
// two statements, ONE AT A TIME, on a dedicated connection, and running the
// reaper at each checkpoint:
//   1. mid-transaction (sent-transition done, target-count write NOT done,
//      NOT yet committed) — the reaper, on a separate connection, must see
//      the row exactly as it did before the transaction started (still
//      'pending' — Postgres READ COMMITTED never surfaces another session's
//      uncommitted write), so the existing state='pending' exclusion holds
//      and the row survives.
//   2. post-commit (both writes landed together) — agents_targeted is
//      already positive, so the row is excluded from candidacy structurally,
//      never via any new state='sent' special-case.
// At no point does any reader ever observe 'sent' with agents_targeted still
// 0 for this row.
TEST_CASE("ExecutionTracker: reap_stuck_running_executions never observes a "
          "sent-but-not-yet-targeted outbox row (#4982 round 3) — the two "
          "writes mark_sent_with_target makes commit atomically",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600); // 1h old, past the 30m window
    insert_outbox_row(env.pool(), "occ-race-1", *id, "pending");

    // A dedicated connection holding open the SAME two-statement transaction
    // `mark_sent_with_target` runs — paused right after statement 1, before
    // statement 2 and before COMMIT.
    pg::PgConn race_conn{PQconnectdb(env.dsn().c_str())};
    REQUIRE(PQstatus(race_conn.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(race_conn.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(race_conn.get(),
                            "UPDATE command_outbox_store.outbox SET state='sent', "
                            "updated_at=now() WHERE occurrence_id=$1 AND state='pending'",
                            std::vector<std::string>{"occ-race-1"})
                .status() == PGRES_COMMAND_OK);

    // Checkpoint 1: still uncommitted. The reaper runs on the pool's OWN
    // (different) connections and must not observe the sent-transition at
    // all — this is plain MVCC visibility, not a new rule this fix added.
    auto out_mid = env.tracker().reap_stuck_running_executions();
    REQUIRE(out_mid.has_value());
    CHECK(out_mid->cancelled == 0);
    CHECK(out_mid->not_cancelled == 0);
    {
        auto exec_mid = env.tracker().get_execution(*id);
        REQUIRE(exec_mid.has_value());
        CHECK(exec_mid->status == "running"); // untouched mid-transaction
    }

    // Complete the SAME transaction with the target-count write and commit —
    // exactly like mark_sent_with_target's second half.
    REQUIRE(pg::exec_params(
                race_conn.get(),
                "UPDATE execution_tracker.executions SET agents_targeted=$1 WHERE id=$2",
                std::vector<std::string>{"3", *id})
                .status() == PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(race_conn.get(), "COMMIT", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    // Checkpoint 2: post-commit, agents_targeted is ALREADY 3 (never
    // observably 0 alongside state='sent') — the row is structurally
    // excluded from candidacy, a genuine in-flight dispatch never reachable
    // via the sent-outbox route at all.
    auto out_after = env.tracker().reap_stuck_running_executions();
    REQUIRE(out_after.has_value());
    CHECK(out_after->cancelled == 0);

    auto exec_after = env.tracker().get_execution(*id);
    REQUIRE(exec_after.has_value());
    CHECK(exec_after->status == "running"); // never touched — real dispatch in flight
    CHECK(exec_after->agents_targeted == 3);
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions declines to act "
          "(would-wipe) when most running executions look stuck",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    // 25 total running executions (>= the 20-row floor); 20 of them old and
    // agents_targeted=0 (80% > the 50% ratio) — the systemic-bug shape, not a
    // genuine backlog.
    std::vector<std::string> stuck_ids;
    for (int i = 0; i < 20; ++i) {
        auto id = env.tracker().create_execution(make_execution());
        REQUIRE(id.has_value());
        backdate_dispatched_at(env.pool(), *id, 3600);
        stuck_ids.push_back(*id);
    }
    for (int i = 0; i < 5; ++i) {
        auto id = env.tracker().create_execution(make_execution());
        REQUIRE(id.has_value());
        REQUIRE(env.tracker().set_agents_targeted(*id, 1));
    }

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK(out->would_wipe);
    CHECK(out->cancelled == 0);
    CHECK_FALSE(out->clock_anomaly);

    for (const auto& id : stuck_ids) {
        auto exec = env.tracker().get_execution(id);
        REQUIRE(exec.has_value());
        CHECK(exec->status == "running"); // declined — nothing acted on this pass
    }
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions proceeds below the "
          "would-wipe floor even at a 100% candidate ratio",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    // 3 total running executions, all 3 old & stuck: 100% ratio, but under the
    // floor (kStuckExecWouldWipeFloor=20) — too small a population for the
    // ratio to mean anything, so this proceeds instead of declining.
    std::vector<std::string> ids;
    for (int i = 0; i < 3; ++i) {
        auto id = env.tracker().create_execution(make_execution());
        REQUIRE(id.has_value());
        backdate_dispatched_at(env.pool(), *id, 3600);
        ids.push_back(*id);
    }

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK_FALSE(out->would_wipe);
    CHECK(out->cancelled == 3);

    // governance Gate 2 fix (security-guardian): cancelled_ids is the data
    // server.cpp's tick handler audits one row per id from — must be the
    // exact RETURNING-confirmed set, not just a count, and in no particular
    // order relative to `ids` (both are std::vector<std::string>, so sort
    // before comparing).
    REQUIRE(out->cancelled_ids.size() == 3);
    auto sorted_ids = ids;
    auto sorted_cancelled = out->cancelled_ids;
    std::sort(sorted_ids.begin(), sorted_ids.end());
    std::sort(sorted_cancelled.begin(), sorted_cancelled.end());
    CHECK(sorted_ids == sorted_cancelled);
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions reports capped "
          "when the true backlog exceeds kStuckExecReapCap on an accepted "
          "pass (governance Gate 3 fix, sre)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;

    // 501 genuinely stuck candidates (one over kStuckExecReapCap=500) plus
    // 501 healthy running executions (agents_targeted>0, never candidates)
    // — 1002 total running, so the candidate ratio is 501/1002 < 50%, safely
    // under kStuckExecWouldWipeRatio: this pass must ACT, not decline. Bulk
    // SQL insert (not 1002 create_execution round-trips) to keep this test
    // fast; `backdate_dispatched_at`'s own mechanism (dispatched_at -
    // seconds_ago) is reproduced inline for the same reason.
    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        auto stuck = pg::exec_params(
            lease.get(),
            "INSERT INTO execution_tracker.executions "
            "(id, definition_id, status, dispatched_at, agents_targeted) "
            "SELECT 'bulk-stuck-' || gs, 'bulk-def', 'running', "
            "       extract(epoch FROM now())::bigint - 3600, 0 "
            "FROM generate_series(1, 501) gs",
            std::vector<std::string>{});
        REQUIRE(stuck.status() == PGRES_COMMAND_OK);
        auto healthy = pg::exec_params(
            lease.get(),
            "INSERT INTO execution_tracker.executions "
            "(id, definition_id, status, dispatched_at, agents_targeted) "
            "SELECT 'bulk-healthy-' || gs, 'bulk-def', 'running', "
            "       extract(epoch FROM now())::bigint, 1 "
            "FROM generate_series(1, 501) gs",
            std::vector<std::string>{});
        REQUIRE(healthy.status() == PGRES_COMMAND_OK);
    }

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK_FALSE(out->would_wipe);
    CHECK_FALSE(out->clock_anomaly);
    CHECK(out->cancelled == 500); // kStuckExecReapCap — this pass only drained part of it
    CHECK(out->capped);           // the signal this fix adds: 501 > 500, backlog remains

    // A second pass (no new candidates created) drains the one remaining row
    // and is NOT capped — proving the flag tracks the actual backlog size,
    // not a sticky/latched state.
    auto second = env.tracker().reap_stuck_running_executions();
    REQUIRE(second.has_value());
    CHECK(second->cancelled == 1);
    CHECK_FALSE(second->capped);
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions reports skipped "
          "when a sibling replica holds the advisory lock (governance Gate "
          "3 fix, sre) — mirrors GatewayRouteStore's identical test",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;

    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);

    pg::PgConn locker{PQconnectdb(env.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    {
        pg::PgResult begin{PQexec(locker.get(), "BEGIN")};
        REQUIRE(begin.status() == PGRES_COMMAND_OK);
        pg::PgResult lock{PQexec(
            locker.get(),
            "SELECT pg_advisory_xact_lock(hashtext('execution_tracker:stuck_exec_reap'))")};
        REQUIRE(lock.status() == PGRES_TUPLES_OK);
    }

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK(out->skipped);
    CHECK_FALSE(out->clock_anomaly);
    CHECK_FALSE(out->would_wipe);
    CHECK_FALSE(out->capped);
    CHECK(out->cancelled == 0);
    CHECK(out->cancelled_ids.empty());

    // Nothing was touched — the sibling held the lock before this pass could
    // even read now()/the anchor.
    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running");

    pg::PgResult rollback{PQexec(locker.get(), "ROLLBACK")};
    REQUIRE(rollback.status() == PGRES_COMMAND_OK);
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions declines on an "
          "implausibly-forward anchor gap (forward-skew decline)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto first = env.tracker().reap_stuck_running_executions();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "(value::bigint - 200000)::text WHERE key = 'stuck_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);

    auto second = env.tracker().reap_stuck_running_executions();
    REQUIRE(second.has_value());
    CHECK(second->clock_anomaly);
    CHECK(second->cancelled == 0);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running"); // declined outright — clock anomaly
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions declines on a "
          "backward-stepped clock (backward-anomaly decline)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto first = env.tracker().reap_stuck_running_executions();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "(value::bigint + 200000)::text WHERE key = 'stuck_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);

    auto second = env.tracker().reap_stuck_running_executions();
    REQUIRE(second.has_value());
    CHECK(second->clock_anomaly);
    CHECK(second->cancelled == 0);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running"); // declined outright — clock anomaly
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions self-heals a "
          "corrupt/unparseable persisted anchor instead of wedging forever "
          "(round 7 C1 fix)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto first = env.tracker().reap_stuck_running_executions();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    // Corrupt the persisted anchor with a value parse_reap_i64 rejects —
    // simulating storage corruption / a bad migration / a manual repair gone
    // wrong, never a value the sole writer itself produces.
    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = 'not-a-number' WHERE key = "
            "'stuck_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);

    // Pass 2: declines (the corrupt value is still an anomaly for THIS pass —
    // a garbage anchor is not evidence of genuine elapsed downtime) but MUST
    // repair the persisted anchor rather than leaving the garbage in place.
    auto second = env.tracker().reap_stuck_running_executions();
    REQUIRE(second.has_value());
    CHECK(second->clock_anomaly);
    CHECK(second->cancelled == 0);
    {
        auto exec = env.tracker().get_execution(*id);
        REQUIRE(exec.has_value());
        CHECK(exec->status == "running");
    }

    // The anchor must now be a plausible, parseable value again — proving the
    // self-heal ran rather than leaving 'not-a-number' in place (which would
    // wedge every future pass identically, forever).
    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "SELECT value FROM execution_tracker.reap_meta WHERE key = 'stuck_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(res.get()) == 1);
        std::string repaired = PQgetvalue(res.get(), 0, 0);
        std::int64_t repaired_anchor = 0;
        REQUIRE_NOTHROW(repaired_anchor = std::stoll(repaired));
        CHECK(repaired_anchor >= 0);
    }

    // Pass 3: an ORDINARY pass now proceeds normally — proving the repair
    // actually un-wedged the sweep rather than just changing the log message.
    // Without the fix, the next pass would parse the same 'not-a-number'
    // value again and decline identically, forever.
    auto third = env.tracker().reap_stuck_running_executions();
    REQUIRE(third.has_value());
    CHECK_FALSE(third->clock_anomaly);
    CHECK(third->cancelled == 1);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions never cancels a "
          "row with any real agent_exec_status response, even though "
          "agents_targeted never got set (governance Gate 2 BLOCKING fix, "
          "security-guardian)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;

    // Reproduces the exact scenario security-guardian found: a synchronous
    // dispatch that genuinely reached an agent and got a real SUCCESS
    // response recorded in agent_exec_status, but whose OWN
    // set_agents_targeted bookkeeping call failed — agents_targeted stays 0
    // forever (refresh_counts_once's terminal transition requires
    // agents_targeted > 0 to ever fire), so without this fix the sweep force-
    // cancels a row that actually succeeded.
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);

    AgentExecStatus as;
    as.agent_id = "agent-1";
    as.status = "dispatched";
    as.dispatched_at = 1000;
    env.tracker().update_agent_status(*id, as);
    as.status = "running";
    as.first_response_at = 1001;
    env.tracker().update_agent_status(*id, as);
    as.status = "success";
    as.completed_at = 1002;
    as.exit_code = 0;
    env.tracker().update_agent_status(*id, as);

    // agents_targeted is STILL 0 — set_agents_targeted was never called, by
    // construction of this reproduction — so without the fix this row still
    // matches every other clause of the candidate predicate.
    {
        auto exec = env.tracker().get_execution(*id);
        REQUIRE(exec.has_value());
        CHECK(exec->agents_targeted == 0);
        CHECK(exec->status == "running");
    }

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK_FALSE(out->clock_anomaly);
    CHECK_FALSE(out->would_wipe);
    CHECK(out->cancelled == 0);
    // governance Gate 8 re-review (quality-engineer): without this
    // assertion, dropping the candidate-SELECT site's clause alone (while
    // keeping it at the count SELECT and the atomic UPDATE) would still pass
    // this test green — the row would never be OFFERED as a candidate at
    // the count stage... but the count SELECT already excludes it too, so a
    // SELECT-only regression actually surfaces here: not_cancelled stays 0
    // only because the row is never selected as a candidate in the first
    // place, never reaching the atomic UPDATE's own recheck. Pins the
    // candidate-select site specifically, not just "cancelled == 0" overall.
    CHECK(out->not_cancelled == 0);

    // The row must stay 'running', not 'cancelled' — a real agent success
    // must never be overwritten by a false terminal verdict with no repair
    // path.
    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running");

    auto statuses = env.tracker().get_agent_statuses(*id);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].status == "success");
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions still recovers "
          "the ORIGINAL Part B orphan — a dispatch refused pre-agent, with "
          "zero agent_exec_status rows (governance Gate 2 fix does not "
          "narrow Part B's actual scope)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;

    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);
    // No update_agent_status call at all — this reproduces a dispatch
    // refused BEFORE any agent was ever reached (zero agents matched scope,
    // a dispatch exception, a lost create_pending race), the exact case
    // Part B exists to recover. agent_exec_status has zero rows for this
    // execution_id, so kNoAgentResponseExistsClause must NOT exclude it.

    auto out = env.tracker().reap_stuck_running_executions();
    REQUIRE(out.has_value());
    CHECK(out->cancelled == 1);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
}

// ── #4982 fix round 2 ────────────────────────────────────────────────────────

TEST_CASE("ExecutionTracker: reap_stuck_running_executions atomic-cancel "
          "recheck excludes a row that receives a genuine concurrent dispatch "
          "between the candidate SELECT and the atomic UPDATE (Fix 2/3 TOCTOU "
          "close)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600); // matches the candidate predicate

    // Connection A: open a transaction that sets agents_targeted on the
    // candidate row and holds it UNCOMMITTED — simulating a genuine
    // concurrent dispatch landing on this exact row, racing the reap pass's
    // own atomic cancel UPDATE.
    auto lease_a = env.pool().acquire();
    REQUIRE(lease_a);
    const int lease_a_pid = PQbackendPID(lease_a.get());
    REQUIRE(lease_a_pid > 0);
    REQUIRE(pg::exec_params(lease_a.get(), "BEGIN", std::vector<std::string>{}).ok());
    REQUIRE(pg::exec_params(lease_a.get(),
                            "UPDATE execution_tracker.executions SET agents_targeted = 3 "
                            "WHERE id = $1",
                            std::vector<std::string>{*id})
                .ok());

    // Background thread: the reap pass. Its candidate SELECT (READ COMMITTED,
    // no row lock) runs BEFORE connection A commits, so it sees the
    // pre-commit agents_targeted=0 and includes this row as a candidate; its
    // subsequent atomic cancel UPDATE then needs the SAME row's lock, held by
    // connection A above, and BLOCKS.
    std::optional<std::expected<StuckExecutionReapOutcome, std::string>> outcome;
    std::thread reap_thread([&] { outcome = env.tracker().reap_stuck_running_executions(); });
    // Non-owning join-on-scope-exit guard (test_rbac_store.cpp's own shape):
    // a REQUIRE failing between thread construction and the explicit join()
    // below would otherwise leave a joinable std::thread across unwind
    // (std::terminate). The guard's destructor no-ops once the explicit
    // join() below has already run.
    struct ThreadJoiner {
        std::thread& t;
        ~ThreadJoiner() {
            if (t.joinable())
                t.join();
        }
    } joiner{reap_thread};

    // Poll for the reap thread's backend genuinely blocked on connection A's
    // held row lock (never a blind sleep_for).
    REQUIRE(poll_for_blocked_backend_pid(env.dsn(), lease_a_pid) != 0);

    // Commit connection A's transaction — the concurrent dispatch is now
    // durable. The blocked reap UPDATE unblocks, re-evaluates its WHERE
    // clause against the newly-committed row (Postgres EvalPlanQual), sees
    // agents_targeted=3, and excludes it from RETURNING.
    REQUIRE(pg::exec_params(lease_a.get(), "COMMIT", std::vector<std::string>{}).ok());
    lease_a.reset();
    reap_thread.join();

    REQUIRE(outcome.has_value());
    REQUIRE(outcome->has_value());
    CHECK((*outcome)->cancelled == 0);
    CHECK((*outcome)->not_cancelled == 1);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running"); // untouched — the concurrent dispatch won the race
    CHECK(exec->agents_targeted == 3);
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions recovers on a "
          "REPEATED same-direction forward-skew anomaly (Fix 1 wedge recovery)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto first = env.tracker().reap_stuck_running_executions();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    // Freeze the anchor 200000s (~55h) in the past — forward-skew, well past
    // the 24h implausibility bound.
    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "(value::bigint - 200000)::text WHERE key = 'stuck_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    // Second pass: FIRST occurrence of this anomaly — declines once and arms
    // the wedge-recovery marker (stuck_exec_reap_declined).
    auto second = env.tracker().reap_stuck_running_executions();
    REQUIRE(second.has_value());
    CHECK(second->clock_anomaly);
    CHECK(second->cancelled == 0);

    // A genuinely stuck row created between the decline and the recovery
    // pass — proves the third pass actually ran the ordinary capped sweep,
    // not just cleared the anomaly flag. Alongside it, a handful of already-
    // targeted (non-candidate) executions keep this a MINORITY-stuck
    // population (1 of 5, 20% < the 50% ratio) — #4982 round 3: a recovery
    // pass bypasses the would-wipe FLOOR (see that fix), so a population that
    // is MOSTLY stuck, even below the 20-row floor, correctly declines rather
    // than cancels (covered by its own dedicated test); this test keeps
    // proving the ORIGINAL Fix-1 claim — a real, MINORITY backlog still
    // drains on the very recovery pass that un-wedges it.
    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);
    for (int i = 0; i < 4; ++i) {
        auto fresh_id = env.tracker().create_execution(make_execution());
        REQUIRE(fresh_id.has_value());
        REQUIRE(env.tracker().set_agents_targeted(*fresh_id, 1));
    }

    // Third pass: the SAME (anchor, direction) anomaly persisted across a
    // full decline pass — recovers, re-anchors to the current reading, and
    // runs the sweep as an ordinary pass rather than declining a second time.
    auto third = env.tracker().reap_stuck_running_executions();
    REQUIRE(third.has_value());
    CHECK_FALSE(third->clock_anomaly);
    CHECK_FALSE(third->would_wipe);
    CHECK(third->cancelled == 1);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "cancelled");
}

// #4982 round 3: the would-wipe FLOOR (kStuckExecWouldWipeFloor=20) is sized
// to skip a noisy ratio on a small population under a TRUSTED clock reading —
// see the sibling "proceeds below the would-wipe floor" test above, which
// confirms an ORDINARY below-floor pass still mass-cancels at a 100% ratio.
// A RECOVERY pass's now_s is, by construction, a reading this sweep has
// already judged untrustworthy once (it fed a persisted forward/backward-skew
// anomaly that repeated across a full decline pass), so that same floor
// exemption must NOT apply to it — on a small fleet, an implausible recovered
// clock could otherwise make the ENTIRE running population look stuck with no
// ratio check to decline the pass. This test proves the floor (not the ratio
// itself) is what a recovery pass bypasses: a small, below-floor population
// that is MOSTLY (but not entirely) stuck-looking must still decline rather
// than being mass-cancelled.
TEST_CASE("ExecutionTracker: reap_stuck_running_executions does NOT let the "
          "would-wipe FLOOR shield a small population on a RECOVERY pass "
          "(#4982 round 3) — a mostly-stuck-looking population below the "
          "floor still declines instead of being mass-cancelled",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto first = env.tracker().reap_stuck_running_executions();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    // Freeze the anchor ~55h in the past — forward-skew, well past the 24h
    // implausibility bound (same technique as the "recovers on a REPEATED
    // same-direction forward-skew anomaly" test above).
    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "(value::bigint - 200000)::text WHERE key = 'stuck_exec_reap_anchor'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    // First occurrence of the anomaly — declines once and arms the
    // wedge-recovery marker. No rows exist yet, so nothing is at risk on this
    // pass either way.
    auto second = env.tracker().reap_stuck_running_executions();
    REQUIRE(second.has_value());
    CHECK(second->clock_anomaly);
    CHECK(second->cancelled == 0);

    // A SMALL population — well under kStuckExecWouldWipeFloor (20) — where
    // MOST rows look genuinely stuck (backdated, untargeted, no outbox row)
    // and a couple are genuinely fresh (dispatched "now", not actually
    // stuck): 3 of 5 running executions (60%) look stuck, above the 50%
    // ratio.
    std::vector<std::string> stuck_ids;
    for (int i = 0; i < 3; ++i) {
        auto id = env.tracker().create_execution(make_execution());
        REQUIRE(id.has_value());
        backdate_dispatched_at(env.pool(), *id, 3600);
        stuck_ids.push_back(*id);
    }
    std::vector<std::string> fresh_ids;
    for (int i = 0; i < 2; ++i) {
        auto id = env.tracker().create_execution(make_execution()); // dispatched_at = now
        REQUIRE(id.has_value());
        fresh_ids.push_back(*id);
    }

    // Third pass: the SAME (anchor, direction) anomaly persisted across the
    // full decline above — recovers and runs the would-wipe/candidate logic
    // using the current now_s. Without this fix, a below-floor population
    // (5 < 20) would skip the ratio check entirely and mass-cancel the 3
    // stuck-looking rows; with the fix, the floor is bypassed on this
    // recovery pass, so the 60%-stuck ratio trips would_wipe and the WHOLE
    // pass declines instead.
    auto third = env.tracker().reap_stuck_running_executions();
    REQUIRE(third.has_value());
    CHECK_FALSE(third->clock_anomaly); // recovered — not a fresh anomaly this pass
    CHECK(third->would_wipe);
    CHECK(third->cancelled == 0);

    for (const auto& id : stuck_ids) {
        auto exec = env.tracker().get_execution(id);
        REQUIRE(exec.has_value());
        CHECK(exec->status == "running"); // declined — survives despite looking stuck
    }
    for (const auto& id : fresh_ids) {
        auto exec = env.tracker().get_execution(id);
        REQUIRE(exec.has_value());
        CHECK(exec->status == "running");
    }
}

TEST_CASE("ExecutionTracker: reap_stuck_running_executions does NOT recover "
          "on a DIFFERENT-direction anomaly at the same frozen anchor (Fix 1 "
          "negative case — direction-keyed, not anchor-value-alone)",
          "[pg][execution_tracker][stuck_reap]") {
    StuckExecPg env;
    auto first = env.tracker().reap_stuck_running_executions();
    REQUIRE(first.has_value());
    CHECK_FALSE(first->clock_anomaly);

    // Directly construct the exact scenario: a prior pass declined on a
    // BACKWARD-skew anomaly at some anchor A (arming
    // stuck_exec_reap_declined = "A:backward"), and the CURRENT anchor is
    // frozen at that SAME value A but now the current pass sees a FORWARD
    // skew against it (a fresh, unrelated anomaly, not the one the marker
    // was armed against).
    std::int64_t anchor_a = 0;
    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        // Push the anchor far enough into the past that `now_s - anchor_a`
        // exceeds the 24h forward-skew bound on the NEXT pass.
        auto res = pg::exec_params(
            lease.get(),
            "UPDATE execution_tracker.reap_meta SET value = "
            "(value::bigint - 300000)::text WHERE key = 'stuck_exec_reap_anchor' "
            "RETURNING value::bigint",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(res.get()) == 1);
        anchor_a = std::atoll(PQgetvalue(res.get(), 0, 0));

        auto ins = pg::exec_params(
            lease.get(),
            "INSERT INTO execution_tracker.reap_meta (key, value) VALUES "
            "('stuck_exec_reap_declined', $1) ON CONFLICT (key) DO UPDATE SET value = "
            "EXCLUDED.value",
            std::vector<std::string>{std::to_string(anchor_a) + ":backward"});
        REQUIRE(ins.status() == PGRES_COMMAND_OK);
    }

    auto id = env.tracker().create_execution(make_execution());
    REQUIRE(id.has_value());
    backdate_dispatched_at(env.pool(), *id, 3600);

    // This pass sees a FORWARD skew against anchor_a — the marker matches on
    // ANCHOR VALUE but its recorded direction is "backward", not "forward",
    // so it must NOT recover; it declines once more and re-arms the marker
    // against (anchor_a, forward).
    auto second = env.tracker().reap_stuck_running_executions();
    REQUIRE(second.has_value());
    CHECK(second->clock_anomaly);
    CHECK(second->cancelled == 0);

    auto exec = env.tracker().get_execution(*id);
    REQUIRE(exec.has_value());
    CHECK(exec->status == "running"); // still declined — not a free recovery

    // Confirm the marker was re-armed against the NEW direction.
    {
        auto lease = env.pool().acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "SELECT value FROM execution_tracker.reap_meta WHERE key = "
            "'stuck_exec_reap_declined'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(res.get()) == 1);
        CHECK(std::string(PQgetvalue(res.get(), 0, 0)) == std::to_string(anchor_a) + ":forward");
    }
}

// ── #3834: read-degrade counter ─────────────────────────────────────────────
//
// yuzu_server_execution_tracker_read_degrade_total{method,reason} is bumped at every degrade
// branch of the seven `_checked` readers and overlay_server_outcomes. These tests pin: the closed
// label sets (8 x 3 = 24 series, all pre-seeded to 0, label VALUES included), that each reason is
// attributed to the right (method, reason) pair and to NOTHING else, that the unchecked wrappers
// that delegate are counted, that a healthy read - including an empty or not-found one - is not a
// degrade, and that server.cpp still seeds the family once.
//
// The label values below are spelled here independently of production on purpose: a typo in a
// production constant must fail a test, not be mirrored by it.

static constexpr const char* kDegradeMetric = "yuzu_server_execution_tracker_read_degrade_total";
static constexpr std::array<const char*, 8> kDegradeMethods{
    "query_executions", "get_execution", "get_agent_statuses", "get_agent_statuses_for_executions",
    "get_children",     "get_coverage",  "overlay_server_outcomes", "get_targets"};
static constexpr std::array<const char*, 3> kDegradeReasons{"store_not_open", "pool_acquire_timeout",
                                                            "query_error"};

static double degrade_count(yuzu::MetricsRegistry& m, const std::string& method,
                            const std::string& reason) {
    return m.counter(kDegradeMetric, {{"method", method}, {"reason", reason}}).value();
}

// Every series of the family must be 0 except (method, reason), which must be exactly `expected`.
// Checking all 24 (not just the one) is what catches a branch attributed to the wrong label.
// Pass method == "" to assert that NOTHING moved.
static void check_only_degrade_series(yuzu::MetricsRegistry& m, const std::string& method,
                                      const std::string& reason, double expected = 1.0) {
    for (const char* mm : kDegradeMethods)
        for (const char* rr : kDegradeReasons) {
            INFO("series method=" << mm << " reason=" << rr << " (expected hit: " << method << "/"
                                  << reason << ")");
            CHECK(degrade_count(m, mm, rr) == ((method == mm && reason == rr) ? expected : 0.0));
        }
}

namespace {

// Wires `m` into the tracker for one scope and ALWAYS unwires it on exit, including when a
// REQUIRE throws mid-scope, so the tracker can never be left holding a pointer to a registry that
// has gone out of scope. Declare it AFTER the registry so it is destroyed (unwired) first.
class MetricsWire {
public:
    MetricsWire(ExecutionTracker& tracker, yuzu::MetricsRegistry& m) : tracker_(tracker) {
        tracker_.set_metrics(&m);
    }
    ~MetricsWire() { tracker_.set_metrics(nullptr); }
    MetricsWire(const MetricsWire&) = delete;
    MetricsWire& operator=(const MetricsWire&) = delete;

private:
    ExecutionTracker& tracker_;
};

struct DegradeReader {
    const char* method;
    std::function<void(ExecutionTracker&)> call;
};

// One call per `_checked` reader, on arguments that make each reach its pool/query path (a
// non-empty execution-id list for the batch reader, which short-circuits success-empty otherwise).
std::vector<DegradeReader> degrade_readers() {
    return {
        {"query_executions",
         [](ExecutionTracker& t) {
             (void)t.query_executions_checked(ExecutionQuery{}, std::nullopt);
         }},
        {"get_execution", [](ExecutionTracker& t) { (void)t.get_execution_checked("exec-1"); }},
        {"get_agent_statuses",
         [](ExecutionTracker& t) { (void)t.get_agent_statuses_checked("exec-1"); }},
        {"get_agent_statuses_for_executions",
         [](ExecutionTracker& t) { (void)t.get_agent_statuses_for_executions_checked({"exec-1"}); }},
        {"get_children",
         [](ExecutionTracker& t) { (void)t.get_children_checked("exec-1", std::nullopt); }},
        {"get_coverage",
         [](ExecutionTracker& t) { (void)t.get_coverage_checked("exec-1"); }},
        {"overlay_server_outcomes",
         [](ExecutionTracker& t) {
             std::vector<AgentExecStatus> rows;
             (void)t.overlay_server_outcomes("exec-1", rows);
         }},
        {"get_targets",
         [](ExecutionTracker& t) {
             // A degraded read is nullopt, never an empty page: every case that drives this
             // table degrades the read.
             CHECK_FALSE(t.get_targets_checked("exec-1", ExecutionTargetQuery{}, std::nullopt)
                             .has_value());
         }},
    };
}

} // namespace

TEST_CASE("ExecutionTracker: seed_read_degrade_metrics pre-seeds exactly the 24 closed series at 0",
          "[execution_tracker]") {
    yuzu::MetricsRegistry m;
    ExecutionTracker::seed_read_degrade_metrics(m);

    const std::string out = m.serialize();
    // Count this family's sample lines: `<name>{...} 0`. HELP/TYPE lines also contain the name,
    // so anchor on the sample shape (the name immediately followed by `{`).
    const std::string prefix = std::string(kDegradeMetric) + "{";
    std::size_t samples = 0;
    for (std::size_t pos = out.find(prefix); pos != std::string::npos;
         pos = out.find(prefix, pos + 1)) {
        ++samples;
        const auto eol = out.find('\n', pos);
        REQUIRE(eol != std::string::npos);
        const std::string line = out.substr(pos, eol - pos);
        INFO("sample line: " << line);
        CHECK(line.ends_with(" 0")); // pre-seeded, nothing has degraded
    }
    CHECK(samples == kDegradeMethods.size() * kDegradeReasons.size());
    CHECK(out.find(std::string("# TYPE ") + kDegradeMetric + " counter") != std::string::npos);

    // The label VALUES, from this test's own literals: a typo in a production constant would still
    // give 24 samples, so counting alone is not evidence of what was seeded.
    for (const char* method : kDegradeMethods)
        for (const char* reason : kDegradeReasons) {
            const std::string expected = std::string(kDegradeMetric) + "{method=\"" + method +
                                         "\",reason=\"" + reason + "\"} 0\n";
            INFO("expected sample: " << expected);
            CHECK(out.find(expected) != std::string::npos);
        }

    // HELP must stay 7-bit ASCII (scripts/ci/check-metrics-help-ascii.sh).
    CHECK(std::ranges::all_of(out, [](unsigned char ch) { return ch < 0x80; }));

    // Seeding is idempotent: a second call neither duplicates series nor bumps a value.
    ExecutionTracker::seed_read_degrade_metrics(m);
    CHECK(m.serialize() == out);
}

TEST_CASE("ExecutionTracker: ServerImpl still seeds the read-degrade counter, exactly once",
          "[execution_tracker]") {
    // Wiring pin for the issue's "pre-seed to 0 at startup" criterion: the seed function is only
    // useful while server.cpp still calls it. Counted in comment-free source so a commented-out
    // call or a prose mention does not satisfy it. A count of 0 fails loudly, including if the
    // comment stripper (it keeps string literals intact, see source_scan.hpp) ever swallows the
    // call site. Limits: it does not see preprocessor exclusion (`#if 0`), and it proves the call
    // EXISTS, not that it runs in the store-open branch - that placement is reviewed, not
    // machine-checked.
    const std::string& src = yuzu::test::source_scan::comment_free_source("server.cpp");
    const std::string call = "ExecutionTracker::seed_read_degrade_metrics(metrics_)";
    std::size_t live_calls = 0;
    for (auto pos = src.find(call); pos != std::string::npos; pos = src.find(call, pos + 1))
        ++live_calls;
    INFO("expected exactly one live call to "
         << call << " in server.cpp; 0 means it was removed, renamed (the member `metrics_`?) or "
                    "moved out of server.cpp - the pre-seed at startup would be lost");
    CHECK(live_calls == 1);
}

TEST_CASE("ExecutionTracker: #3844 ServerImpl describes and pre-seeds the "
          "horizon-rewind counter",
          "[execution_tracker][outbox]") {
    // Wiring pin, same limits as the one above: the calls exist once in comment-free source.
    const std::string& src = yuzu::test::source_scan::comment_free_source("server.cpp");
    for (const std::string call :
         {"metrics_.describe(\"yuzu_exec_outbox_poll_horizon_rewind_total\"",
          "metrics_.counter(\"yuzu_exec_outbox_poll_horizon_rewind_total\");"}) {
        std::size_t live_calls = 0;
        for (auto pos = src.find(call); pos != std::string::npos; pos = src.find(call, pos + 1))
            ++live_calls;
        INFO("expected exactly one live " << call << " in server.cpp");
        CHECK(live_calls == 1);
    }
}

TEST_CASE("ExecutionTracker: a closed store counts store_not_open against the right method only",
          "[execution_tracker]") {
    pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                            .size = 1,
                            .connect_timeout_s = 1}};
    REQUIRE(unreachable.valid());
    ExecutionTracker closed(unreachable);
    REQUIRE(!closed.is_open());

    for (const auto& reader : degrade_readers()) {
        INFO("method " << reader.method);
        yuzu::MetricsRegistry m;
        ExecutionTracker::seed_read_degrade_metrics(m);
        {
            MetricsWire wire(closed, m);
            reader.call(closed);
        }
        check_only_degrade_series(m, reader.method, "store_not_open");
    }

    SECTION("the unchecked wrappers that delegate to a _checked body are counted too") {
        yuzu::MetricsRegistry m;
        ExecutionTracker::seed_read_degrade_metrics(m);
        {
            MetricsWire wire(closed, m);
            (void)closed.query_executions(ExecutionQuery{});
            (void)closed.get_agent_statuses("exec-1");
            (void)closed.get_agent_statuses_for_executions({"exec-1"});
            (void)closed.get_children("exec-1");
        }
        for (const char* method : {"query_executions", "get_agent_statuses",
                                   "get_agent_statuses_for_executions", "get_children"})
            CHECK(degrade_count(m, method, "store_not_open") == 1.0);
        // get_execution() (unchecked) has its own body and does NOT delegate to the _checked one.
        CHECK(degrade_count(m, "get_execution", "store_not_open") == 0.0);
    }

    SECTION("a success-empty read (empty execution-id list) is not a degrade") {
        yuzu::MetricsRegistry m;
        ExecutionTracker::seed_read_degrade_metrics(m);
        std::optional<std::unordered_map<std::string, std::vector<AgentExecStatus>>> empty_ids;
        {
            MetricsWire wire(closed, m);
            empty_ids = closed.get_agent_statuses_for_executions_checked({});
        }
        REQUIRE(empty_ids.has_value());
        check_only_degrade_series(m, "", "", 0.0); // nothing moved anywhere
    }

    SECTION("a tracker with no metrics wired degrades without crashing") {
        closed.set_metrics(nullptr);
        for (const auto& reader : degrade_readers())
            reader.call(closed);
    }
}

TEST_CASE("ExecutionTracker: pool exhaustion counts pool_acquire_timeout for every _checked "
          "reader and the overlay read",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg bundle;

    // A second tracker over a size-1 pool whose only connection we hold: every reader's bounded
    // acquire must fail and be attributed to pool_acquire_timeout. The tracker is constructed
    // BEFORE the lease is taken (its constructor acquires unboundedly and would block on a held
    // connection). The wait is clamped by the pool's saturated fast-fail, so no timing is asserted.
    pg::PgPool tiny{{.conninfo = bundle.dsn(), .size = 1}};
    REQUIRE(tiny.valid());
    ExecutionTracker tracker(tiny);
    REQUIRE(tracker.is_open());
    auto held = tiny.acquire();
    REQUIRE(held);

    for (const auto& reader : degrade_readers()) {
        INFO("method " << reader.method);
        yuzu::MetricsRegistry m;
        ExecutionTracker::seed_read_degrade_metrics(m);
        {
            MetricsWire wire(tracker, m);
            reader.call(tracker);
        }
        check_only_degrade_series(m, reader.method, "pool_acquire_timeout");
    }
}

TEST_CASE("ExecutionTracker: a failing statement counts query_error for every _checked reader "
          "and the overlay read",
          "[pg][execution_tracker]") {
    yuzu::test::ExecutionTrackerPg bundle;
    ExecutionTracker& tracker = *bundle;

    // Drop both tables out from under the open store (this fixture's database is ephemeral and
    // private to the test): the store is still open_ and a lease is available, so the ONLY thing
    // that can go wrong is the statement - exactly the query_error branch.
    {
        auto lease = bundle.pool().acquire();
        REQUIRE(lease);
        for (const char* ddl : {"DROP TABLE execution_tracker.execution_target CASCADE",
                                 "DROP TABLE execution_tracker.agent_exec_status CASCADE",
                                "DROP TABLE execution_tracker.executions CASCADE"}) {
            pg::PgResult r = pg::exec_params(lease.get(), ddl, std::vector<std::string>{});
            REQUIRE(r.status() == PGRES_COMMAND_OK);
        }
    }

    for (const auto& reader : degrade_readers()) {
        INFO("method " << reader.method);
        yuzu::MetricsRegistry m;
        ExecutionTracker::seed_read_degrade_metrics(m);
        {
            MetricsWire wire(tracker, m);
            reader.call(tracker);
        }
        check_only_degrade_series(m, reader.method, "query_error");
    }
}

TEST_CASE("ExecutionTracker: get_children_checked's statement timeout counts query_error, not "
          "pool_acquire_timeout",
          "[pg][execution_tracker]") {
    // The real timeout path (a held ACCESS EXCLUSIVE lock, as in the statement_timeout test
    // above), as opposed to the dropped-table path: a lease IS acquired and the SET LOCAL
    // statement_timeout fires inside the transaction, so it must be attributed to query_error.
    yuzu::test::ExecutionTrackerPg bundle;
    ExecutionTracker& tracker = *bundle;

    auto parent = tracker.create_execution(make_execution());
    REQUIRE(parent.has_value());

    pg::PgConn locker{PQconnectdb(bundle.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE execution_tracker.executions IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    yuzu::MetricsRegistry m;
    ExecutionTracker::seed_read_degrade_metrics(m);
    std::optional<ExecutionChildrenResult> checked;
    {
        MetricsWire wire(tracker, m);
        checked = tracker.get_children_checked(*parent, std::nullopt);
    }

    (void)pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{});

    CHECK_FALSE(checked.has_value());
    check_only_degrade_series(m, "get_children", "query_error");
}

TEST_CASE("ExecutionTracker: healthy reads, including empty and not-found ones, never move the "
          "degrade counter",
          "[pg][execution_tracker]") {
    // The negative control the degraded-path tests above cannot give: an emit that drifted onto a
    // SUCCESS path (a not-found get_execution, an empty list, a parent with no children) would pass
    // every one of them. Success-empty is the documented non-degrade, so it is pinned here.
    yuzu::test::ExecutionTrackerPg bundle;
    ExecutionTracker& tracker = *bundle;

    auto parent = tracker.create_execution(make_execution());
    REQUIRE(parent.has_value());
    AgentExecStatus status;
    status.agent_id = "agent-1";
    status.status = "success";
    tracker.update_agent_status(*parent, status);

    yuzu::MetricsRegistry m;
    ExecutionTracker::seed_read_degrade_metrics(m);
    {
        MetricsWire wire(tracker, m);

        // Populated.
        CHECK(tracker.query_executions_checked(ExecutionQuery{}, std::nullopt).has_value());
        auto found = tracker.get_execution_checked(*parent);
        REQUIRE(found.has_value());
        CHECK(found->has_value());
        auto statuses = tracker.get_agent_statuses_checked(*parent);
        REQUIRE(statuses.has_value());
        CHECK_FALSE(statuses->empty());
        CHECK(tracker.get_agent_statuses_for_executions_checked({*parent}).has_value());

        // Success-empty: absent id, a filter that matches nothing, an empty id list, no children.
        auto missing = tracker.get_execution_checked("no-such-execution");
        REQUIRE(missing.has_value());
        CHECK_FALSE(missing->has_value());
        ExecutionQuery matches_nothing;
        matches_nothing.definition_id = "no-such-definition";
        auto none = tracker.query_executions_checked(matches_nothing, std::nullopt);
        REQUIRE(none.has_value());
        CHECK(none->empty());
        auto no_statuses = tracker.get_agent_statuses_checked("no-such-execution");
        REQUIRE(no_statuses.has_value());
        CHECK(no_statuses->empty());
        CHECK(tracker.get_agent_statuses_for_executions_checked({"no-such-execution"}).has_value());
        CHECK(tracker.get_agent_statuses_for_executions_checked({}).has_value());
        std::vector<AgentExecStatus> rows;
        CHECK(tracker.overlay_server_outcomes(*parent, rows));
        CHECK(tracker.overlay_server_outcomes("no-such-execution", rows));
        auto no_children = tracker.get_children_checked(*parent, std::nullopt);
        REQUIRE(no_children.has_value());
        CHECK(no_children->children.empty());
        auto no_targets = tracker.get_targets_checked(*parent, ExecutionTargetQuery{}, std::nullopt);
        REQUIRE(no_targets.has_value());
        CHECK(no_targets->rows.empty());

        // The unchecked wrappers on the healthy path.
        (void)tracker.query_executions(ExecutionQuery{});
        (void)tracker.get_execution(*parent);
        (void)tracker.get_agent_statuses(*parent);
        (void)tracker.get_agent_statuses_for_executions({*parent});
        (void)tracker.get_children(*parent);
    }

    check_only_degrade_series(m, "", "", 0.0); // nothing moved anywhere
}

// ── make_tracker_mutation_ports against a REAL tracker (#2146 batch B, CA-1/UP-11) ───────────
// test_execution_cancel_rerun_twins.cpp drives the shared sequence against a fake store; these
// cases pin the adapter itself, so a regression in how the ports bind the tracker (an unchecked
// read, a string-matched error) is caught where it is made.

namespace {

struct MutationAudit {
    std::vector<std::pair<std::string, std::string>> rows; // {result, target}
    ExecutionMutationAuditFn fn() {
        return [this](const std::string&, const std::string& result, const std::string& target,
                      const std::string&) {
            rows.emplace_back(result, target);
            return true;
        };
    }
};

ExecutionMutationRequest mutation_req(ExecutionMutation what, const std::string& id,
                                      bool failed_only = false) {
    ExecutionMutationRequest r;
    r.what = what;
    r.execution_id = id;
    r.username = "operator";
    r.failed_only = failed_only;
    return r;
}

} // namespace

TEST_CASE("make_tracker_mutation_ports: a null tracker yields unwired ports",
          "[execution_tracker][mutation][2146]") {
    CHECK_FALSE(make_tracker_mutation_ports(nullptr).wired());
}

TEST_CASE("make_tracker_mutation_ports: cancel of a live row, a finished row and a missing row",
          "[pg][execution_tracker][mutation][2146]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    const auto ports = make_tracker_mutation_ports(&tracker);
    REQUIRE(ports.wired());

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());

    CHECK(ports.mark_cancelled(*id, "operator") == ExecutionTracker::MarkCancelledOutcome::kCancelled);
    auto after = tracker.get_execution(*id);
    REQUIRE(after.has_value());
    CHECK(after->status == "cancelled");

    // Already terminal: a no-op, not a failure.
    CHECK(ports.mark_cancelled(*id, "operator") == ExecutionTracker::MarkCancelledOutcome::kNoOp);
    // Missing: also a no-op at the port (the not-found decision is the sequence's, made on the
    // checked read before the effect).
    CHECK(ports.mark_cancelled("no-such-execution", "operator") ==
          ExecutionTracker::MarkCancelledOutcome::kNoOp);

    SECTION("end to end through apply_execution_mutation") {
        auto live = tracker.create_execution(make_execution());
        REQUIRE(live.has_value());
        MutationAudit audit;
        auto done = apply_execution_mutation(ports, mutation_req(ExecutionMutation::kCancel, *live),
                                             audit.fn());
        CHECK(done.status == ExecutionMutationStatus::kDone);
        auto again = apply_execution_mutation(ports, mutation_req(ExecutionMutation::kCancel, *live),
                                              audit.fn());
        CHECK(again.status == ExecutionMutationStatus::kAlreadyFinished);
        auto missing = apply_execution_mutation(
            ports, mutation_req(ExecutionMutation::kCancel, "no-such-execution"), audit.fn());
        CHECK(missing.status == ExecutionMutationStatus::kNotFound);
    }
}

TEST_CASE("make_tracker_mutation_ports: rerun of an existing and a missing original",
          "[pg][execution_tracker][mutation][2146]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    const auto ports = make_tracker_mutation_ports(&tracker);
    REQUIRE(ports.wired());

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    for (const auto& [agent, status] : {std::pair{"a1", "success"}, std::pair{"a2", "failure"},
                                        std::pair{"a3", "timeout"}}) {
        AgentExecStatus s;
        s.agent_id = agent;
        s.status = status;
        tracker.update_agent_status(*id, s);
    }

    SECTION("existing original, all devices") {
        auto rerun = ports.create_rerun(*id, "operator", false);
        REQUIRE(rerun.has_value());
        auto row = tracker.get_execution(*rerun);
        REQUIRE(row.has_value());
        CHECK(row->rerun_of == *id);
        CHECK(row->parent_id == *id);
        CHECK(row->status == "pending");
        CHECK(row->dispatched_by == "operator");
    }
    SECTION("existing original, failed_only counts the failed and timed-out devices") {
        auto rerun = ports.create_rerun(*id, "operator", true);
        REQUIRE(rerun.has_value());
        auto row = tracker.get_execution(*rerun);
        REQUIRE(row.has_value());
        CHECK(row->agents_targeted == 2);
    }
    SECTION("missing original is kOriginalNotFound, not an unavailable store") {
        auto rerun = ports.create_rerun("no-such-execution", "operator", false);
        REQUIRE_FALSE(rerun.has_value());
        CHECK(rerun.error() == ExecutionTracker::RerunError::kOriginalNotFound);
    }
    SECTION("end to end through apply_execution_mutation") {
        MutationAudit audit;
        auto done = apply_execution_mutation(
            ports, mutation_req(ExecutionMutation::kRerun, *id, /*failed_only=*/true), audit.fn());
        CHECK(done.status == ExecutionMutationStatus::kDone);
        CHECK_FALSE(done.new_execution_id.empty());
        auto missing = apply_execution_mutation(
            ports, mutation_req(ExecutionMutation::kRerun, "no-such-execution"), audit.fn());
        CHECK(missing.status == ExecutionMutationStatus::kNotFound);
    }
}

TEST_CASE("make_tracker_mutation_ports: a rerun whose read DEGRADES is unavailable, never "
          "not-found, and creates no record (CA-1/UP-11)",
          "[pg][execution_tracker][mutation][2146]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    const auto ports = make_tracker_mutation_ports(&tracker);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    const auto count_rows = [&] { return tracker.query_executions(ExecutionQuery{}).size(); };
    const auto before = count_rows();
    REQUIRE(before == 1);

    {
        // Exhaust the pool so the tracker's bounded acquire gives up: the original EXISTS, but
        // it cannot be read. size == 4 in the fixture.
        std::vector<pg::PgPool::Lease> held;
        for (int i = 0; i < 4; ++i) {
            auto lease = tracker_bundle.pool().acquire();
            REQUIRE(lease);
            held.push_back(std::move(lease));
        }
        for (const bool failed_only : {false, true}) {
            auto rerun = ports.create_rerun(*id, "operator", failed_only);
            REQUIRE_FALSE(rerun.has_value());
            CHECK(rerun.error() == ExecutionTracker::RerunError::kStoreDegraded);
        }
        // The shared sequence's own admission read degrades first (also a fail-closed 503 path).
        MutationAudit audit;
        auto out = apply_execution_mutation(
            ports, mutation_req(ExecutionMutation::kRerun, *id), audit.fn());
        CHECK(out.status == ExecutionMutationStatus::kStoreDegraded);
    }

    // Released: nothing was created while degraded, and the same call now succeeds, proving the
    // earlier failure was the read and not an absent original.
    CHECK(count_rows() == before);
    auto rerun = ports.create_rerun(*id, "operator", false);
    CHECK(rerun.has_value());
}

TEST_CASE("make_tracker_mutation_ports: a failed_only rerun whose SECOND read (the per-device "
          "statuses) fails after the original read succeeded is unavailable and creates no record",
          "[pg][execution_tracker][mutation][2146]") {
    yuzu::test::ExecutionTrackerPg tracker_bundle;
    ExecutionTracker& tracker = *tracker_bundle;
    const auto ports = make_tracker_mutation_ports(&tracker);

    auto id = tracker.create_execution(make_execution());
    REQUIRE(id.has_value());
    AgentExecStatus failed;
    failed.agent_id = "a1";
    failed.status = "failure";
    tracker.update_agent_status(*id, failed);
    const auto count_rows = [&] { return tracker.query_executions(ExecutionQuery{}).size(); };
    const auto before = count_rows();
    REQUIRE(before == 1);

    // Break ONLY what the per-device status read selects. The original-row read (get_execution_
    // checked) subselects `error_detail` from the same table and does not touch this column, so it
    // still succeeds and the failure lands on the second read in create_rerun_checked.
    {
        auto lease = tracker_bundle.pool().acquire();
        REQUIRE(lease);
        auto drop = pg::exec_params(
            lease.get(),
            "ALTER TABLE execution_tracker.agent_exec_status DROP COLUMN plugin_result_status",
            std::vector<std::string>{});
        REQUIRE(drop.status() == PGRES_COMMAND_OK);
    }

    // Control: the original reads, and a full (not failed_only) rerun does not need the status
    // table, so this proves the first read is healthy. It is the one record created below.
    auto full = ports.create_rerun(*id, "operator", false);
    CHECK(full.has_value());
    CHECK(count_rows() == before + 1);

    // The failed_only rerun cannot size its record: unavailable, never "0 failed devices", and
    // no record is created (an unchecked second read would create an empty one and succeed).
    auto rerun = ports.create_rerun(*id, "operator", true);
    REQUIRE_FALSE(rerun.has_value());
    CHECK(rerun.error() == ExecutionTracker::RerunError::kStoreDegraded);
    CHECK(count_rows() == before + 1);

    // Through the shared sequence: a 503-class outcome, not a success and not a not-found.
    MutationAudit audit;
    auto out = apply_execution_mutation(
        ports, mutation_req(ExecutionMutation::kRerun, *id, /*failed_only=*/true), audit.fn());
    CHECK(out.status != ExecutionMutationStatus::kDone);
    CHECK(out.status != ExecutionMutationStatus::kNotFound);
    CHECK(count_rows() == before + 1);
}

TEST_CASE("make_tracker_mutation_ports: a CLOSED tracker degrades every port",
          "[execution_tracker][mutation][2146]") {
    pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                            .size = 1,
                            .connect_timeout_s = 1}};
    REQUIRE(unreachable.valid());
    ExecutionTracker closed(unreachable);
    REQUIRE_FALSE(closed.is_open());
    const auto ports = make_tracker_mutation_ports(&closed);
    REQUIRE(ports.wired());

    CHECK_FALSE(ports.get_execution("exec-1").has_value());
    CHECK_FALSE(ports.get_statuses("exec-1").has_value());
    CHECK(ports.mark_cancelled("exec-1", "operator") ==
          ExecutionTracker::MarkCancelledOutcome::kFailed);
    for (const bool failed_only : {false, true}) {
        auto rerun = ports.create_rerun("exec-1", "operator", failed_only);
        REQUIRE_FALSE(rerun.has_value());
        CHECK(rerun.error() == ExecutionTracker::RerunError::kStoreDegraded);
    }
    MutationAudit audit;
    CHECK(apply_execution_mutation(ports, mutation_req(ExecutionMutation::kRerun, "exec-1"),
                                   audit.fn())
              .status == ExecutionMutationStatus::kStoreDegraded);
    CHECK(audit.rows.empty()); // the admission read failed before any row
}

// WP07 gate-8 UP1 (independent evidence, not a fix): rows the REST handlers re-dump with a strict
// nlohmann dump() carry text from PG TEXT columns. Show that invalid UTF-8 cannot become a stored
// column value (the database encoding rejects it), so those dumps cannot throw on it, including
// the tracker's `error_detail` (which the writer only NUL-guards). The agent path is also
// already clean upstream: error_detail arrives in a proto3 `string`, which the server parses as
// UTF-8-or-reject.
TEST_CASE("ExecutionTracker: invalid UTF-8 never becomes a stored error_detail (strict dump safe)",
          "[pg][execution_tracker][utf8]") {
    YUZU_REQUIRE_PG_DB(db);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto enc = yuzu::server::pg::exec_params(lease.get(), "SHOW server_encoding",
                                                  std::vector<std::string>{});
        REQUIRE(enc.status() == PGRES_TUPLES_OK);
        INFO("server_encoding = " << PQgetvalue(enc.get(), 0, 0));
        CHECK(std::string(PQgetvalue(enc.get(), 0, 0)) == "UTF8");
    }
    ExecutionTracker tracker{pool};
    REQUIRE(tracker.is_open());
    auto exec = make_execution();
    exec.agents_targeted = 1;
    auto id = tracker.create_execution(exec);
    REQUIRE(id.has_value());

    // Control: a valid write must land, so an empty result below can only mean the invalid write
    // was refused (never "the harness stored nothing").
    AgentExecStatus ok_row;
    ok_row.agent_id = "agent-valid";
    ok_row.status = "failure";
    ok_row.error_detail = "plain ascii detail";
    REQUIRE(tracker.update_agent_status(*id, ok_row));

    AgentExecStatus s;
    s.agent_id = "agent-utf8";
    s.status = "failure";
    s.error_detail = std::string("bad\xff") + "byte";
    const bool accepted = tracker.update_agent_status(*id, s);

    std::size_t seen_valid = 0, seen_utf8 = 0;
    for (const auto& a : tracker.get_agent_statuses(*id)) {
        // Whatever is stored must be strict-dump safe.
        CHECK_NOTHROW((void)nlohmann::json(a.error_detail).dump());
        CHECK(a.error_detail.find('\xff') == std::string::npos);
        seen_valid += a.agent_id == "agent-valid";
        seen_utf8 += a.agent_id == "agent-utf8";
    }
    CHECK(seen_valid == 1);                 // the loop body ran for the control row
    CHECK(seen_utf8 == (accepted ? 1u : 0u)); // refused write => no row; accepted => stored clean
}

// ── #2673: per-target coverage and the response-deadline sweep ───────────────
//
// The sweep reads command_outbox_store.outbox, so these use the two-schema fixture above.

namespace {

std::string recorded_run(ExecutionTracker& t, const std::vector<std::string>& contacted,
                         const std::vector<std::string>& offline = {}) {
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());
    std::vector<DispatchTarget> targets;
    for (const auto& a : contacted)
        targets.push_back({a, TargetDisposition::Contacted});
    for (const auto& a : offline)
        targets.push_back({a, TargetDisposition::Offline});
    REQUIRE(t.record_dispatch_targets(*id, targets, /*connected_only=*/false));
    REQUIRE(t.set_agents_targeted(*id, static_cast<int>(contacted.size())));
    return *id;
}

void report(ExecutionTracker& t, const std::string& id, const std::string& agent,
            const std::string& status) {
    AgentExecStatus s;
    s.agent_id = agent;
    s.status = status;
    s.completed_at = status == "running" ? 0 : 1;
    REQUIRE(t.update_agent_status(id, s));
}

ExecutionCoverage coverage_of(const ExecutionTracker& t, const std::string& id) {
    auto c = t.get_coverage_checked(id);
    REQUIRE(c.has_value());
    return *c;
}

std::string status_of(const ExecutionTracker& t, const std::string& id) {
    auto e = t.get_execution(id);
    REQUIRE(e.has_value());
    return e->status;
}

void sql(pg::PgPool& pool, const std::string& statement,
         const std::vector<std::string>& params = {}) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = pg::exec_params(lease.get(), statement.c_str(), params);
    INFO(PQresultErrorMessage(res.get()));
    REQUIRE(res.status() == PGRES_COMMAND_OK);
}

// Ends the sweep's hold, as if it had been served.
void release_hold(pg::PgPool& pool) {
    sql(pool, "UPDATE execution_tracker.reap_meta SET value = '0' "
              "WHERE key = 'target_deadline_hold'");
}

// Moves one run's deadline and every signal on it into the past.
void expire(pg::PgPool& pool, const std::string& id) {
    sql(pool, "UPDATE execution_tracker.executions SET deadline_at = deadline_at - 100000 "
              "WHERE id = $1", {id});
    sql(pool, "UPDATE execution_tracker.execution_target SET last_signal_at = "
              "GREATEST(last_signal_at - 100000, 0) WHERE execution_id = $1", {id});
}

} // namespace

TEST_CASE("ExecutionTracker coverage: succeeded needs every intended agent to succeed",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();

    const auto clean = recorded_run(t, {"a", "b"});
    report(t, clean, "a", "success");
    CHECK(status_of(t, clean) == "running");
    report(t, clean, "b", "success");
    CHECK(status_of(t, clean) == "succeeded");

    // The same answers with one intended agent offline is finished, not succeeded.
    const auto partial = recorded_run(t, {"a", "b"}, {"c"});
    report(t, partial, "a", "success");
    report(t, partial, "b", "success");
    CHECK(status_of(t, partial) == "completed");
    const auto c = coverage_of(t, partial);
    CHECK(c.recorded);
    CHECK(c.intended == 3);
    CHECK(c.contacted == 2);
    CHECK(c.responded == 2);
    CHECK(c.offline == 1);
    CHECK(c.pending == 0);
}

TEST_CASE("ExecutionTracker coverage: the first final result stands",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a", "b"});

    report(t, id, "a", "success");
    report(t, id, "a", "failure"); // a second, different final frame
    report(t, id, "a", "running"); // and a stale keepalive
    const auto rows = t.get_agent_statuses(id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].status == "success");
    const auto c = coverage_of(t, id);
    CHECK(c.responded == 1);
    CHECK(c.failed == 0);
    CHECK(c.pending == 1);
}

TEST_CASE("ExecutionTracker coverage: an agent outside the intended set counts for nothing",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a"});

    report(t, id, "stranger", "success");
    CHECK(status_of(t, id) == "running");
    CHECK(t.get_execution(id)->agents_responded == 0);
    const auto c = coverage_of(t, id);
    CHECK(c.intended == 1);
    CHECK(c.pending == 1);
}

TEST_CASE("ExecutionTracker coverage: a reply that beats the target record is reconciled",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());

    report(t, *id, "a", "success");
    REQUIRE(t.record_dispatch_targets(*id, {{"a", TargetDisposition::Contacted}}, false));
    REQUIRE(t.set_agents_targeted(*id, 1));
    t.refresh_counts(*id);
    CHECK(status_of(t, *id) == "succeeded");
    CHECK(coverage_of(t, *id).responded == 1);
}

TEST_CASE("ExecutionTracker coverage: recording alone settles replies that came first and "
          "finishes the run",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(t.set_agents_targeted(*id, 3));
    report(t, *id, "a", "success");
    report(t, *id, "b", "success");
    CHECK(status_of(t, *id) == "running");

    // No later reply and no explicit recount: the record itself must settle both early rows.
    REQUIRE(t.record_dispatch_targets(*id,
                                      {{"a", TargetDisposition::Contacted},
                                       {"b", TargetDisposition::Contacted},
                                       {"c", TargetDisposition::Contacted}},
                                      false));
    CHECK(coverage_of(t, *id).responded == 2);
    CHECK(coverage_of(t, *id).pending == 1);
    CHECK(t.get_execution(*id)->agents_responded == 2);
    CHECK(status_of(t, *id) == "running");

    report(t, *id, "c", "success");
    CHECK(status_of(t, *id) == "succeeded");
}

TEST_CASE("ExecutionTracker coverage: when every reply beats the record, the record finishes the "
          "run by itself",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto exec = make_execution();
    exec.expects_targets = true; // so the early replies alone cannot read `succeeded`
    auto id = t.create_execution(exec);
    REQUIRE(id.has_value());
    report(t, *id, "a", "success");
    report(t, *id, "b", "success");
    REQUIRE(t.record_dispatch_targets(
        *id, {{"a", TargetDisposition::Contacted}, {"b", TargetDisposition::Contacted}}, false));
    CHECK(coverage_of(t, *id).pending == 0);
    // The dispatcher writes the count afterwards, then recounts.
    REQUIRE(t.set_agents_targeted(*id, 2));
    t.refresh_counts(*id);
    CHECK(status_of(t, *id) == "succeeded");
}

TEST_CASE("ExecutionTracker coverage: a later record raises a target to contacted, never lowers it",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());

    REQUIRE(t.record_dispatch_targets(
        *id, {{"a", TargetDisposition::Offline}, {"b", TargetDisposition::Contacted}}, false));
    REQUIRE(t.record_dispatch_targets(
        *id, {{"a", TargetDisposition::Contacted}, {"b", TargetDisposition::Offline}}, true));
    const auto c = coverage_of(t, *id);
    CHECK(c.contacted == 2);
    CHECK(c.offline == 0);
    CHECK(c.connected_only);

    // A run with no execution row (the side-channel correlation ids) records nothing, cleanly.
    CHECK(t.record_dispatch_targets("preflight-x-y", {{"a", TargetDisposition::Contacted}}, false));
    CHECK_FALSE(coverage_of(t, "preflight-x-y").recorded);
}

TEST_CASE("ExecutionTracker coverage: unrecorded and partly recorded runs keep the count-only rule",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();

    auto plain = t.create_execution(make_execution());
    REQUIRE(plain.has_value());
    REQUIRE(t.set_agents_targeted(*plain, 1));
    report(t, *plain, "a", "success");
    CHECK(status_of(t, *plain) == "succeeded");
    CHECK_FALSE(coverage_of(t, *plain).recorded);

    // Fewer recorded than dispatch reached: the record cannot finish the run early.
    auto partial = t.create_execution(make_execution());
    REQUIRE(partial.has_value());
    REQUIRE(t.record_dispatch_targets(*partial, {{"a", TargetDisposition::Contacted}}, false));
    REQUIRE(t.set_agents_targeted(*partial, 2));
    report(t, *partial, "a", "success");
    CHECK(status_of(t, *partial) == "running");
    CHECK_FALSE(coverage_of(t, *partial).recorded);
}

TEST_CASE("ExecutionTracker coverage: counts honour the visible-agent filter",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a", "b"}, {"c"});
    report(t, id, "b", "failure");

    auto seen = t.get_coverage_checked(id, std::vector<std::string>{"a"});
    REQUIRE(seen.has_value());
    CHECK(seen->intended == 1);
    CHECK(seen->failed == 0);
    CHECK(seen->offline == 0);
    auto none = t.get_coverage_checked(id, std::vector<std::string>{});
    REQUIRE(none.has_value());
    CHECK(none->intended == 0);
}

TEST_CASE("ExecutionTracker sweep: a silent target times out and a late answer changes nothing",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a", "b"});
    report(t, id, "a", "success");

    // Before the deadline the pass does nothing.
    auto early = t.sweep_response_deadlines();
    REQUIRE(early.has_value());
    CHECK(early->timed_out_targets == 0);
    CHECK(status_of(t, id) == "running");

    expire(db.pool(), id);
    auto swept = t.sweep_response_deadlines();
    REQUIRE(swept.has_value());
    CHECK(swept->timed_out_targets == 1);
    CHECK(swept->execution_ids == std::vector<std::string>{id});
    CHECK(status_of(t, id) == "completed");

    report(t, id, "b", "success");
    CHECK(status_of(t, id) == "completed");
    CHECK(t.get_execution(id)->agents_failure == 1);
    const auto c = coverage_of(t, id);
    CHECK(c.timed_out == 1);
    CHECK(c.late == 1);
    CHECK(c.responded == 1);
}

TEST_CASE("ExecutionTracker: #3844 a deadline sweep whose commit was reported failed "
          "is still published by the poll",
          "[pg][execution_tracker][coverage][outbox]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a"});
    expire(db.pool(), id);
    ExecutionEventBus bus;
    t.set_event_bus(&bus); // after the setup, so the bus sees only the sweep's events

    t.report_commits_as_failed_for_test(1);
    auto swept = t.sweep_response_deadlines();
    REQUIRE(swept.has_value());
    CHECK(swept->failed_runs == 1);
    CHECK(bus.snapshot(id).empty());

    poll_until(t, bus, id, 1);
    auto snap = bus.snapshot(id);
    REQUIRE(snap.size() == 1);
    CHECK(snap[0].event_type == "execution-completed");
}

TEST_CASE("ExecutionTracker sweep: a recent running signal keeps a target pending",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a"});
    expire(db.pool(), id);
    report(t, id, "a", "running"); // the agent's keepalive

    auto swept = t.sweep_response_deadlines();
    REQUIRE(swept.has_value());
    CHECK(swept->timed_out_targets == 0);
    CHECK(coverage_of(t, id).pending == 1);
}

TEST_CASE("ExecutionTracker sweep: a run the outbox still owns is left alone",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a"});
    expire(db.pool(), id);
    insert_outbox_row(db.pool(), "occ-2673", id, "pending");

    auto swept = t.sweep_response_deadlines();
    REQUIRE(swept.has_value());
    CHECK(swept->timed_out_targets == 0);
    CHECK(status_of(t, id) == "running");
}

TEST_CASE("ExecutionTracker sweep: an implausible clock reading is accepted only once it has "
          "persisted, and then still waits",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a"});
    expire(db.pool(), id);
    sql(db.pool(), "INSERT INTO execution_tracker.reap_meta (key, value) VALUES "
                   "('target_deadline_anchor', "
                   "(extract(epoch FROM now())::bigint - 86400)::text)");

    for (int pass = 0; pass < 2; ++pass) { // a quick repeat is not persistence
        auto declined = t.sweep_response_deadlines();
        REQUIRE(declined.has_value());
        CHECK(declined->clock_anomaly);
        CHECK(status_of(t, id) == "running");
    }

    // As if the same shifted clock had been seen for longer than the persistence window.
    sql(db.pool(), "UPDATE execution_tracker.reap_meta SET value = 'forward:' || "
                   "(extract(epoch FROM now())::bigint - 700)::text || ':' || "
                   "(extract(epoch FROM now())::bigint - 30)::text "
                   "WHERE key = 'target_deadline_declined'");
    auto accepted = t.sweep_response_deadlines();
    REQUIRE(accepted.has_value());
    CHECK_FALSE(accepted->clock_anomaly);
    CHECK(accepted->held);
    CHECK(status_of(t, id) == "running");

    release_hold(db.pool());
    auto swept = t.sweep_response_deadlines();
    REQUIRE(swept.has_value());
    CHECK(swept->timed_out_targets == 1);
    CHECK(status_of(t, id) == "completed");
}

TEST_CASE("ExecutionTracker sweep: missed passes hold expiry back before anything times out",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a"});
    REQUIRE(t.sweep_response_deadlines().has_value()); // an ordinary pass sets the anchor
    expire(db.pool(), id);
    // The last pass was five minutes ago: the server or database was away.
    sql(db.pool(), "UPDATE execution_tracker.reap_meta SET value = "
                   "(extract(epoch FROM now())::bigint - 300)::text "
                   "WHERE key = 'target_deadline_anchor'");

    for (int pass = 0; pass < 2; ++pass) {
        auto held = t.sweep_response_deadlines();
        REQUIRE(held.has_value());
        CHECK(held->held);
        CHECK(held->timed_out_targets == 0);
    }
    release_hold(db.pool());
    auto swept = t.sweep_response_deadlines();
    REQUIRE(swept.has_value());
    CHECK(swept->timed_out_targets == 1);
    REQUIRE(swept->runs.size() == 1);
    CHECK(swept->runs[0].finished_status == "completed");
}

TEST_CASE("ExecutionTracker coverage: any device that did not succeed keeps the run from "
          "succeeded",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    for (const char* answer : {"failure", "timeout", "rejected"}) {
        INFO(answer);
        const auto id = recorded_run(t, {"a", "b"});
        report(t, id, "a", answer);
        report(t, id, "b", "success");
        CHECK(status_of(t, id) == "completed");
        CHECK(coverage_of(t, id).failed == 1);
    }
}

TEST_CASE("ExecutionTracker coverage: a recount waits for the run and then counts everything "
          "committed by then",
          "[pg][execution_tracker][coverage][concurrency]") {
    StuckExecPg db;
    auto& t = db.tracker();
    // Deterministic form of "two last replies overlap": the test holds the run row, lets reply
    // `a`'s recount reach it, then commits a failure from `b` before letting go. A recount that
    // counted or decided from anything read before the lock finishes the run `succeeded`, or
    // stores counts without `b`.
    for (const bool saved_list : {true, false}) {
        INFO("saved list " << saved_list);
        std::string id;
        if (saved_list) {
            id = recorded_run(t, {"a", "b"});
        } else {
            auto created = t.create_execution(make_execution());
            REQUIRE(created.has_value());
            id = *created;
            REQUIRE(t.set_agents_targeted(id, 2));
        }
        auto holder = db.pool().acquire();
        REQUIRE(holder);
        const auto run = [&](const std::string& statement) {
            auto res = pg::exec_params(holder.get(), statement.c_str(), std::vector<std::string>{});
            INFO(PQresultErrorMessage(res.get()));
            REQUIRE((res.status() == PGRES_COMMAND_OK || res.status() == PGRES_TUPLES_OK));
        };
        run("BEGIN");
        run("SELECT 1 FROM execution_tracker.executions WHERE id = '" + id + "' FOR UPDATE");
        bool wrote = false;
        std::thread reply([&] {
            AgentExecStatus s;
            s.agent_id = "a";
            s.status = "success";
            s.completed_at = 1;
            wrote = t.update_agent_status(id, s);
        });
        // Wait until that recount is blocked on a lock in this database.
        bool blocked = false;
        for (int i = 0; i < 400 && !blocked; ++i) {
            auto probe = db.pool().acquire();
            REQUIRE(probe);
            auto res = pg::exec_params(
                probe.get(),
                "SELECT 1 FROM pg_stat_activity WHERE datname = current_database() "
                "AND wait_event_type = 'Lock'",
                std::vector<std::string>{});
            blocked = res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) > 0;
            if (!blocked)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        run("INSERT INTO execution_tracker.agent_exec_status (execution_id, agent_id, status, "
            "completed_at) VALUES ('" + id + "', 'b', 'failure', 1)");
        run("UPDATE execution_tracker.execution_target SET outcome = 'failure' "
            "WHERE execution_id = '" + id + "' AND agent_id = 'b'");
        run("COMMIT");
        reply.join();
        CHECK(blocked);
        CHECK(wrote);
        CHECK(status_of(t, id) == "completed");
        const auto e = t.get_execution(id);
        REQUIRE(e.has_value());
        CHECK(e->agents_success == 1);
        CHECK(e->agents_failure == 1);
    }
}

TEST_CASE("ExecutionTracker coverage: a later send cannot make an unsaved earlier one count as "
          "complete",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto exec = make_execution();
    exec.expects_targets = true;
    auto id = t.create_execution(exec);
    REQUIRE(id.has_value());

    SECTION("the first list was never saved") {
        REQUIRE(t.mark_targets_expected(*id)); // attempt one: its record fails
        REQUIRE(t.mark_targets_expected(*id)); // attempt two (a re-drive)
        REQUIRE(t.record_dispatch_targets(*id, {{"a", TargetDisposition::Contacted}}, false));
        REQUIRE(t.set_agents_targeted(*id, 1));
        report(t, *id, "a", "success");
        CHECK(status_of(t, *id) == "completed");
        CHECK_FALSE(coverage_of(t, *id).recorded);
    }
    SECTION("a later send that reaches nobody does not lose a saved list") {
        REQUIRE(t.mark_targets_expected(*id));
        REQUIRE(t.record_dispatch_targets(*id, {{"a", TargetDisposition::Contacted}}, false));
        REQUIRE(t.mark_targets_expected(*id));
        REQUIRE(t.close_empty_attempt(*id));
        REQUIRE(t.set_agents_targeted(*id, 1));
        report(t, *id, "a", "success");
        CHECK(status_of(t, *id) == "succeeded");
        CHECK(coverage_of(t, *id).recorded);
    }
    SECTION("closing a later empty send does not forgive an earlier unsaved one") {
        REQUIRE(t.mark_targets_expected(*id)); // never saved, never closed: it threw
        REQUIRE(t.mark_targets_expected(*id));
        REQUIRE(t.close_empty_attempt(*id));
        REQUIRE(t.mark_targets_expected(*id));
        REQUIRE(t.record_dispatch_targets(*id, {{"a", TargetDisposition::Contacted}}, false));
        REQUIRE(t.set_agents_targeted(*id, 1));
        report(t, *id, "a", "success");
        CHECK(status_of(t, *id) == "completed");
        CHECK_FALSE(coverage_of(t, *id).recorded);
    }
    SECTION("a run that finishes while a later send is still open reads completed") {
        // The safe direction: until that send ends, the saved list may not be the whole list.
        REQUIRE(t.mark_targets_expected(*id));
        REQUIRE(t.record_dispatch_targets(*id, {{"a", TargetDisposition::Contacted}}, false));
        REQUIRE(t.set_agents_targeted(*id, 1));
        REQUIRE(t.mark_targets_expected(*id));
        report(t, *id, "a", "success");
        CHECK(status_of(t, *id) == "completed");
        REQUIRE(t.close_empty_attempt(*id));
        CHECK(status_of(t, *id) == "completed");
    }
}

TEST_CASE("ExecutionTracker coverage: a partial list still counts what the server decided",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(t.record_dispatch_targets(
        *id, {{"a", TargetDisposition::Contacted}, {"b", TargetDisposition::Contacted}}, true,
        /*complete=*/false));
    REQUIRE(t.set_agents_targeted(*id, 2));
    report(t, *id, "a", "success");
    expire(db.pool(), *id);
    REQUIRE(t.sweep_response_deadlines().has_value());
    CHECK(status_of(t, *id) == "completed");
    CHECK(t.get_execution(*id)->agents_failure == 1);
    auto rerun = t.create_rerun_checked(*id, "admin", /*failed_only=*/true);
    REQUIRE(rerun.has_value());
    CHECK(t.get_execution(*rerun)->agents_targeted == 1);
}

TEST_CASE("ExecutionTracker coverage: a record that arrives after the run finished keeps its "
          "counts",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(t.set_agents_targeted(*id, 2));
    report(t, *id, "a", "success");
    REQUIRE(t.mark_cancelled(*id, "admin"));
    // Refuse every write to the run after the record's own, so the recount that follows it
    // cannot put back counts the record wiped.
    sql(db.pool(), "CREATE FUNCTION public.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql "
                   "AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$");
    sql(db.pool(), "CREATE TRIGGER yuzu_test_refuse BEFORE UPDATE ON "
                   "execution_tracker.executions FOR EACH ROW "
                   "WHEN (OLD.targets_state = 'recorded') "
                   "EXECUTE FUNCTION public.yuzu_test_refuse()");
    REQUIRE(t.record_dispatch_targets(
        *id, {{"a", TargetDisposition::Contacted}, {"b", TargetDisposition::Contacted}}, false));
    CHECK(status_of(t, *id) == "cancelled");
    CHECK(t.get_execution(*id)->agents_success == 1);
}

TEST_CASE("ExecutionTracker sweep: one run that cannot be swept does not hold back the others",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto bad = recorded_run(t, {"a"});
    const auto good = recorded_run(t, {"a"});
    expire(db.pool(), bad);
    expire(db.pool(), good);
    sql(db.pool(), "UPDATE execution_tracker.executions SET deadline_at = deadline_at - 1000 "
                   "WHERE id = $1", {bad}); // swept first
    sql(db.pool(), "CREATE FUNCTION public.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql "
                   "AS $$ BEGIN IF OLD.execution_id = '" + bad +
                   "' THEN RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$");
    sql(db.pool(), "CREATE TRIGGER yuzu_test_refuse BEFORE UPDATE ON "
                   "execution_tracker.execution_target FOR EACH ROW "
                   "EXECUTE FUNCTION public.yuzu_test_refuse()");

    for (int pass = 0; pass < 2; ++pass) {
        auto swept = t.sweep_response_deadlines();
        REQUIRE(swept.has_value());
        CHECK(swept->failed_runs == 1);
    }
    CHECK(status_of(t, good) == "completed");
    CHECK(status_of(t, bad) == "running");
}

TEST_CASE("ExecutionTracker sweep: failed runs are retried least recently attempted first",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto first = recorded_run(t, {"a"});
    const auto second = recorded_run(t, {"a"});
    expire(db.pool(), first);
    expire(db.pool(), second);
    sql(db.pool(), "UPDATE execution_tracker.executions SET deadline_at = deadline_at - 1000 "
                   "WHERE id = $1", {first}); // the earlier deadline
    const auto refuse = [&](const std::string& condition) {
        sql(db.pool(), "CREATE OR REPLACE FUNCTION public.yuzu_test_refuse() RETURNS trigger "
                       "LANGUAGE plpgsql AS $$ BEGIN IF " + condition +
                       " THEN RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$");
    };
    refuse("true");
    sql(db.pool(), "CREATE TRIGGER yuzu_test_refuse BEFORE UPDATE ON "
                   "execution_tracker.execution_target FOR EACH ROW "
                   "EXECUTE FUNCTION public.yuzu_test_refuse()");
    // A pass with room for exactly one run.
    const auto one_run = [&] {
        int asked = 0;
        auto swept = t.sweep_response_deadlines([&] { return asked++ > 0; });
        REQUIRE(swept.has_value());
    };
    REQUIRE(t.sweep_response_deadlines().has_value()); // both fail
    one_run();                                         // `first` fails again
    refuse("OLD.execution_id = '" + first + "'");      // only `first` stays broken
    one_run();
    CHECK(status_of(t, second) == "completed");
    CHECK(status_of(t, first) == "running");
}

TEST_CASE("ExecutionTracker coverage: a reply does not queue behind a running recount, and the "
          "recount still counts it",
          "[pg][execution_tracker][coverage][concurrency]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a", "b"});
    auto holder = db.pool().acquire();
    REQUIRE(holder);
    const auto run = [&](const std::string& statement) {
        auto res = pg::exec_params(holder.get(), statement.c_str(), std::vector<std::string>{});
        INFO(PQresultErrorMessage(res.get()));
        REQUIRE((res.status() == PGRES_COMMAND_OK || res.status() == PGRES_TUPLES_OK));
    };
    // Hold the first recount AFTER it has counted and before it writes: the trigger waits on a
    // lock this connection owns. Only a further recount can then see `b`.
    sql(db.pool(), "CREATE FUNCTION public.yuzu_test_gate() RETURNS trigger LANGUAGE plpgsql "
                   "AS $$ BEGIN PERFORM pg_advisory_xact_lock(2673); RETURN NEW; END $$");
    sql(db.pool(), "CREATE TRIGGER yuzu_test_gate BEFORE UPDATE ON execution_tracker.executions "
                   "FOR EACH ROW EXECUTE FUNCTION public.yuzu_test_gate()");
    run("BEGIN");
    run("SELECT pg_advisory_xact_lock(2673)");
    const auto success = [&](const std::string& agent) {
        AgentExecStatus s;
        s.agent_id = agent;
        s.status = "success";
        s.completed_at = 1;
        return t.update_agent_status(id, s);
    };
    const auto lock_waiters = [&] {
        auto probe = db.pool().acquire();
        REQUIRE(probe);
        auto res = pg::exec_params(probe.get(),
                                   "SELECT 1 FROM pg_stat_activity WHERE datname = "
                                   "current_database() AND wait_event_type = 'Lock'",
                                   std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        return PQntuples(res.get());
    };
    std::atomic<bool> first_ok{false};
    std::atomic<bool> second_ok{false};
    std::atomic<bool> second_done{false};
    // jthread: a failing REQUIRE joins instead of terminating the test binary.
    std::jthread first([&] { first_ok = success("a"); });
    for (int i = 0; i < 400 && lock_waiters() == 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    CHECK(lock_waiters() == 1);
    std::jthread second([&] {
        second_ok = success("b");
        second_done = true;
    });
    for (int i = 0; i < 150 && !second_done; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    CHECK(second_done.load()); // returned while the first recount is still held
    run("COMMIT");
    first.join();
    second.join();
    CHECK(first_ok.load());
    CHECK(second_ok.load());
    CHECK(status_of(t, id) == "succeeded");
    CHECK(t.get_execution(id)->agents_success == 2);
}

TEST_CASE("recount coalescer: one runner per run, and every reply gets a later recount",
          "[execution_tracker][coverage]") {
    RecountCoalescer c;
    auto turn = c.join("run", "a");
    REQUIRE(turn.has_value());
    CHECK(turn->agents == std::vector<std::string>{"a"});
    CHECK_FALSE(c.join("run", "b").has_value());
    CHECK(c.join("other", "z").has_value());
    REQUIRE(c.next(*turn));
    CHECK(turn->agents == std::vector<std::string>{"b"});
    CHECK_FALSE(c.next(*turn));
    CHECK(c.join("run", "c").has_value()); // released
}

TEST_CASE("recount coalescer: a runner under constant traffic is relieved after a few rounds",
          "[execution_tracker][coverage]") {
    RecountCoalescer c;
    auto first = c.join("run", "r0");
    REQUIRE(first.has_value());
    int recounts = 1;
    std::optional<RecountCoalescer::Turn> successor;
    // A reply arrives during every recount.
    for (int i = 1; i < 50; ++i) {
        auto joined = c.join("run", "r" + std::to_string(i));
        if (joined) {
            successor = std::move(joined);
            break;
        }
        REQUIRE(c.next(*first));
        ++recounts;
    }
    REQUIRE(successor.has_value());
    CHECK(recounts == RecountCoalescer::kRoundsBeforeHandoff + 1);
    CHECK(successor->agents ==
          std::vector<std::string>{"r" + std::to_string(recounts)});
    CHECK_FALSE(c.next(*first)); // relieved
    c.abandon(*first);           // and cannot release its successor's run
    CHECK_FALSE(c.join("run", "late").has_value());
    REQUIRE(c.next(*successor));
    CHECK(successor->agents == std::vector<std::string>{"late"});
    CHECK_FALSE(c.next(*successor));
    auto fresh = c.join("run", "again");
    REQUIRE(fresh.has_value());
    CHECK_FALSE(c.next(*first)); // a stale turn stays stale after the run is re-entered
    c.abandon(*fresh);
    CHECK(c.join("run", "after").has_value());
}

TEST_CASE("deadline sweep audit queue: a failed write is retried, one attempt per pass",
          "[execution_tracker][coverage]") {
    std::deque<int> queue{1, 2, 3};
    std::vector<int> written;
    std::vector<int> gone;
    std::vector<int> announced_rows;
    std::size_t announced = 0;
    bool healthy = false;
    int attempts = 0;
    const auto flush = [&](std::size_t cap) {
        return flush_audit_queue(
            queue, announced,
            [&](int row) {
                ++attempts;
                if (healthy)
                    written.push_back(row);
                return healthy;
            },
            [] { return false; }, cap, [&](int row) { announced_rows.push_back(row); },
            [&](int row) { gone.push_back(row); });
    };
    auto out = flush(10);
    CHECK(out.write_failed);
    CHECK(attempts == 1);
    CHECK(queue.size() == 3);
    CHECK(announced_rows == std::vector<int>{1, 2, 3}); // every waiting row, logged
    static_cast<void>(flush(10));
    CHECK(announced_rows.size() == 3); // once each
    healthy = true;
    out = flush(10);
    CHECK_FALSE(out.write_failed);
    CHECK(written == std::vector<int>{1, 2, 3});
    CHECK(queue.empty());
    healthy = false;
    queue = {4, 5, 6};
    out = flush(2);
    CHECK(out.dropped == 1);
    CHECK(gone == std::vector<int>{4}); // the oldest goes first
    CHECK(announced_rows == std::vector<int>{1, 2, 3, 4, 5, 6});
    CHECK(announced == 2);
}

TEST_CASE("dispatch announcement: a send that could not announce itself neither closes an open "
          "send nor saves a complete list",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto exec = make_execution();
    exec.expects_targets = true;
    auto id = t.create_execution(exec);
    REQUIRE(id.has_value());
    const auto flag = [&](const std::string& column) {
        auto conn = db.pool().acquire();
        REQUIRE(conn);
        auto res = pg::exec_params(
            conn.get(),
            ("SELECT " + column + " FROM execution_tracker.executions WHERE id = $1").c_str(),
            std::vector<std::string>{*id});
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(res.get()) == 1);
        return std::string(PQgetvalue(res.get(), 0, 0)) == "t";
    };
    const std::vector<DispatchTarget> a{{"a", TargetDisposition::Contacted}};

    SECTION("an announced send closes its own empty attempt") {
        DispatchAnnouncement send(&t, *id, "test");
        CHECK(flag("attempt_open"));
        send.close_if_empty(false);
        CHECK(flag("attempt_open")); // it named somebody: only a saved list closes it
        send.close_if_empty(true);
        CHECK_FALSE(flag("attempt_open"));
    }
    SECTION("an announced send saves a complete list, or an incomplete one when partial") {
        DispatchAnnouncement send(&t, *id, "test");
        REQUIRE(send.record(a, false, /*partial_list=*/false));
        CHECK_FALSE(flag("targets_incomplete"));
        DispatchAnnouncement partial(&t, *id, "test");
        REQUIRE(partial.record(a, false, /*partial_list=*/true));
        CHECK(flag("targets_incomplete"));
    }
    SECTION("an unannounced send") {
        REQUIRE(t.mark_targets_expected(*id)); // an earlier send that never saved its list
        // Refuse the next announcement only: the one that would mark the run incomplete while
        // leaving the send open.
        sql(db.pool(), "CREATE FUNCTION public.yuzu_test_refuse() RETURNS trigger LANGUAGE "
                       "plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$");
        sql(db.pool(), "CREATE TRIGGER yuzu_test_refuse BEFORE UPDATE ON "
                       "execution_tracker.executions FOR EACH ROW WHEN (OLD.attempt_open AND "
                       "NEW.attempt_open AND NEW.targets_incomplete AND NOT "
                       "OLD.targets_incomplete) EXECUTE FUNCTION public.yuzu_test_refuse()");
        DispatchAnnouncement send(&t, *id, "test");
        send.close_if_empty(true);
        CHECK(flag("attempt_open")); // not closed: the open send is somebody else's
        REQUIRE(send.record(a, false, /*partial_list=*/false));
        CHECK(flag("targets_incomplete"));
    }
    SECTION("an untracked dispatch is inert") {
        DispatchAnnouncement send(&t, "", "test");
        CHECK_FALSE(send.tracked());
        send.close_if_empty(true);
        CHECK(send.record(a, false, false));
        CHECK_FALSE(flag("attempt_open"));
    }
}

TEST_CASE("dispatch announcement: a re-drive against a run that is no longer running cannot "
          "cover for an earlier unsaved send",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto exec = make_execution();
    exec.expects_targets = true;
    auto id = t.create_execution(exec);
    REQUIRE(id.has_value());
    const auto flag = [&](const std::string& column) {
        auto conn = db.pool().acquire();
        REQUIRE(conn);
        auto res = pg::exec_params(
            conn.get(),
            ("SELECT " + column + " FROM execution_tracker.executions WHERE id = $1").c_str(),
            std::vector<std::string>{*id});
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(res.get()) == 1);
        return std::string(PQgetvalue(res.get(), 0, 0)) == "t";
    };
    const std::vector<DispatchTarget> first{{"a", TargetDisposition::Contacted}};
    const std::vector<DispatchTarget> redrive{{"a", TargetDisposition::Contacted},
                                              {"c", TargetDisposition::Contacted}};
    REQUIRE(t.mark_targets_expected(*id)); // attempt one: saved
    REQUIRE(t.record_dispatch_targets(*id, first, false));
    REQUIRE(t.mark_targets_expected(*id)); // attempt two: reached more, never saved

    for (const bool cancelled : {true, false}) {
        DYNAMIC_SECTION((cancelled ? "cancelled run" : "finished run")) {
            if (cancelled) {
                REQUIRE(t.mark_cancelled(*id, "admin"));
            } else {
                REQUIRE(t.set_agents_targeted(*id, 1));
                report(t, *id, "a", "success");
                REQUIRE(status_of(t, *id) == "completed");
            }
            REQUIRE(flag("attempt_open"));
            CHECK_FALSE(t.mark_targets_expected(*id));

            DispatchAnnouncement send(&t, *id, "test");
            SECTION("a re-drive that reaches nobody leaves the send open") {
                send.close_if_empty(true);
                CHECK(flag("attempt_open"));
                CHECK_FALSE(coverage_of(t, *id).recorded);
            }
            SECTION("a re-drive that reaches devices saves an incomplete list") {
                REQUIRE(send.record(redrive, false, /*partial_list=*/false));
                CHECK(flag("targets_incomplete"));
                CHECK_FALSE(coverage_of(t, *id).recorded);
            }
        }
    }
}

TEST_CASE("dispatch announcement: a send on a finished run that stops before saving leaves the "
          "list incomplete",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto exec = make_execution();
    exec.expects_targets = true;
    auto id = t.create_execution(exec);
    REQUIRE(id.has_value());
    const auto incomplete = [&] {
        auto conn = db.pool().acquire();
        REQUIRE(conn);
        auto res = pg::exec_params(
            conn.get(),
            "SELECT targets_incomplete FROM execution_tracker.executions WHERE id = $1",
            std::vector<std::string>{*id});
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(res.get()) == 1);
        return std::string(PQgetvalue(res.get(), 0, 0)) == "t";
    };
    REQUIRE(t.mark_targets_expected(*id));
    REQUIRE(t.record_dispatch_targets(*id, {{"a", TargetDisposition::Contacted}}, false));
    REQUIRE(t.set_agents_targeted(*id, 1));

    for (const bool cancelled : {true, false}) {
        DYNAMIC_SECTION((cancelled ? "cancelled run" : "finished run")) {
            if (cancelled)
                REQUIRE(t.mark_cancelled(*id, "admin"));
            else
                report(t, *id, "a", "success");
            REQUIRE(status_of(t, *id) == (cancelled ? "cancelled" : "succeeded"));
            REQUIRE(coverage_of(t, *id).recorded);
            REQUIRE_FALSE(incomplete());
            // Announced, then nothing: the send threw, or the process stopped.
            DispatchAnnouncement send(&t, *id, "test");
            CHECK(incomplete());
            CHECK_FALSE(coverage_of(t, *id).recorded);
        }
    }
}

TEST_CASE("ExecutionTracker coverage: announcing leaves a finished run that tracks no targets "
          "alone",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(t.mark_cancelled(*id, "admin"));
    CHECK_FALSE(t.mark_targets_expected(*id));
    auto conn = db.pool().acquire();
    REQUIRE(conn);
    auto res = pg::exec_params(conn.get(),
                               "SELECT targets_incomplete, targets_state FROM "
                               "execution_tracker.executions WHERE id = $1",
                               std::vector<std::string>{*id});
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(res.get()) == 1);
    CHECK(std::string(PQgetvalue(res.get(), 0, 0)) == "f");
    CHECK(std::string(PQgetvalue(res.get(), 0, 1)).empty());
}

TEST_CASE("ExecutionTracker coverage: only a running run can be announced",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    CHECK_FALSE(db.tracker().mark_targets_expected("no-such-run"));
}

TEST_CASE("dispatch announcement: every fan-out that records targets goes through it",
          "[execution_tracker][coverage]") {
    // Wiring pin: the rules above hold for a fan-out only while it uses the one copy. Counted in
    // comment-free source. It proves the calls are absent or present, not that they run.
    for (const char* file : {"server.cpp", "dispatch_scope_ladder.hpp"}) {
        INFO(file);
        const std::string& src = yuzu::test::source_scan::comment_free_source(file);
        CHECK(src.find("DispatchAnnouncement announcement(") != std::string::npos);
        CHECK(src.find("announcement.close_if_empty(") != std::string::npos);
        CHECK(src.find("announcement.record(") != std::string::npos);
        CHECK(src.find("mark_targets_expected(") == std::string::npos);
        CHECK(src.find("close_empty_attempt(") == std::string::npos);
        CHECK(src.find("record_dispatch_targets(") == std::string::npos);
    }
    // The software-sync push: announced before it sends, and its partial-list fact reaches the
    // record.
    const std::string& server = yuzu::test::source_scan::comment_free_source("server.cpp");
    const auto push = server.find("push_sync_now_confined(const auth::Session&");
    REQUIRE(push != std::string::npos);
    const auto announce = server.find("DispatchAnnouncement announcement(", push);
    const auto send = server.find("dispatch_system_reserved_ids(", push);
    REQUIRE(announce != std::string::npos);
    REQUIRE(send != std::string::npos);
    CHECK(announce < send);
    const auto record = server.find("announcement.record(targets, run && run->connected_only,", send);
    REQUIRE(record != std::string::npos);
    CHECK(server.substr(record, 200).find("run && run->partial_list))") != std::string::npos);
}

TEST_CASE("execution coverage JSON: a confined caller gets no run-wide value",
          "[execution_tracker][coverage]") {
    ExecutionCoverage c;
    c.recorded = true;
    c.connected_only = true;
    c.deadline_at = 123;
    c.intended = 2;
    const auto confined = execution_coverage_json(c, /*confined=*/true);
    CHECK(confined["deadline_at"].is_null());
    CHECK(confined["population"].is_null());
    CHECK(confined["intended"] == 2);
    const auto open = execution_coverage_json(c);
    CHECK(open["deadline_at"] == 123);
    CHECK(open["population"] == "connected_only");
}

TEST_CASE("ExecutionTracker coverage: a tracked run whose list was not saved is never succeeded",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto exec = make_execution();
    exec.expects_targets = true;

    SECTION("a run that reached nobody is left to the stuck-run reaper") {
        auto id = t.create_execution(exec);
        REQUIRE(id.has_value());
        REQUIRE(t.mark_targets_expected(*id));
        expire(db.pool(), *id);
        backdate_dispatched_at(db.pool(), *id, 90000);
        REQUIRE(t.sweep_response_deadlines().has_value());
        CHECK(status_of(t, *id) == "running");
    }
    SECTION("nothing recorded: the count-only rule finishes it as completed") {
        auto id = t.create_execution(exec);
        REQUIRE(id.has_value());
        REQUIRE(t.mark_targets_expected(*id));
        REQUIRE(t.set_agents_targeted(*id, 1));
        report(t, *id, "a", "success");
        CHECK(status_of(t, *id) == "completed");
        CHECK_FALSE(coverage_of(t, *id).recorded);
    }
    SECTION("a partial list stays unable to succeed") {
        auto id = t.create_execution(exec);
        REQUIRE(id.has_value());
        REQUIRE(t.record_dispatch_targets(*id, {{"a", TargetDisposition::Contacted}}, true,
                                          /*complete=*/false));
        REQUIRE(t.set_agents_targeted(*id, 1));
        report(t, *id, "a", "success");
        CHECK(status_of(t, *id) == "completed");
    }
    SECTION("the whole list saved: it can succeed") {
        auto id = t.create_execution(exec);
        REQUIRE(id.has_value());
        REQUIRE(t.mark_targets_expected(*id));
        REQUIRE(t.record_dispatch_targets(*id, {{"a", TargetDisposition::Contacted}}, false));
        REQUIRE(t.set_agents_targeted(*id, 1));
        report(t, *id, "a", "success");
        CHECK(status_of(t, *id) == "succeeded");
    }
    SECTION("nothing saved and nobody answers: ended only once no reply could be matched") {
        auto id = t.create_execution(exec);
        REQUIRE(id.has_value());
        REQUIRE(t.mark_targets_expected(*id));
        REQUIRE(t.set_agents_targeted(*id, 1));
        expire(db.pool(), *id);
        REQUIRE(t.sweep_response_deadlines().has_value());
        CHECK(status_of(t, *id) == "running"); // a device may still be working
        backdate_dispatched_at(db.pool(), *id, 90000);
        REQUIRE(t.sweep_response_deadlines().has_value());
        CHECK(status_of(t, *id) == "completed");
    }
}

TEST_CASE("ExecutionTracker coverage: a delivery failure is not the device's answer",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a", "b"});
    AgentExecStatus undelivered;
    undelivered.agent_id = "a";
    undelivered.status = "failure";
    undelivered.completed_at = 1;
    undelivered.server_outcome = "not_delivered";
    REQUIRE(t.update_agent_status(id, undelivered));
    auto c = coverage_of(t, id);
    CHECK(c.not_delivered == 1);
    CHECK(c.failed == 0);
    CHECK(c.pending == 1);

    SECTION("a later answer from the device replaces it") {
        report(t, id, "a", "success");
        report(t, id, "b", "success");
        const auto after = coverage_of(t, id);
        CHECK(after.not_delivered == 0);
        CHECK(after.responded == 2);
        CHECK(status_of(t, id) == "succeeded");
    }
    SECTION("without one the run is completed, with the device listed apart") {
        report(t, id, "b", "success");
        CHECK(status_of(t, id) == "completed");
        CHECK(coverage_of(t, id).not_delivered == 1);
        CHECK(t.get_execution(id)->agents_failure == 1);
    }
}

TEST_CASE("ExecutionTracker sweep: unmatched replies read unknown, and a rerun counts them",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a"});
    t.mark_correlation_lost(id);
    expire(db.pool(), id);
    auto swept = t.sweep_response_deadlines();
    REQUIRE(swept.has_value());
    CHECK(swept->unknown_targets == 1);
    CHECK(swept->timed_out_targets == 0);
    CHECK(coverage_of(t, id).unknown == 1);
    CHECK(status_of(t, id) == "completed");

    auto rerun = t.create_rerun(id, "admin", /*failed_only=*/true);
    REQUIRE(rerun.has_value());
    CHECK(t.get_execution(*rerun)->agents_targeted == 1);
}

TEST_CASE("ExecutionTracker sweep: a run whose target count was never written still finishes",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(t.record_dispatch_targets(
        *id, {{"a", TargetDisposition::Contacted}, {"b", TargetDisposition::Contacted}}, false));
    report(t, *id, "a", "success");
    expire(db.pool(), *id);

    auto swept = t.sweep_response_deadlines();
    REQUIRE(swept.has_value());
    CHECK(swept->timed_out_targets == 1);
    CHECK(status_of(t, *id) == "completed");
    CHECK(t.get_execution(*id)->agents_targeted == 2);
}

TEST_CASE("ExecutionTracker coverage: an id that cannot be stored does not lose the record",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());
    const std::string with_nul = std::string("a\0x", 3);
    REQUIRE(t.record_dispatch_targets(*id,
                                      {{"a", TargetDisposition::Contacted},
                                       {with_nul, TargetDisposition::Offline},
                                       {std::string(4000, 'z'), TargetDisposition::Offline}},
                                      false));
    const auto c = coverage_of(t, *id);
    CHECK(c.intended == 3);
    CHECK(c.offline == 2);
}

TEST_CASE("ExecutionTracker coverage: server-decided outcomes are added for counting",
          "[pg][execution_tracker][coverage]") {
    StuckExecPg db;
    auto& t = db.tracker();
    const auto id = recorded_run(t, {"a", "b"});
    report(t, id, "a", "success");
    expire(db.pool(), id);
    REQUIRE(t.sweep_response_deadlines().has_value());
    report(t, id, "b", "success"); // late

    auto rows = t.get_agent_statuses(id);
    REQUIRE(t.overlay_server_outcomes(id, rows));
    REQUIRE(rows.size() == 2);
    for (const auto& r : rows)
        CHECK(r.status == (r.agent_id == "a" ? "success" : "timed_out"));
    const auto counts = confined_projection(rows, authz::VisibleSet{std::unordered_set<std::string>{"b"}});
    CHECK(counts.agents_targeted == 1);
    CHECK(counts.agents_success == 0);
    CHECK(counts.agents_failure == 1);
}

TEST_CASE("gateway delivery outcome: certain non-delivery is kept apart from undetermined",
          "[execution_tracker][coverage]") {
    using yuzu::server::gateway_delivery_outcome;
    const auto frame = [](const char* code, const char* output) {
        ::yuzu::agent::v1::CommandResponse r;
        r.set_status(::yuzu::agent::v1::CommandResponse::FAILURE);
        r.set_exit_code(-1);
        if (*code)
            r.mutable_error()->set_code(code);
        r.set_output(output);
        return r;
    };
    CHECK(gateway_delivery_outcome(frame("", "not_connected")) == "not_delivered");
    CHECK(gateway_delivery_outcome(frame("gateway_unknown_cluster", "")) == "not_delivered");
    CHECK(gateway_delivery_outcome(frame("gateway_unauthenticated", "")) == "not_delivered");
    CHECK(gateway_delivery_outcome(frame("gateway_forward_failed", "")) == "undetermined");
    CHECK(gateway_delivery_outcome(frame("gateway_unavailable", "")) == "undetermined");
    CHECK(gateway_delivery_outcome(frame("", "agent_disconnected")) == "undetermined");
    // A re-drive the gateway could not add as a waiter (its list was full): the command is
    // running on the device, so the frame is never stored as the device's answer.
    CHECK(gateway_delivery_outcome(frame("", "duplicate_command_id")) == "undetermined");
    CHECK(gateway_delivery_outcome(frame("some_plugin_error", "boom")).empty());
    auto answered = frame("", "not_connected");
    answered.set_exit_code(1); // a device's own failure keeps its exit code
    CHECK(gateway_delivery_outcome(answered).empty());
}

// ── #2673 follow-on: get_targets_checked (the per-target list of one run) ─────────────────────
//
// A device dispatch never reached has a target row and no agent_exec_status row, so the list reads
// execution_target directly. These cases pin the order, the filters, the keyset, the +1-row
// "more rows" sentinel and the visible-agent test applied BEFORE the LIMIT.

namespace {

// One run whose target list is `targets`, recorded in one call.
std::string run_with_targets(ExecutionTracker& t, const std::vector<DispatchTarget>& targets) {
    auto id = t.create_execution(make_execution());
    REQUIRE(id.has_value());
    REQUIRE(t.record_dispatch_targets(*id, targets, /*connected_only=*/false));
    return *id;
}

std::vector<std::string> ids_of(const ExecutionTargetPage& page) {
    std::vector<std::string> ids;
    for (const auto& r : page.rows)
        ids.push_back(r.agent_id);
    return ids;
}

} // namespace

TEST_CASE("ExecutionTracker targets: rows come in agent_id order with their stored dispositions",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    const auto id = run_with_targets(t, {{"c-contacted", TargetDisposition::Contacted},
                                         {"a-offline", TargetDisposition::Offline},
                                         {"d-quarantined", TargetDisposition::Quarantined},
                                         {"b-not-sent", TargetDisposition::NotSent},
                                         {"e-withheld", TargetDisposition::Withheld}});
    auto page = t.get_targets_checked(id, {}, std::nullopt);
    REQUIRE(page.has_value());
    CHECK_FALSE(page->has_more);
    CHECK(ids_of(*page) == std::vector<std::string>{"a-offline", "b-not-sent", "c-contacted",
                                                    "d-quarantined", "e-withheld"});
    CHECK(page->rows[0].disposition == "offline");
    CHECK(page->rows[1].disposition == "not_sent");
    CHECK(page->rows[3].disposition == "quarantined");
    CHECK(page->rows[4].disposition == "withheld");
    CHECK(page->rows[2].outcome.empty());
}

TEST_CASE("ExecutionTracker targets: disposition and outcome filters narrow the list, and an "
          "empty outcome selects undecided rows",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    const auto id = run_with_targets(t, {{"a", TargetDisposition::Contacted},
                                         {"b", TargetDisposition::Contacted},
                                         {"c", TargetDisposition::Offline}});
    report(t, id, "a", "success");

    ExecutionTargetQuery by_disposition;
    by_disposition.dispositions = {"offline", "not_sent"};
    auto page = t.get_targets_checked(id, by_disposition, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(ids_of(*page) == std::vector<std::string>{"c"});

    ExecutionTargetQuery undecided;
    undecided.outcomes = {""};
    page = t.get_targets_checked(id, undecided, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(ids_of(*page) == std::vector<std::string>{"b", "c"});

    ExecutionTargetQuery answered;
    answered.outcomes = {"success"};
    answered.dispositions = {"contacted"};
    page = t.get_targets_checked(id, answered, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(ids_of(*page) == std::vector<std::string>{"a"});
}

TEST_CASE("ExecutionTracker targets: limit+1 sets has_more and the keyset resumes with no gap or "
          "repeat",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    const auto id = run_with_targets(t, {{"a", TargetDisposition::Offline},
                                         {"b", TargetDisposition::Offline},
                                         {"c", TargetDisposition::Offline},
                                         {"d", TargetDisposition::Offline},
                                         {"e", TargetDisposition::Offline}});
    ExecutionTargetQuery q;
    q.limit = 2;
    auto p1 = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(p1.has_value());
    CHECK(ids_of(*p1) == std::vector<std::string>{"a", "b"});
    CHECK(p1->has_more);

    q.after_agent_id = p1->rows.back().agent_id;
    auto p2 = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(p2.has_value());
    CHECK(ids_of(*p2) == std::vector<std::string>{"c", "d"});
    CHECK(p2->has_more);

    q.after_agent_id = p2->rows.back().agent_id;
    auto p3 = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(p3.has_value());
    CHECK(ids_of(*p3) == std::vector<std::string>{"e"});
    CHECK_FALSE(p3->has_more);

    // A page that ends exactly at the last row is not "more".
    q.after_agent_id = "c";
    q.limit = 2;
    auto exact = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(exact.has_value());
    CHECK(ids_of(*exact) == std::vector<std::string>{"d", "e"});
    CHECK_FALSE(exact->has_more);

    // A limit outside the reader's bounds is clamped, never passed to SQL as LIMIT -1.
    q.after_agent_id.reset();
    q.limit = 0;
    auto clamped = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(clamped.has_value());
    CHECK(ids_of(*clamped) == std::vector<std::string>{"a"});
    CHECK(clamped->has_more);
}

TEST_CASE("ExecutionTracker targets: an empty keyset bound is a bound, not the first page",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    // A stored id can be empty, or hold a control byte: both are rows a cursor must step over.
    const auto id = run_with_targets(t, {{"", TargetDisposition::Offline},
                                         {"a\x01z", TargetDisposition::Offline},
                                         {"b", TargetDisposition::Offline}});
    ExecutionTargetQuery q;
    q.limit = 1;
    auto first = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(first.has_value());
    CHECK(ids_of(*first) == std::vector<std::string>{""});
    CHECK(first->has_more);

    // Resuming after the empty id reads the NEXT row; with no bound the empty id comes again.
    q.after_agent_id = first->rows.back().agent_id;
    auto second = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(second.has_value());
    CHECK(ids_of(*second) == std::vector<std::string>{"a\x01z"});
    CHECK(second->has_more);
    q.after_agent_id = second->rows.back().agent_id;
    auto third = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(third.has_value());
    CHECK(ids_of(*third) == std::vector<std::string>{"b"});
    CHECK_FALSE(third->has_more);

    q.after_agent_id.reset();
    auto again = t.get_targets_checked(id, q, std::nullopt);
    REQUIRE(again.has_value());
    CHECK(ids_of(*again) == std::vector<std::string>{""});
}

TEST_CASE("ExecutionTracker targets: the visible-agent test is applied before the LIMIT, and an "
          "engaged empty set matches nothing",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    std::vector<DispatchTarget> targets;
    for (int i = 0; i < 500; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "agent-%03d", i);
        targets.push_back({name, TargetDisposition::Offline});
    }
    const auto id = run_with_targets(t, targets);

    ExecutionListScope visible;
    visible.visible_agents = {"agent-100", "agent-250", "agent-499"};
    ExecutionTargetQuery q;
    q.limit = 2;
    auto p1 = t.get_targets_checked(id, q, ExecutionScope{visible});
    REQUIRE(p1.has_value());
    CHECK(ids_of(*p1) == std::vector<std::string>{"agent-100", "agent-250"});
    CHECK(p1->has_more);
    q.after_agent_id = "agent-250";
    auto p2 = t.get_targets_checked(id, q, ExecutionScope{visible});
    REQUIRE(p2.has_value());
    CHECK(ids_of(*p2) == std::vector<std::string>{"agent-499"});
    CHECK_FALSE(p2->has_more);

    auto none = t.get_targets_checked(id, {}, ExecutionScope{ExecutionListScope{}});
    REQUIRE(none.has_value());
    CHECK(none->rows.empty());
    CHECK_FALSE(none->has_more);
}

TEST_CASE("ExecutionTracker targets: an id, cursor or filter token with SQL metacharacters is "
          "bound, never spliced",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    const auto id = run_with_targets(t, {{"a", TargetDisposition::Offline}});
    const std::string evil = "x'); DROP TABLE execution_tracker.execution_target; --";

    ExecutionTargetQuery q;
    q.after_agent_id = evil;
    q.dispositions = {evil};
    q.outcomes = {evil};
    auto page = t.get_targets_checked(evil, q, ExecutionScope{ExecutionListScope{"", {evil}}});
    REQUIRE(page.has_value());
    CHECK(page->rows.empty());

    // The table is intact and the row is still served.
    auto after = t.get_targets_checked(id, {}, std::nullopt);
    REQUIRE(after.has_value());
    CHECK(ids_of(*after) == std::vector<std::string>{"a"});
}

TEST_CASE("ExecutionTracker targets: the page statement is served by the primary key",
          "[pg][execution_tracker][targets]") {
    // The route adds no index and no migration: (execution_id, agent_id) already serves the
    // equality, the keyset bound and the order. Seq scans are switched off for this connection so
    // the plan shows whether the primary key CAN serve the page, whatever the table's size.
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    const auto id = run_with_targets(t, {{"a", TargetDisposition::Offline}});
    auto lease = bundle.pool().acquire();
    REQUIRE(lease);
    REQUIRE(pg::exec_params(lease.get(), "SET enable_seqscan = off", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    pg::PgResult plan = pg::exec_params(
        lease.get(),
        "EXPLAIN SELECT agent_id, disposition, outcome, resolved_at, last_signal_at FROM "
        "execution_tracker.execution_target WHERE execution_id = $1 AND agent_id > $2 AND "
        "agent_id = ANY($3::text[]) ORDER BY agent_id LIMIT 11",
        std::vector<std::string>{id, "", "{a}"});
    REQUIRE(plan.status() == PGRES_TUPLES_OK);
    std::string text;
    for (int i = 0; i < PQntuples(plan.get()); ++i)
        text += std::string(PQgetvalue(plan.get(), i, 0)) + "\n";
    INFO(text);
    CHECK(text.find("execution_target_pkey") != std::string::npos);
    CHECK(text.find("Seq Scan") == std::string::npos);
}

TEST_CASE("ExecutionTracker targets: visible_any ignores the filters and the keyset bound",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    const auto id = run_with_targets(t, {{"a", TargetDisposition::Offline},
                                         {"b", TargetDisposition::Contacted}});

    ExecutionListScope sees_a;
    sees_a.visible_agents = {"a", "not-in-this-run"};
    ExecutionTargetQuery nothing_matches;
    nothing_matches.dispositions = {"withheld"};
    nothing_matches.after_agent_id = "zzz";
    auto page = t.get_targets_checked(id, nothing_matches, ExecutionScope{sees_a});
    REQUIRE(page.has_value());
    CHECK(page->rows.empty());
    CHECK(page->visible_any); // a filter that matched nothing is not "nothing visible"

    ExecutionListScope sees_nothing_here;
    sees_nothing_here.visible_agents = {"not-in-this-run"};
    page = t.get_targets_checked(id, {}, ExecutionScope{sees_nothing_here});
    REQUIRE(page.has_value());
    CHECK(page->rows.empty());
    CHECK_FALSE(page->visible_any);

    page = t.get_targets_checked(id, {}, ExecutionScope{ExecutionListScope{}});
    REQUIRE(page.has_value());
    CHECK_FALSE(page->visible_any); // engaged empty set: visible to nobody

    page = t.get_targets_checked(id, nothing_matches, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(page->visible_any); // not engaged: always true
}

TEST_CASE("ExecutionTracker targets: the page carries the run's own record of its list",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;

    auto untracked = t.create_execution(make_execution());
    REQUIRE(untracked.has_value());
    auto page = t.get_targets_checked(*untracked, {}, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(page->rows.empty());
    CHECK(page->targets_state.empty()); // no list was saved: not the same as "nobody targeted"
    CHECK(page->population.empty());

    const auto listed = run_with_targets(t, {{"a", TargetDisposition::Offline}});
    page = t.get_targets_checked(listed, {}, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(page->targets_state == "recorded");
    CHECK(page->population == "listed");
    CHECK_FALSE(page->targets_incomplete);

    // A later send that has announced itself and not saved its list reads as incomplete over the
    // saved list, as the coverage block reads it as unrecorded.
    REQUIRE(t.mark_targets_expected(listed));
    page = t.get_targets_checked(listed, {}, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(page->targets_state == "recorded");
    CHECK(page->targets_incomplete);

    auto broadcast = t.create_execution(make_execution());
    REQUIRE(broadcast.has_value());
    REQUIRE(t.record_dispatch_targets(*broadcast, {{"a", TargetDisposition::Contacted}},
                                      /*connected_only=*/true, /*complete=*/false));
    page = t.get_targets_checked(*broadcast, {}, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(page->population == "connected_only");
    CHECK(page->targets_incomplete);
}

TEST_CASE("ExecutionTracker targets: SQLSTATE 57014 names the statement time limit, every other "
          "state a fault worth retrying",
          "[execution_tracker][targets]") {
    static_assert(execution_target_read_fault("57014") ==
                  ExecutionTargetReadFault::kStatementTimeout);
    static_assert(execution_target_read_fault("") == ExecutionTargetReadFault::kUnavailable);
    static_assert(execution_target_read_fault("42P01") == ExecutionTargetReadFault::kUnavailable);
    static_assert(execution_target_read_fault("08006") == ExecutionTargetReadFault::kUnavailable);
    static_assert(execution_target_read_fault("55P03") == ExecutionTargetReadFault::kUnavailable);
    SUCCEED();
}

TEST_CASE("ExecutionTracker targets: a read that raises 57014 says so, and a missing table is "
          "unavailable",
          "[pg][execution_tracker][targets]") {
    yuzu::test::ExecutionTrackerPg bundle;
    auto& t = *bundle;
    const auto id = run_with_targets(t, {{"a", TargetDisposition::Offline}});
    const std::vector<ExecutionScope> scopes{std::nullopt,
                                             ExecutionScope{ExecutionListScope{"", {"a"}}}};

    SECTION("the statement time limit, for an unconfined and a confined read") {
        yuzu::test::TargetReadTimeoutFault fault(bundle.pool());
        fault.arm();
        for (const auto& scope : scopes) {
            const auto page = t.get_targets_checked(id, {}, scope);
            REQUIRE_FALSE(page.has_value());
            CHECK(page.error() == ExecutionTargetReadFault::kStatementTimeout);
        }
        // The undo leaves the schema as it found it.
        fault.repair();
        const auto after = t.get_targets_checked(id, {}, std::nullopt);
        REQUIRE(after.has_value());
        CHECK(ids_of(*after) == std::vector<std::string>{"a"});
    }
    SECTION("the table moved aside is a fault worth retrying") {
        yuzu::test::SqlFault gone(
            bundle.pool(), "ALTER TABLE execution_tracker.execution_target RENAME TO target_hidden",
            "ALTER TABLE execution_tracker.target_hidden RENAME TO execution_target");
        gone.arm();
        for (const auto& scope : scopes) {
            const auto page = t.get_targets_checked(id, {}, scope);
            REQUIRE_FALSE(page.has_value());
            CHECK(page.error() == ExecutionTargetReadFault::kUnavailable);
        }
    }
}

TEST_CASE("ExecutionTracker targets: the filter vocabularies are the stored tokens",
          "[execution_tracker][targets]") {
    // The route validates `disposition` against kTargetDispositionTokens, so a token the writer
    // can store and the list cannot filter on (or the reverse) is caught here, from the enum.
    const std::set<std::string> from_enum{
        to_token(TargetDisposition::Contacted),      to_token(TargetDisposition::Offline),
        to_token(TargetDisposition::NotSent),        to_token(TargetDisposition::Quarantined),
        to_token(TargetDisposition::PluginAbsent),   to_token(TargetDisposition::OsKillSwitched),
        to_token(TargetDisposition::ConcurrencySkipped), to_token(TargetDisposition::Withheld)};
    const std::set<std::string> listed(kTargetDispositionTokens.begin(),
                                       kTargetDispositionTokens.end());
    CHECK(from_enum == listed);
    CHECK(listed.size() == kTargetDispositionTokens.size());
    const std::set<std::string> outcomes(kTargetOutcomeTokens.begin(), kTargetOutcomeTokens.end());
    CHECK(outcomes == std::set<std::string>{"success", "failure", "timeout", "rejected",
                                            "timed_out", "unknown", "not_delivered",
                                            "undetermined"});
    CHECK(outcomes.count("") == 0); // undecided is the empty outcome, selected by `none`
}
