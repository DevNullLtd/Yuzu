/**
 * test_policy_evaluator.cpp — Unit tests for the compliance check -> verdict
 * pipeline (PolicyEvaluator).
 *
 * Strategy: real PolicyStore (Postgres, ADR-0056) / InstructionStore (Postgres,
 * ADR-0058) / ResponseStore (Postgres, ADR-0039) / ManagementGroupStore
 * (Postgres, ADR-0042) on a shared pool + per-test temp files, target
 * resolution via a static management group (so no AgentRegistry is needed),
 * a FAKE dispatch_fn that synchronously seeds canned ResponseStore rows
 * under the execution_id it is handed (keyed by agent + plugin), and an
 * injectable clock to drive the grace window deterministically.
 *
 * The final TEST_CASE is the regression test for ADR-0056's headline design:
 * two PolicyEvaluator instances sharing one PolicyStore assert exactly one
 * dispatch per policy per interval (the durable claim_due_policies lease),
 * and that only the dispatching instance ever collects its own in-flight
 * check (the other instance's tick claims nothing for it, by design — see
 * policy_store.hpp's header comment on why collect stays per-replica).
 */

#include "agent_registry.hpp"
#include "audit_store.hpp"
#include "capability_fragments.hpp"
#include "command_capability.hpp"
#include "dispatch_caller.hpp"
#include "instruction_store.hpp"
#include "management_group_store.hpp"
#include "offline_endpoint_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "test_forensics_tier_fixture.hpp" // #4990
#include "test_mgmt_group_pg_helper.hpp"
#include "test_policy_capability_fixture.hpp"
#include "compliance_model.hpp"
#include "policy_evaluator.hpp"
#include "policy_restricted_verdict.hpp" // #9402
#include "policy_store.hpp"
#include "response_store.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"
#include "test_policy_fragment_helper.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <array>
#include <cstdio>
#include <ctime>
#include <map>
#include <new>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

// ResponseStore is a migrated Postgres store (ADR-0039) — shares the
// "responsestore" template key with test_response_store.cpp (identical
// setup). PolicyStore (ADR-0056) is constructed against the SAME pool/DB
// (a different schema namespace, `policy_store` vs `response_store` —
// exactly how they coexist in production's one shared pg_pool_); it is not
// part of this template's pre-baked setup, so each fresh clone pays its own
// migration on first construction — a fine trade-off here (this file is not
// benchmarking migration cost), and avoids adding PolicyStore's migration
// cost to every OTHER test file that shares the "responsestore" key.
yuzu::test::PgTestTemplate responsestore_tpl{"responsestore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ResponseStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("responsestore template: store failed to migrate");
}};

// A result envelope parse_result understands: columns + rows arrays.
std::string out_json(const std::string& col, const std::string& val) {
    return R"({"columns":[{"name":")" + col + R"(","type":"string"}],"rows":[{")" + col +
           R"(":")" + val + R"("}]})";
}

// Two-column variant for expressions that reference two fields.
std::string out_json2(const std::string& c1, const std::string& v1, const std::string& c2,
                      const std::string& v2) {
    return R"({"columns":[{"name":")" + c1 + R"(","type":"string"},{"name":")" + c2 +
           R"(","type":"string"}],"rows":[{")" + c1 + R"(":")" + v1 + R"(",")" + c2 + R"(":")" +
           v2 + R"("}]})";
}

// A structurally-valid result envelope (#2437-class depth guard regression)
// whose single row value is a JSON array nested `depth` levels deep, e.g.
// {"columns":[{"name":"col","type":"string"}],"rows":[{"col":[[[[...]]]]}]}.
// Built as a flat repeated-bracket string -- NEVER anywhere near the real
// ~100,000-level attack depth this guard exists to reject; `depth` in these
// tests is 35, comfortably past kMcpMaxJsonDepth (32) while staying a trivial
// allocation. Before the fix, this reaches parse_result's structured-result
// branch, which calls nlohmann::json::dump() on the non-string "col" value --
// the unboundedly-recursive call the guard exists to prevent ever reaching.
std::string out_json_deep(const std::string& col, int depth) {
    return R"({"columns":[{"name":")" + col + R"(","type":"string"}],"rows":[{")" + col + R"(":)" +
           std::string(static_cast<size_t>(depth), '[') +
           std::string(static_cast<size_t>(depth), ']') + R"(}]})";
}

// The execution id a kickoff dispatched, or "" when it dispatched nothing (a missing policy, no
// check, no targets, a check already in flight, a refusal) or degraded.
std::string exec_id_of(const std::expected<PolicyEvaluator::KickoffOutcome, std::string>& r) {
    return r ? r->execution_id : std::string{};
}

struct Harness {
    // PolicyStore (ADR-0056) and InstructionStore (ADR-0058) are both migrated
    // Postgres stores now — share the same pool/database as ResponseStore
    // below (schema-per-store, ADR-0008).
    PolicyStore ps;
    InstructionStore is;
    ResponseStore rs;
    yuzu::test::ManagementGroupStorePg mg_bundle;
    ManagementGroupStore& mg = *mg_bundle;

    int64_t fake_now{1000};
    int64_t fake_steady{5000}; // monotonic seconds (UP-g8-3)
    int dispatch_calls{0};
    std::vector<std::string> dispatched_plugins;
    // "<plugin>.<action>" of every dispatch_fn call, in order (G01 R1: two pairs on the
    // same plugin, e.g. echo.status and echo.purge_source, are told apart by this).
    std::vector<std::string> dispatched_pairs;
    // canned[agent + "|" + plugin] -> (status, output)
    std::map<std::string, std::pair<int, std::string>> canned;
    // HA WS-3 3.4 review B1 regression harness: agent ids the fake
    // dispatch_fn treats as quarantine-denied (ConfinedDispatchOutcome::
    // denied_quarantined) rather than delivered or not_sent -- a THIRD way a
    // claimed target can fail to be delivered, distinct from both.
    std::set<std::string> quarantined;
    // #5294: agent ids the fake dispatch_fn withholds via
    // ConfinedDispatchOutcome::kill_switched_os (per-OS kill switch OFF).
    std::set<std::string> kill_switched_os;
    // WS-4 4.2b Task D (#3424/#3511 under-count): when set, the fake
    // dispatch_fn returns `route_unreadable` for the WHOLE batch (mirroring
    // ArmDispatchResult::route_unreadable's systemic-directory-read-failure
    // shape) instead of walking `quarantined`/`canned` -- exercises
    // compute_delivered's `route_unreadable` branch the same way
    // `containment_unreadable` is exercised in deployment_engine.cpp.
    bool route_unreadable_outcome{false};
    // #5294: the fake dispatch_fn returns `os_gate_unreadable` for the WHOLE
    // batch (degraded presence read: sent == 0, no per-id data), mirroring
    // the real ladder's early refusal.
    bool os_gate_unreadable_outcome{false};
    // WS-4 4.2b Task D fix regression: agent ids the fake dispatch_fn marks
    // `not_sent` while ALSO stamping `outcome.route_unreadable = true`,
    // alongside genuinely-sent siblings in the SAME batch -- mirrors a real
    // degraded directory read on a MIXED cohort (a locally-connected device
    // is still delivered; a directory-only device lands in not_sent).
    // Deliberately orthogonal to `route_unreadable_outcome` above, which
    // short-circuits the WHOLE batch and must keep doing exactly that for
    // its own (still-passing) test.
    std::set<std::string> route_degraded_agents;
    // #9402: the plugin the fake dispatch_fn records on the stored row when it differs from the
    // dispatched one (the row's server-recorded plugin is what decides whether it is restricted).
    std::optional<std::string> stored_plugin_override;

    std::string group_id;

    // G01: the capability registry the evaluator classifies a pair against. The default is the
    // fragment-only fixture (the fake plugins these tests dispatch, all ungated); a test of the
    // refusal itself sets the FULL production registry (or nullptr for an unwired evaluator)
    // before it calls deps(). The full registry is 32 of 32 sources, so a fixture cannot be
    // composed beside it.
    const CommandCapabilityRegistry* capability_registry{
        &yuzu::server::test::policy_fixture_registry()};

    explicit Harness(pg::PgPool& pool) : ps(pool), is(pool), rs(pool) {
        auto def = [&](const std::string& id, const std::string& plugin) {
            InstructionDefinition d;
            d.id = id;
            d.name = id;
            d.version = "1.0.0";
            d.type = "question";
            d.plugin = plugin;
            d.action = "run";
            d.enabled = true;
            REQUIRE(is.create_definition(d).has_value());
        };
        def("test.check", "checkp");
        def("test.check_forensic", yuzu::server::test::kForensicsPlugin); // #4990
        def("test.fix", "fixp");
        def("test.verify", "verifyp");

        ManagementGroup g;
        g.name = "grp";
        g.membership_type = "static";
        auto gid = mg.create_group(g);
        REQUIRE(gid.has_value());
        group_id = *gid;
        REQUIRE(mg.add_member(group_id, "agentA").has_value());
        REQUIRE(mg.add_member(group_id, "agentB").has_value());
    }

    PolicyEvaluator::Deps deps() {
        PolicyEvaluator::Deps d;
        d.policy_store = &ps;
        d.instruction_store = &is;
        d.response_store = &rs;
        d.registry = nullptr;
        d.tag_store = nullptr;
        d.custom_properties_store = nullptr;
        d.mgmt_group_store = &mg;
        d.forensics_plugins = &yuzu::server::test::forensics_plugin_set(); // #4990
        d.capability_registry = capability_registry;
        d.grace_seconds = 15;
        d.default_interval_seconds = 3600;
        d.fixing_stale_seconds = 1800;
        d.now_fn = [this] { return fake_now; };
        d.steady_now_fn = [this] { return fake_steady; };
        d.dispatch_fn = [this](const std::string& plugin, const std::string& action,
                               const std::vector<std::string>& agents, const std::string&,
                               const std::unordered_map<std::string, std::string>&,
                               const std::string& execid) -> yuzu::server::ConfinedDispatchOutcome {
            ++dispatch_calls;
            dispatched_plugins.push_back(plugin);
            dispatched_pairs.push_back(plugin + "." + action);
            yuzu::server::ConfinedDispatchOutcome outcome;
            outcome.command_id = "cmd-" + execid;
            if (os_gate_unreadable_outcome) {
                outcome.os_gate_unreadable = true;
                return outcome;
            }
            if (route_unreadable_outcome) {
                // Mirrors the real chokepoint: a degraded GatewayRouteStore
                // directory read means nothing in the batch was individually
                // evaluated, so `sent` stays 0 and no per-id fields are
                // populated -- only the systemic flag.
                outcome.route_unreadable = true;
                return outcome;
            }
            for (const auto& a : agents) {
                if (route_degraded_agents.count(a)) {
                    // The batched directory consult degraded for THIS id
                    // specifically -- the arm walk still ran (unlike
                    // route_unreadable_outcome's whole-batch short-circuit
                    // above), so a sibling agent in the same call can still
                    // land in `sent` below. Mirrors ArmDispatchResult's real
                    // shape: `route_unreadable` is a flag on the outcome, not
                    // a per-id gate.
                    outcome.route_unreadable = true;
                    outcome.not_sent.push_back(a);
                    continue;
                }
                if (quarantined.count(a)) {
                    // Mirrors dispatch_confined_arms.hpp's real quarantine-gate
                    // denial: a claimed target the #881 gate refuses BEFORE the
                    // per-id send attempt -- distinct from not_sent (delivery
                    // attempted, failed) and from a canned-absent lookup below.
                    outcome.denied_quarantined.push_back(a);
                    ++outcome.denied_quarantined_count;
                    continue;
                }
                if (kill_switched_os.count(a)) {
                    outcome.kill_switched_os.push_back(a);
                    ++outcome.kill_switched_os_count;
                    continue;
                }
                auto it = canned.find(a + "|" + plugin);
                if (it == canned.end()) {
                    // HA WS-3 3.4 (mandatory test-harness fix): a canned-absent
                    // agent now simulates an offline/unreachable device -- the
                    // DELIVERY itself failed (ArmDispatchResult::not_sent), not
                    // merely "dispatched but never responded". Previously this
                    // fake left `.not_sent` permanently empty, so any
                    // release-on-offline assertion against `remediate()`'s
                    // delivered-set logic would have passed vacuously (nothing
                    // ever landed in not_sent to exercise it). Check/verify
                    // phases discard `.outcome` entirely (only remediate()
                    // reads it), so this has no effect on their "non-responder
                    // -> unknown" behaviour.
                    outcome.not_sent.push_back(a);
                    continue;
                }
                StoredResponse r;
                r.instruction_id = "test";
                r.agent_id = a;
                r.status = it->second.first;
                r.output = it->second.second;
                r.plugin = stored_plugin_override.value_or(plugin);
                r.execution_id = execid;
                r.timestamp = fake_now;
                rs.store(r);
                ++outcome.sent;
            }
            return outcome;
        };
        return d;
    }

    // Author a fragment + policy bound to the static group. Returns policy id.
    std::string author(const std::string& check_cel, bool with_fix = false,
                       int64_t interval_seconds = 0,
                       const std::string& check_instruction = "test.check") {
        std::string frag = std::string("apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n") +
                           "spec:\n  check:\n    instruction: " + check_instruction +
                           "\n    compliance: \"" + check_cel + "\"\n";
        if (with_fix) {
            frag += "  fix:\n    instruction: test.fix\n";
            frag += "  postCheck:\n    instruction: test.verify\n    compliance: \"result.fixed "
                    "== 'yes'\"\n";
        }
        auto fid = yuzu::test::create_fragment_for_test(ps, frag, &is);
        REQUIRE(fid.has_value());

        std::string pol = std::string("apiVersion: yuzu.io/v1alpha1\nkind: Policy\n") + "spec:\n  fragment: " +
                          *fid + "\n  managementGroups:\n    - " + group_id + "\n";
        if (interval_seconds > 0) {
            pol += "  triggers:\n    - type: interval\n      interval_seconds: " +
                   std::to_string(interval_seconds) + "\n";
        }
        auto pid = ps.create_policy(pol);
        REQUIRE(pid.has_value());
        return *pid;
    }

    std::string status_of(const std::string& pid, const std::string& agent) {
        auto s = ps.get_agent_status(pid, agent);
        if (!s || !*s)
            return "<none>";
        return (*s)->status;
    }
};

} // namespace

TEST_CASE("policy evaluator: compliant + non_compliant verdicts (multi-agent fan-out)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "")};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20; // past grace
    ev.tick(true);

    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
}

TEST_CASE("policy evaluator: wrong-typed JSON members take their defaults; a number is compared "
          "as text; invalid UTF-8 is scored on its raw text; none of it aborts the pass (F6)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    REQUIRE(h.mg.add_member(h.group_id, "agentC").has_value());
    // Wrong JSON types in every typed position parse_result reads. Each wrong-typed member keeps
    // its default; the numeric row value `1` is compared as the text "1", so `hostname != ''`
    // holds. This is the long-standing number-as-text behaviour, NOT an `error` verdict.
    h.canned["agentA|checkp"] = {1, R"({"columns":[5,{"name":7,"type":[]}],"rows":[{"hostname":1}],)"
                                    R"("warnings":[1,null],"status":3,"error_code":"x",)"
                                    R"("timestamp":"t","agent_id":{}})"};
    // Invalid UTF-8 (and over the 1000-byte cap, so truncation could split a scalar). It is not
    // JSON, so it is scored on the raw-text fallback, which has no `hostname` field.
    h.canned["agentB|checkp"] = {1, std::string(999, 'a') + "\xC3\xA9\xFF\xFE"};
    h.canned["agentC|checkp"] = {1, out_json("hostname", "yuzu-c")};
    auto pid = h.author("result.hostname != ''");

    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20; // past grace
    REQUIRE_NOTHROW(ev.tick(true));

    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
    CHECK(h.status_of(pid, "agentC") == "compliant");
    // Nothing here is an unevaluable response: parse_result is total, so none of the three
    // reasons (depth, exception, expression) counts.
    const auto unevaluable = [&](const char* reason) {
        return metrics
            .counter("yuzu_server_policy_unevaluable_responses_total", {{"reason", reason}})
            .value();
    };
    CHECK(unevaluable("exception") == 0);
    CHECK(unevaluable("depth") == 0);
    CHECK(unevaluable("expression") == 0);
}

TEST_CASE("policy evaluator: a throwing evaluation is its own failure domain - later targets "
          "are processed exactly once (F6 review)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    REQUIRE(h.mg.add_member(h.group_id, "agentC").has_value());
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "yuzu-b")};
    h.canned["agentC|checkp"] = {1, out_json("hostname", "yuzu-c")};
    auto pid = h.author("result.hostname != ''");

    yuzu::MetricsRegistry metrics;
    std::map<std::string, int> calls;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.before_evaluate_hook = [&](const std::string& tgt) {
        ++calls[tgt];
        if (tgt == "agentA")
            throw std::runtime_error("hostile response");
        if (tgt == "agentB")
            throw std::bad_alloc();
    };
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    REQUIRE_NOTHROW(ev.tick(true));

    // A: an evaluation failure scores the fail-closed `error` verdict and is counted by reason.
    CHECK(h.status_of(pid, "agentA") == "error");
    // B: bad_alloc is not a verdict -- the target is skipped, never scored (and never compliant).
    CHECK(h.status_of(pid, "agentB") != "compliant");
    CHECK(h.status_of(pid, "agentB") != "error");
    // C: processed normally, after both failures.
    CHECK(h.status_of(pid, "agentC") == "compliant");
    CHECK(calls["agentA"] == 1);
    CHECK(calls["agentB"] == 1);
    CHECK(calls["agentC"] == 1);
    CHECK(metrics.counter("yuzu_server_policy_unevaluable_responses_total",
                          {{"reason", "exception"}})
              .value() == 1);
    // The bad_alloc target was skipped and counted as a collect_target eval error.
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "collect_target"}})
              .value() == 1);
}

TEST_CASE("policy evaluator: an exception in one item's response-store prelude does not abort "
          "later ready items (gate-8 UP-2)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "yuzu-b")};
    const auto p1 = h.author("result.hostname != ''");
    const auto p2 = h.author("result.hostname != ''");
    std::map<std::string, int> items;
    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.before_item_hook = [&](const std::string& pid) {
        ++items[pid];
        if (pid == p1)
            throw std::runtime_error("store prelude failed");
    };
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(p1)).empty());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(p2)).empty());
    h.fake_now += 20;
    REQUIRE_NOTHROW(ev.tick(true));
    CHECK(items[p1] == 1);
    CHECK(items[p2] == 1);
    CHECK(h.status_of(p2, "agentA") == "compliant"); // the later item was still processed
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "collect_item"}})
              .value() == 1);
}

// The two `catch (...)` collect sites (a non-std exception) are not reached by the std::exception
// cases above: throw an int from each hook.
TEST_CASE("policy evaluator: a non-std exception in a target or an item is contained and counted",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "yuzu-b")};
    const auto p1 = h.author("result.hostname != ''");
    const auto p2 = h.author("result.hostname != ''");

    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.before_evaluate_hook = [&](const std::string& tgt) {
        if (tgt == "agentA")
            throw 42; // target-level catch (...)
    };
    deps.before_item_hook = [&](const std::string& pid) {
        if (pid == p1)
            throw 7; // item-level catch (...)
    };
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(p1)).empty());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(p2)).empty());
    h.fake_now += 20;
    REQUIRE_NOTHROW(ev.tick(true));

    // p1's whole item was skipped (item catch), p2's agentA target was skipped (target catch),
    // and p2's agentB target was still processed.
    CHECK(h.status_of(p1, "agentA") == "<none>");
    CHECK(h.status_of(p2, "agentA") == "<none>");
    CHECK(h.status_of(p2, "agentB") == "compliant");
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "collect_item"}})
              .value() == 1);
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "collect_target"}})
              .value() == 1);
}

TEST_CASE("policy evaluator: output nested past the depth guard scores error and is counted "
          "(F6 review)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, std::string(64, '[') + std::string(64, ']')};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "yuzu-b")};
    auto pid = h.author("result.hostname != ''");
    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    CHECK(h.status_of(pid, "agentA") == "error");
    CHECK(h.status_of(pid, "agentB") == "compliant");
    CHECK(metrics.counter("yuzu_server_policy_unevaluable_responses_total", {{"reason", "depth"}})
              .value() == 1);
}

TEST_CASE("policy evaluator: an operator evaluate_now completes even when the due-policy "
          "dispatch is fenced off-leader (WS-3 3.2, PR #4134)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "")};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    // An operator evaluate_now() is accepted on this replica (both operator paths are
    // ungated and run on whichever replica received the call).
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20; // past grace

    // Tick with the fenced-leader gate FALSE (this replica is not the leader), exactly
    // as server.cpp does via leader_gate_permits. The completion half — collect_ready()
    // — MUST still run, or the operator's evaluate_now strands with no terminal verdict.
    // This is the two-dispatch-planes contract the gate-the-whole-tick bug violated.
    ev.tick(/*dispatch_due_allowed=*/false);

    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
}

TEST_CASE("policy evaluator: the due-policy dispatch is SUPPRESSED under tick(false) and runs "
          "under tick(true) (WS-3 3.2 gate direction, PR #4134)",
          "[pg][policy][evaluator]") {
    // The other half of the tick(bool) contract (adversarial review K1): the fenced
    // scheduling half must NOT run off-leader. Without this, a future refactor that
    // drops/inverts `if (dispatch_due_allowed)` passes every other test yet resumes
    // due-policy dispatch on non-leaders.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "b")};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty()); // dispatch #1 (seeds the interval)
    CHECK(h.dispatch_calls == 1);
    h.fake_now += 4000; // default interval (3600s) elapsed -> the policy is now DUE

    // Non-leader tick: dispatch_due() must NOT run — no new dispatch despite being due.
    ev.tick(/*dispatch_due_allowed=*/false);
    CHECK(h.dispatch_calls == 1);

    // Leader tick: dispatch_due() claims the due policy and dispatches.
    ev.tick(/*dispatch_due_allowed=*/true);
    CHECK(h.dispatch_calls == 2);
}

TEST_CASE("policy evaluator: evaluate_now does not dispatch when record_dispatch fails "
          "(adversarial review, round 2)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    auto pid = h.author("result.hostname != ''");

    // Drop the durable claim table out from under the live store — a
    // reproducible stand-in for a transient connection loss / botched
    // migration. record_dispatch() (called first inside evaluate_now())
    // must now fail, and evaluate_now() must NOT proceed to dispatch: a
    // dispatch that runs without a durable stamp is exactly the "next
    // automatic tick sees no row and re-claims immediately" bug this
    // store's dispatch-claim design exists to prevent.
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(), "DROP TABLE policy_store.policy_dispatch_state CASCADE")};
        REQUIRE(r.ok());
    }

    PolicyEvaluator ev(h.deps());
    auto result = ev.evaluate_now(pid);
    CHECK_FALSE(result.has_value()); // degraded, never a silent "no targets" empty string
    CHECK(h.dispatch_calls == 0);
}

TEST_CASE("policy evaluator: evaluate_now degrades (not a silent no-op) when the fragment "
          "table is unavailable (governance, 2026-08-24)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    auto pid = h.author("result.hostname != ''");

    // record_dispatch() (the durable claim stamp) touches only
    // policy_dispatch_state and must still succeed here — this test targets
    // kickoff_check()'s OWN get_fragment() read, which used to collapse a
    // degraded read into the same "" a genuine "no check instruction /
    // matches no agents" no-op returns, so a false REST 409 masked what was
    // actually a 503.
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(), "DROP TABLE policy_store.policy_fragments CASCADE")};
        REQUIRE(r.ok());
    }

    PolicyEvaluator ev(h.deps());
    auto result = ev.evaluate_now(pid);
    CHECK_FALSE(result.has_value());
    CHECK(h.dispatch_calls == 0);
}

TEST_CASE("policy evaluator: non-responder -> unknown, plugin failure -> error",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {2, ""}; // FAILURE status -> error
    // agentB intentionally absent -> non-responder -> unknown
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.status_of(pid, "agentA") == "error");
    CHECK(h.status_of(pid, "agentB") == "unknown");
}

TEST_CASE("policy evaluator: InstructionStore DB error on dispatch is distinct from unknown "
          "instruction (ADR-0058: must not collapse a genuine failure into the same skip)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    auto pid = h.author("result.hostname != ''");

    // A second InstructionStore backed by an unreachable pool simulates a genuine DB failure —
    // swapped in for this test only, in place of the harness's normally-open store.
    PgPool broken_pool{{.conninfo = "=quohth4eeQu5 garbage =", .size = 1}};
    REQUIRE_FALSE(broken_pool.valid());
    InstructionStore broken_is{broken_pool};
    REQUIRE_FALSE(broken_is.is_open());

    auto deps = h.deps();
    deps.instruction_store = &broken_is;
    PolicyEvaluator ev(deps);

    auto result = ev.evaluate_now(pid);
    CHECK_FALSE(result.has_value()); // degraded, never a silent "no targets" empty string
    CHECK(h.dispatch_calls == 0); // never reached dispatch_fn — failed resolving the definition
    // gov Gate 8 (#4981 PR-1, security-guardian): lock the genericized message
    // itself, not just has_value() — this is the same
    // kInstructionStoreDbErrorPrefix-tagged failure the fix for the earlier
    // BLOCKING finding closed (kickoff_check now runs dispatch_instruction's
    // error through genericize_db_error before wrapping it), so a future
    // regression re-threading the raw "db_error: store not open" string
    // through to a caller must fail this exact assertion, not just the
    // has_value() check above.
    CHECK(result.error() == "kickoff_check degraded for " + pid + ": service unavailable");
}

TEST_CASE("policy evaluator: missing CEL field resolves empty -> non_compliant",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    // Success status, but the result has no 'hostname' column the CEL references.
    // CEL resolves a missing result field to "" (not an error), so
    // `result.hostname != ''` is `'' != ''` -> false -> non_compliant. Missing
    // data is treated as non-compliant, NOT as an evaluation error.
    h.canned["agentA|checkp"] = {1, out_json("other", "x")};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.status_of(pid, "agentA") == "non_compliant");
}

TEST_CASE("policy evaluator: CEL evaluation error -> error", "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    // Division by zero yields a top-level CEL evaluation error (monostate ->
    // eval_error), which the evaluator must surface as status "error", distinct
    // from a non-compliant verdict. (A comparison like `... > 1` would coerce
    // the monostate to the string "null" and mask the error, so the bare
    // arithmetic expression is the deterministic eval_error trigger.)
    h.canned["agentA|checkp"] = {1, out_json2("num", "10", "den", "0")};
    auto pid = h.author("result.num / result.den");

    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.status_of(pid, "agentA") == "error");
    // A compliance expression that fails to evaluate is counted under its own closed reason.
    CHECK(metrics.counter("yuzu_server_policy_unevaluable_responses_total",
                          {{"reason", "expression"}})
              .value() == 1);
}

TEST_CASE("policy evaluator: depth-exceeded r.output -> error, never compliant "
          "(#2437-class guard, fail-closed)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    // agentA: legitimate, shallow, compliant response for the SAME policy/CEL
    // -- the positive control proving the guard does not disturb the happy
    // path.
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    // agentB: a structurally-valid result envelope whose "hostname" value
    // nests past the depth guard -- see out_json_deep's own comment for why
    // 35 levels is a safe reachability proxy, not the real attack depth.
    h.canned["agentB|checkp"] = {1, out_json_deep("hostname", 35)};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20; // past grace
    ev.tick(true);

    // Positive control: the shallow response for the SAME policy/CEL still
    // evaluates normally.
    CHECK(h.status_of(pid, "agentA") == "compliant");

    // The depth-exceeded response must land on the evaluator's existing
    // "could not evaluate" outcome ("error", the same status a failed check
    // or a misconfigured empty-CEL policy already produces above), and must
    // explicitly NOT be "compliant" -- an agent deliberately reporting
    // unparseable-by-depth output must not be able to force a false
    // compliant verdict.
    const std::string agentB_status = h.status_of(pid, "agentB");
    CHECK(agentB_status == "error");
    CHECK(agentB_status != "compliant");
}

TEST_CASE("policy evaluator: a depth-poisoned response cannot ride along with a "
          "legitimate non_compliant sibling into auto-selected remediation "
          "(#2437-class guard, fail-closed)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    // agentA: legitimate non_compliant response.
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")};
    // agentB: depth-exceeded poisoned response. Must resolve to "error" --
    // never "non_compliant" (which would make it eligible for the
    // auto-selected remediation below, i.e. authorize a remediation action
    // off a response this evaluator could not actually parse) and never
    // "compliant" (which would silently suppress remediation for a
    // genuinely-unevaluable device).
    h.canned["agentB|checkp"] = {1, out_json_deep("hostname", 35)};
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);
    h.canned["agentA|fixp"] = {1, "ok"};
    h.canned["agentB|fixp"] = {1, "ok"}; // wired up, but must never be dispatched to

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.status_of(pid, "agentA") == "non_compliant");
    CHECK(h.status_of(pid, "agentB") == "error");

    // remediate() with an empty agent list auto-selects every agent whose
    // status is exactly "non_compliant" (get_policy_agent_statuses walk).
    // The poisoned agentB's "error" status must be excluded from that
    // selection entirely -- the overall remediation batch must reflect
    // "could not fully evaluate" for agentB rather than silently folding it
    // in as either a pass or a remediation target.
    const int dispatch_calls_before = h.dispatch_calls;
    auto rr = ev.remediate(pid, {});
    REQUIRE(rr.ok);
    CHECK(rr.agents == 1); // agentA only -- agentB was never selected
    CHECK(h.dispatch_calls == dispatch_calls_before + 1); // one fix dispatch, agentA only
    CHECK(h.dispatched_plugins.back() == "fixp");

    // agentB was never targeted: still sitting at "error", never moved to
    // "fixing".
    CHECK(h.status_of(pid, "agentB") == "error");
}

TEST_CASE("policy evaluator: interval throttles re-dispatch", "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "b")};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty()); // dispatch #1
    CHECK(h.dispatch_calls == 1);

    h.fake_now += 20;
    ev.tick(true); // collect only; interval (3600s) not elapsed -> no new dispatch
    CHECK(h.dispatch_calls == 1);

    h.fake_now += 4000;
    ev.tick(true); // interval elapsed -> dispatch #2
    CHECK(h.dispatch_calls == 2);
}

TEST_CASE("policy evaluator: empty compliance CEL -> error (no false compliant)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    // A successful check whose fragment defines an EMPTY check_compliance. The CEL
    // layer treats empty as always-compliant; the evaluator must NOT report this
    // as compliant (it would be false assurance) — it surfaces as error instead.
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    auto pid = h.author(/*check_cel=*/"");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.status_of(pid, "agentA") == "error");
}

TEST_CASE("policy evaluator: remediate refuses a 4th call once the fix retry cap is "
          "exhausted (HA WS-3 3.4 — refused at claim time, not dispatched-then-error)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")}; // non_compliant
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);
    h.canned["agentA|fixp"] = {1, "ok"};

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    // Drive remediation with an explicit (in-scope) agent list to the cap:
    // three successful, DELIVERED remediate() calls each mark the agent
    // 'fixing', and PolicyStore.claim_remediation's own WHERE guard
    // (kMaxFixAttempts=3) now refuses a 4th attempt at CLAIM time, before
    // any dispatch — see below.
    //
    // Governance UP-3 (2026-08-24): remediate() refuses a second call while
    // the prior attempt's FixWait is still outstanding (closes a
    // double-dispatch / double-attempt-count hazard), so each attempt must
    // mature — advance time past grace, tick() — before the next call. This
    // is the realistic shape anyway: an operator waits for one fix attempt to
    // resolve before retrying.
    for (int i = 0; i < 3; ++i) {
        auto rr = ev.remediate(pid, {"agentA"});
        REQUIRE(rr.ok);
        // Mature this attempt's FixWait (clearing it from in_flight_ AND
        // releasing the durable claim — HA WS-3 3.4) so the NEXT remediate()
        // call isn't refused as already-in-flight.
        h.fake_now += 20;
        ev.tick(true);
    }

    // HA WS-3 3.4: claim_remediation's own WHERE guard now refuses a target
    // whose fix_attempt_count has already hit the cap BEFORE any dispatch is
    // attempted — a behavioural change from the pre-CAS design, where a 4th
    // remediate() call dispatched the fix a wasted 4th time and only THEN
    // got its status forced to 'error' by update_agent_status's own cap
    // CASE (see this change's changelog.d fragment). The fix is never even
    // sent now, so there is no forced-to-'error' write to observe here —
    // the cap having tripped is instead proven by the claim refusal itself
    // and the absence of a 4th dispatch.
    const int calls_before_4th = h.dispatch_calls;
    auto rr4 = ev.remediate(pid, {"agentA"});
    CHECK_FALSE(rr4.ok);
    CHECK_FALSE(rr4.degraded); // a business rejection (cap exhausted), not a store degrade
    CHECK(rr4.error.find("already in flight") != std::string::npos);
    CHECK(h.dispatch_calls == calls_before_4th); // refused at claim time — no 4th dispatch
}

TEST_CASE("policy evaluator: remediate refuses a second call while a FixWait is already "
          "in flight for the policy (governance UP-3, 2026-08-24)",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")}; // non_compliant
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);
    h.canned["agentA|fixp"] = {1, "ok"};

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    auto rr1 = ev.remediate(pid, {"agentA"});
    REQUIRE(rr1.ok);
    const int calls_after_first = h.dispatch_calls;

    // NO tick() here — the first call's durable PolicyStore claim
    // (HA WS-3 3.4, `claim_remediation`) is still live (collect_ready()'s
    // FixWait maturation is the only thing that releases it, and its grace
    // window hasn't elapsed). A second call for the SAME policy must be
    // refused rather than dispatching another fix and burning a second
    // attempt against the retry cap on top of the first.
    auto rr2 = ev.remediate(pid, {"agentA"});
    CHECK_FALSE(rr2.ok);
    CHECK_FALSE(rr2.degraded); // this is a business rejection, not a store degrade
    CHECK(rr2.error.find("already in flight") != std::string::npos);
    CHECK(h.dispatch_calls == calls_after_first); // no second dispatch happened
}

TEST_CASE("policy evaluator: two PolicyEvaluator instances sharing one store remediate a "
          "target exactly once (HA WS-3 3.4 durable claim)",
          "[pg][policy][evaluator][claim]") {
    // Regression for the double-dispatch/double-attempt-count hazard the
    // durable claim closes: `remediating_`/`ReservationGuard` (governance
    // UP-3, 2026-08-24) was a PER-INSTANCE in-memory guard — two independent
    // PolicyEvaluator instances (simulating two HA replicas) shared no state
    // at all, so a second instance targeting the SAME agent explicitly
    // (bypassing the non_compliant status filter, which the first call's own
    // 'fixing' write would otherwise narrow away before the second instance
    // ever ran) would previously double-dispatch the fix and
    // double-increment fix_attempt_count. Explicit `{"agentA"}` on BOTH
    // calls is required to exercise this: with an empty agent_ids list the
    // pre-existing non_compliant filter alone (get_policy_agent_statuses)
    // already excludes agentA once the first call's synchronous dispatch
    // marks it 'fixing' — sequential single-threaded execution means that
    // would pass even under the OLD, pre-claim code, so it would not be a
    // real regression test for the CAS.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")}; // non_compliant
    h.canned["agentA|fixp"] = {1, "ok"};
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);

    PolicyEvaluator evA(h.deps());
    PolicyEvaluator evB(h.deps());
    REQUIRE_FALSE(exec_id_of(evA.evaluate_now(pid)).empty());
    h.fake_now += 20;
    evA.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    const int calls_before = h.dispatch_calls;
    auto rrA = evA.remediate(pid, {"agentA"});
    auto rrB = evB.remediate(pid, {"agentA"});

    REQUIRE(rrA.ok);
    CHECK_FALSE(rrB.ok);
    CHECK_FALSE(rrB.degraded); // a business rejection (already claimed), not a store degrade
    CHECK(rrB.error.find("already in flight") != std::string::npos);
    CHECK(h.dispatch_calls == calls_before + 1); // exactly one fix dispatch, not two

    // fix_attempt_count must be exactly 1 after the race above (not 2): TWO
    // more successful 'fixing' writes (matching the single-instance cap
    // test's total of three) bring it to kMaxFixAttempts=3, and a THIRD
    // attempt at that point must be refused AT CLAIM TIME (HA WS-3 3.4 —
    // claim_remediation's own WHERE guard, not update_agent_status's
    // dispatched-then-forced-to-'error' CASE). If the race above had
    // double-incremented (count already 2, not 1), only ONE more successful
    // write would be needed to reach the cap and this refusal would land
    // one iteration early with a dispatch still recorded for it.
    for (int i = 0; i < 2; ++i) {
        h.fake_now += 20;
        evA.tick(true); // mature the previous round's FixWait, releasing its claim
        auto rr = evA.remediate(pid, {"agentA"});
        REQUIRE(rr.ok);
    }
    h.fake_now += 20;
    evA.tick(true); // mature the 3rd round's FixWait, releasing its claim
    const int calls_before_cap = h.dispatch_calls;
    auto rr_capped = evA.remediate(pid, {"agentA"});
    CHECK_FALSE(rr_capped.ok);
    CHECK_FALSE(rr_capped.degraded);
    CHECK(rr_capped.error.find("already in flight") != std::string::npos);
    CHECK(h.dispatch_calls == calls_before_cap); // refused at claim time — no dispatch
}

TEST_CASE("policy evaluator: remediate releases the claim without burning a retry attempt "
          "when the fix send fails and re-remediate re-claims it",
          "[pg][policy][evaluator][claim]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")}; // non_compliant
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);
    // agentA is deliberately NOT canned for "fixp" -- the fake dispatch_fn
    // (fixed above) records it in outcome.not_sent, simulating an
    // offline/unreachable device at delivery time.

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    // Three remediate() attempts, each claiming then failing to deliver.
    // None of these may ever reach update_agent_status("fixing") -- if the
    // claim were released WITH an attempt burned, the fix_attempt_count cap
    // (kMaxFixAttempts=3) would already have tripped by the third of these.
    for (int i = 0; i < 3; ++i) {
        auto rr = ev.remediate(pid, {"agentA"});
        REQUIRE(rr.ok); // dispatch itself succeeded -- a valid execution_id was minted
        // Honest count (HA WS-3 3.4): nothing was DELIVERED (agentA landed in
        // outcome.not_sent), so agents == 0 even though ok == true and a
        // real dispatch call was made.
        CHECK(rr.agents == 0);
        // Nothing was delivered -- no FixWait entry queued, no status write.
        CHECK(h.status_of(pid, "agentA") == "non_compliant");
    }

    // Each of the three releases above must have cleared the claim (else
    // this call would be refused as "already in flight"). Wire up a real
    // delivery and confirm the claim is re-claimable and the fix actually
    // dispatches.
    h.canned["agentA|fixp"] = {1, "ok"};
    auto rr = ev.remediate(pid, {"agentA"});
    REQUIRE(rr.ok);
    CHECK(rr.agents == 1);
    // fix_attempt_count is still 0 going into this write (none of the three
    // not_sent releases incremented it) -- 'fixing', not the capped 'error'
    // three real increments would have produced.
    CHECK(h.status_of(pid, "agentA") == "fixing");
}

TEST_CASE("policy evaluator: a mixed delivered+quarantined remediate batch marks only the "
          "delivered target 'fixing' (HA WS-3 3.4 review B1)",
          "[pg][policy][evaluator]") {
    // Regression for review B1: compute_delivered's `not_delivered` set must
    // fold in outcome.denied_quarantined alongside outcome.not_sent -- a
    // claimed target the #881 quarantine gate refused must be released
    // without burning a retry attempt (like an offline/not_sent target),
    // never mistaken for delivered just because SOMETHING in the batch was
    // sent (outcome.sent > 0). The underlying by-value-move defect the B1
    // finding actually caught is now prevented at the type level (the audit
    // sink in server.cpp takes the outcome by const reference rather than by
    // value) -- this test locks the downstream compute_delivered() CONTRACT
    // itself: a mixed sent>0 batch must still classify each id correctly.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);

    // agentA is a normal delivered target; agentB is quarantined -- claimed
    // (it is a member of the policy's management group, so the
    // confused-deputy scope intersection admits it), but the fake
    // dispatch_fn denies it via denied_quarantined instead of sending or
    // canned-absent-not_sent'ing it. No evaluate_now()/check needed: an
    // explicit agent_ids list bypasses the non_compliant status filter
    // entirely (same shape as the two-instances claim test above).
    h.canned["agentA|fixp"] = {1, "ok"};
    h.quarantined.insert("agentB");

    PolicyEvaluator ev(h.deps());
    auto rr = ev.remediate(pid, {"agentA", "agentB"});
    REQUIRE(rr.ok);
    // Honest count: only agentA was actually delivered.
    CHECK(rr.agents == 1);

    // Delivered target: marked 'fixing' by the synchronous update_agent_status
    // call inside remediate() -- no tick() needed to observe it.
    CHECK(h.status_of(pid, "agentA") == "fixing");
    // Quarantined target: claimed (claim_remediation's fresh-INSERT branch
    // seeds an 'unknown' row to carry the claim) then released WITHOUT a
    // status write or a burned retry attempt -- it must NOT read 'fixing'.
    CHECK(h.status_of(pid, "agentB") == "unknown");

    // The quarantined target's claim must have been released (not left
    // dangling): a fresh remediate() naming only agentB, now un-quarantined
    // and wired up for delivery, re-claims and delivers it -- proving the
    // release actually happened rather than merely not writing 'fixing'.
    h.quarantined.erase("agentB");
    h.canned["agentB|fixp"] = {1, "ok"};
    auto rr2 = ev.remediate(pid, {"agentB"});
    REQUIRE(rr2.ok);
    CHECK(rr2.agents == 1);
    CHECK(h.status_of(pid, "agentB") == "fixing");
}

TEST_CASE("policy evaluator: a mixed delivered+kill_switched_os remediate batch marks only "
          "the delivered target 'fixing' and re-dispatches the withheld one once restored (#5294)",
          "[pg][policy][evaluator]") {
    // compute_delivered's `not_delivered` set must fold in
    // outcome.kill_switched_os: in a sent>0 batch the withheld id is absent
    // from `sent`, so without it the id reads as delivered and the
    // per-(policy,agent) claim is never re-attempted after the switch is
    // turned back on.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);

    h.canned["agentA|fixp"] = {1, "ok"};
    h.kill_switched_os.insert("agentB");

    PolicyEvaluator ev(h.deps());
    auto rr = ev.remediate(pid, {"agentA", "agentB"});
    REQUIRE(rr.ok);
    CHECK(rr.agents == 1);
    CHECK(h.status_of(pid, "agentA") == "fixing");
    CHECK(h.status_of(pid, "agentB") == "unknown");

    h.kill_switched_os.erase("agentB");
    h.canned["agentB|fixp"] = {1, "ok"};
    auto rr2 = ev.remediate(pid, {"agentB"});
    REQUIRE(rr2.ok);
    CHECK(rr2.agents == 1);
    CHECK(h.status_of(pid, "agentB") == "fixing");
}

TEST_CASE("policy evaluator: an os_gate_unreadable outcome leaves the WHOLE remediate batch "
          "undelivered and releases the claims for retry (#5294)",
          "[pg][policy][evaluator][claim]") {
    // compute_delivered has no dedicated os_gate_unreadable branch: the
    // refusal (sent == 0, no per-id data) is caught by the residual
    // `sent == 0 && claimed > not_delivered` rule. Pin that, so a later edit
    // to the residual cannot silently mark the batch delivered.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);

    h.os_gate_unreadable_outcome = true;
    PolicyEvaluator ev(h.deps());
    auto rr = ev.remediate(pid, {"agentA", "agentB"});
    REQUIRE(rr.ok);
    CHECK(rr.agents == 0);
    CHECK(h.status_of(pid, "agentA") == "unknown");
    CHECK(h.status_of(pid, "agentB") == "unknown");

    h.os_gate_unreadable_outcome = false;
    h.canned["agentA|fixp"] = {1, "ok"};
    h.canned["agentB|fixp"] = {1, "ok"};
    auto rr2 = ev.remediate(pid, {"agentA", "agentB"});
    REQUIRE(rr2.ok);
    CHECK(rr2.agents == 2);
    CHECK(h.status_of(pid, "agentA") == "fixing");
    CHECK(h.status_of(pid, "agentB") == "fixing");
}

TEST_CASE("policy evaluator: a route_unreadable outcome leaves the WHOLE remediate batch "
          "undelivered and releases the claim for retry (WS-4 4.2b Task D, #3424/#3511 "
          "under-count)",
          "[pg][policy][evaluator][claim]") {
    // compute_delivered's `route_unreadable` branch must mirror
    // `containment_unreadable`'s exactly: nothing in the claimed batch was
    // individually evaluated, so the WHOLE batch is treated as not
    // delivered (agents == 0, no status write, no attempt burned, claim
    // released for a later retry) -- never partially settled.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")}; // non_compliant
    h.canned["agentA|fixp"] = {1, "ok"};
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    h.route_unreadable_outcome = true;
    auto rr = ev.remediate(pid, {"agentA"});
    REQUIRE(rr.ok); // dispatch itself succeeded -- a valid execution_id was minted
    // Honest count: the directory read degraded, so nothing was DELIVERED.
    CHECK(rr.agents == 0);
    // Nothing was delivered -- no FixWait entry queued, no status write.
    CHECK(h.status_of(pid, "agentA") == "non_compliant");

    // The claim must have been released (not left dangling): a fresh
    // remediate() with the directory read recovered re-claims and delivers.
    h.route_unreadable_outcome = false;
    auto rr2 = ev.remediate(pid, {"agentA"});
    REQUIRE(rr2.ok);
    CHECK(rr2.agents == 1);
    CHECK(h.status_of(pid, "agentA") == "fixing");
}

TEST_CASE("policy evaluator: a MIXED route_unreadable remediate batch marks only the "
          "route-degraded target for retry, leaving the genuinely-delivered sibling "
          "'fixing' (WS-4 4.2b Task D fix regression, #3424/#3511 -- compute_delivered's "
          "early return on `route_unreadable` was REMOVED because a degraded directory "
          "read does NOT force outcome.sent == 0; the fix must not regress to reporting a "
          "genuinely-delivered device as undelivered just because a sibling in the same "
          "batch was route-degraded)",
          "[pg][policy][evaluator][claim]") {
    // Sibling of the WHOLE-batch route_unreadable case immediately above,
    // but MIXED: unlike `containment_unreadable` (which withholds every id
    // BEFORE any send, forcing sent == 0), a degraded GatewayRouteStore
    // directory read does not stop the arm walk -- a locally-connected
    // device in the same batch is still genuinely delivered while a
    // directory-only device lands in `not_sent`. If compute_delivered ever
    // regresses to its pre-fix `containment_unreadable || route_unreadable`
    // early return, this whole batch would come back not-delivered and
    // agentA -- ALREADY DELIVERED -- would be reported not-delivered,
    // silently re-dispatching a fix instruction that already ran.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);

    // agentA is genuinely delivered (canned response); agentB is the
    // directory-only device the SAME degraded directory read could not
    // resolve for this batch.
    h.canned["agentA|fixp"] = {1, "ok"};
    h.route_degraded_agents.insert("agentB");

    PolicyEvaluator ev(h.deps());
    auto rr = ev.remediate(pid, {"agentA", "agentB"});
    REQUIRE(rr.ok);
    // Honest count: only agentA was actually delivered -- NOT zero (the
    // pre-fix whole-batch-undelivered answer this test pins against).
    CHECK(rr.agents == 1);

    // Delivered target: marked 'fixing'.
    CHECK(h.status_of(pid, "agentA") == "fixing");
    // Route-degraded target: claimed, then released WITHOUT a status write
    // or a burned retry attempt -- must NOT read 'fixing'.
    CHECK(h.status_of(pid, "agentB") == "unknown");

    // The route-degraded target's claim was actually released (not left
    // dangling): re-remediating ONLY agentB, once the directory read
    // recovers, re-claims and delivers it.
    h.route_degraded_agents.erase("agentB");
    h.canned["agentB|fixp"] = {1, "ok"};
    auto rr2 = ev.remediate(pid, {"agentB"});
    REQUIRE(rr2.ok);
    CHECK(rr2.agents == 1);
    CHECK(h.status_of(pid, "agentB") == "fixing");
}

TEST_CASE("policy evaluator: verify dispatch failure -> error", "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")}; // non_compliant
    h.canned["agentA|fixp"] = {1, "ok"};
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    auto rr = ev.remediate(pid, {});
    REQUIRE(rr.ok);

    // Remove the verify instruction definition before the FixWait matures, so the
    // post-check dispatch resolves to an unknown instruction and returns "".
    REQUIRE(h.is.delete_definition("test.verify"));

    h.fake_now += 20;
    ev.tick(true); // collect FixWait -> verify dispatch fails -> error

    CHECK(h.status_of(pid, "agentA") == "error");
}

TEST_CASE("policy evaluator: manual remediation fix -> verify -> compliant",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")}; // non_compliant first
    auto pid = h.author("result.hostname != ''", /*with_fix=*/true);

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    // Wire up the fix + verify responses, then remediate.
    h.canned["agentA|fixp"] = {1, "ok"};
    h.canned["agentA|verifyp"] = {1, out_json("fixed", "yes")};

    auto rr = ev.remediate(pid, {});
    REQUIRE(rr.ok);
    CHECK(rr.agents == 1);

    h.fake_now += 20;
    ev.tick(true); // collect FixWait -> dispatch verify
    h.fake_now += 20;
    ev.tick(true); // collect verify -> final verdict

    CHECK(h.status_of(pid, "agentA") == "compliant");
}

TEST_CASE("policy evaluator: remediation rejected when no fix_instruction",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "")};
    auto pid = h.author("result.hostname != ''", /*with_fix=*/false);

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    auto rr = ev.remediate(pid, {});
    CHECK_FALSE(rr.ok);
    CHECK(rr.error.find("remediation pathway") != std::string::npos);
}

// ============================================================================
// Multi-replica dispatch claim (ADR-0056) — the regression test for the
// design this migration exists to settle.
// ============================================================================

TEST_CASE("policy evaluator: two instances sharing one store dispatch a policy exactly once "
          "per interval, and only the dispatcher collects it",
          "[pg][policy][evaluator][claim]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "")};
    // A short, explicit interval so dispatch_due() actually claims on tick()
    // rather than relying on evaluate_now()'s bypass.
    auto pid = h.author("result.hostname != ''", /*with_fix=*/false, /*interval_seconds=*/300);

    // Two independent PolicyEvaluator instances, sharing the SAME
    // PolicyStore/DB (simulating two server replicas) but each with its OWN
    // in-memory in_flight_ (Deps carries no shared state between them) and
    // its OWN dispatch counter via a shared Harness dispatch_fn (dispatch
    // calls are counted process-wide in `h`, which is enough to prove
    // dedup — both evaluators funnel through the same fake dispatch_fn).
    PolicyEvaluator evA(h.deps());
    PolicyEvaluator evB(h.deps());

    // Both tick at the same logical moment. Only one may win the advisory
    // lock and claim the due policy; the other's dispatch_due() must claim
    // nothing this tick.
    evA.tick(true);
    evB.tick(true);
    CHECK(h.dispatch_calls == 1);

    // A second simultaneous tick round, still within the 300s interval:
    // neither dispatches again (the durable claim, not either evaluator's
    // own memory, is what prevents the second dispatch).
    h.fake_now += 20;
    evA.tick(true);
    evB.tick(true);
    CHECK(h.dispatch_calls == 1);

    // Whichever evaluator dispatched is the only one whose in_flight_ holds
    // the check — advance past grace and let BOTH collect. The verdict must
    // land exactly once, correctly, regardless of which instance dispatched
    // (the other's collect_ready() has nothing in its own in_flight_ for
    // this execution, so it is a no-op for this check).
    h.fake_now += 300; // past grace AND past the 300s interval
    evA.tick(true);
    evB.tick(true);

    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
    // The interval elapsed during that last round, so a THIRD dispatch is
    // expected (from whichever instance's dispatch_due() wins the claim
    // this time) — total calls is 2, not 3+, proving the second round above
    // truly claimed nothing.
    CHECK(h.dispatch_calls == 2);
}

// #3495 governance Gate 3 re-review (architect, 2026-08-30): PolicyEvaluator
// was the fourth production consumer of the shared command_dispatch_fn
// closure and was missed by the original #3495 fix — policy_eval_thread_
// still joined before agent_server_->Shutdown(deadline). That join-ordering
// half of the fix is real and stays (see test_shutdown_join_order.cpp).
//
// An EARLIER version of this Gate 3 round also added a should_stop check
// inside dispatch_due()'s per-claimed-policy loop, mirroring the other three
// engines. Gate 4 unhappy-path (2026-08-30, UP-1/UP-2) caught that this was
// itself a NEW BLOCKING bug: claim_due_policies durably stamps
// `last_dispatched_at` for EVERY due policy in ONE transaction BEFORE the
// loop starts — a should_stop break partway through the loop leaves the
// un-processed tail claimed but never actually checked, silently skipping
// them for up to a full `default_interval_seconds` (not "the next tick" as
// an earlier version of the removed check's comment incorrectly claimed —
// the staleness sweep it cited only resets 'fixing' status rows, never this
// claim). That should_stop check was REMOVED (see dispatch_due()'s own
// comment for the full reasoning); this test now proves the corrected
// behavior — should_stop does NOT stop dispatch_due() from processing every
// claimed policy — so a future regression re-adding that check fails here,
// not silently in production.
TEST_CASE("policy evaluator: dispatch_due() processes every claimed policy "
          "regardless of should_stop, since claim_due_policies already "
          "durably committed all of them",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);

    // A second check instruction/plugin distinct from Harness's own
    // "test.check" -> "checkp", so the two policies' dispatches are
    // distinguishable BY PLUGIN NAME. Both policies dispatch the same
    // targets under the same generated-execution_id shape, and a status row
    // is only written later by collect_ready() (not by this single tick) —
    // dispatched_plugins is the one signal available within one tick call
    // that ties a dispatch back to a specific policy.
    InstructionDefinition d2;
    d2.id = "test.check2";
    d2.name = "test.check2";
    d2.version = "1.0.0";
    d2.type = "question";
    d2.plugin = "checkp2";
    d2.action = "run";
    d2.enabled = true;
    REQUIRE(h.is.create_definition(d2).has_value());

    // Two distinct policies, each with exactly one applicable check — a
    // fresh policy has no policy_dispatch_state row yet, so claim_due_policies
    // claims it on its very first tick with no preceding evaluate_now().
    h.author("result.hostname != ''"); // check: test.check -> checkp
    const std::string frag_b = "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n"
                               "spec:\n  check:\n    instruction: test.check2\n    compliance: "
                               "\"result.hostname != ''\"\n";
    auto fid_b = yuzu::test::create_fragment_for_test(h.ps, frag_b, &h.is);
    REQUIRE(fid_b.has_value());
    const std::string pol_b = "apiVersion: yuzu.io/v1alpha1\nkind: Policy\n"
                              "spec:\n  fragment: " +
                              *fid_b + "\n  managementGroups:\n    - " + h.group_id + "\n";
    REQUIRE(h.ps.create_policy(pol_b).has_value()); // check: test.check2 -> checkp2

    auto deps = h.deps();
    // Stop signals true from the very first check — the strongest possible
    // adversarial case. If dispatch_due() honored this (like its Gate 3
    // round briefly did), NEITHER policy would be checked despite BOTH
    // already being durably claimed above.
    deps.should_stop = [] { return true; };
    PolicyEvaluator ev(deps);

    ev.tick(true); // collect_ready() is a no-op (nothing in flight yet); dispatch_due() claims both, must dispatch both

    REQUIRE(h.dispatch_calls == 2); // NOT 0, NOT 1 — should_stop=true never gates this loop
    REQUIRE(h.dispatched_plugins.size() == 2);
    // Both plugins fired — proves BOTH policies' kickoff_check ran despite
    // should_stop reporting true throughout.
    const bool checkp_fired =
        h.dispatched_plugins[0] == "checkp" || h.dispatched_plugins[1] == "checkp";
    const bool checkp2_fired =
        h.dispatched_plugins[0] == "checkp2" || h.dispatched_plugins[1] == "checkp2";
    CHECK(checkp_fired);
    CHECK(checkp2_fired);
}

// #3495 (governance consistency-auditor, 2026-08-30): collect_ready() is now
// the ONLY should_stop site left in PolicyEvaluator (dispatch_due()'s was
// removed above) — this proves it actually works, not just that it exists.
// Unlike dispatch_due()'s claim, collect_ready()'s `ready` items carry no
// durable pre-commit, so deferring them to the next tick is genuinely safe
// here (see collect_ready()'s own comment). should_stop is checked once per
// item, at the TOP of the loop before that item's own work begins (same
// semantics as every other engine) — so should_stop already true when
// tick() is called defers EVERY ready item, not just the ones after the
// first; there is no partial-processing case to observe here the way there
// is for a dispatch-bearing loop (dispatch_due()'s own test covers that
// shape instead, where each iteration's own work is a blocking call).
TEST_CASE("policy evaluator: collect_ready() defers every ready item when "
          "should_stop() already reports true",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "a")};
    auto pid_a = h.author("result.hostname != ''");
    auto pid_b = h.author("result.hostname != ''");

    // A mutable flag rather than a fixed lambda: should_stop must read false
    // while seeding two in-flight checks (evaluate_now doesn't consult it —
    // it's a manual, operator-triggered dispatch, not a tick loop), then
    // true once collect_ready() itself is under test.
    bool stop = false;
    auto deps = h.deps();
    deps.should_stop = [&stop] { return stop; };
    PolicyEvaluator ev(deps);

    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid_a)).empty());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid_b)).empty());
    h.fake_now += 20; // past grace_seconds (15) — both now "ready" for collect_ready()

    stop = true;
    ev.tick(true); // collect_ready() must process NEITHER ready item

    // Neither policy got an agent_status write. (Both policies' next
    // interval due-time was already pushed out by evaluate_now's own
    // durable stamp, so dispatch_due() finds nothing due in this same
    // tick() and cannot interfere with this assertion.)
    CHECK(h.status_of(pid_a, "agentA") == "<none>");
    CHECK(h.status_of(pid_b, "agentA") == "<none>");

    // NOT a temporary defer: collect_ready() dequeues every past-grace item
    // from in_flight_ into `ready` UNCONDITIONALLY, before the should_stop
    // loop even runs (see collect_ready()'s own comment) — so both entries
    // are already gone from in_flight_ by this point, regardless of
    // should_stop's value. A second tick(), even with should_stop now
    // false, has nothing left to collect for either policy; both stay
    // "<none>" until the next interval's fresh Check dispatch (UP-3, Gate 4
    // unhappy-path) — proving the bounded-but-real loss this component's
    // design accepts, not a false "it recovers on retry" claim.
    stop = false;
    ev.tick(true);
    CHECK(h.status_of(pid_a, "agentA") == "<none>");
    CHECK(h.status_of(pid_b, "agentA") == "<none>");
}

// #3495 companion (mirrors the PreflightRunner/ScheduleRunner control cases,
// governance quality-engineer, 2026-08-30): should_stop literally UNSET
// (every pre-existing production/test Deps that predates this field) must
// still process every due policy in one tick, not just the first — the
// classic off-by-one risk for a newly added optional predicate.
TEST_CASE("policy evaluator: an unset should_stop claims every due policy, "
          "not just the first",
          "[pg][policy][evaluator]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.author("result.hostname != ''");
    h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps()); // .should_stop left unset (default std::function<bool()>{})
    ev.tick(true);

    CHECK(h.dispatch_calls == 2);
}

// ═══════════════════════════════════════════════════════════════════════════
// #4981 PR-1 (Finding B, B6): a scope-expression policy's target resolution
// bypasses the dispatch ladder entirely — PolicyEvaluator::resolve_targets is
// the ONE place that owns its own observability for a degraded
// AgentRegistry::evaluate_scope. Confirms a degraded-presence scenario makes
// target resolution return empty (never crashes, never proceeds with a
// wrong/partial target set) AND increments yuzu_scope_eval_degraded_total
// with reason=presence_degraded.
// ═══════════════════════════════════════════════════════════════════════════

namespace {
using yuzu::server::detail::AgentRegistry;
using yuzu::server::detail::EventBus;

yuzu::test::PgTestTemplate policy_presence_tpl{"policyevalpresence", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    OfflineEndpointStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("policyevalpresence template: store failed to migrate");
}};
} // namespace

TEST_CASE("policy evaluator: a scope-expression policy's target resolution reports "
          "presence_degraded rather than silently proceeding as empty-scope",
          "[pg][policy][evaluator][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);

    // A SECOND Postgres database (own template) for the degraded presence
    // store — deliberately separate from the policy/response/mgmt-group pool
    // above so locking its table can't interfere with PolicyStore's own
    // reads on this same test.
    YUZU_REQUIRE_PG_DB_TPL(presence_db, policy_presence_tpl);
    PgPool short_lock_pool{
        {.conninfo = presence_db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    OfflineEndpointStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    EventBus bus;
    yuzu::MetricsRegistry metrics;
    AgentRegistry registry(bus, metrics);
    registry.configure_presence(&degraded_store, std::chrono::hours(1));

    PgConn locker{PQconnectdb(presence_db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    REQUIRE(yuzu::server::pg::exec_params(
                locker.get(), "LOCK TABLE endpoint_state.endpoints IN ACCESS EXCLUSIVE MODE",
                std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    // A scope-expression policy (no management groups) — the branch that
    // reaches d_.registry->evaluate_scope inside resolve_targets. Defines a
    // fix_instruction so remediate() below reaches its own resolve_targets
    // call rather than short-circuiting on "no remediation pathway".
    auto fid = yuzu::test::create_fragment_for_test(h.ps, "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n"
                                    "spec:\n  check:\n    instruction: test.check\n"
                                    "    compliance: \"result.hostname != ''\"\n"
                                    "  fix:\n    instruction: test.fix\n");
    REQUIRE(fid.has_value());
    auto pid = h.ps.create_policy("apiVersion: yuzu.io/v1alpha1\nkind: Policy\n"
                                  "spec:\n  fragment: " +
                                  *fid + "\n  scope: ostype == \"linux\"\n");
    REQUIRE(pid.has_value());

    auto d = h.deps();
    d.registry = &registry;
    d.metrics = &metrics;

    PolicyEvaluator ev(d);
    auto result = ev.evaluate_now(*pid);
    // #4981 PR-1 adversarial-review MEDIUM fix: a degraded scope evaluation
    // is NOT a clean "no check instruction / matches no agents" empty-string
    // result — kickoff_check now distinguishes "genuinely empty scope" from
    // "scope evaluation aborted" and returns std::unexpected for the latter,
    // which the REST /evaluate route maps to 503 (previously this collapsed
    // to a false 409).
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().find("presence_degraded") != std::string::npos);
    // Never proceeded with a wrong/partial target set — no dispatch fired.
    CHECK(h.dispatch_calls == 0);
    CHECK(metrics.counter("yuzu_scope_eval_degraded_total", {{"reason", "presence_degraded"}})
              .value() == 1);

    // remediate()'s refusal message (B6) names the actual degradation rather
    // than claiming a genuine empty-scope result, AND (adversarial-review
    // MEDIUM fix) sets `degraded = true` so the REST /remediate route maps
    // this to 503/audit "error" rather than 400/audit "denied" — a degraded
    // scope evaluation is an infrastructure fault, not an operator denial.
    auto remediation = ev.remediate(*pid, {"some-agent"});
    REQUIRE_FALSE(remediation.error.empty());
    CHECK(remediation.error.find("presence_degraded") != std::string::npos);
    CHECK(remediation.degraded);

    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
}

TEST_CASE("policy evaluator: a Forensics-tier check gets a verdict and stores only the fixed token "
          "(#4990, #9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    constexpr const char* kMarker = "marker-4990-check-output";
    const std::string plugin = yuzu::server::test::kForensicsPlugin;
    h.canned["agentA|" + plugin] = {1, out_json("hostname", kMarker)};
    h.canned["agentB|" + plugin] = {1, out_json("hostname", "")};
    auto pid = h.author("result.hostname != ''", /*with_fix=*/false, /*interval=*/0,
                        "test.check_forensic");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20; // past grace
    ev.tick(true);

    REQUIRE(h.dispatch_calls == 1);
    CHECK(h.dispatched_plugins.front() == plugin);
    // The verdict comes from the Forensics-tier answer; the stored result is the fixed token.
    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
    for (const char* agent : {"agentA", "agentB"}) {
        auto st = h.ps.get_agent_status(pid, agent);
        REQUIRE(st.has_value());
        REQUIRE(st->has_value());
        CHECK((*st)->check_result == kRestrictedCheckResult);
        CHECK((*st)->check_result.find(kMarker) == std::string::npos);
    }
}

TEST_CASE("policy evaluator: a row with an empty stored plugin gets its verdict and the fixed token "
          "(#9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    constexpr const char* kMarker = "marker-9402-empty-plugin";
    h.stored_plugin_override = "";
    h.canned["agentA|checkp"] = {1, out_json("hostname", kMarker)};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "")};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
    for (const char* agent : {"agentA", "agentB"}) {
        auto st = h.ps.get_agent_status(pid, agent);
        REQUIRE(st.has_value());
        REQUIRE(st->has_value());
        CHECK((*st)->check_result == kRestrictedCheckResult);
        CHECK((*st)->check_result.find(kMarker) == std::string::npos);
    }
}

TEST_CASE("policy evaluator: a throwing evaluation over a restricted row stores the fixed token and "
          "logs no answer bytes (#9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    constexpr const char* kMarker = "marker-9402-hook-text";
    h.stored_plugin_override = "";
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    auto pid = h.author("result.hostname != ''");

    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.before_evaluate_hook = [&](const std::string&) { throw std::runtime_error(kMarker); };
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;

    yuzu::test::LogCapture cap(spdlog::level::trace);
    ev.tick(true);
    cap.stop();

    CHECK(h.status_of(pid, "agentA") == "error");
    auto st = h.ps.get_agent_status(pid, "agentA");
    REQUIRE(st.has_value());
    REQUIRE(st->has_value());
    CHECK((*st)->check_result == kRestrictedCheckResult);
    CHECK(cap.text().find(kMarker) == std::string::npos);
    CHECK(cap.text().find("restricted_answer") != std::string::npos);
    CHECK(metrics.counter("yuzu_server_policy_unevaluable_responses_total", {{"reason", "exception"}})
              .value() == 1);
}

TEST_CASE("policy evaluator: an ordinary check still gets its verdict and stored output (#4990 "
          "control)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "marker-4990-ordinary")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "")};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
    auto st = h.ps.get_agent_status(pid, "agentA");
    REQUIRE(st.has_value());
    REQUIRE(st->has_value());
    CHECK((*st)->check_result.find("marker-4990-ordinary") != std::string::npos);
}

TEST_CASE("policy evaluator: an unwired Forensics plugin set scores every check unknown (#4990)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.canned["agentA|checkp"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|checkp"] = {1, out_json("hostname", "yuzu-b")};
    auto pid = h.author("result.hostname != ''");

    auto deps = h.deps();
    deps.forensics_plugins = nullptr;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    CHECK(h.status_of(pid, "agentA") == "unknown");

    // A check on a Forensics-tier action reads nothing either without the set (#9402).
    const std::string plugin = yuzu::server::test::kForensicsPlugin;
    h.canned["agentA|" + plugin] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|" + plugin] = {1, out_json("hostname", "yuzu-b")};
    h.dispatch_calls = 0;
    auto forensic = h.author("result.hostname != ''", /*with_fix=*/false, /*interval=*/0,
                             "test.check_forensic");
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(forensic)).empty());
    h.fake_now += 20;
    ev.tick(true);
    CHECK(h.dispatch_calls == 1);
    CHECK(h.status_of(forensic, "agentA") == "unknown");
    auto st = h.ps.get_agent_status(forensic, "agentA");
    REQUIRE(st.has_value());
    REQUIRE(st->has_value());
    CHECK((*st)->check_result.empty());
}

// ---------------------------------------------------------------------------
// G01: policy evaluation must not dispatch a pair whose execute gate (or destructive
// class) an interactive caller could not clear, and a refused dispatch is recorded as
// `blocked` with the reason. The dispatch-count cases use the harness's own spy
// dispatch_fn, so the assertion is the authorization effect itself (did the pair reach
// dispatch?), not a mirror of any decision. The pairs are real capability rows from the
// full production registry (`YUZU_ALL_CAPABILITY_FRAGMENTS`):
//   content_dist.execute_staged : Destructive, ExecuteGate::AdminOrApproval
//   echo.purge_source           : Destructive, ExecuteGate::None
//   echo.status                 : ReadOnly,    ExecuteGate::None   (control)
//   tags.set                    : Mutating,    ExecuteGate::None   (an allowed fix)
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kGatedPair = "content_dist.execute_staged";
constexpr const char* kDestructivePair = "echo.purge_source";
constexpr const char* kReadControlPair = "echo.status";

const CommandCapabilityRegistry& full_registry() {
    static const CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    return registry;
}

// Define an instruction on a <plugin>.<action> pair (id = "pair.<plugin>.<action>" unless one is
// given; a definition id is limited to 128 bytes, so a pair with a very long part needs one).
std::string define_real_pair(Harness& h, const std::string& plugin, const std::string& action,
                             const std::string& id = {}, const std::string& approval_mode = {}) {
    InstructionDefinition d;
    d.id = id.empty() ? "pair." + plugin + "." + action : id;
    d.approval_mode = approval_mode;
    d.name = d.id;
    d.version = "1.0.0";
    d.type = "question";
    d.plugin = plugin;
    d.action = action;
    d.enabled = true;
    REQUIRE(h.is.create_definition(d).has_value());
    return d.id;
}

// Fragment + policy bound to the harness's static group: check = check_instruction, and
// (when fix_instruction is non-empty) fix = fix_instruction with a post-check on
// `verify_instruction`.
std::string author_real_pairs(Harness& h, const std::string& check_instruction,
                              const std::string& fix_instruction = {},
                              const std::string& verify_instruction = "test.verify") {
    std::string frag = std::string("apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n") +
                       "spec:\n  check:\n    instruction: " + check_instruction +
                       "\n    compliance: \"result.hostname != ''\"\n";
    if (!fix_instruction.empty()) {
        frag += "  fix:\n    instruction: " + fix_instruction + "\n";
        frag += "  postCheck:\n    instruction: " + verify_instruction +
                "\n    compliance: \"result.hostname != ''\"\n";
    }
    auto fid = yuzu::test::create_fragment_for_test(h.ps, frag, &h.is);
    REQUIRE(fid.has_value());
    const std::string pol = std::string("apiVersion: yuzu.io/v1alpha1\nkind: Policy\n") +
                            "spec:\n  fragment: " + *fid + "\n  managementGroups:\n    - " +
                            h.group_id + "\n";
    auto pid = h.ps.create_policy(pol);
    REQUIRE(pid.has_value());
    return *pid;
}

bool pair_was_dispatched(const Harness& h, const std::string& pair) {
    for (const auto& p : h.dispatched_pairs)
        if (p == pair)
            return true;
    return false;
}

// A plugin response the check CEL ("result.hostname != ''") scores non_compliant.
void can_non_compliant(Harness& h, const std::string& plugin) {
    h.canned["agentA|" + plugin] = {1, out_json("hostname", "")};
    h.canned["agentB|" + plugin] = {1, out_json("hostname", "")};
}

// The parsed check_result of an agent's status row.
nlohmann::json row_json(Harness& h, const std::string& pid, const std::string& agent) {
    auto s = h.ps.get_agent_status(pid, agent);
    REQUIRE(s.has_value());
    REQUIRE(s->has_value());
    return nlohmann::json::parse((*s)->check_result);
}

// Every target is `blocked` with this phase, reason, plugin and action.
void check_blocked(Harness& h, const std::string& pid, const std::string& phase,
                   const std::string& reason, const std::string& plugin,
                   const std::string& action) {
    for (const char* agent : {"agentA", "agentB"}) {
        INFO("agent " << agent);
        REQUIRE(h.status_of(pid, agent) == "blocked");
        const auto j = row_json(h, pid, agent);
        CHECK(j["phase"] == phase);
        CHECK(j["result"] == "blocked");
        CHECK(j["reason"] == reason);
        CHECK(j["plugin"] == plugin);
        CHECK(j["action"] == action);
    }
}

std::vector<AuditEvent> audit_rows(AuditStore& audit, const std::string& action) {
    AuditQuery q;
    q.action = action;
    q.limit = 100;
    auto rows = audit.query(q);
    REQUIRE(rows.has_value());
    return *rows;
}

// Metrics reads that do not create a series by reading it.
double denied(yuzu::MetricsRegistry& m, const char* reason) {
    return m.counter("yuzu_server_policy_dispatch_denied_total", {{"reason", reason}}).value();
}

} // namespace

TEST_CASE("policy dispatch approval: a pair with an execute gate is not dispatched when a "
          "policy check is evaluated on operator request",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "content_dist");
    const auto check = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check);

    PolicyEvaluator ev(h.deps());
    auto kicked = ev.evaluate_now(pid);
    h.fake_now += 20;
    ev.tick(true);

    CHECK_FALSE(pair_was_dispatched(h, kGatedPair));
    CHECK(h.dispatch_calls == 0);
    // The refusal is reported as a value, with no execution id, and is not an error.
    REQUIRE(kicked.has_value());
    CHECK(kicked->execution_id.empty());
    REQUIRE(kicked->denial.has_value());
    CHECK(kicked->denial->reason == PolicyDispatchDenialReason::Gated);
    // Recorded for every target, with the phase and reason.
    check_blocked(h, pid, "check", "gated", "content_dist", "execute_staged");
}

TEST_CASE("policy dispatch approval: a pair with an execute gate is not dispatched when a "
          "policy check comes due on a scheduler tick with no operator action",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "content_dist");
    const auto check = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check);

    PolicyEvaluator ev(h.deps());
    ev.tick(true); // a fresh policy is claimed due on its first tick
    h.fake_now += 20;
    ev.tick(true);

    CHECK_FALSE(pair_was_dispatched(h, kGatedPair));
    CHECK(h.dispatch_calls == 0);
    check_blocked(h, pid, "check", "gated", "content_dist", "execute_staged");

    // The same refusal on the next due tick changes no verdict or detail. last_check_at is
    // not compared: a refusal refreshes it from the database clock, so it can differ at a
    // second boundary.
    auto before = h.ps.get_agent_status(pid, "agentA");
    REQUIRE(before.has_value());
    REQUIRE(before->has_value());
    h.fake_now += 4000;
    ev.tick(true);
    CHECK(h.dispatch_calls == 0);
    auto after = h.ps.get_agent_status(pid, "agentA");
    REQUIRE(after.has_value());
    REQUIRE(after->has_value());
    CHECK((*after)->check_result == (*before)->check_result);
}

TEST_CASE("policy dispatch approval: a pair with an execute gate is not dispatched as a policy "
          "fix on operator remediate",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo"); // the read-only control check scores non_compliant
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check, fix);

    PolicyEvaluator ev(h.deps());
    auto kicked = ev.evaluate_now(pid);
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant"); // precondition: the check ran
    REQUIRE(pair_was_dispatched(h, kReadControlPair));

    auto rr = ev.remediate(pid, {"agentA"});

    CHECK_FALSE(pair_was_dispatched(h, kGatedPair));
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.degraded); // a refusal is not a store failure
    REQUIRE(rr.denial.has_value());
    CHECK(rr.denial->reason == PolicyDispatchDenialReason::Gated);
    REQUIRE(h.status_of(pid, "agentA") == "blocked");
    const auto j = row_json(h, pid, "agentA");
    CHECK(j["phase"] == "fix");
    CHECK(j["reason"] == "gated");
    CHECK(j["plugin"] == "content_dist");
    CHECK(j["action"] == "execute_staged");
    // The other agent was not asked about and keeps its verdict.
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
    // The claim was released after the fenced write, so the target can be claimed again.
    auto reclaim = h.ps.claim_remediation(pid, {"agentA"}, 1800);
    REQUIRE(reclaim.has_value());
    CHECK(reclaim->ids.size() == 1);
}

TEST_CASE("policy dispatch approval: a destructive pair is not dispatched when a policy check "
          "is evaluated on operator request",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "purge_source");
    const auto pid = author_real_pairs(h, check);

    PolicyEvaluator ev(h.deps());
    auto kicked = ev.evaluate_now(pid);
    h.fake_now += 20;
    ev.tick(true);

    CHECK_FALSE(pair_was_dispatched(h, kDestructivePair));
    CHECK(h.dispatch_calls == 0);
    REQUIRE(kicked.has_value());
    REQUIRE(kicked->denial.has_value());
    CHECK(kicked->denial->reason == PolicyDispatchDenialReason::Destructive);
    check_blocked(h, pid, "check", "destructive", "echo", "purge_source");
}

TEST_CASE("policy dispatch approval: a destructive pair is not dispatched when a policy check "
          "comes due on a scheduler tick with no operator action",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "purge_source");
    const auto pid = author_real_pairs(h, check);

    PolicyEvaluator ev(h.deps());
    ev.tick(true);
    h.fake_now += 20;
    ev.tick(true);

    CHECK_FALSE(pair_was_dispatched(h, kDestructivePair));
    CHECK(h.dispatch_calls == 0);
    check_blocked(h, pid, "check", "destructive", "echo", "purge_source");
}

TEST_CASE("policy dispatch approval: a destructive pair is not dispatched as a policy fix on "
          "operator remediate",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "echo", "purge_source");
    const auto pid = author_real_pairs(h, check, fix);

    PolicyEvaluator ev(h.deps());
    auto kicked = ev.evaluate_now(pid);
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");
    REQUIRE(pair_was_dispatched(h, kReadControlPair));

    auto rr = ev.remediate(pid, {"agentA"});

    CHECK_FALSE(pair_was_dispatched(h, kDestructivePair));
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.degraded);
    REQUIRE(rr.denial.has_value());
    CHECK(rr.denial->reason == PolicyDispatchDenialReason::Destructive);
    REQUIRE(h.status_of(pid, "agentA") == "blocked");
    const auto j = row_json(h, pid, "agentA");
    CHECK(j["phase"] == "fix");
    CHECK(j["reason"] == "destructive");
    auto reclaim = h.ps.claim_remediation(pid, {"agentA"}, 1800);
    REQUIRE(reclaim.has_value());
    CHECK(reclaim->ids.size() == 1);
}

TEST_CASE("policy dispatch approval: control, a read-only pair with no gate is still "
          "dispatched by operator evaluate and by a scheduler tick",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    h.canned["agentA|echo"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|echo"] = {1, out_json("hostname", "")};
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_real_pairs(h, check);

    PolicyEvaluator ev(h.deps());
    auto kicked = ev.evaluate_now(pid);
    REQUIRE_FALSE(exec_id_of(kicked).empty());
    CHECK_FALSE(kicked->denial.has_value());
    CHECK(pair_was_dispatched(h, kReadControlPair));
    h.fake_now += 20;
    ev.tick(true);
    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");

    // A later tick, once the interval has elapsed, dispatches it again with no operator action.
    const int before = h.dispatch_calls;
    h.fake_now += 4000;
    ev.tick(true);
    CHECK(h.dispatch_calls == before + 1);
}

TEST_CASE("policy dispatch approval: control, the interactive dispatch chokepoint refuses a "
          "non-admin caller for the same pairs",
          "[policy][evaluator][dispatch_approval]") {
    // The full production registry (no fixture fragment).
    const CommandCapabilityRegistry& registry = full_registry();

    // Gated pair: RBAC grants everything, so only the execute gate can refuse.
    DispatchCaller operator_caller{.principal = "op", .principal_role = "Operator"};
    const auto allow_all = [](std::string_view, std::string_view, authz::Operation) {
        return true;
    };
    auto gated = detail::classify_and_authorize_dispatch(registry, operator_caller, "content_dist",
                                                         "execute_staged", allow_all);
    REQUIRE_FALSE(gated.has_value());
    CHECK(gated.error().reason == detail::DispatchDenialReason::ApprovalRequired);

    // Destructive pair with no gate: the interactive refusal is the Operator's missing
    // Infrastructure:Delete grant.
    const auto deny_infrastructure_delete = [](std::string_view, std::string_view securable,
                                               authz::Operation op) {
        return !(securable == "Infrastructure" && op == authz::Operation::Delete);
    };
    auto destructive = detail::classify_and_authorize_dispatch(
        registry, operator_caller, "echo", "purge_source", deny_infrastructure_delete);
    REQUIRE_FALSE(destructive.has_value());
    CHECK(destructive.error().reason == detail::DispatchDenialReason::Forbidden);
}

// ---------------------------------------------------------------------------
// G01: what the refusal records and counts
// ---------------------------------------------------------------------------

TEST_CASE("policy dispatch approval: an evaluator with no capability registry refuses every "
          "dispatch (unwired)",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = nullptr;
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status"); // a pair that is otherwise allowed
    const auto pid = author_real_pairs(h, check);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    auto kicked = ev.evaluate_now(pid);

    CHECK(h.dispatch_calls == 0);
    REQUIRE(kicked.has_value());
    REQUIRE(kicked->denial.has_value());
    CHECK(kicked->denial->reason == PolicyDispatchDenialReason::Unwired);
    check_blocked(h, pid, "check", "unwired", "echo", "status");
    CHECK(denied(metrics, "unwired") == 1);
}

TEST_CASE("policy dispatch approval: a refusal is counted once per call, a blocked verdict once "
          "per changed row, and a tick refusal is not an evaluation error",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "content_dist");
    const auto check = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);

    // Every reason has a series from construction, at zero (read from the exposition text, so
    // reading it cannot create it).
    const auto exposition = metrics.serialize();
    for (const char* reason : {"unclassified", "ambiguous", "gated", "destructive", "reserved",
                               "unwired", "dispatch_identifier_invalid", "approval_required"}) {
        INFO("reason " << reason);
        CHECK(exposition.find(std::string("yuzu_server_policy_dispatch_denied_total{reason=\"") +
                              reason + "\"} 0") != std::string::npos);
    }

    // A due tick: refused, once, and NOT an evaluation error of phase dispatch.
    ev.tick(true);
    CHECK(denied(metrics, "gated") == 1);
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "dispatch"}}).value() == 0);
    // Two targets changed from "no row" to blocked.
    CHECK(metrics.counter("yuzu_server_policy_verdicts_total", {{"status", "blocked"}}).value() == 2);

    // The same refusal on the next due tick: counted again as a refusal, but no row changed,
    // so no further blocked verdict.
    h.fake_now += 4000;
    ev.tick(true);
    CHECK(denied(metrics, "gated") == 2);
    CHECK(metrics.counter("yuzu_server_policy_verdicts_total", {{"status", "blocked"}}).value() == 2);
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "dispatch"}}).value() == 0);
    CHECK(h.dispatch_calls == 0);
}

TEST_CASE("policy dispatch approval: an operator refusal always writes an audit row, a tick "
          "refusal only when something changed",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    can_non_compliant(h, "content_dist");
    const auto check = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check);

    auto deps = h.deps();
    deps.audit_store = &audit;
    PolicyEvaluator ev(deps);

    // Operator evaluate: a row, every time.
    auto first = ev.evaluate_now(pid);
    REQUIRE(first.has_value());
    auto rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "denied");
    CHECK(rows[0].target_type == "policy");
    CHECK(rows[0].target_id == pid);
    CHECK(rows[0].detail.find("phase=check") != std::string::npos);
    CHECK(rows[0].detail.find("plugin=content_dist") != std::string::npos);
    CHECK(rows[0].detail.find("action=execute_staged") != std::string::npos);
    CHECK(rows[0].detail.find("reason=gated") != std::string::npos);
    CHECK(rows[0].detail.find("origin=operator") != std::string::npos);
    // C-4: the stored pair matches, so the row names no approved pair (only a mismatch does).
    CHECK(rows[0].detail.find("approved_plugin") == std::string::npos);
    CHECK(rows[0].detail.find("approved_action") == std::string::npos);
    auto second = ev.evaluate_now(pid);
    REQUIRE(second.has_value());
    CHECK(audit_rows(audit, "policy.dispatch").size() == 2);

    // A due tick that records the same refusal changes nothing, so it writes no row.
    h.fake_now += 4000;
    ev.tick(true);
    CHECK(h.dispatch_calls == 0);
    CHECK(audit_rows(audit, "policy.dispatch").size() == 2);
}

TEST_CASE("policy dispatch approval: a tick refusal writes an audit row when it is the first, "
          "and again after invalidate and re-mark",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    can_non_compliant(h, "content_dist");
    const auto check = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check);

    auto deps = h.deps();
    deps.audit_store = &audit;
    PolicyEvaluator ev(deps);

    ev.tick(true); // first refusal: the rows are new
    auto rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("origin=tick") != std::string::npos);
    CHECK(rows[0].detail.find("status_write=error") == std::string::npos);

    h.fake_now += 4000;
    ev.tick(true); // unchanged: no row
    CHECK(audit_rows(audit, "policy.dispatch").size() == 1);

    // Invalidate resets every row to unknown; the next dispatch of the still-refused policy
    // finds a changed row, marks it again and writes one more row.
    auto inv = h.ps.invalidate_policy(pid);
    REQUIRE(inv.has_value());
    CHECK(*inv == 2);
    CHECK(h.status_of(pid, "agentA") == "unknown");
    h.fake_now += 4000;
    ev.tick(true);
    CHECK(h.status_of(pid, "agentA") == "blocked");
    CHECK(h.status_of(pid, "agentB") == "blocked");
    CHECK(audit_rows(audit, "policy.dispatch").size() == 2);
    CHECK(h.dispatch_calls == 0);
}

TEST_CASE("policy dispatch approval: a refusal whose status write fails still audits, tagged",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "content_dist");
    const auto check = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check);

    // Break only the column the blocked write sets, so the claim and the sweep still work: the
    // blocked write fails, the refusal still stands.
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(), "ALTER TABLE policy_store.policy_status "
                                      "RENAME COLUMN check_result TO check_result_gone")};
        REQUIRE(r.ok());
    }

    auto deps = h.deps();
    deps.audit_store = &audit;
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    ev.tick(true);

    CHECK(h.dispatch_calls == 0);
    CHECK(denied(metrics, "gated") == 1);
    auto rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("status_write=error") != std::string::npos);
    CHECK(rows[0].detail.find("origin=tick") != std::string::npos);
}

TEST_CASE("policy dispatch approval: an over-length or off-charset identifier is refused, "
          "recorded without its text, and counted under its own reason",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    yuzu::MetricsRegistry metrics;
    const std::string long_plugin(129, 'a');
    const auto check = define_real_pair(h, long_plugin, "run", "pair.long-plugin");
    const auto pid = author_real_pairs(h, check);

    auto deps = h.deps();
    deps.audit_store = &audit;
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    auto kicked = ev.evaluate_now(pid);

    CHECK(h.dispatch_calls == 0);
    REQUIRE(kicked.has_value());
    REQUIRE(kicked->denial.has_value());
    CHECK(kicked->denial->reason == PolicyDispatchDenialReason::DispatchIdentifierInvalid);
    for (const char* agent : {"agentA", "agentB"}) {
        REQUIRE(h.status_of(pid, agent) == "blocked");
        const auto j = row_json(h, pid, agent);
        CHECK(j["reason"] == "dispatch_identifier_invalid");
        CHECK(j["plugin"].is_null());
        CHECK(j["action"].is_null());
    }
    CHECK(denied(metrics, "dispatch_identifier_invalid") == 1);
    // The audit row names only the byte lengths, never the text.
    auto rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("reason=dispatch_identifier_invalid") != std::string::npos);
    CHECK(rows[0].detail.find("plugin_len=129") != std::string::npos);
    CHECK(rows[0].detail.find(long_plugin) == std::string::npos);
}

TEST_CASE("policy dispatch approval: a definition repointed to a gated pair after the policy was "
          "saved is refused at the next tick",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    h.canned["agentA|echo"] = {1, out_json("hostname", "yuzu-a")};
    h.canned["agentB|echo"] = {1, out_json("hostname", "yuzu-b")};
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_real_pairs(h, check);

    PolicyEvaluator ev(h.deps());
    ev.tick(true);
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.dispatch_calls == 1);
    REQUIRE(h.status_of(pid, "agentA") == "compliant");

    // The author repoints the same definition id to a gated pair.
    auto def = h.is.get_definition(check);
    REQUIRE(def.has_value());
    REQUIRE(def->has_value());
    InstructionDefinition d = **def;
    d.plugin = "content_dist";
    d.action = "execute_staged";
    REQUIRE(h.is.update_definition(d).has_value());

    h.fake_now += 4000;
    ev.tick(true);
    CHECK(h.dispatch_calls == 1); // nothing more was sent
    check_blocked(h, pid, "check", "gated", "content_dist", "execute_staged");
}

TEST_CASE("policy dispatch approval: a refused verify leaves the fix in place and the targets "
          "blocked, not in error",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");             // the check: allowed, scores non_compliant
    h.canned["agentA|tags"] = {1, "ok"};      // the fix: an allowed Mutating pair with no gate
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "tags", "set");
    const auto verify = define_real_pair(h, "content_dist", "execute_staged"); // refused
    const auto pid = author_real_pairs(h, check, fix, verify);

    auto deps = h.deps();
    deps.audit_store = &audit;
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    auto rr = ev.remediate(pid, {"agentA"});
    REQUIRE(rr.ok);
    REQUIRE(pair_was_dispatched(h, "tags.set"));
    REQUIRE(h.status_of(pid, "agentA") == "fixing");

    // The fix matures; its verify dispatch is refused.
    h.fake_now += 20;
    ev.tick(false);
    CHECK_FALSE(pair_was_dispatched(h, kGatedPair));
    CHECK(h.status_of(pid, "agentA") == "blocked");
    const auto j = row_json(h, pid, "agentA");
    CHECK(j["phase"] == "verify");
    CHECK(j["reason"] == "gated");
    // Not the error arm, and not counted as a failed verify.
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "verify"}}).value() == 0);
    CHECK(denied(metrics, "gated") == 1);
    // The tick path audits it because the row changed.
    auto rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("phase=verify") != std::string::npos);
    CHECK(rows[0].detail.find("origin=tick") != std::string::npos);
    // The claim was released with its generation unchanged, so the target can be claimed again.
    auto reclaim = h.ps.claim_remediation(pid, {"agentA"}, 1800);
    REQUIRE(reclaim.has_value());
    CHECK(reclaim->ids.size() == 1);
}

// ---------------------------------------------------------------------------
// G01: the `blocked` write of a refused fix or post-fix check is fenced on the claim generation,
// and a fix refusal writes it BEFORE it releases the claim. These three tests make a sibling
// replica's reclaim happen at the instant that matters, so removing the fence argument at either
// call site, or swapping write and release, changes the outcome a test sees.
// ---------------------------------------------------------------------------

namespace {

// Runs one statement on its own connection (a trigger definition, or a sibling's reclaim).
void exec_sql(const std::string& dsn, const char* sql, std::vector<std::string> params = {}) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r = yuzu::server::pg::exec_params(conn.get(), sql, params);
    INFO(PQerrorMessage(conn.get()));
    REQUIRE((r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK));
}

// An AFTER UPDATE trigger on policy_status that bumps the row's claim generation, as a sibling
// replica's reclaim does, when `when_clause` holds. The nested UPDATE changes neither watched
// column in a way that satisfies the clause again, so it cannot recurse.
void install_sibling_reclaim_trigger(const std::string& dsn, const char* when_clause) {
    exec_sql(dsn,
             "CREATE FUNCTION policy_store.g01_sibling_reclaim() RETURNS trigger LANGUAGE plpgsql AS "
             "$$ BEGIN "
             "  UPDATE policy_store.policy_status SET remediation_claim_gen = "
             "    remediation_claim_gen + 1 "
             "  WHERE policy_id = NEW.policy_id AND agent_id = NEW.agent_id; "
             "  RETURN NULL; END $$");
    const std::string trig =
        std::string("CREATE TRIGGER g01_sibling_reclaim AFTER UPDATE ON "
                    "policy_store.policy_status FOR EACH ROW WHEN (") +
        when_clause + ") EXECUTE FUNCTION policy_store.g01_sibling_reclaim()";
    exec_sql(dsn, trig.c_str());
}

double fence_skips(yuzu::MetricsRegistry& m) {
    return m.counter("yuzu_server_policy_remediation_fence_skip_total").value();
}

} // namespace

TEST_CASE("policy dispatch approval: a refused fix is written fenced, so a sibling's reclaim "
          "is not overwritten by blocked",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "echo", "purge_source"); // Destructive: refused
    const auto pid = author_real_pairs(h, check, fix);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    // A sibling reclaims the row the instant this call's claim lands.
    install_sibling_reclaim_trigger(db.dsn(),
                                    "OLD.remediation_claim_at = 0 AND NEW.remediation_claim_at <> 0");
    auto rr = ev.remediate(pid, {"agentA"});

    REQUIRE(rr.denial.has_value());
    CHECK(rr.denial->reason == PolicyDispatchDenialReason::Destructive);
    CHECK_FALSE(pair_was_dispatched(h, kDestructivePair));
    // The fenced write matched no row: the sibling's row is untouched and the skip is counted.
    // An unfenced write would have overwritten it with blocked.
    CHECK(h.status_of(pid, "agentA") == "non_compliant");
    CHECK(fence_skips(metrics) == 1);
    CHECK(denied(metrics, "destructive") == 1);
}

TEST_CASE("policy dispatch approval: a refused fix writes blocked before it releases the claim",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "echo", "purge_source");
    const auto pid = author_real_pairs(h, check, fix);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    // A sibling reclaims the row the instant the claim is RELEASED. Written first, blocked
    // lands under this call's generation; released first, the write would find the sibling's.
    install_sibling_reclaim_trigger(db.dsn(),
                                    "OLD.remediation_claim_at <> 0 AND NEW.remediation_claim_at = 0");
    auto rr = ev.remediate(pid, {"agentA"});

    REQUIRE(rr.denial.has_value());
    CHECK(h.status_of(pid, "agentA") == "blocked");
    CHECK(fence_skips(metrics) == 0);
}

TEST_CASE("policy dispatch approval: a refused verify is written fenced on the claim "
          "generation, so a sibling's reclaim is not overwritten by blocked",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"}; // the fix: an allowed Mutating pair with no gate
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "tags", "set");
    const auto verify = define_real_pair(h, "content_dist", "execute_staged"); // refused
    const auto pid = author_real_pairs(h, check, fix, verify);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");
    REQUIRE(ev.remediate(pid, {"agentA"}).ok);
    REQUIRE(h.status_of(pid, "agentA") == "fixing");

    // A sibling reclaims the row after the fix ran and before its verify matures.
    exec_sql(db.dsn(),
             "UPDATE policy_store.policy_status SET remediation_claim_gen = "
             "remediation_claim_gen + 1 WHERE policy_id = $1 AND agent_id = 'agentA'",
             {pid});
    h.fake_now += 20;
    ev.tick(false);

    CHECK_FALSE(pair_was_dispatched(h, kGatedPair));
    // The refusal is counted, but its fenced write matched no row: the sibling's row stands.
    CHECK(denied(metrics, "gated") == 1);
    CHECK(h.status_of(pid, "agentA") == "fixing");
    CHECK(fence_skips(metrics) == 1);
}

// ---------------------------------------------------------------------------
// G01: the authoring-time check (advisory: the dispatch seam is the control)
// ---------------------------------------------------------------------------

TEST_CASE("policy dispatch approval: authorize_instruction answers allowed, refused or degraded",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    const auto allowed_id = define_real_pair(h, "echo", "status");
    const auto gated_id = define_real_pair(h, "content_dist", "execute_staged");
    const auto destructive_id = define_real_pair(h, "echo", "purge_source");
    const auto reserved_id = define_real_pair(h, "__guard__", "push_rules");
    using Kind = PolicyEvaluator::InstructionCheck::Kind;

    PolicyEvaluator ev(h.deps());
    CHECK(ev.authorize_instruction(allowed_id).kind == Kind::Allowed);

    const auto gated = ev.authorize_instruction(gated_id);
    CHECK(gated.kind == Kind::Refused);
    REQUIRE(gated.denial.has_value());
    CHECK(gated.denial->reason == PolicyDispatchDenialReason::Gated);
    const auto destructive = ev.authorize_instruction(destructive_id);
    REQUIRE(destructive.denial.has_value());
    CHECK(destructive.denial->reason == PolicyDispatchDenialReason::Destructive);
    const auto reserved = ev.authorize_instruction(reserved_id);
    REQUIRE(reserved.denial.has_value());
    CHECK(reserved.denial->reason == PolicyDispatchDenialReason::Reserved);

    // An instruction that does not exist yet is allowed (packs create definitions and
    // fragments in any order); the dispatch seam still refuses it later if it is bad.
    CHECK(ev.authorize_instruction("no.such.instruction").kind == Kind::Allowed);
}

TEST_CASE("policy dispatch approval: authorize_instruction is degraded, never an accept, when "
          "it cannot answer",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    const auto gated_id = define_real_pair(h, "content_dist", "execute_staged");
    using Kind = PolicyEvaluator::InstructionCheck::Kind;

    // No registry: unwired reads as degraded (a 503), not as an accept and not as a 400.
    {
        auto deps = h.deps();
        deps.capability_registry = nullptr;
        PolicyEvaluator ev(deps);
        CHECK(ev.authorize_instruction(gated_id).kind == Kind::Degraded);
    }
    // No instruction store.
    {
        auto deps = h.deps();
        deps.instruction_store = nullptr;
        PolicyEvaluator ev(deps);
        CHECK(ev.authorize_instruction(gated_id).kind == Kind::Degraded);
    }
    // An instruction store that cannot be read.
    {
        PgPool broken_pool{{.conninfo = "=quohth4eeQu5 garbage =", .size = 1}};
        REQUIRE_FALSE(broken_pool.valid());
        InstructionStore broken_is{broken_pool};
        auto deps = h.deps();
        deps.instruction_store = &broken_is;
        PolicyEvaluator ev(deps);
        CHECK(ev.authorize_instruction(gated_id).kind == Kind::Degraded);
    }
}

// ---------------------------------------------------------------------------
// G01 fold-in (Q1 option b, -14): record_denial observes AuditStore::log and warns once when the
// row is not written, and a refused fix writes its audit row after the claim is released.
// ---------------------------------------------------------------------------

namespace {

size_t count_of(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    for (size_t at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + 1))
        ++n;
    return n;
}

// A BEFORE INSERT trigger on the audit table for the policy.dispatch row. `body` is the plpgsql
// that runs first; it may RAISE to make the INSERT fail, which makes AuditStore::log return false.
void install_audit_insert_trigger(const std::string& dsn, const char* body) {
    const std::string fn =
        std::string("CREATE FUNCTION audit_store.g01_audit_probe() RETURNS trigger LANGUAGE "
                    "plpgsql AS $$ BEGIN IF NEW.action = 'policy.dispatch' THEN ") +
        body + " END IF; RETURN NEW; END $$";
    exec_sql(dsn, fn.c_str());
    exec_sql(dsn, "CREATE TRIGGER g01_audit_probe BEFORE INSERT ON audit_store.audit_events "
                  "FOR EACH ROW EXECUTE FUNCTION audit_store.g01_audit_probe()");
}

} // namespace

TEST_CASE("policy dispatch approval: a refusal whose audit row is not written logs one warning "
          "naming the policy, phase and reason",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    can_non_compliant(h, "content_dist");
    const auto check = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check);

    auto deps = h.deps();
    deps.audit_store = &audit;
    PolicyEvaluator ev(deps);
    const std::string phrase = "policy.dispatch audit row not written";

    // A row that is written logs nothing of the kind.
    {
        yuzu::test::LogCapture cap(spdlog::level::warn);
        REQUIRE(ev.evaluate_now(pid).has_value());
        cap.stop();
        CHECK(count_of(cap.text(), phrase) == 0);
        CHECK(audit_rows(audit, "policy.dispatch").size() == 1);
        CHECK(audit.emit_failed_count() == 0);
    }

    // The audit INSERT now fails. The refusal still stands; one warning says the row is missing.
    install_audit_insert_trigger(db.dsn(), "RAISE EXCEPTION 'audit insert refused';");
    {
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto r = ev.evaluate_now(pid);
        REQUIRE(r.has_value());
        cap.stop();
        const auto text = cap.text();
        CHECK(count_of(text, phrase) == 1);
        const auto first = text.find(phrase);
        REQUIRE(first != std::string::npos);
        const auto warn_line = text.substr(first, text.find('\n', first) - first);
        CHECK(warn_line.find("policy=" + pid) != std::string::npos);
        CHECK(warn_line.find("phase=check") != std::string::npos);
        CHECK(warn_line.find("reason=gated") != std::string::npos);
        // The store's own error text is not copied into the evaluator's line (the store logs
        // its own error separately).
        CHECK(warn_line.find("audit insert refused") == std::string::npos);
    }
    CHECK(audit.emit_failed_count() == 1);
    CHECK(audit_rows(audit, "policy.dispatch").size() == 1);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.status_of(pid, "agentA") == "blocked");
}

TEST_CASE("policy dispatch approval: a refused fix writes its audit row after the claim is "
          "released",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "echo", "purge_source"); // Destructive: refused
    const auto pid = author_real_pairs(h, check, fix);

    auto deps = h.deps();
    deps.audit_store = &audit;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    // The audit INSERT fails while any claim is still held, so a row exists only if it is
    // written after the release.
    install_audit_insert_trigger(
        db.dsn(), "IF EXISTS (SELECT 1 FROM policy_store.policy_status WHERE "
                  "remediation_claim_at <> 0) THEN RAISE EXCEPTION 'claim still held'; END IF;");
    auto rr = ev.remediate(pid, {"agentA"});

    REQUIRE(rr.denial.has_value());
    CHECK(h.status_of(pid, "agentA") == "blocked");
    CHECK(audit.emit_failed_count() == 0);
    auto rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("phase=fix") != std::string::npos);
}

// G01: a chunk that fails part-way through a large refused run. The refusal still stands and
// nothing is sent; the first tick audits it as status_write=error; the next tick repairs the
// rest and writes one row for what changed; a third, identical refusal writes none (B6).
TEST_CASE("policy dispatch approval: a chunk failure part-way through a large refused run is "
          "audited as status_write=error, and the next refusal repairs it once",
          "[pg][policy][evaluator][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "content_dist");
    const auto check = define_real_pair(h, "content_dist", "execute_staged");
    const auto pid = author_real_pairs(h, check);
    // 1201 more targets: ids sort as agent-0000..agent-1200, then agentA and agentB. Chunks of
    // 500 are 0000..0499, 0500..0999 and the remaining 203.
    for (int i = 0; i <= 1200; ++i) {
        char buf[16];
        std::snprintf(buf, sizeof buf, "agent-%04d", i);
        REQUIRE(h.mg.add_member(h.group_id, buf).has_value());
    }

    auto deps = h.deps();
    deps.audit_store = &audit;
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);

    exec_sql(db.dsn(),
             "CREATE FUNCTION policy_store.g01_chunk_fail() RETURNS trigger LANGUAGE plpgsql AS "
             "$$ BEGIN IF NEW.agent_id = 'agent-0700' THEN RAISE EXCEPTION 'chunk refused'; END IF; "
             "RETURN NEW; END $$");
    exec_sql(db.dsn(),
             "CREATE TRIGGER g01_chunk_fail BEFORE INSERT OR UPDATE ON policy_store.policy_status "
             "FOR EACH ROW EXECUTE FUNCTION policy_store.g01_chunk_fail()");

    ev.tick(true); // the first refusal; chunk 2 of 3 fails
    CHECK(h.dispatch_calls == 0);
    CHECK(denied(metrics, "gated") == 1);
    auto summary = h.ps.get_compliance_summary(pid);
    REQUIRE(summary.has_value());
    CHECK(summary->blocked == 500); // chunk 1 only
    // The partial count is not reported: the blocked verdict counter does not move.
    CHECK(metrics.counter("yuzu_server_policy_verdicts_total", {{"status", "blocked"}}).value() == 0);
    auto rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("status_write=error") != std::string::npos);
    CHECK(rows[0].detail.find("origin=tick") != std::string::npos);

    exec_sql(db.dsn(), "DROP TRIGGER g01_chunk_fail ON policy_store.policy_status");
    h.fake_now += 4000;
    ev.tick(true); // the repair: 703 targets were not blocked yet
    summary = h.ps.get_compliance_summary(pid);
    REQUIRE(summary.has_value());
    CHECK(summary->blocked == 1203);
    CHECK(metrics.counter("yuzu_server_policy_verdicts_total", {{"status", "blocked"}}).value() == 703);
    rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 2);
    // Newest first or oldest first, exactly one of the two rows carries the error marker.
    int errors = 0;
    for (const auto& r : rows)
        errors += r.detail.find("status_write=error") != std::string::npos ? 1 : 0;
    CHECK(errors == 1);

    // B6: the same refusal again changes nothing, writes no new row, and still refreshes.
    exec_sql(db.dsn(),
             "UPDATE policy_store.policy_status SET last_check_at = "
             "EXTRACT(EPOCH FROM NOW())::bigint - 82800 WHERE policy_id = $1 AND agent_id = "
             "'agent-0000'",
             {pid});
    h.fake_now += 4000;
    ev.tick(true);
    CHECK(audit_rows(audit, "policy.dispatch").size() == 2);
    CHECK(metrics.counter("yuzu_server_policy_verdicts_total", {{"status", "blocked"}}).value() == 703);
    auto st = h.ps.get_agent_status(pid, "agent-0000");
    REQUIRE(st.has_value());
    REQUIRE(st->has_value());
    CHECK(static_cast<int64_t>(std::time(nullptr)) - (*st)->last_check_at < 60);
    CHECK(h.dispatch_calls == 0);
}

// ---------------------------------------------------------------------------
// A definition whose own approval_mode is not `auto` is not dispatched by policy evaluation,
// whatever its pair: policy evaluation has no approval step. The pair used below is an allowed
// one (echo.status, tags.set), so the refusal is the approval_mode's doing alone.
// ---------------------------------------------------------------------------

TEST_CASE("policy dispatch approval: a check whose definition needs approval is not dispatched, "
          "on operator request and on a tick",
          "[pg][policy][evaluator][dispatch_approval][approval_mode]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    // The same allowed pair as the control tests, but the definition says `always`.
    const auto check = define_real_pair(h, "echo", "status", "pair.echo.status.always", "always");
    const auto pid = author_real_pairs(h, check);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    auto kicked = ev.evaluate_now(pid);
    h.fake_now += 20;
    ev.tick(true);

    CHECK_FALSE(pair_was_dispatched(h, kReadControlPair));
    CHECK(h.dispatch_calls == 0);
    REQUIRE(kicked.has_value());
    CHECK(kicked->execution_id.empty());
    REQUIRE(kicked->denial.has_value());
    CHECK(kicked->denial->reason == PolicyDispatchDenialReason::ApprovalRequired);
    check_blocked(h, pid, "check", "approval_required", "echo", "status");
    CHECK(denied(metrics, "approval_required") >= 1);
    CHECK(denied(metrics, "gated") == 0);
}

TEST_CASE("policy dispatch approval: a role-gated definition is refused as well, and an auto "
          "definition over the same pair still dispatches",
          "[pg][policy][evaluator][dispatch_approval][approval_mode]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto gated_def = define_real_pair(h, "echo", "status", "pair.echo.status.rg", "role-gated");
    const auto auto_def = define_real_pair(h, "echo", "status", "pair.echo.status.auto", "auto");
    const auto refused_pid = author_real_pairs(h, gated_def);
    const auto control_pid = author_real_pairs(h, auto_def);

    PolicyEvaluator ev(h.deps());
    auto refused = ev.evaluate_now(refused_pid);
    REQUIRE(refused.has_value());
    REQUIRE(refused->denial.has_value());
    CHECK(refused->denial->reason == PolicyDispatchDenialReason::ApprovalRequired);
    CHECK(h.dispatch_calls == 0);

    auto control = ev.evaluate_now(control_pid);
    REQUIRE_FALSE(exec_id_of(control).empty());
    CHECK_FALSE(control->denial.has_value());
    CHECK(h.dispatch_calls == 1);
    CHECK(pair_was_dispatched(h, kReadControlPair));
}

TEST_CASE("policy dispatch approval: a fix whose definition needs approval is not dispatched on "
          "operator remediate",
          "[pg][policy][evaluator][dispatch_approval][approval_mode]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto check = define_real_pair(h, "echo", "status");
    // tags.set has no execute gate and is Mutating, so only the approval_mode refuses it.
    const auto fix = define_real_pair(h, "tags", "set", "pair.tags.set.always", "always");
    const auto pid = author_real_pairs(h, check, fix);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    auto rr = ev.remediate(pid, {"agentA"});

    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.degraded);
    REQUIRE(rr.denial.has_value());
    CHECK(rr.denial->reason == PolicyDispatchDenialReason::ApprovalRequired);
    REQUIRE(h.status_of(pid, "agentA") == "blocked");
    const auto j = row_json(h, pid, "agentA");
    CHECK(j["phase"] == "fix");
    CHECK(j["reason"] == "approval_required");
    CHECK(denied(metrics, "approval_required") == 1);
    // The claim was released, so the target can be claimed again.
    auto reclaim = h.ps.claim_remediation(pid, {"agentA"}, 1800);
    REQUIRE(reclaim.has_value());
    CHECK(reclaim->ids.size() == 1);
}

TEST_CASE("policy dispatch approval: a post-fix check whose definition needs approval is not "
          "dispatched, and the targets are blocked, not in error",
          "[pg][policy][evaluator][dispatch_approval][approval_mode]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "tags", "set"); // allowed: auto
    const auto verify = define_real_pair(h, "echo", "status", "pair.echo.status.verify.always", "always");
    const auto pid = author_real_pairs(h, check, fix, verify);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    auto rr = ev.remediate(pid, {"agentA"});
    REQUIRE(rr.ok);
    REQUIRE(pair_was_dispatched(h, "tags.set"));
    const int before = h.dispatch_calls;

    h.fake_now += 20;
    ev.tick(false); // the fix matures; its verify dispatch is refused
    CHECK(h.dispatch_calls == before);
    CHECK(h.status_of(pid, "agentA") == "blocked");
    const auto j = row_json(h, pid, "agentA");
    CHECK(j["phase"] == "verify");
    CHECK(j["reason"] == "approval_required");
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "verify"}}).value() == 0);
    CHECK(denied(metrics, "approval_required") == 1);
}

// ---------------------------------------------------------------------------
// WP06 F4 on G01: the authorised-pair snapshot at the dispatch seam
// (decisions D2, D3, D4, D6, D8; Justin's rulings F1 and F3).
//
// Reasons are compared as tokens (`to_string`).
//   - mismatch / missing-snapshot are REFUSALS: `blocked`, reason in the row, G01's gate first;
//   - the blocked row keeps the CURRENT pair (F3: the approved pair goes in the audit row);
//   - a deleted instruction is an ERROR (`instruction_missing`), never `dispatch_failed`.
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kPairMismatchTotal = "yuzu_server_policy_instruction_pair_mismatch_total";
constexpr const char* kSnapshotMissingTotal = "yuzu_server_policy_snapshot_missing_total";
constexpr const char* kInstructionMissingTotal = "yuzu_server_policy_instruction_missing_total";

// {"<id>":{"plugin":"p","action":"a"}} from (id, plugin, action) rows (D8: two fields).
std::string snapshot_of(const std::vector<std::array<std::string, 3>>& rows) {
    nlohmann::json j = nlohmann::json::object();
    for (const auto& r : rows)
        j[r[0]] = nlohmann::json{{"plugin", r[1]}, {"action", r[2]}};
    return j.dump();
}

std::string fragment_yaml(const std::string& check_instruction, const std::string& fix_instruction,
                          const std::string& verify_instruction) {
    std::string frag = "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n"
                       "spec:\n  check:\n    instruction: " +
                       check_instruction + "\n    compliance: \"result.hostname != ''\"\n";
    if (!fix_instruction.empty())
        frag += "  fix:\n    instruction: " + fix_instruction + "\n";
    if (!verify_instruction.empty())
        frag += "  postCheck:\n    instruction: " + verify_instruction +
                "\n    compliance: \"result.hostname != ''\"\n";
    return frag;
}

std::string policy_over(Harness& h, const std::string& fragment_id) {
    const std::string pol = std::string("apiVersion: yuzu.io/v1alpha1\nkind: Policy\n") +
                            "spec:\n  fragment: " + fragment_id + "\n  managementGroups:\n    - " +
                            h.group_id + "\n";
    auto pid = h.ps.create_policy(pol);
    REQUIRE(pid.has_value());
    return *pid;
}

// Fragment + policy with an EXPLICIT snapshot (the shared test helper always authorises what the
// definition says today, which is the opposite of what these tests need).
std::string author_snapshot(Harness& h, const std::string& check_instruction,
                            const std::string& snapshot, const std::string& fix_instruction = {},
                            const std::string& verify_instruction = {}) {
    auto fid = h.ps.create_fragment(
        fragment_yaml(check_instruction, fix_instruction, verify_instruction), snapshot, "test-approver");
    REQUIRE(fid.has_value());
    return policy_over(h, *fid);
}

// A fragment stored the way a pre-v6 database holds one: written straight into the table, so it
// has NO snapshot ('') whatever create_fragment will accept later.
std::string author_legacy_no_snapshot(Harness& h, const std::string& dsn,
                                      const std::string& check_instruction) {
    const std::string id = "legacy-frag-" + check_instruction;
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    const std::string sql =
        "INSERT INTO policy_store.policy_fragments (id, name, description, yaml_source, "
        "check_instruction, check_compliance, check_parameters, fix_instruction, fix_parameters, "
        "post_check_instruction, post_check_compliance, post_check_parameters, created_at, "
        "updated_at) VALUES ('" +
        id + "', '" + id + "', '', 'kind: PolicyFragment', '" + check_instruction +
        "', 'result.hostname != ''''', '{}', '', '{}', '', '', '{}', 1, 1)";
    PgResult ins{PQexec(conn.get(), sql.c_str())};
    REQUIRE(ins.ok());
    return policy_over(h, id);
}

double phase_count(yuzu::MetricsRegistry& m, const char* name, const char* phase) {
    return m.counter(name, {{"phase", phase}}).value();
}

} // namespace

TEST_CASE("policy snapshot (D2): a definition edited to another pair after authoring is "
          "refused at check, blocked with instruction_pair_mismatch, nothing sent",
          "[pg][policy][evaluator][snapshot][d2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status"); // allowed today
    // The author was authorised for echo.other_read; the id now resolves to echo.status.
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "other_read"}}));

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    auto kicked = ev.evaluate_now(pid);
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.dispatch_calls == 0);
    REQUIRE(kicked.has_value());
    REQUIRE(kicked->denial.has_value());
    CHECK(to_string(kicked->denial->reason) == "instruction_pair_mismatch");
    // F3: the blocked row keeps the CURRENT pair; the approved pair is audit-only.
    check_blocked(h, pid, "check", "instruction_pair_mismatch", "echo", "status");
    CHECK(phase_count(metrics, kPairMismatchTotal, "check") == 1);
    CHECK(phase_count(metrics, kSnapshotMissingTotal, "check") == 0);
}

TEST_CASE("policy snapshot (D2/D6): the same mismatch at remediate is blocked in phase fix, "
          "refused as a value, claim released",
          "[pg][policy][evaluator][snapshot][d2][d6]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "tags", "set"); // allowed today
    const auto pid = author_snapshot(
        h, check, snapshot_of({{check, "echo", "status"}, {fix, "tags", "other_set"}}), fix);

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");

    auto rr = ev.remediate(pid, {"agentA"});
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.denial.has_value());
    CHECK(to_string(rr.denial->reason) == "instruction_pair_mismatch");
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
    REQUIRE(h.status_of(pid, "agentA") == "blocked");
    const auto j = row_json(h, pid, "agentA");
    CHECK(j["phase"] == "fix");
    CHECK(j["reason"] == "instruction_pair_mismatch");
    CHECK(j["plugin"] == "tags");
    CHECK(j["action"] == "set");
}

TEST_CASE("policy snapshot (D2): G01's reason wins, but the mismatch is still counted",
          "[pg][policy][evaluator][snapshot][d2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    // The definition was repointed at a destructive pair: G01 refuses it as destructive, and
    // the repoint still has to reach the mismatch signal (it is the most dangerous kind).
    const auto check = define_real_pair(h, "echo", "purge_source");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    ev.evaluate_now(pid);

    CHECK(h.dispatch_calls == 0);
    check_blocked(h, pid, "check", "destructive", "echo", "purge_source");
    CHECK(phase_count(metrics, kPairMismatchTotal, "check") == 1);
}

TEST_CASE("policy snapshot (D8): ('a.b','c') and ('a','b.c') are different pairs",
          "[pg][policy][evaluator][snapshot][d8]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    // plugin "a", action "b.c" now; the author was authorised for plugin "a.b", action "c".
    // A joined "a.b.c" compares equal for both, so a joined snapshot would count NO mismatch.
    const auto check = define_real_pair(h, "a", "b.c");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "a.b", "c"}}));

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    ev.evaluate_now(pid);

    CHECK(h.dispatch_calls == 0);
    CHECK(phase_count(metrics, kPairMismatchTotal, "check") == 1);
}

TEST_CASE("policy snapshot (D4): a fragment with no snapshot is blocked with "
          "snapshot_missing, counted apart from a mismatch",
          "[pg][policy][evaluator][snapshot][d4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status"); // an allowed pair
    const auto pid = author_legacy_no_snapshot(h, db.dsn(), check);

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    auto kicked = ev.evaluate_now(pid);
    h.fake_now += 20;
    ev.tick(true);

    CHECK(h.dispatch_calls == 0);
    REQUIRE(kicked.has_value());
    REQUIRE(kicked->denial.has_value());
    CHECK(to_string(kicked->denial->reason) == "snapshot_missing");
    check_blocked(h, pid, "check", "snapshot_missing", "echo", "status");
    // Its own signal: the mismatch alert must not fire on every upgraded install.
    CHECK(phase_count(metrics, kSnapshotMissingTotal, "check") == 1);
    CHECK(phase_count(metrics, kPairMismatchTotal, "check") == 0);
}

TEST_CASE("policy snapshot (D3): a deleted check instruction is an error, "
          "instruction_missing, not a silent no-op",
          "[pg][policy][evaluator][snapshot][d3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));
    REQUIRE(h.is.delete_definition(check).has_value());

    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    ev.evaluate_now(pid);

    CHECK(h.dispatch_calls == 0);
    // Today nothing is written and the previous verdict would stand as current.
    for (const char* agent : {"agentA", "agentB"}) {
        INFO("agent " << agent);
        REQUIRE(h.status_of(pid, agent) == "error");
        const auto j = row_json(h, pid, agent);
        CHECK(j["phase"] == "check");
        CHECK(j["result"] == "instruction_missing");
    }
    CHECK(phase_count(metrics, kInstructionMissingTotal, "check") == 1);
}

TEST_CASE("policy snapshot (D3): a deleted post-fix check instruction is recorded as "
          "instruction_missing in phase verify, not collapsed into dispatch_failed",
          "[pg][policy][evaluator][snapshot][d3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "tags", "set");
    const auto verify = define_real_pair(h, "echo", "status", "pair.echo.status.verify");
    const auto pid = author_snapshot(
        h, check,
        snapshot_of({{check, "echo", "status"}, {fix, "tags", "set"}, {verify, "echo", "status"}}),
        fix, verify);

    PolicyEvaluator ev(h.deps());
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");
    auto rr = ev.remediate(pid, {"agentA"});
    REQUIRE(rr.ok);

    REQUIRE(h.is.delete_definition(verify).has_value());
    h.fake_now += 20;
    ev.tick(false); // the fix matures; the verify dispatch finds no definition

    REQUIRE(h.status_of(pid, "agentA") == "error");
    const auto j = row_json(h, pid, "agentA");
    CHECK(j["phase"] == "verify");
    CHECK(j["result"] == "instruction_missing");
}

// ---------------------------------------------------------------------------
// WP06 F4 on G01, second batch: F3 (the approved pair is audit-only), the verify and fix phases,
// the fence, the F1 order of refusals at remediate (gate, then caller, then snapshot), visibility,
// and the unwritten-agents gauge (D7, F4-gauge).
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kUnwrittenGauge = "yuzu_server_policy_error_verdict_unwritten_agents";

// A harness wired for a check on echo.status, a fix on tags.set and a post-check on a second
// echo.status definition, with the author's snapshot as given.
struct FixFlow {
    std::string check, fix, verify, pid;
};

FixFlow author_fix_flow(Harness& h, const std::string& fix_plugin, const std::string& fix_action,
                        const std::string& snapshot_fix_plugin,
                        const std::string& snapshot_fix_action) {
    FixFlow f;
    f.check = define_real_pair(h, "echo", "status");
    f.fix = define_real_pair(h, fix_plugin, fix_action);
    f.verify = define_real_pair(h, "echo", "status", "pair.echo.status.verify");
    f.pid = author_snapshot(h, f.check,
                            snapshot_of({{f.check, "echo", "status"},
                                         {f.fix, snapshot_fix_plugin, snapshot_fix_action},
                                         {f.verify, "echo", "status"}}),
                            f.fix, f.verify);
    return f;
}

// Evaluate and mature the check so both agents read non_compliant.
void make_non_compliant(Harness& h, PolicyEvaluator& ev, const std::string& pid) {
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(false);
    REQUIRE(h.status_of(pid, "agentA") == "non_compliant");
}

} // namespace

TEST_CASE("policy snapshot (F3): the approved pair is in the audit row, never in the blocked row",
          "[pg][policy][evaluator][snapshot][f3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "other_read"}}));

    auto deps = h.deps();
    deps.audit_store = &audit;
    PolicyEvaluator ev(deps);
    ev.evaluate_now(pid);

    const auto rows = audit_rows(audit, "policy.dispatch");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "denied");
    CHECK(rows[0].detail.find("reason=instruction_pair_mismatch") != std::string::npos);
    // er-2: the fragment to re-approve is named.
    auto pol = h.ps.get_policy(pid);
    REQUIRE(pol.has_value());
    REQUIRE(pol->has_value());
    CHECK(rows[0].detail.find(" fragment=" + (*pol)->fragment_id) != std::string::npos);
    CHECK(rows[0].detail.find("plugin=echo action=status") != std::string::npos); // the current pair
    CHECK(rows[0].detail.find("approved_plugin=echo") != std::string::npos);
    CHECK(rows[0].detail.find("approved_action=other_read") != std::string::npos);
    const auto j = row_json(h, pid, "agentA");
    CHECK_FALSE(j.contains("approved_plugin"));
    CHECK_FALSE(j.contains("approved_action"));
}

TEST_CASE("policy snapshot (D2): a post-fix check whose definition now resolves to another pair "
          "is blocked in phase verify",
          "[pg][policy][evaluator][snapshot][d2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto check = define_real_pair(h, "echo", "status");
    const auto fix = define_real_pair(h, "tags", "set");
    const auto verify = define_real_pair(h, "echo", "status", "pair.echo.status.verify");
    const auto pid = author_snapshot(
        h, check,
        snapshot_of({{check, "echo", "status"}, {fix, "tags", "set"}, {verify, "echo", "other_read"}}),
        fix, verify);

    PolicyEvaluator ev(h.deps());
    make_non_compliant(h, ev, pid);
    auto rr = ev.remediate(pid, {"agentA"});
    REQUIRE(rr.ok);
    const int dispatched_before_verify = h.dispatch_calls;
    h.fake_now += 20;
    ev.tick(false); // the fix matures; the verify dispatch is refused

    CHECK(h.dispatch_calls == dispatched_before_verify); // nothing sent for the verify
    REQUIRE(h.status_of(pid, "agentA") == "blocked");
    const auto j = row_json(h, pid, "agentA");
    CHECK(j["phase"] == "verify");
    CHECK(j["reason"] == "instruction_pair_mismatch");
    CHECK(j["plugin"] == "echo"); // the CURRENT pair
    CHECK(j["action"] == "status");
}

TEST_CASE("policy snapshot (F5): an entry missing from an otherwise present snapshot is a "
          "mismatch, not snapshot_missing",
          "[pg][policy][evaluator][snapshot][d2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status");
    // A snapshot that exists and names some other instruction. create_fragment would refuse it
    // (it must cover the YAML), so it is written the way a hand-edited row would be.
    const auto pid = author_legacy_no_snapshot(h, db.dsn(), check);
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        const std::string sql =
            "UPDATE policy_store.policy_fragments SET instruction_pairs = '" +
            snapshot_of({{"some.other.instruction", "echo", "status"}}) + "' WHERE id = 'legacy-frag-" +
            check + "'";
        PgResult upd{PQexec(conn.get(), sql.c_str())};
        REQUIRE(upd.ok());
    }
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    auto kicked = ev.evaluate_now(pid);
    REQUIRE(kicked.has_value());
    REQUIRE(kicked->denial.has_value());
    CHECK(to_string(kicked->denial->reason) == "instruction_pair_mismatch");
    CHECK(phase_count(metrics, kPairMismatchTotal, "check") == 1);
    CHECK(phase_count(metrics, kSnapshotMissingTotal, "check") == 0);
}

TEST_CASE("policy snapshot (D3): a deleted fix instruction is recorded as error "
          "instruction_missing in phase fix and the claim is released",
          "[pg][policy][evaluator][snapshot][d3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    REQUIRE(h.is.delete_definition(f.fix).has_value());

    auto rr = ev.remediate(f.pid, {"agentA"});
    CHECK_FALSE(rr.ok);
    CHECK(rr.instruction_missing);
    CHECK_FALSE(rr.degraded);
    CHECK_FALSE(rr.denial.has_value());
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
    REQUIRE(h.status_of(f.pid, "agentA") == "error");
    const auto j = row_json(h, f.pid, "agentA");
    CHECK(j["phase"] == "fix");
    CHECK(j["result"] == "instruction_missing");
    CHECK(phase_count(metrics, kInstructionMissingTotal, "fix") == 1);
    // The claim was released: a later claim of the same target is not "already in flight".
    auto claim = h.ps.claim_remediation(f.pid, {"agentA"}, 1800);
    REQUIRE(claim.has_value());
    CHECK(claim->ids.size() == 1);
}

TEST_CASE("policy snapshot (D3): an instruction_missing write at verify is fenced on the claim, "
          "so a sibling's reclaim is not overwritten",
          "[pg][policy][evaluator][snapshot][d3][fence]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    auto rr = ev.remediate(f.pid, {"agentA"});
    REQUIRE(rr.ok);
    REQUIRE(h.status_of(f.pid, "agentA") == "fixing");

    // A sibling replica reclaims agentA while this evaluator's fix is still maturing: the claim
    // generation moves on and the row is 'fixing' under the new owner.
    auto row = h.ps.get_agent_status(f.pid, "agentA");
    REQUIRE(row.has_value());
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult bump{PQexec(conn.get(),
                             "UPDATE policy_store.policy_status SET remediation_claim_gen = "
                             "remediation_claim_gen + 1000 WHERE agent_id = 'agentA'")};
        REQUIRE(bump.ok());
    }
    REQUIRE(h.is.delete_definition(f.verify).has_value());
    h.fake_now += 20;
    ev.tick(false);

    CHECK(h.status_of(f.pid, "agentA") == "fixing"); // the new owner's status stands
    CHECK(metrics.counter("yuzu_server_policy_remediation_fence_skip_total").value() >= 1);
}

TEST_CASE("policy snapshot (F1): the gate is decided first, so a gated fix is 409 and blocked "
          "and the caller is never asked",
          "[pg][policy][evaluator][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto f = author_fix_flow(h, "content_dist", "execute_staged", "content_dist",
                                   "execute_staged");
    PolicyEvaluator ev(h.deps());
    make_non_compliant(h, ev, f.pid);

    std::vector<std::string> asked;
    PolicyEvaluator::RemediateCaller caller{
        .visible = std::nullopt,
        .authorize = [&](const std::string& id, const std::string&,
                         const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
            asked.push_back(id);
            return PolicyEvaluator::CallerRefusal{403, "not authorized"};
        }};
    auto rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.denial.has_value());
    CHECK(to_string(rr.denial->reason) == "gated");
    CHECK_FALSE(rr.caller_refusal.has_value());
    CHECK(asked.empty());
    REQUIRE(h.status_of(f.pid, "agentA") == "blocked");
    CHECK(row_json(h, f.pid, "agentA")["phase"] == "fix");
}

TEST_CASE("policy snapshot (F1): a caller who may not run the fix gets the authoriser's "
          "refusal, no status row is written and the claim is released",
          "[pg][policy][evaluator][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    PolicyEvaluator ev(h.deps());
    make_non_compliant(h, ev, f.pid);

    std::vector<std::string> asked;
    std::string seen_pair;
    PolicyEvaluator::RemediateCaller refusing{
        .visible = std::nullopt,
        .authorize = [&](const std::string& id, const std::string& plugin,
                         const std::string& action) -> std::optional<PolicyEvaluator::CallerRefusal> {
            asked.push_back(id);
            seen_pair = plugin + "." + action; // the pair the evaluator resolved and would dispatch
            return PolicyEvaluator::CallerRefusal{403, "not authorized for tags.set"};
        }};
    auto rr = ev.remediate(f.pid, {"agentA"}, refusing);
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.degraded);
    CHECK_FALSE(rr.denial.has_value());
    REQUIRE(rr.caller_refusal.has_value());
    CHECK(rr.caller_refusal->status == 403);
    CHECK(rr.caller_refusal->message == "not authorized for tags.set");
    CHECK(asked == std::vector<std::string>{f.fix});
    CHECK(seen_pair == "tags.set");
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant"); // no row was written
    CHECK(h.status_of(f.pid, "agentB") == "non_compliant");

    // The claim was released, so an authorised caller is not told "already in flight".
    PolicyEvaluator::RemediateCaller allowing{.visible = std::nullopt,
                                              .authorize = [](const std::string&,
                                                              const std::string&,
                                                              const std::string&) {
                                                  return std::optional<PolicyEvaluator::CallerRefusal>{};
                                              }};
    auto ok = ev.remediate(f.pid, {"agentA"}, allowing);
    CHECK(ok.ok);
}

TEST_CASE("policy snapshot (F1): the caller is decided before the snapshot, so a refused caller "
          "never causes a blocked row and an authorised one meets the snapshot",
          "[pg][policy][evaluator][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    // The author was authorised for tags.other_set; the id now resolves to tags.set.
    const auto f = author_fix_flow(h, "tags", "set", "tags", "other_set");
    PolicyEvaluator ev(h.deps());
    make_non_compliant(h, ev, f.pid);

    PolicyEvaluator::RemediateCaller refusing{
        .visible = std::nullopt,
        .authorize = [](const std::string&, const std::string&, const std::string&) {
            return std::optional<PolicyEvaluator::CallerRefusal>{
                PolicyEvaluator::CallerRefusal{403, "no"}};
        }};
    auto refused = ev.remediate(f.pid, {"agentA"}, refusing);
    REQUIRE(refused.caller_refusal.has_value());
    CHECK_FALSE(refused.denial.has_value());
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant"); // the mismatch is not written for them

    int asked = 0;
    PolicyEvaluator::RemediateCaller allowing{
        .visible = std::nullopt,
        .authorize = [&](const std::string&, const std::string&, const std::string&) {
            ++asked;
            return std::optional<PolicyEvaluator::CallerRefusal>{};
        }};
    auto rr = ev.remediate(f.pid, {"agentA"}, allowing);
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.denial.has_value());
    CHECK(to_string(rr.denial->reason) == "instruction_pair_mismatch");
    CHECK(asked == 1);
    REQUIRE(h.status_of(f.pid, "agentA") == "blocked");
    const auto j = row_json(h, f.pid, "agentA");
    CHECK(j["phase"] == "fix");
    CHECK(j["plugin"] == "tags");
    CHECK(j["action"] == "set"); // the current pair
}

TEST_CASE("policy snapshot (F1): the fix reaches only the devices the operator may execute on, "
          "decided before any claim",
          "[pg][policy][evaluator][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    h.canned["agentB|tags"] = {1, "ok"};
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    PolicyEvaluator ev(h.deps());
    make_non_compliant(h, ev, f.pid);
    const auto allow = [](const std::string&, const std::string&, const std::string&) {
        return std::optional<PolicyEvaluator::CallerRefusal>{};
    };

    // Sees agentA only, asks for everyone non-compliant: only agentA is fixed.
    PolicyEvaluator::RemediateCaller sees_a{
        .visible = authz::VisibleSet{std::unordered_set<std::string>{"agentA"}}, .authorize = allow};
    auto rr = ev.remediate(f.pid, {}, sees_a);
    REQUIRE(rr.ok);
    CHECK(rr.agents == 1);
    CHECK(h.status_of(f.pid, "agentA") == "fixing");
    CHECK(h.status_of(f.pid, "agentB") == "non_compliant"); // never claimed, never touched

    // Sees nothing (the default, fail-closed): refused as out of scope, no claim taken.
    PolicyEvaluator::RemediateCaller sees_nothing{.authorize = allow};
    auto none = ev.remediate(f.pid, {"agentB"}, sees_nothing);
    CHECK_FALSE(none.ok);
    CHECK_FALSE(none.degraded);
    CHECK(none.error.find("no in-scope agents") != std::string::npos);
    auto claim = h.ps.claim_remediation(f.pid, {"agentB"}, 1800);
    REQUIRE(claim.has_value());
    CHECK(claim->ids.size() == 1); // nothing held it
}

TEST_CASE("policy remediate (safe-1): an operator callback that throws releases the claim, so the "
          "next remediation is not told the targets are in flight",
          "[pg][policy][evaluator][snapshot][f1][claim]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    PolicyEvaluator ev(h.deps());
    make_non_compliant(h, ev, f.pid);

    PolicyEvaluator::RemediateCaller thrower;
    thrower.visible = std::nullopt;
    thrower.authorize = [](const std::string&, const std::string&,
                           const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        throw std::runtime_error("authoriser failed");
    };
    CHECK_THROWS_AS(ev.remediate(f.pid, {"agentA"}, thrower), std::runtime_error);
    CHECK(h.dispatch_calls == 1); // only the check; no fix was sent
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant");

    PolicyEvaluator::RemediateCaller allowed;
    allowed.visible = std::nullopt;
    allowed.authorize = [](const std::string&, const std::string&,
                           const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };
    auto rr = ev.remediate(f.pid, {"agentA"}, allowed);
    CHECK(rr.ok); // not "already in flight": the thrown attempt's claim was released
    CHECK(h.status_of(f.pid, "agentA") == "fixing");
}

TEST_CASE("policy remediate (UP-g8-1): an exception after the fix may have been sent keeps the "
          "claim, so a second fix is not claimed and sent while the first may be running",
          "[pg][policy][evaluator][snapshot][f1][claim]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    // The send itself runs (the harness counts it and records the pair), then the call throws:
    // the shape of a sink or metric that throws after dispatch_confined has sent.
    bool throw_after_send = false;
    auto deps = h.deps();
    auto send = deps.dispatch_fn;
    deps.dispatch_fn = [&throw_after_send, send](
                           const std::string& plugin, const std::string& action,
                           const std::vector<std::string>& agents, const std::string& scope,
                           const std::unordered_map<std::string, std::string>& params,
                           const std::string& execid) {
        auto outcome = send(plugin, action, agents, scope, params, execid);
        if (throw_after_send)
            throw std::runtime_error("failed after the send");
        return outcome;
    };
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);

    PolicyEvaluator::RemediateCaller allowed;
    allowed.visible = std::nullopt;
    allowed.authorize = [](const std::string&, const std::string&,
                           const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };
    const int before = h.dispatch_calls;
    throw_after_send = true;
    CHECK_THROWS_AS(ev.remediate(f.pid, {"agentA"}, allowed), std::runtime_error);
    CHECK(h.dispatch_calls == before + 1); // the fix was sent once

    throw_after_send = false;
    auto rr = ev.remediate(f.pid, {"agentA"}, allowed);
    CHECK_FALSE(rr.ok); // the first attempt's claim is still held: "already in flight"
    CHECK(rr.error.find("already in flight") != std::string::npos);
    CHECK(h.dispatch_calls == before + 1); // no second fix was sent
}

TEST_CASE("policy remediate (UP-g8b-1, UP-g8b-2): a fix that may have been sent before the call "
          "failed is counted, and its devices are marked fixing with the attempt counted",
          "[pg][policy][evaluator][snapshot][f1][claim]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    bool throw_after_send = false;
    auto deps = h.deps();
    deps.metrics = &metrics;
    auto send = deps.dispatch_fn;
    deps.dispatch_fn = [&throw_after_send, send](
                           const std::string& plugin, const std::string& action,
                           const std::vector<std::string>& agents, const std::string& scope,
                           const std::unordered_map<std::string, std::string>& params,
                           const std::string& execid) {
        auto outcome = send(plugin, action, agents, scope, params, execid);
        if (throw_after_send)
            throw std::runtime_error("failed after the send");
        return outcome;
    };
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total",
                          {{"phase", "remediate_after_send"}})
              .value() == 0); // seeded

    PolicyEvaluator::RemediateCaller allowed;
    allowed.visible = std::nullopt;
    allowed.authorize = [](const std::string&, const std::string&,
                           const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };
    throw_after_send = true;
    CHECK_THROWS_AS(ev.remediate(f.pid, {"agentA"}, allowed), std::runtime_error);

    // UP-g8b-1: the kept claim is counted, not only logged.
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total",
                          {{"phase", "remediate_after_send"}})
              .value() == 1);
    // UP-g8b-2: the device reads `fixing` and the attempt counts against the retry cap, as a
    // fix that returned normally would.
    auto st = h.ps.get_agent_status(f.pid, "agentA");
    REQUIRE(st);
    REQUIRE(st->has_value());
    CHECK((*st)->status == "fixing");
    CHECK((*st)->last_fix_at > 0);
    PgConn conn{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexecParams(conn.get(),
                            "SELECT fix_attempt_count FROM policy_store.policy_status "
                            "WHERE policy_id = $1 AND agent_id = 'agentA'",
                            1, nullptr, std::array<const char*, 1>{f.pid.c_str()}.data(), nullptr,
                            nullptr, 0)};
    REQUIRE(PQresultStatus(r.get()) == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    CHECK(std::string(PQgetvalue(r.get(), 0, 0)) == "1");
}

TEST_CASE("policy remediate (UP-8): a claim that cannot be released is counted",
          "[pg][policy][evaluator][snapshot][f1][claim]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    can_non_compliant(h, "echo");
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "remediate_release"}})
              .value() == 0); // seeded

    PolicyEvaluator::RemediateCaller refuser;
    refuser.visible = std::nullopt;
    refuser.authorize = [dsn = db.dsn()](const std::string&, const std::string&, const std::string&)
        -> std::optional<PolicyEvaluator::CallerRefusal> {
        // The table the release writes goes away between the claim and the release.
        PgConn conn{PQconnectdb(dsn.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(),
                          "ALTER TABLE policy_store.policy_status RENAME TO policy_status_gone")};
        REQUIRE(r.ok());
        return PolicyEvaluator::CallerRefusal{403, "no"};
    };
    auto rr = ev.remediate(f.pid, {"agentA"}, refuser);
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.caller_refusal.has_value());
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "remediate_release"}})
              .value() == 1);
}

TEST_CASE("policy snapshot (UP-4): a deleted check instruction's fleet-wide error write is not "
          "repeated by every evaluate",
          "[pg][policy][evaluator][snapshot][d3][up4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));
    REQUIRE(h.is.delete_definition(check).has_value());
    std::size_t writes = 0; // one hook call per chunk attempt of the error writer
    h.ps.set_chunk_fault_hook_for_test([&writes](std::size_t, std::size_t) {
        ++writes;
        return false;
    });
    PolicyEvaluator ev(h.deps());

    auto first = ev.evaluate_now(pid);
    REQUIRE(first.has_value());
    CHECK(first->instruction_missing);
    CHECK(writes == 1);
    CHECK(h.status_of(pid, "agentA") == "error");

    // Again at once: still told instruction_missing, nothing written again.
    auto second = ev.evaluate_now(pid);
    REQUIRE(second.has_value());
    CHECK(second->instruction_missing);
    CHECK(writes == 1);

    // After the window it is written again (a row another writer changed is put right).
    h.fake_now += 61;
    h.fake_steady += 61;
    auto third = ev.evaluate_now(pid);
    REQUIRE(third.has_value());
    CHECK(third->instruction_missing);
    CHECK(writes == 2);
}

TEST_CASE("policy snapshot (UP-g8-3): the instruction_missing rewrite window runs on the monotonic "
          "clock, so a backward wall-clock step does not lengthen it",
          "[pg][policy][evaluator][snapshot][d3][up4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));
    REQUIRE(h.is.delete_definition(check).has_value());
    std::size_t writes = 0;
    h.ps.set_chunk_fault_hook_for_test([&writes](std::size_t, std::size_t) {
        ++writes;
        return false;
    });
    PolicyEvaluator ev(h.deps());

    REQUIRE(ev.evaluate_now(pid).has_value());
    CHECK(writes == 1);
    // The wall clock steps back an hour (an NTP step, a VM restore) and 61 s really pass.
    h.fake_now -= 3600;
    h.fake_steady += 61;
    auto again = ev.evaluate_now(pid);
    REQUIRE(again.has_value());
    CHECK(again->instruction_missing);
    CHECK(writes == 2); // the window is 60 s, not 60 s plus the size of the step
}

TEST_CASE("policy snapshot (cpp-g8-3): an instruction_missing mark past its window is swept by the "
          "tick, so a deleted policy's mark does not stay for the life of the process",
          "[pg][policy][evaluator][snapshot][d3][up4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));
    REQUIRE(h.is.delete_definition(check).has_value());
    PolicyEvaluator ev(h.deps());

    REQUIRE(ev.evaluate_now(pid).has_value());
    CHECK(ev.missing_marks_for_test() == 1);
    ev.tick(false);
    CHECK(ev.missing_marks_for_test() == 1); // still inside its window: kept

    REQUIRE(h.ps.delete_policy(pid));
    h.fake_now += 61;
    h.fake_steady += 61;
    ev.tick(false);
    CHECK(ev.missing_marks_for_test() == 0);
}

TEST_CASE("policy snapshot (D7): the unwritten-agents gauge exists at zero on a healthy server",
          "[pg][policy][evaluator][snapshot][d7]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    const auto text = metrics.serialize();
    CHECK(text.find(std::string(kUnwrittenGauge) + " 0") != std::string::npos);
}

TEST_CASE("policy snapshot (D7): a lost error-verdict write is counted in agents, stays up until "
          "a write lands, and ages out",
          "[pg][policy][evaluator][snapshot][d7]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));
    REQUIRE(h.is.delete_definition(check).has_value());
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);

    // Every write attempt fails: both agents' error verdicts are lost.
    h.ps.set_chunk_fault_hook_for_test([](std::size_t, std::size_t) { return true; });
    ev.evaluate_now(pid);
    CHECK(h.status_of(pid, "agentA") == "<none>");
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 2);
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "error_verdict_write"}})
              .value() == 1);

    // Still up on the next tick (a STATE, not an event)...
    h.fake_now += 20;
    ev.tick(false);
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 2);
    // ...until the entry is older than a day (a deleted policy never writes again).
    h.fake_now += 25 * 3600;
    ev.tick(false);
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 0);

    // A write that lands clears it.
    h.ps.set_chunk_fault_hook_for_test([](std::size_t, std::size_t) { return true; });
    ev.evaluate_now(pid);
    REQUIRE(metrics.gauge(kUnwrittenGauge).value() == 2);
    h.ps.set_chunk_fault_hook_for_test(nullptr);
    ev.evaluate_now(pid);
    CHECK(h.status_of(pid, "agentA") == "error");
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 0);
}

TEST_CASE("policy snapshot (D7/F4-gauge): a lost blocked write is counted by the same gauge",
          "[pg][policy][evaluator][snapshot][d7]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    const auto check = define_real_pair(h, "content_dist", "execute_staged"); // gated: refused
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "content_dist", "execute_staged"}}));
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);

    h.ps.set_chunk_fault_hook_for_test([](std::size_t, std::size_t) { return true; });
    ev.evaluate_now(pid);
    CHECK(h.dispatch_calls == 0);
    CHECK(h.status_of(pid, "agentA") == "<none>");
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 2);
    // arch-1: a lost blocked write is counted, never only logged.
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "blocked_verdict_write"}})
              .value() == 1);

    h.ps.set_chunk_fault_hook_for_test(nullptr);
    ev.evaluate_now(pid);
    CHECK(h.status_of(pid, "agentA") == "blocked");
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 0);
}

TEST_CASE("policy snapshot (arch-1): the unwritten-agents gauge is kept per agent, so a write that "
          "reaches other agents of the same policy does not clear it",
          "[pg][policy][evaluator][snapshot][d7][gauge]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    // A gated fix, so a remediation of one agent writes `blocked` for that agent only.
    const auto f = author_fix_flow(h, "content_dist", "execute_staged", "content_dist",
                                   "execute_staged");
    REQUIRE(h.is.delete_definition(f.check).has_value());
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);

    // Both agents' error verdicts (instruction_missing) are lost.
    h.ps.set_chunk_fault_hook_for_test([](std::size_t, std::size_t) { return true; });
    ev.evaluate_now(f.pid);
    REQUIRE(metrics.gauge(kUnwrittenGauge).value() == 2);
    h.ps.set_chunk_fault_hook_for_test(nullptr);

    // A blocked write that reaches agentA alone clears agentA alone: agentB still holds a lost
    // verdict, and the gauge (and the critical alert on it) says so.
    REQUIRE(h.ps.update_agent_status(f.pid, "agentA", "non_compliant").has_value());
    auto rr = ev.remediate(f.pid, {"agentA"});
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.denial.has_value());
    CHECK(h.status_of(f.pid, "agentA") == "blocked");
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 1);

    // The same agent lost twice is one agent, not two.
    h.ps.set_chunk_fault_hook_for_test([](std::size_t, std::size_t) { return true; });
    ev.evaluate_now(f.pid);
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 2);
    ev.evaluate_now(f.pid);
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 2);
}

TEST_CASE("policy snapshot (UP-6): a lost verdict of a policy that is disabled or deleted is dropped "
          "at the next tick, not held for a day",
          "[pg][policy][evaluator][snapshot][d7][gauge]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));
    REQUIRE(h.is.delete_definition(check).has_value());
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);

    h.ps.set_chunk_fault_hook_for_test([](std::size_t, std::size_t) { return true; });
    ev.evaluate_now(pid);
    REQUIRE(metrics.gauge(kUnwrittenGauge).value() == 2);
    h.ps.set_chunk_fault_hook_for_test(nullptr);

    h.fake_now += 20;
    ev.tick(false);
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 2); // still enabled: kept

    REQUIRE(h.ps.disable_policy(pid).has_value());
    h.fake_now += 20;
    ev.tick(false);
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 0);
}

TEST_CASE("policy snapshot (D7): a connection-class retry is counted and does not raise the gauge",
          "[pg][policy][evaluator][snapshot][d7]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    const auto check = define_real_pair(h, "echo", "status");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));
    REQUIRE(h.is.delete_definition(check).has_value());
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);

    h.ps.set_chunk_fault_hook_for_test(
        [](std::size_t, std::size_t attempt) { return attempt == 0; });
    ev.evaluate_now(pid);
    CHECK(h.status_of(pid, "agentA") == "error");
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 0);
    CHECK(metrics.counter("yuzu_server_policy_eval_errors_total", {{"phase", "error_verdict_retry"}})
              .value() == 1);
}

// ---------------------------------------------------------------------------
// WP06 F4 (D4, F7): re-approve heals a snapshot_missing policy, and nothing in the evaluator writes
// a snapshot.
// ---------------------------------------------------------------------------
TEST_CASE("policy snapshot (D4): re-approving a fragment heals its blocked policy at the next "
          "evaluate, and a tick never writes the snapshot",
          "[pg][policy][evaluator][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto check = define_real_pair(h, "echo", "status");
    // A real fragment (its YAML names the instruction), whose snapshot is blanked the way a
    // database that predates the snapshot holds it.
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "echo", "status"}}));
    auto pol = h.ps.get_policy(pid);
    REQUIRE(pol.has_value());
    REQUIRE(pol->has_value());
    const std::string fragment_id = (*pol)->fragment_id;
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult blank{PQexec(conn.get(), ("UPDATE policy_store.policy_fragments SET "
                                           "instruction_pairs = '' WHERE id = '" + fragment_id + "'")
                                              .c_str())};
        REQUIRE(blank.ok());
    }

    PolicyEvaluator ev(h.deps());
    ev.evaluate_now(pid);
    check_blocked(h, pid, "check", "snapshot_missing", "echo", "status");

    // A tick, even a due one, records the refusal again and writes no snapshot.
    h.fake_now += 4000;
    ev.tick(true);
    auto still = h.ps.get_fragment(fragment_id);
    REQUIRE(still.has_value());
    REQUIRE(still->has_value());
    CHECK((*still)->instruction_pairs.empty());
    CHECK(h.dispatch_calls == 0);

    // The re-approval: the approver was told echo.status for this id.
    auto r = h.ps.reapprove_fragment(fragment_id, "", snapshot_of({{check, "echo", "status"}}), "test-approver");
    REQUIRE(r.has_value());
    CHECK(*r == PolicyStore::ReapproveOutcome::Updated);
    CHECK(h.status_of(pid, "agentA") == "blocked"); // nothing heals until the next evaluate

    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(false);
    CHECK(h.status_of(pid, "agentA") == "non_compliant"); // the device's own result replaced `blocked`
    CHECK(h.dispatch_calls == 1);
}

// ---------------------------------------------------------------------------
// #9402: a check on an ungated Forensics-tier action is dispatched and scored; the answer reaches
// the verdict and nothing else. The pairs are real rows of the full production registry.
// ---------------------------------------------------------------------------

TEST_CASE("policy evaluator: certificates.discover gets a verdict and no sink holds a byte of the answer "
          "(#9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    AuditStore audit{pool};
    REQUIRE(audit.is_open());
    constexpr const char* kMarker = "marker-9402-discover-answer";
    constexpr const char* kMarkerB = "marker-9402-discover-answer-b"; // the non_compliant answer's note
    h.canned["agentA|certificates"] = {1, out_json("hostname", kMarker)};
    h.canned["agentB|certificates"] = {1, out_json2("hostname", "", "note", kMarkerB)};
    const auto check = define_real_pair(h, "certificates", "discover");
    const auto pid = author_real_pairs(h, check);

    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.audit_store = &audit;
    PolicyEvaluator ev(deps);

    yuzu::test::LogCapture cap(spdlog::level::trace);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    cap.stop();

    CHECK(pair_was_dispatched(h, "certificates.discover"));
    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
    // Neither answer's marker reaches the status JSON, an audit row, the log or the metrics text.
    AuditQuery q;
    q.limit = 100;
    auto rows = audit.query(q);
    REQUIRE(rows.has_value());
    const auto exposition = metrics.serialize();
    for (const char* marker : {kMarker, kMarkerB}) {
        INFO("marker " << marker);
        for (const char* agent : {"agentA", "agentB"}) {
            auto st = h.ps.get_agent_status(pid, agent);
            REQUIRE(st.has_value());
            REQUIRE(st->has_value());
            CHECK((*st)->check_result == kRestrictedCheckResult); // exactly the token
            CHECK(policy_agent_status_json(**st).dump().find(marker) == std::string::npos);
        }
        for (const auto& r : *rows) {
            CHECK(r.detail.find(marker) == std::string::npos);
            CHECK(r.target_id.find(marker) == std::string::npos);
        }
        CHECK(cap.text().find(marker) == std::string::npos);
        CHECK(exposition.find(marker) == std::string::npos);
    }
    CHECK(metrics.counter("yuzu_server_policy_verdicts_total", {{"status", "compliant"}}).value() == 1);
    CHECK(metrics.counter("yuzu_server_policy_verdicts_total", {{"status", "non_compliant"}}).value() == 1);
}

// ---------------------------------------------------------------------------
// #9402: the error, unknown and provenance arms of a restricted verdict. Every case seeds a marker
// in the stored answer and asserts it reaches neither the stored result nor the log.
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kRestrictedMarker = "marker-9402-restricted";

std::string stored_check_result(Harness& h, const std::string& pid, const std::string& agent) {
    auto st = h.ps.get_agent_status(pid, agent);
    REQUIRE(st.has_value());
    REQUIRE(st->has_value());
    return (*st)->check_result;
}

// The reason labels of yuzu_server_policy_unevaluable_responses_total in the exposition text.
std::set<std::string> unevaluable_reason_labels(yuzu::MetricsRegistry& metrics) {
    const std::string text = metrics.serialize();
    const std::string key = "yuzu_server_policy_unevaluable_responses_total{reason=\"";
    std::set<std::string> out;
    for (auto at = text.find(key); at != std::string::npos; at = text.find(key, at + 1)) {
        const auto begin = at + key.size();
        out.insert(text.substr(begin, text.find('"', begin) - begin));
    }
    return out;
}

// Evaluate the policy once, past the grace window, capturing the log.
std::string run_policy(Harness& h, PolicyEvaluator& ev, const std::string& pid) {
    yuzu::test::LogCapture cap(spdlog::level::trace);
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    h.fake_now += 20;
    ev.tick(true);
    cap.stop();
    return cap.text();
}

} // namespace

TEST_CASE("policy evaluator: a restricted check whose plugin failed, nested too deep or failed its "
          "expression gives error and the fixed token (#9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    const std::string plugin = yuzu::server::test::kForensicsPlugin;
    h.canned["agentA|" + plugin] = {2, kRestrictedMarker}; // the plugin itself failed
    h.canned["agentB|" + plugin] = {1, out_json_deep(kRestrictedMarker, 35)}; // past the depth guard
    REQUIRE(h.mg.add_member(h.group_id, "agentC").has_value());
    h.canned["agentC|" + plugin] = {
        1, std::string(R"({"columns":[{"name":"num","type":"string"},{"name":"den","type":"string"},)") +
               R"({"name":"note","type":"string"}],"rows":[{"num":"10","den":"0","note":")" +
               kRestrictedMarker + R"("}]})"};
    auto pid = h.author("result.num / result.den", /*with_fix=*/false, /*interval=*/0,
                        "test.check_forensic");

    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    PolicyEvaluator ev(deps);
    const auto log = run_policy(h, ev, pid);

    for (const char* agent : {"agentA", "agentB", "agentC"}) {
        INFO("agent " << agent);
        CHECK(h.status_of(pid, agent) == "error");
        CHECK(stored_check_result(h, pid, agent) == kRestrictedCheckResult);
    }
    CHECK(log.find(kRestrictedMarker) == std::string::npos);
    CHECK(metrics.counter("yuzu_server_policy_unevaluable_responses_total", {{"reason", "depth"}}).value() == 1);
    CHECK(metrics.counter("yuzu_server_policy_unevaluable_responses_total", {{"reason", "expression"}}).value() == 1);
    // The reason labels stay the closed set.
    for (const auto& label : unevaluable_reason_labels(metrics))
        CHECK((label == "depth" || label == "exception" || label == "expression"));
}

TEST_CASE("policy evaluator: a restricted check with no response is unknown with an empty result (#9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    auto pid = h.author("result.hostname != ''", /*with_fix=*/false, /*interval=*/0, "test.check_forensic");

    PolicyEvaluator ev(h.deps());
    run_policy(h, ev, pid);

    CHECK(h.status_of(pid, "agentA") == "unknown");
    CHECK(stored_check_result(h, pid, "agentA").empty());
}

TEST_CASE("policy evaluator: bad_alloc over a restricted row leaves the earlier verdict standing (#9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    const std::string plugin = yuzu::server::test::kForensicsPlugin;
    h.canned["agentA|" + plugin] = {1, out_json("hostname", kRestrictedMarker)};
    auto pid = h.author("result.hostname != ''", /*with_fix=*/false, /*interval=*/0, "test.check_forensic");

    bool fail_next = false;
    auto deps = h.deps();
    deps.before_evaluate_hook = [&](const std::string&) {
        if (fail_next)
            throw std::bad_alloc();
    };
    PolicyEvaluator ev(deps);
    run_policy(h, ev, pid);
    REQUIRE(h.status_of(pid, "agentA") == "compliant");

    fail_next = true;
    run_policy(h, ev, pid);
    CHECK(h.status_of(pid, "agentA") == "compliant"); // not overwritten by error
    CHECK(stored_check_result(h, pid, "agentA") == kRestrictedCheckResult);
}

TEST_CASE("policy evaluator: a row stored under ~unverified for an ordinary check gets a verdict and the token "
          "(#9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.stored_plugin_override = "~unverified"; // the server found no dispatch record for the command
    h.canned["agentA|checkp"] = {1, out_json("hostname", kRestrictedMarker)};
    auto pid = h.author("result.hostname != ''");

    PolicyEvaluator ev(h.deps());
    run_policy(h, ev, pid);

    CHECK(h.status_of(pid, "agentA") == "compliant");
    CHECK(stored_check_result(h, pid, "agentA") == kRestrictedCheckResult);
}

TEST_CASE("policy evaluator: interaction.survey_result gets a verdict and the token, certificates.scan stays "
          "blocked (#9402)",
          "[pg][policy][evaluator][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    h.canned["agentA|interaction"] = {1, out_json("hostname", kRestrictedMarker)};
    h.canned["agentB|interaction"] = {1, out_json("hostname", "")};
    const auto survey = define_real_pair(h, "interaction", "survey_result");
    const auto scan = define_real_pair(h, "certificates", "scan");
    const auto survey_pid = author_real_pairs(h, survey);

    PolicyEvaluator ev(h.deps());
    run_policy(h, ev, survey_pid);
    CHECK(h.status_of(survey_pid, "agentA") == "compliant");
    CHECK(h.status_of(survey_pid, "agentB") == "non_compliant");
    CHECK(stored_check_result(h, survey_pid, "agentA") == kRestrictedCheckResult);
    CHECK(pair_was_dispatched(h, "interaction.survey_result"));

    // A gated row is refused before anything is sent: the kickoff reports the refusal as a value
    // with no execution id, so run_policy (which requires an id) does not apply.
    h.dispatch_calls = 0;
    const auto scan_pid = author_real_pairs(h, scan);
    auto kicked = ev.evaluate_now(scan_pid);
    h.fake_now += 20;
    ev.tick(true);
    REQUIRE(kicked.has_value());
    CHECK(kicked->execution_id.empty());
    REQUIRE(kicked->denial.has_value());
    CHECK(kicked->denial->reason == PolicyDispatchDenialReason::Gated);
    CHECK_FALSE(pair_was_dispatched(h, "certificates.scan"));
    CHECK(h.dispatch_calls == 0);
    check_blocked(h, scan_pid, "check", "gated", "certificates", "scan");
}

// ── Four-eyes P2 (ADR-1009, owner ruling D2 A): remediation refused before any claim ─────────────
namespace {
yuzu::server::FourEyesRefusalFn four_eyes_seam_pe(const yuzu::server::FourEyesMode& mode) {
    return [&mode](const std::string& plugin, const std::string& action) {
        return yuzu::server::four_eyes_automation_refusal(full_registry(), plugin, action, mode);
    };
}

// The claim generation of one row, read straight from the table (no store method exposes it).
std::string claim_gen_of(const std::string& dsn, const std::string& pid, const std::string& agent) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
        conn.get(),
        "SELECT remediation_claim_gen FROM policy_store.policy_status "
        "WHERE policy_id = $1 AND agent_id = $2",
        std::vector<std::string>{pid, agent});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return PQgetvalue(r.get(), 0, 0);
}

// One statement against the table, for the B1 cases below (no store method sets these columns).
void exec_policy_sql(const std::string& dsn, const std::string& sql,
                     const std::vector<std::string>& params) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(conn.get(), sql.c_str(), params);
    REQUIRE(r.status() == PGRES_COMMAND_OK);
}
} // namespace

TEST_CASE("policy remediate (four-eyes P2, B1): a refused fix never overwrites a row a live "
          "remediation claim owns, nor one at the retry cap; a free row is written blocked",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    const yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    auto deps = h.deps();
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    PolicyEvaluator::RemediateCaller caller;
    caller.visible = std::nullopt;
    caller.authorize = [](const std::string&, const std::string&,
                          const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };

    // A live claim another remediation holds: claim_remediation sets only the claim columns, so
    // the row still reads non_compliant, and the refusal must leave it so.
    auto claim = h.ps.claim_remediation(f.pid, {"agentA"}, 1800);
    REQUIRE(claim);
    REQUIRE(claim->ids.size() == 1);
    REQUIRE(h.status_of(f.pid, "agentA") == "non_compliant");
    auto rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.denial.has_value());
    CHECK(to_string(rr.denial->reason) == "fix_blocked_four_eyes");
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant");
    CHECK(claim_gen_of(db.dsn(), f.pid, "agentA") == std::to_string(claim->generation));

    // The claim freed but the retry cap reached: four-eyes allowing it would not run the fix
    // again, so the row is not told it will.
    exec_policy_sql(db.dsn(),
                    "UPDATE policy_store.policy_status SET remediation_claim_at = 0, "
                    "fix_attempt_count = 3 WHERE policy_id = $1 AND agent_id = 'agentA'",
                    {f.pid});
    rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.denial.has_value());
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant");

    // Below the cap and unclaimed: written blocked.
    exec_policy_sql(db.dsn(),
                    "UPDATE policy_store.policy_status SET fix_attempt_count = 2 "
                    "WHERE policy_id = $1 AND agent_id = 'agentA'",
                    {f.pid});
    rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    CHECK(h.status_of(f.pid, "agentA") == "blocked");
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
}

TEST_CASE("policy remediate (four-eyes P2, UP8-1): a refused fix that leaves a claimed row alone "
          "keeps that agent's lost-write entry; a written row clears it",
          "[pg][policy][evaluator][four_eyes][gauge]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    REQUIRE(h.is.delete_definition(f.check).has_value());
    const yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);

    // Both agents' error verdicts (instruction_missing) are lost.
    h.ps.set_chunk_fault_hook_for_test([](std::size_t, std::size_t) { return true; });
    ev.evaluate_now(f.pid);
    REQUIRE(metrics.gauge(kUnwrittenGauge).value() == 2);
    h.ps.set_chunk_fault_hook_for_test(nullptr);
    REQUIRE(h.ps.update_agent_status(f.pid, "agentA", "non_compliant").has_value());
    REQUIRE(h.ps.update_agent_status(f.pid, "agentB", "non_compliant").has_value());

    PolicyEvaluator::RemediateCaller caller;
    caller.visible = std::nullopt;
    caller.authorize = [](const std::string&, const std::string&,
                          const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };

    // agentA is claimed by another remediation: the refusal does not write its row, so its lost
    // verdict still stands and the gauge keeps it.
    auto claim = h.ps.claim_remediation(f.pid, {"agentA"}, 1800);
    REQUIRE(claim);
    REQUIRE(claim->ids.size() == 1);
    auto rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.denial.has_value());
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant");
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 2);

    // agentB is free: written blocked, so its entry clears and agentA's stays.
    rr = ev.remediate(f.pid, {"agentB"}, caller);
    CHECK_FALSE(rr.ok);
    CHECK(h.status_of(f.pid, "agentB") == "blocked");
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 1);
}

TEST_CASE("policy remediate (four-eyes P2, R8c-1): a refused fix whose blocked write fails in a "
          "later chunk keeps the lost-write entry of a target an earlier chunk left alone",
          "[pg][policy][evaluator][four_eyes][gauge]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    yuzu::MetricsRegistry metrics;
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    REQUIRE(h.is.delete_definition(f.check).has_value());
    const yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);

    // Both agents' error verdicts (instruction_missing) are lost: two lost-write entries.
    h.ps.set_chunk_fault_hook_for_test([](std::size_t, std::size_t) { return true; });
    ev.evaluate_now(f.pid);
    REQUIRE(metrics.gauge(kUnwrittenGauge).value() == 2);
    h.ps.set_chunk_fault_hook_for_test(nullptr);
    // Sorted, agentA and agentB come before every "zz-" id, so both are in chunk 0 and chunk 1
    // holds only "zz-" ids (1002 ids: a second chunk at the store's chunk size).
    std::vector<std::string> targets{"agentA", "agentB"};
    for (int i = 0; i < 1000; ++i) {
        const std::string id = "zz-" + std::to_string(1000 + i);
        REQUIRE(h.mg.add_member(h.group_id, id).has_value()); // in the policy's scope
        REQUIRE(h.ps.update_agent_status(f.pid, id, "non_compliant").has_value());
        targets.push_back(id);
    }
    REQUIRE(h.ps.update_agent_status(f.pid, "agentA", "non_compliant").has_value());
    REQUIRE(h.ps.update_agent_status(f.pid, "agentB", "non_compliant").has_value());
    // agentA is claimed by another remediation, so chunk 0 leaves it alone.
    auto claim = h.ps.claim_remediation(f.pid, {"agentA"}, 1800);
    REQUIRE(claim);
    REQUIRE(claim->ids.size() == 1);

    PolicyEvaluator::RemediateCaller caller;
    caller.visible = std::nullopt;
    caller.authorize = [](const std::string&, const std::string&,
                          const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };
    h.ps.set_chunk_fault_hook_for_test([](std::size_t chunk, std::size_t) { return chunk == 1; });
    auto rr = ev.remediate(f.pid, targets, caller);
    h.ps.set_chunk_fault_hook_for_test(nullptr);
    CHECK_FALSE(rr.ok);
    CHECK(h.status_of(f.pid, "agentB") == "blocked");       // written in chunk 0
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant"); // left alone in chunk 0
    // agentB's entry clears; agentA's lost verdict still stands, so its entry is kept; the 502
    // ids of the failed chunk 1 are noted unwritten. Without the left-alone filter this reads 502.
    CHECK(metrics.gauge(kUnwrittenGauge).value() == 503);
}

TEST_CASE("policy remediate (four-eyes P2): while enforcing, the fix takes no claim, sends nothing "
          "and writes blocked with fix_blocked_four_eyes; not enforcing it runs",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    h.canned["agentA|tags"] = {1, "ok"};
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set"); // Mutating: in scope
    yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    const auto gen_before = claim_gen_of(db.dsn(), f.pid, "agentA");

    PolicyEvaluator::RemediateCaller caller;
    caller.visible = std::nullopt;
    caller.authorize = [](const std::string&, const std::string&,
                          const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };
    auto rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.degraded);
    REQUIRE(rr.four_eyes.has_value());
    CHECK(*rr.four_eyes == yuzu::server::detail::DispatchDenialReason::SecondPersonRequired);
    REQUIRE(rr.denial.has_value());
    CHECK(to_string(rr.denial->reason) == "fix_blocked_four_eyes");
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
    CHECK(claim_gen_of(db.dsn(), f.pid, "agentA") == gen_before); // no claim was taken
    REQUIRE(h.status_of(f.pid, "agentA") == "blocked");
    const auto j = row_json(h, f.pid, "agentA");
    CHECK(j["phase"] == "fix");
    CHECK(j["reason"] == "fix_blocked_four_eyes");
    CHECK(j["plugin"] == "tags");
    CHECK(j["action"] == "set");
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "policy_remediation"}, {"reason", "second_person_required"}})
              .value() == 1.0);

    // F4: a refused request names a device that is compliant, and one with no status row at all.
    // Nothing was sent, so neither is rewritten: compliance does not move on a refusal.
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        const std::string sql =
            "INSERT INTO policy_store.policy_status (policy_id, agent_id, status, last_check_at, "
            "last_fix_at, check_result, fix_attempt_count) VALUES ('" +
            f.pid +
            "', 'agentB', 'compliant', 1, 0, '{}', 0) ON CONFLICT (policy_id, agent_id) DO "
            "UPDATE SET status = 'compliant', check_result = '{}'";
        PgResult up{PQexec(conn.get(), sql.c_str())};
        REQUIRE(up.ok());
    }
    rr = ev.remediate(f.pid, {"agentA", "agentB"}, caller);
    REQUIRE(rr.denial.has_value());
    CHECK(to_string(rr.denial->reason) == "fix_blocked_four_eyes");
    CHECK(h.status_of(f.pid, "agentA") == "blocked");
    CHECK(h.status_of(f.pid, "agentB") == "compliant");
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        const std::string del = "DELETE FROM policy_store.policy_status WHERE policy_id = '" +
                                f.pid + "' AND agent_id = 'agentB'";
        PgResult gone{PQexec(conn.get(), del.c_str())};
        REQUIRE(gone.ok());
    }
    rr = ev.remediate(f.pid, {"agentA", "agentB"}, caller);
    REQUIRE(rr.denial.has_value());
    auto unchecked = h.ps.get_agent_status(f.pid, "agentB");
    REQUIRE(unchecked.has_value());
    CHECK_FALSE(unchecked->has_value()); // no row was inserted for a device never checked
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));

    // Not enforcing: the same request runs (the blocked row is a status, not a
    // claim, so nothing is in flight).
    mode = yuzu::server::FourEyesMode::NotEnforcing;
    make_non_compliant(h, ev, f.pid);
    rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK(rr.ok);
    CHECK(pair_was_dispatched(h, "tags.set"));
    CHECK(h.status_of(f.pid, "agentA") == "fixing");
}

TEST_CASE("policy remediate (four-eyes P2): an operator refused for another reason keeps that "
          "answer and causes no status write; an unreadable state writes nothing and is degraded",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    auto deps = h.deps();
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    const int calls_before = h.dispatch_calls;

    PolicyEvaluator::RemediateCaller forbidden;
    forbidden.visible = std::nullopt;
    forbidden.authorize = [](const std::string&, const std::string&,
                             const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        PolicyEvaluator::CallerRefusal r{403, "no grant"};
        r.denial_reason = "forbidden";
        return r;
    };
    auto rr = ev.remediate(f.pid, {"agentA"}, forbidden);
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.four_eyes.has_value());
    REQUIRE(rr.caller_refusal.has_value());
    CHECK(rr.caller_refusal->status == 403);
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant");

    // The state unreadable: the forbidden operator still gets its own 403, not the retryable 503.
    mode = yuzu::server::FourEyesMode::StateUnknown;
    rr = ev.remediate(f.pid, {"agentA"}, forbidden);
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.degraded);
    CHECK_FALSE(rr.four_eyes.has_value());
    REQUIRE(rr.caller_refusal.has_value());
    CHECK(rr.caller_refusal->status == 403);
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant");

    PolicyEvaluator::RemediateCaller allowed;
    allowed.visible = std::nullopt;
    allowed.authorize = [](const std::string&, const std::string&,
                           const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };
    rr = ev.remediate(f.pid, {"agentA"}, allowed);
    CHECK_FALSE(rr.ok);
    CHECK(rr.degraded);
    REQUIRE(rr.four_eyes.has_value());
    CHECK(*rr.four_eyes == yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown);
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant");
    CHECK(h.dispatch_calls == calls_before);
}

TEST_CASE("policy evaluator (four-eyes P2): a check that only reads is dispatched and scored as "
          "before while enforcing",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    const yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    auto deps = h.deps();
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid); // the read-only check is dispatched and scored
    CHECK(pair_was_dispatched(h, "echo.status"));
}

// ── Four-eyes P2 (CA-M1, owner ruling 2026-12-20): a check or post-fix check that changes a device ──
TEST_CASE("policy evaluator (four-eyes P2, CA-M1): the actions policy evaluation dispatches that "
          "four-eyes refuses are exactly the four the docs name",
          "[policy][evaluator][four_eyes]") {
    std::set<std::string> refused;
    full_registry().for_each_row([&](const auto& cap) {
        if (authorize_policy_dispatch(full_registry(), cap.plugin, cap.action, "auto") &&
            yuzu::server::requires_second_person(cap))
            refused.insert(std::string(cap.plugin) + "." + std::string(cap.action));
    });
    CHECK(refused == std::set<std::string>{"agent_actions.set_log_level", "chargen.chargen_stop",
                                           "tags.delete", "tags.set"});
}

TEST_CASE("policy evaluator (four-eyes P2, CA-M1): a check that changes a device is refused while "
          "enforcing, writes blocked with check_blocked_four_eyes and sends nothing",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "tags");
    const auto check = define_real_pair(h, "tags", "set");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "tags", "set"}}));
    yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);

    auto k = ev.evaluate_now(pid);
    REQUIRE(k.has_value());
    CHECK(k->execution_id.empty());
    CHECK_FALSE(k->four_eyes_held);
    REQUIRE(k->denial.has_value());
    CHECK(to_string(k->denial->reason) == "check_blocked_four_eyes");
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
    check_blocked(h, pid, "check", "check_blocked_four_eyes", "tags", "set");
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "policy_check"}, {"reason", "second_person_required"}})
              .value() == 1.0);
    CHECK(metrics
              .counter("yuzu_server_policy_dispatch_denied_total",
                       {{"reason", "check_blocked_four_eyes"}})
              .value() == 1.0);

    // Not enforcing: the same check is dispatched.
    mode = yuzu::server::FourEyesMode::NotEnforcing;
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    CHECK(pair_was_dispatched(h, "tags.set"));
}

TEST_CASE("policy evaluator (four-eyes P2, CA-M1): an unreadable four-eyes state holds a check "
          "that changes a device: nothing sent, nothing written, counted",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "tags");
    const auto check = define_real_pair(h, "tags", "set");
    const auto pid = author_snapshot(h, check, snapshot_of({{check, "tags", "set"}}));
    yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::NotEnforcing;
    yuzu::MetricsRegistry metrics;
    auto deps = h.deps();
    deps.metrics = &metrics;
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, pid);
    const int calls_before = h.dispatch_calls;

    mode = yuzu::server::FourEyesMode::StateUnknown;
    h.fake_now += 20;
    auto k = ev.evaluate_now(pid);
    REQUIRE(k.has_value());
    CHECK(k->four_eyes_held);
    CHECK(k->execution_id.empty());
    CHECK_FALSE(k->denial.has_value());
    CHECK(h.dispatch_calls == calls_before);
    CHECK(h.status_of(pid, "agentA") == "non_compliant"); // the last verdict stands
    CHECK(h.status_of(pid, "agentB") == "non_compliant");
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "policy_check"}, {"reason", "four_eyes_state_unknown"}})
              .value() == 1.0);
    // A retried /evaluate asks at once: once the state reads, the check runs.
    mode = yuzu::server::FourEyesMode::NotEnforcing;
    REQUIRE_FALSE(exec_id_of(ev.evaluate_now(pid)).empty());
    CHECK(h.dispatch_calls == calls_before + 1);
}

TEST_CASE("policy evaluator (four-eyes P2, CA-M1, G8O-QE-2b): a scheduled check that changes a "
          "device is refused or held by the leader tick as evaluate_now refuses or holds it",
          "[pg][policy][evaluator][four_eyes]") {
    for (const bool unknown : {false, true}) {
        INFO((unknown ? "state unknown" : "enforcing"));
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        Harness h(pool);
        h.capability_registry = &full_registry();
        can_non_compliant(h, "tags");
        const auto check = define_real_pair(h, "tags", "set");
        const auto pid = author_snapshot(h, check, snapshot_of({{check, "tags", "set"}}));
        yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::NotEnforcing;
        yuzu::MetricsRegistry metrics;
        auto deps = h.deps();
        deps.metrics = &metrics;
        deps.four_eyes_refusal = four_eyes_seam_pe(mode);
        PolicyEvaluator ev(deps);
        make_non_compliant(h, ev, pid); // dispatches once, which seeds the interval
        const int calls_before = h.dispatch_calls;

        mode = unknown ? yuzu::server::FourEyesMode::StateUnknown
                       : yuzu::server::FourEyesMode::Enforcing;
        h.fake_now += 4000; // the default interval (3600 s) has elapsed: the policy is due
        ev.tick(/*dispatch_due_allowed=*/true);

        CHECK(h.dispatch_calls == calls_before); // the due check sent nothing
        const std::string reason = unknown ? "four_eyes_state_unknown" : "second_person_required";
        CHECK(metrics
                  .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                           {{"automation", "policy_check"}, {"reason", reason}})
                  .value() == 1.0);
        if (unknown) {
            CHECK(h.status_of(pid, "agentA") == "non_compliant"); // the last verdict stands
            CHECK(h.status_of(pid, "agentB") == "non_compliant");
        } else {
            check_blocked(h, pid, "check", "check_blocked_four_eyes", "tags", "set");
        }
    }
}

TEST_CASE("policy evaluator (four-eyes P2, CA-M1): a repointed or snapshotless check that changes "
          "a device is refused under the snapshot reason, never the four-eyes one",
          "[pg][policy][evaluator][four_eyes][snapshot]") {
    for (const bool missing : {false, true}) {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        Harness h(pool);
        h.capability_registry = &full_registry();
        INFO("snapshot " << (missing ? "missing" : "mismatched"));
        const auto check = define_real_pair(h, "tags", "set");
        // Mismatched: the check is tags.set today; the snapshot approved tags.delete for it.
        const auto pid = missing
                             ? author_legacy_no_snapshot(h, db.dsn(), check)
                             : author_snapshot(h, check, snapshot_of({{check, "tags", "delete"}}));
        const std::string want = missing ? "snapshot_missing" : "instruction_pair_mismatch";
        const yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
        yuzu::MetricsRegistry metrics;
        auto deps = h.deps();
        deps.metrics = &metrics;
        deps.four_eyes_refusal = four_eyes_seam_pe(mode);
        PolicyEvaluator ev(deps);
        auto k = ev.evaluate_now(pid);
        REQUIRE(k.has_value());
        REQUIRE(k->denial.has_value());
        CHECK(to_string(k->denial->reason) == want);
        CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
        check_blocked(h, pid, "check", want, "tags", "set");
        CHECK(metrics
                  .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                           {{"automation", "policy_check"}, {"reason", "second_person_required"}})
                  .value() == 0.0);
    }
}

TEST_CASE("policy evaluator (four-eyes P2, CA-M1): a post-fix check that changes a device is "
          "refused while enforcing (blocked, phase verify), and held while the state is unknown",
          "[pg][policy][evaluator][four_eyes]") {
    for (const bool unknown : {false, true}) {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        Harness h(pool);
        h.capability_registry = &full_registry();
        INFO("state " << (unknown ? "unknown" : "enforcing"));
        can_non_compliant(h, "echo");
        h.canned["agentA|tags"] = {1, "ok"};
        const auto check = define_real_pair(h, "echo", "status");
        const auto fix = define_real_pair(h, "tags", "set");
        const auto verify = define_real_pair(h, "tags", "delete");
        const auto pid = author_snapshot(
            h, check,
            snapshot_of({{check, "echo", "status"}, {fix, "tags", "set"}, {verify, "tags", "delete"}}),
            fix, verify);
        yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::NotEnforcing;
        yuzu::MetricsRegistry metrics;
        auto deps = h.deps();
        deps.metrics = &metrics;
        deps.four_eyes_refusal = four_eyes_seam_pe(mode);
        PolicyEvaluator ev(deps);
        make_non_compliant(h, ev, pid);
        auto rr = ev.remediate(pid, {"agentA"});
        REQUIRE(rr.ok);
        REQUIRE(pair_was_dispatched(h, "tags.set"));
        const int calls_before_verify = h.dispatch_calls;

        mode = unknown ? yuzu::server::FourEyesMode::StateUnknown
                       : yuzu::server::FourEyesMode::Enforcing;
        h.fake_now += 20;
        ev.tick(false); // the fix matures; the post-fix check is asked about

        CHECK(h.dispatch_calls == calls_before_verify);
        CHECK_FALSE(pair_was_dispatched(h, "tags.delete"));
        if (unknown) {
            // Nothing written: the fix ran, so the device stays fixing until the stranded-fixing
            // sweep returns it to unknown.
            CHECK(h.status_of(pid, "agentA") == "fixing");
            CHECK(metrics
                      .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                               {{"automation", "policy_check"},
                                {"reason", "four_eyes_state_unknown"}})
                      .value() == 1.0);
        } else {
            REQUIRE(h.status_of(pid, "agentA") == "blocked");
            const auto j = row_json(h, pid, "agentA");
            CHECK(j["phase"] == "verify");
            CHECK(j["reason"] == "check_blocked_four_eyes");
            CHECK(j["plugin"] == "tags");
            CHECK(j["action"] == "delete");
            CHECK(metrics
                      .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                               {{"automation", "policy_check"},
                                {"reason", "second_person_required"}})
                      .value() == 1.0);
        }
    }
}

TEST_CASE("policy remediate (four-eyes P2): a fix the dispatch seam refuses keeps its own reason "
          "while four-eyes is enforcing",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    // power_health.set_power_plan: Destructive and gated, so G01 refuses it whatever four-eyes
    // says.
    const auto f =
        author_fix_flow(h, "power_health", "set_power_plan", "power_health", "set_power_plan");
    yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    int asked = 0;
    auto deps = h.deps();
    deps.four_eyes_refusal = [&](const std::string& p, const std::string& a) {
        ++asked;
        return yuzu::server::four_eyes_automation_refusal(full_registry(), p, a, mode);
    };
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    asked = 0; // the read-only check was asked about (and admitted); count only the fix
    PolicyEvaluator::RemediateCaller caller;
    caller.visible = std::nullopt;
    caller.authorize = [](const std::string&, const std::string&,
                          const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
        return std::nullopt;
    };
    const auto rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.four_eyes.has_value());
    CHECK(asked == 0);
    REQUIRE(rr.denial.has_value());
    CHECK(to_string(rr.denial->reason) == "gated");
    CHECK_FALSE(pair_was_dispatched(h, "power_health.set_power_plan"));
    CHECK(row_json(h, f.pid, "agentA")["reason"] == "gated");
}

// ── Four-eyes P2 adversarial review (C1/K1): the authorised-pair snapshot outranks four-eyes ───
TEST_CASE("policy remediate (four-eyes P2, C1): a repointed or snapshotless fix is refused under "
          "the snapshot reason while enforcing or with the state unreadable, counted, with the "
          "approved pair audited",
          "[pg][policy][evaluator][four_eyes][snapshot]") {
    using Mode = yuzu::server::FourEyesMode;
    for (const auto& [mode, missing] :
         {std::pair{Mode::Enforcing, false}, std::pair{Mode::Enforcing, true},
          std::pair{Mode::StateUnknown, false}, std::pair{Mode::StateUnknown, true}}) {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        Harness h(pool);
        h.capability_registry = &full_registry();
        AuditStore audit{pool};
        REQUIRE(audit.is_open());
        yuzu::MetricsRegistry metrics;
        can_non_compliant(h, "echo");
        INFO("snapshot " << (missing ? "missing" : "mismatched") << ", state "
                           << (mode == yuzu::server::FourEyesMode::Enforcing ? "enforcing"
                                                                             : "unreadable"));
        // The fix is tags.set today; the snapshot approved tags.delete_tag for it.
        const auto f = author_fix_flow(h, "tags", "set", "tags", "delete_tag");
        auto deps = h.deps();
        deps.metrics = &metrics;
        deps.audit_store = &audit;
        deps.four_eyes_refusal = four_eyes_seam_pe(mode);
        PolicyEvaluator ev(deps);
        make_non_compliant(h, ev, f.pid);
        if (missing) {
            auto pol = h.ps.get_policy(f.pid);
            REQUIRE(pol.has_value());
            REQUIRE(pol->has_value());
            exec_policy_sql(db.dsn(),
                            "UPDATE policy_store.policy_fragments SET instruction_pairs = '' "
                            "WHERE id = $1",
                            {(*pol)->fragment_id});
        }
        PolicyEvaluator::RemediateCaller caller;
        caller.visible = std::nullopt;
        caller.authorize = [](const std::string&, const std::string&,
                              const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
            return std::nullopt;
        };

        auto rr = ev.remediate(f.pid, {}, caller);
        CHECK_FALSE(rr.ok);
        CHECK_FALSE(rr.degraded); // the 409, never the retryable four-eyes 503
        CHECK_FALSE(rr.four_eyes.has_value()); // the route answers its 409, not the four-eyes 403
        REQUIRE(rr.denial.has_value());
        const std::string reason = missing ? "snapshot_missing" : "instruction_pair_mismatch";
        CHECK(to_string(rr.denial->reason) == reason);
        CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
        check_blocked(h, f.pid, "fix", reason, "tags", "set");
        CHECK(phase_count(metrics, missing ? kSnapshotMissingTotal : kPairMismatchTotal, "fix") ==
              1);
        CHECK(phase_count(metrics, missing ? kPairMismatchTotal : kSnapshotMissingTotal, "fix") ==
              0);
        CHECK(metrics
                  .counter(
                      std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                      {{"automation", "policy_remediation"}, {"reason", "second_person_required"}})
                  .value() == 0.0);
        CHECK(metrics
                  .counter(
                      std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                      {{"automation", "policy_remediation"}, {"reason", "four_eyes_state_unknown"}})
                  .value() == 0.0);
        const auto rows = audit_rows(audit, "policy.dispatch");
        bool found = false;
        for (const auto& row : rows) {
            if (row.detail.find("reason=" + reason) == std::string::npos)
                continue;
            found = true;
            CHECK(row.detail.find("phase=fix") != std::string::npos);
            CHECK(row.detail.find("fragment=") != std::string::npos);
            if (!missing) {
                CHECK(row.detail.find("approved_plugin=tags") != std::string::npos);
                CHECK(row.detail.find("approved_action=delete_tag") != std::string::npos);
            }
        }
        CHECK(found);
    }
}

TEST_CASE("policy remediate (four-eyes P2): an operator caller with no authoriser wired fails "
          "closed before any status is written",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    const yuzu::server::FourEyesMode mode = yuzu::server::FourEyesMode::Enforcing;
    auto deps = h.deps();
    deps.four_eyes_refusal = four_eyes_seam_pe(mode);
    PolicyEvaluator ev(deps);
    make_non_compliant(h, ev, f.pid);
    PolicyEvaluator::RemediateCaller caller;
    caller.visible = std::nullopt; // authorize left empty: an operator route that forgot to wire it

    const auto rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    CHECK_FALSE(rr.four_eyes.has_value());
    REQUIRE(rr.caller_refusal.has_value());
    CHECK(rr.caller_refusal->status == 503);
    CHECK_FALSE(rr.caller_refusal->retryable);
    CHECK(h.status_of(f.pid, "agentA") == "non_compliant");
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
}

TEST_CASE("policy remediate (four-eyes P2, Gate 8): a repointed fix is counted even when the "
          "operator is refused or the four-eyes state is unknown",
          "[pg][policy][evaluator][four_eyes][snapshot]") {
    for (const bool state_unknown : {false, true}) {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        Harness h(pool);
        h.capability_registry = &full_registry();
        yuzu::MetricsRegistry metrics;
        can_non_compliant(h, "echo");
        INFO((state_unknown ? "state unknown" : "operator refused"));
        const auto f = author_fix_flow(h, "tags", "set", "tags", "delete_tag");
        const yuzu::server::FourEyesMode mode = state_unknown
                                                    ? yuzu::server::FourEyesMode::StateUnknown
                                                    : yuzu::server::FourEyesMode::Enforcing;
        auto deps = h.deps();
        deps.metrics = &metrics;
        deps.four_eyes_refusal = four_eyes_seam_pe(mode);
        PolicyEvaluator ev(deps);
        make_non_compliant(h, ev, f.pid);
        PolicyEvaluator::RemediateCaller caller;
        caller.visible = std::nullopt;
        caller.authorize = [](const std::string&, const std::string&,
                              const std::string&) -> std::optional<PolicyEvaluator::CallerRefusal> {
            return PolicyEvaluator::CallerRefusal{403, "forbidden"};
        };

        const auto rr = ev.remediate(f.pid, {"agentA"}, caller);
        CHECK_FALSE(rr.ok);
        // The operator's own refusal wins over an unreadable state too (PR #10923 review).
        CHECK_FALSE(rr.degraded);
        REQUIRE(rr.caller_refusal.has_value());
        CHECK(rr.caller_refusal->status == 403);
        CHECK(phase_count(metrics, kPairMismatchTotal, "fix") == 1);
        CHECK(phase_count(metrics, kSnapshotMissingTotal, "fix") == 0);
        CHECK(h.status_of(f.pid, "agentA") == "non_compliant"); // nothing written on either exit
        CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
    }
}

TEST_CASE("policy remediate (four-eyes P2, Gate 8): an operator caller with no authoriser wired "
          "fails closed, not retryable, on the dispatch path too",
          "[pg][policy][evaluator][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    Harness h(pool);
    h.capability_registry = &full_registry();
    can_non_compliant(h, "echo");
    const auto f = author_fix_flow(h, "tags", "set", "tags", "set");
    PolicyEvaluator ev(h.deps()); // no four_eyes_refusal: the request reaches dispatch_instruction
    make_non_compliant(h, ev, f.pid);
    PolicyEvaluator::RemediateCaller caller;
    caller.visible = std::nullopt; // authorize left empty

    const auto rr = ev.remediate(f.pid, {"agentA"}, caller);
    CHECK_FALSE(rr.ok);
    REQUIRE(rr.caller_refusal.has_value());
    CHECK(rr.caller_refusal->status == 503);
    CHECK_FALSE(rr.caller_refusal->retryable);
    CHECK_FALSE(pair_was_dispatched(h, "tags.set"));
}
