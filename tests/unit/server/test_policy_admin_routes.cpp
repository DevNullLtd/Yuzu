/**
 * test_policy_admin_routes.cpp — coverage for PolicyAdminRoutes, split out
 * of compliance_routes.cpp by ADR-0031 WS-A4 Task B (policy/fragment
 * mutator routes: no public REST v1/MCP twin — see policy_admin_routes.hpp's
 * file banner for why this deliberately stays outside the compliance
 * family's seam-closure enforcement).
 *
 * ComplianceRoutes had no route-level mutator test coverage before this
 * split (test_compliance_routes.cpp only ever called PolicyStore mutators
 * directly as fixture setup, never through the routes) — this file is NEW
 * coverage, not a move of pre-existing tests.
 */

#include "agent_registry.hpp"
#include "capability_fragments.hpp"
#include "instruction_store.hpp"
#include "management_group_store.hpp"
#include "offline_endpoint_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "policy_admin_routes.hpp"
#include "policy_evaluator.hpp"
#include "policy_store.hpp"
#include "instruction_authority.hpp"
#include "test_forensics_tier_fixture.hpp"
#include "test_mgmt_group_pg_helper.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"
#include "test_policy_fragment_helper.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;

namespace {

struct AuditCall {
    std::string action, result, target_type, target_id, detail;
};

struct PolicyAdminHarness {
    // Declaration order matters (CLAUDE.md TestRouteSink convention): `sink`
    // captures `routes`'s `this` in its registered handlers, so `routes`
    // must outlive `sink` — declare it FIRST so it destructs LAST.
    yuzu::MetricsRegistry metrics; // outlives the registered handlers
    PolicyAdminRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    std::vector<AuditCall> audit_calls;
    std::vector<std::string> emitted_events;

    explicit PolicyAdminHarness(PolicyStore* policy_store = nullptr) {
        auto auth_fn = [](const httplib::Request&,
                          httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "tester";
            s.role = auth::Role::admin;
            return s;
        };
        auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                          const std::string&) -> bool { return true; };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            return true;
        };
        auto emit_fn = [this](const std::string& event_type, const httplib::Request&,
                              const nlohmann::json&, const nlohmann::json&) {
            emitted_events.push_back(event_type);
        };

        routes.register_routes(sink, auth_fn, perm_fn, audit_fn, emit_fn, policy_store,
                               /*policy_evaluator=*/nullptr, &metrics);
        // WP06 F4: a fragment that names an instruction needs its author authorised for it. The
        // default admits every instruction as ("test", "pair"), so tests that are not about
        // authorisation keep storing fragments; the authorisation tests replace it.
        routes.set_authorize_instruction_fn(
            [](const httplib::Request&, const std::string&) -> InstructionAuthority {
                InstructionAuthority a;
                a.ok = true;
                a.status = 200;
                a.plugin = "test";
                a.action = "pair";
                return a;
            });
        // #9402: the default admits every principal to bind a fragment; the binding tests replace it.
        routes.set_policy_binding_refusal_fn(
            [](const httplib::Request&, const std::string&) -> std::optional<InstructionAuthority> {
                return std::nullopt;
            });
    }
};

// Same template KEY as test_compliance_routes.cpp / test_policy_store.cpp —
// PgTestTemplate explicitly supports sharing a name across files needing the
// exact same store set, so this reuses the already-built template instead of
// paying a second migration pass.
yuzu::test::PgTestTemplate policy_admin_store_tpl{
    "policystore", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        PolicyStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("policy_store template: failed to migrate");
    }};

// Used by the degraded-presence 503/error test below — file-scope like
// policy_admin_store_tpl above, not function-local, per this file's own
// convention for PgTestTemplate instances.
yuzu::test::PgTestTemplate presence_tpl{"policyadminpresence", [](const std::string& dsn) {
                                             yuzu::server::pg::PgPool p{{.conninfo = dsn, .size = 1}};
                                             OfflineEndpointStore s{p};
                                             if (!s.is_open())
                                                 throw std::runtime_error(
                                                     "presence template: failed to migrate");
                                         }};

const std::string kFragmentYaml = R"(
apiVersion: yuzu.io/v1alpha1
kind: PolicyFragment
displayName: Admin Route Fragment
description: Verify a Windows service is running
spec:
  check:
    instruction: get_service_status
    compliance: "result.status == 'running'"
)";

} // namespace

TEST_CASE("POST /api/policies: null store -> 503", "[compliance][admin]") {
    PolicyAdminHarness h;
    auto res = h.sink.Post("/api/policies", R"({"yaml_source":"x"})");
    REQUIRE(res);
    CHECK(res->status == 503);
}

TEST_CASE("POST /api/policy-fragments: null store -> 503", "[compliance][admin]") {
    PolicyAdminHarness h;
    auto res = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(res);
    CHECK(res->status == 503);
}

TEST_CASE("POST /api/policy-fragments: creates a fragment, audits, and emits",
          "[compliance][admin]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};

    auto res = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(res);
    CHECK(res->status == 201);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["status"] == "created");
    REQUIRE(!h.audit_calls.empty());
    CHECK(h.audit_calls.back().action == "policy_fragment.create");
    CHECK(h.audit_calls.back().result == "success");
    REQUIRE(!h.emitted_events.empty());
    CHECK(h.emitted_events.back() == "policy_fragment.created");

    // The fragment is really there — visible through the store directly.
    auto frags = store.query_fragments();
    REQUIRE(frags);
    CHECK(frags->size() == 1);
}

TEST_CASE("DELETE /api/policy-fragments/:id: deletes a real fragment", "[compliance][admin]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    auto created = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(created);

    PolicyAdminHarness h{&store};
    auto res = h.sink.Delete("/api/policy-fragments/" + *created);
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["deleted"] == true);
    REQUIRE(!h.audit_calls.empty());
    CHECK(h.audit_calls.back().action == "policy_fragment.delete");
}

TEST_CASE("POST /api/policies/:id/enable + /disable: round-trips a real policy",
          "[compliance][admin]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag);
    auto policy = store.create_policy(R"(
apiVersion: yuzu.io/v1alpha1
kind: Policy
displayName: Admin Route Policy
description: A test policy
fragment: )" + *frag + R"(
scope: "tags.env == 'production'"
)");
    REQUIRE(policy);

    PolicyAdminHarness h{&store};

    auto disable_res = h.sink.Post("/api/policies/" + *policy + "/disable", "");
    REQUIRE(disable_res);
    CHECK(disable_res->status == 200);

    auto enable_res = h.sink.Post("/api/policies/" + *policy + "/enable", "");
    REQUIRE(enable_res);
    CHECK(enable_res->status == 200);

    REQUIRE(h.audit_calls.size() >= 2);
    CHECK(h.audit_calls[0].action == "policy.disable");
    CHECK(h.audit_calls[1].action == "policy.enable");
}

// #4981 PR-1 adversarial-review MEDIUM fix (independently found by both Kimi
// and Codex): a scope-evaluation abort (e.g. a presence-store outage) was
// being collapsed by PolicyEvaluator::resolve_targets into an ordinary empty
// target list, so these two ROUTES answered as if nothing had gone wrong —
// /evaluate as a clean 409 "matches no agents", /remediate as a 400 audited
// "denied" (a false claim that the OPERATOR was refused, when the real cause
// is an infrastructure degradation). Both must now answer 503, audited
// "error" — the same posture every OTHER degraded read on these two routes
// already has (see the precedent this fix follows in policy_evaluator.cpp).
// This is the route-level proof; test_policy_evaluator.cpp's own presence-
// degraded test proves the same fix at the PolicyEvaluator unit level.
TEST_CASE("POST /api/policies/:id/evaluate and /remediate: a degraded scope "
          "evaluation is reported as 503/error, never 409/denied",
          "[pg][policy][admin][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore ps{pool};
    REQUIRE(ps.is_open());

    // Degraded presence store — same double-PG-template fault-injection
    // recipe as test_policy_evaluator.cpp's "reports presence_degraded
    // rather than silently proceeding as empty-scope" test: a second,
    // independent Postgres database whose endpoints table is held under an
    // ACCESS EXCLUSIVE lock by a second connection, with a short
    // lock_timeout so AgentRegistry::evaluate_scope's presence read fails
    // deterministically rather than racing a real timeout.
    YUZU_REQUIRE_PG_DB_TPL(presence_db, presence_tpl);
    yuzu::server::pg::PgPool short_lock_pool{
        {.conninfo = presence_db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    OfflineEndpointStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    yuzu::server::detail::EventBus bus;
    yuzu::MetricsRegistry metrics;
    yuzu::server::detail::AgentRegistry registry(bus, metrics);
    registry.configure_presence(&degraded_store, std::chrono::hours(1));

    yuzu::server::pg::PgConn locker{PQconnectdb(presence_db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
    REQUIRE(yuzu::server::pg::exec_params(
                locker.get(), "LOCK TABLE endpoint_state.endpoints IN ACCESS EXCLUSIVE MODE",
                std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    // A scope-expression policy (no management groups) with BOTH a check and
    // a fix instruction — resolve_targets aborts before dispatch_instruction
    // is ever reached on either path, so neither instruction needs a real
    // InstructionStore entry to exercise this specific abort.
    auto fid = yuzu::test::create_fragment_for_test(ps,
        "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\ndisplayName: Degraded Route "
        "Fragment\ndescription: check+fix\nspec:\n  check:\n    instruction: test.check\n"
        "    compliance: \"result.hostname != ''\"\n  fix:\n    instruction: test.fix\n");
    REQUIRE(fid.has_value());
    auto pid = ps.create_policy("apiVersion: yuzu.io/v1alpha1\nkind: Policy\ndisplayName: "
                                "Degraded Route Policy\ndescription: policy\nfragment: " +
                                *fid + "\nscope: \"ostype == 'linux'\"\n");
    REQUIRE(pid.has_value());

    PolicyEvaluator::Deps d;
    d.policy_store = &ps;
    d.registry = &registry;
    d.metrics = &metrics;
    PolicyEvaluator evaluator(d);

    std::vector<AuditCall> audit_calls;
    auto auth_fn = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "tester";
        s.role = auth::Role::admin;
        return s;
    };
    auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                      const std::string&) -> bool { return true; };
    auto audit_fn = [&audit_calls](const httplib::Request&, const std::string& action,
                                   const std::string& result, const std::string& target_type,
                                   const std::string& target_id, const std::string& detail) -> bool {
        audit_calls.push_back({action, result, target_type, target_id, detail});
        return true;
    };
    auto emit_fn = [](const std::string&, const httplib::Request&, const nlohmann::json&,
                      const nlohmann::json&) {};

    PolicyAdminRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, auth_fn, perm_fn, audit_fn, emit_fn, &ps, &evaluator, &metrics);

    auto eval_res = sink.Post("/api/policies/" + *pid + "/evaluate", "");
    REQUIRE(eval_res);
    CHECK(eval_res->status == 503);
    REQUIRE(!audit_calls.empty());
    CHECK(audit_calls.back().action == "policy.evaluate");
    CHECK(audit_calls.back().result == "error");

    auto remediate_res =
        sink.Post("/api/policies/" + *pid + "/remediate", R"({"agent_ids":["some-agent"]})");
    REQUIRE(remediate_res);
    CHECK(remediate_res->status == 503);
    REQUIRE(!audit_calls.empty());
    CHECK(audit_calls.back().action == "policy.remediate");
    CHECK(audit_calls.back().result == "error");

    REQUIRE(yuzu::server::pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);
}

TEST_CASE("POST /api/policies: the policy.create audit row records the stored targeting (#2123)",
          "[compliance][admin]") {
    // Governance G6-CO-1 (CC6.1/CC6.3): the audit row carried an empty detail, so
    // what a policy actually targeted could not be reconstructed after the fact —
    // the reason #2123's silently-broadened scopes left no trace.
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    PolicyAdminHarness h{&store};

    const std::string yaml = "apiVersion: yuzu.io/v1alpha1\r\n"
                             "kind: Policy\r\n"
                             "displayName: Audited Policy\r\n"
                             "fragment: " +
                             *frag +
                             "\r\n"
                             "scope:\r\n"
                             "  selector:\r\n"
                             "    platform: Windows\r\n"
                             "\r\n"
                             "    tags: [prod]\r\n"
                             "managementGroups:\r\n"
                             "  - abc123def456\r\n";
    auto res = h.sink.Post("/api/policies", yaml, "text/plain");
    REQUIRE(res);
    REQUIRE(res->status == 201);
    REQUIRE(!h.audit_calls.empty());
    const auto& a = h.audit_calls.back();
    CHECK(a.action == "policy.create");
    INFO("detail = " << a.detail);
    CHECK(a.detail.find("scope=") != std::string::npos);
    CHECK(a.detail.find("tag:prod") != std::string::npos);
    CHECK(a.detail.find("windows") != std::string::npos);
    CHECK(a.detail.find("groups=1") != std::string::npos);
    CHECK(a.detail.find("abc123def456") != std::string::npos);
    CHECK(a.detail.find('\n') == std::string::npos);
    CHECK(a.detail.find('\r') == std::string::npos);
}

TEST_CASE("POST /api/policies: policy.create audit records an empty group list as groups=0 (#2123)",
          "[compliance][admin]") {
    // A value only the stored policy can supply (the request carries no groups
    // and a mixed-case platform), so an echo of the request cannot satisfy it
    // (governance Gate 8 quality-engineer F2).
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    PolicyAdminHarness h{&store};
    const std::string yaml =
        "apiVersion: yuzu.io/v1alpha1\nkind: Policy\ndisplayName: Selector Only\n"
        "fragment: " +
        *frag + "\nscope:\n  selector:\n    platform: LiNuX\n";
    auto res = h.sink.Post("/api/policies", yaml, "text/plain");
    REQUIRE(res);
    REQUIRE(res->status == 201);
    REQUIRE(!h.audit_calls.empty());
    const auto& a = h.audit_calls.back();
    INFO("detail = " << a.detail);
    CHECK(a.detail == "scope=ostype____\"linux\" groups=0");
}

// ── Identifier handling: an invalid id is refused ─────────────────────────────────────────────
//
// The id in these routes is a path capture. An id that is not valid is refused as a whole:
// no policy is deleted, enabled or disabled, and no success audit row is written.

namespace {

std::string make_policy(PolicyStore& store) {
    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag);
    auto policy = store.create_policy(R"(
apiVersion: yuzu.io/v1alpha1
kind: Policy
displayName: Id Handling Policy
description: A test policy
fragment: )" + *frag + R"(
scope: "tags.env == 'production'"
)");
    REQUIRE(policy);
    return *policy;
}

} // namespace

TEST_CASE("DELETE /api/policies/:id: an invalid id deletes nothing and audits no success",
          "[pg][compliance][admin][validation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    const std::string pid = make_policy(store);

    PolicyAdminHarness h{&store};
    auto res = h.sink.Delete("/api/policies/" + pid + std::string("\0junk", 5));
    REQUIRE(res);
    // Nothing matched, so the route answers a plain "not deleted": status 200, deleted=false.
    CHECK(res->status == 200);
    const auto body = nlohmann::json::parse(res->body);
    REQUIRE(body.contains("deleted"));
    CHECK(body["deleted"] == false);
    {
        auto still = store.get_policy(pid);
        REQUIRE(still.has_value());
        CHECK(still->has_value());
    }
    CHECK(h.audit_calls.empty());
    CHECK(h.emitted_events.empty());
}

TEST_CASE("POST /api/policies/:id/disable|enable: an invalid id changes nothing",
          "[pg][compliance][admin][validation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    const std::string pid = make_policy(store);
    const auto before = store.get_policy(pid);
    REQUIRE(before.has_value());
    REQUIRE(before->has_value());

    PolicyAdminHarness h{&store};
    const std::string bad = pid + std::string("\0junk", 5);
    auto dis = h.sink.Post("/api/policies/" + bad + "/disable", "");
    REQUIRE(dis);
    // The store refuses the value, which the route reports as a store fault (503) with the
    // store's fixed message, never as success.
    CHECK(dis->status == 503);
    {
        const auto body = nlohmann::json::parse(dis->body);
        CHECK(body["error"]["code"] == 503);
        CHECK(body["error"]["message"] == "failed to disable policy");
    }
    auto ena = h.sink.Post("/api/policies/" + bad + "/enable", "");
    REQUIRE(ena);
    CHECK(ena->status == 503);
    {
        const auto body = nlohmann::json::parse(ena->body);
        CHECK(body["error"]["code"] == 503);
        CHECK(body["error"]["message"] == "failed to enable policy");
    }

    const auto after = store.get_policy(pid);
    REQUIRE(after.has_value());
    REQUIRE(after->has_value());
    CHECK((*after)->enabled == (*before)->enabled);
    CHECK(h.audit_calls.empty());
    CHECK(h.emitted_events.empty());
}

TEST_CASE("POST /api/policies/:id/disable|enable: an unknown clean id answers 400 policy not found",
          "[pg][compliance][admin][validation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());

    PolicyAdminHarness h{&store};
    for (const char* verb : {"disable", "enable"}) {
        INFO("verb=" << verb);
        auto res = h.sink.Post(std::string("/api/policies/yuzu_test_no_such_policy/") + verb, "");
        REQUIRE(res);
        CHECK(res->status == 400);
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body["error"] == "policy not found");
    }
    CHECK(h.audit_calls.empty());
    CHECK(h.emitted_events.empty());
}

// ---------------------------------------------------------------------------
// G01: a refused dispatch is its own 409, and the authoring routes refuse early
// ---------------------------------------------------------------------------

namespace {

const CommandCapabilityRegistry& route_full_registry() {
    static const CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
    return registry;
}

// A real PolicyStore, InstructionStore and ManagementGroupStore with one static group of two
// agents, an evaluator with the FULL registry (or none), and the policy admin routes on top.
struct RefusalRoutes {
    yuzu::server::pg::PgPool pool;
    PolicyStore ps;
    InstructionStore is;
    yuzu::test::ManagementGroupStorePg mg_bundle;
    ManagementGroupStore& mg = *mg_bundle;
    std::string group_id;
    std::string empty_group_id;
    int dispatch_calls{0};
    /// UP-g8b-1: the dispatch counts the send, then throws.
    bool throw_after_send{false};
    std::optional<PolicyEvaluator> evaluator;
    // Declared before `routes`, which counts refusals into it.
    yuzu::MetricsRegistry metrics;
    // Declared before `sink`: the sink captures `routes`'s `this`, so `routes` must outlive it.
    PolicyAdminRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    std::vector<AuditCall> audit_calls;
    // What the permission gate was asked, and whether it admits. A refusing gate answers 403
    // itself, as the production one does.
    std::vector<std::string> perm_asked;
    bool perm_allows{true};
    /// An audit row with this `result` reports that it was not stored (empty: every row is).
    std::string audit_fail_result;
    /// Four-eyes P2: the mode the evaluator's seam answers for (NotEnforcing = never refuses).
    yuzu::server::FourEyesMode four_eyes_mode{yuzu::server::FourEyesMode::NotEnforcing};
    /// Four-eyes P2: a refusal the send gate makes after the early check admitted (the state
    /// changed between the two reads). Set: the dispatch reaches nobody and carries this denial.
    std::optional<yuzu::server::detail::DispatchDenialReason> send_gate_refusal;

    /// `with_auth_fn` false registers the routes with an empty session lookup (cpp-g8-2).
    RefusalRoutes(const std::string& dsn, const CommandCapabilityRegistry* registry,
                  bool with_auth_fn = true)
        : pool({.conninfo = dsn, .size = 4}), ps(pool), is(pool) {
        REQUIRE(ps.is_open());
        ManagementGroup g;
        g.name = "grp";
        g.membership_type = "static";
        auto gid = mg.create_group(g);
        REQUIRE(gid.has_value());
        group_id = *gid;
        REQUIRE(mg.add_member(group_id, "agentA").has_value());
        REQUIRE(mg.add_member(group_id, "agentB").has_value());
        ManagementGroup e;
        e.name = "empty";
        e.membership_type = "static";
        auto eid = mg.create_group(e);
        REQUIRE(eid.has_value());
        empty_group_id = *eid;

        PolicyEvaluator::Deps d;
        d.policy_store = &ps;
        d.instruction_store = &is;
        d.mgmt_group_store = &mg;
        d.capability_registry = registry;
        d.metrics = &metrics; // constructed before this body runs
        d.four_eyes_refusal = [this, registry](const std::string& plugin, const std::string& action)
            -> std::optional<yuzu::server::detail::DispatchDenialReason> {
            if (registry == nullptr)
                return std::nullopt;
            return yuzu::server::four_eyes_automation_refusal(*registry, plugin, action,
                                                              four_eyes_mode);
        };
        d.dispatch_fn = [this](const std::string&, const std::string&,
                               const std::vector<std::string>& agents, const std::string&,
                               const std::unordered_map<std::string, std::string>&,
                               const std::string& execid) -> yuzu::server::ConfinedDispatchOutcome {
            ++dispatch_calls;
            if (throw_after_send)
                throw std::runtime_error("failed after the send");
            yuzu::server::ConfinedDispatchOutcome o;
            if (send_gate_refusal) {
                o.denied = yuzu::server::detail::DispatchDenial{*send_gate_refusal, {}};
                return o;
            }
            o.command_id = "cmd-" + execid;
            o.sent = static_cast<int>(agents.size());
            return o;
        };
        evaluator.emplace(d);

        auto auth_fn = [](const httplib::Request&,
                          httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "tester";
            s.role = auth::Role::admin;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& securable, const std::string& operation) -> bool {
            perm_asked.push_back(securable + ":" + operation);
            if (!perm_allows) {
                res.status = 403;
                return false;
            }
            return true;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            return audit_fail_result.empty() || result != audit_fail_result;
        };
        auto emit_fn = [](const std::string&, const httplib::Request&, const nlohmann::json&,
                          const nlohmann::json&) {};
        PolicyAdminRoutes::AuthFn wired_auth = auth_fn;
        if (!with_auth_fn)
            wired_auth = nullptr;
        routes.register_routes(sink, wired_auth, perm_fn, audit_fn, emit_fn, &ps, &*evaluator,
                               &metrics);
        // WP06 F4: these tests are about G01's refusal, not about who is authorised, so the
        // authoriser here only resolves an id to the pair its definition has today and answers
        // 400 for an unknown id, like the production closure minus the RBAC dry run.
        routes.set_authorize_instruction_fn(
            [this](const httplib::Request&, const std::string& id) -> InstructionAuthority {
                InstructionAuthority a;
                auto def = is.get_definition(id);
                if (!def) {
                    a.status = 503;
                    a.message = "instruction store degraded";
                    return a;
                }
                if (!*def) {
                    a.status = 400;
                    a.message = "unknown instruction: " + id;
                    return a;
                }
                a.ok = true;
                a.status = 200;
                a.plugin = (*def)->plugin;
                a.action = (*def)->action;
                return a;
            });
        routes.set_policy_binding_refusal_fn(
            [](const httplib::Request&, const std::string&) -> std::optional<InstructionAuthority> {
                return std::nullopt;
            });
        // The operator of these tests sees every device (an admin with RBAC off); a test of
        // visibility replaces this.
        routes.set_caller_visible_fn([](const httplib::Request&) -> CallerVisibility {
            return CallerVisibility{true, std::nullopt};
        });
    }

    std::string define(const std::string& id, const std::string& plugin, const std::string& action,
                       const std::string& approval_mode = {}) {
        InstructionDefinition d;
        d.id = id;
        d.approval_mode = approval_mode;
        d.name = id;
        d.version = "1.0.0";
        d.type = "question";
        d.plugin = plugin;
        d.action = action;
        d.enabled = true;
        REQUIRE(is.create_definition(d).has_value());
        return id;
    }

    // A fragment straight into the store (as a pack install would, written straight to the store).
    std::string fragment(const std::string& name, const std::string& check, const std::string& fix = {},
                         const std::string& post = {}) {
        std::string y = "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\ndisplayName: " + name +
                        "\nspec:\n  check:\n    instruction: " + check +
                        "\n    compliance: \"result.hostname != ''\"\n";
        if (!fix.empty())
            y += "  fix:\n    instruction: " + fix + "\n";
        if (!post.empty())
            y += "  postCheck:\n    instruction: " + post + "\n    compliance: \"result.hostname != ''\"\n";
        // The snapshot is the pair each id resolves to NOW, so the evaluator's compare at dispatch
        // passes unless a test deliberately moves a definition afterwards.
        auto id = yuzu::test::create_fragment_for_test(ps, y, &is);
        REQUIRE(id.has_value());
        return *id;
    }

    std::string policy(const std::string& name, const std::string& fragment_id, const std::string& group) {
        auto id = ps.create_policy("apiVersion: yuzu.io/v1alpha1\nkind: Policy\ndisplayName: " + name +
                                   "\nspec:\n  fragment: " + fragment_id +
                                   "\n  managementGroups:\n    - " + group + "\n");
        REQUIRE(id.has_value());
        return *id;
    }
};

std::string fragment_yaml(const std::string& name, const std::string& check) {
    return "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\ndisplayName: " + name +
           "\nspec:\n  check:\n    instruction: " + check +
           "\n    compliance: \"result.hostname != ''\"\n";
}

// The same document with a fix and a post-check section, either of which may be empty.
std::string fragment_yaml3(const std::string& name, const std::string& check, const std::string& fix,
                           const std::string& post) {
    auto y = fragment_yaml(name, check);
    if (!fix.empty())
        y += "  fix:\n    instruction: " + fix + "\n";
    if (!post.empty())
        y += "  postCheck:\n    instruction: " + post + "\n    compliance: \"result.hostname != ''\"\n";
    return y;
}

} // namespace

TEST_CASE("POST /api/policies/:id/evaluate: a refused dispatch is a 409 of its own, audited with "
          "the reason, and nothing is sent",
          "[pg][policy][admin][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto gated = r.define("i.gated", "content_dist", "execute_staged");
    const auto fid = r.fragment("refused", gated);
    const auto pid = r.policy("refused policy", fid, r.group_id);

    auto res = r.sink.Post("/api/policies/" + pid + "/evaluate", "");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);

    const auto body = nlohmann::json::parse(res->body);
    const auto& err = body.at("error");
    CHECK(err.at("code") == 409);
    CHECK(err.at("message") == "policy dispatch refused");
    CHECK(err.contains("correlation_id"));
    CHECK(err.contains("retry_after_ms"));
    CHECK(err.at("retry_after_ms").is_null());
    CHECK(err.at("remediation").get<std::string>().rfind("policy_dispatch_refused: gated", 0) == 0);
    // A G01 refusal carries no A4 `reason` here (that is #5555's work); only the snapshot refusals do.
    CHECK_FALSE(err.contains("reason"));
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());

    // Audited as denied, with the token, not as a success and not as an error.
    bool found = false;
    for (const auto& c : r.audit_calls)
        if (c.action == "policy.evaluate") {
            found = true;
            CHECK(c.result == "denied");
            CHECK(c.target_id == pid);
            CHECK(c.detail == "reason=gated");
        }
    CHECK(found);
}

TEST_CASE("POST /api/policies/:id/evaluate: an unwired refusal does not tell the caller to change "
          "the instruction",
          "[pg][policy][admin][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), nullptr); // no capability registry: every pair reads unwired
    const auto check = r.define("i.check", "echo", "status");
    const auto fid = r.fragment("unwired", check);
    const auto pid = r.policy("unwired policy", fid, r.group_id);

    auto res = r.sink.Post("/api/policies/" + pid + "/evaluate", "");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);

    const auto body = nlohmann::json::parse(res->body);
    const auto& err = body.at("error");
    CHECK(err.at("message") == "policy dispatch refused");
    const auto remediation = err.at("remediation").get<std::string>();
    CHECK(remediation.rfind("policy_dispatch_refused: unwired", 0) == 0);
    // The instruction is not at fault: the server could not check it.
    CHECK(remediation.find("Change the instruction") == std::string::npos);
    CHECK(remediation.find("Try again later") != std::string::npos);
}

TEST_CASE("POST /api/policies/:id/evaluate: the refusal 409 is distinguishable from the "
          "nothing-to-dispatch 409",
          "[pg][policy][admin][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto allowed = r.define("i.status", "echo", "status");
    const auto fid = r.fragment("allowed", allowed);
    // An allowed check bound to a group with no members: nothing to dispatch.
    const auto pid = r.policy("nothing to dispatch", fid, r.empty_group_id);

    auto res = r.sink.Post("/api/policies/" + pid + "/evaluate", "");
    REQUIRE(res);
    CHECK(res->status == 409);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("message").get<std::string>().find("matches no agents") != std::string::npos);
    CHECK_FALSE(err.contains("remediation"));
    CHECK_FALSE(err.contains("correlation_id"));
}

TEST_CASE("POST /api/policies/:id/remediate: a refused fix is a 409 with the same shape, not a 400",
          "[pg][policy][admin][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto fix = r.define("i.gated", "content_dist", "execute_staged");
    const auto fid = r.fragment("fix refused", check, fix);
    const auto pid = r.policy("fix refused policy", fid, r.group_id);

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("code") == 409);
    CHECK(err.at("message") == "policy dispatch refused");
    CHECK(err.contains("correlation_id"));
    CHECK(err.at("remediation").get<std::string>().rfind("policy_dispatch_refused: gated", 0) == 0);
    bool found = false;
    for (const auto& c : r.audit_calls)
        if (c.action == "policy.remediate") {
            found = true;
            CHECK(c.result == "denied");
            CHECK(c.detail == "reason=gated");
        }
    CHECK(found);
}

TEST_CASE("authoring routes refuse a fragment, policy or enable that names a gated instruction, "
          "with a denied audit row",
          "[pg][policy][admin][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto gated = r.define("i.gated", "content_dist", "execute_staged");
    const auto allowed = r.define("i.status", "echo", "status");

    // Fragment create: refused with a 400 naming the reason; nothing is stored.
    auto bad = r.sink.Post("/api/policy-fragments", fragment_yaml("bad fragment", gated), "text/plain");
    REQUIRE(bad);
    CHECK(bad->status == 400);
    CHECK(nlohmann::json::parse(bad->body).at("error").at("message").get<std::string>().find("(gated)") !=
          std::string::npos);
    {
        // The A4 envelope, like the dispatch 409: a correlation id (body and header), a null
        // retry, and the reason in the remediation text, which is how a client tells this 400
        // from the string-error 400s on the same routes.
        const auto body = nlohmann::json::parse(bad->body);
        const auto& err = body.at("error");
        CHECK(err.at("code") == 400);
        CHECK(err.contains("correlation_id"));
        CHECK_FALSE(err.at("correlation_id").get<std::string>().empty());
        CHECK_FALSE(bad->get_header_value("X-Correlation-Id").empty());
        CHECK(err.contains("retry_after_ms"));
        CHECK(err.at("retry_after_ms").is_null());
        CHECK(err.at("remediation").get<std::string>().rfind("policy_dispatch_refused: gated", 0) == 0);
        CHECK(body.at("meta").at("api_version") == "v1");
    }
    REQUIRE_FALSE(r.audit_calls.empty());
    CHECK(r.audit_calls.back().action == "policy_fragment.create");
    CHECK(r.audit_calls.back().result == "denied");
    CHECK(r.audit_calls.back().target_id == "bad fragment");
    CHECK(r.audit_calls.back().detail == "reason=gated instruction=i.gated");
    auto frags = r.ps.query_fragments();
    REQUIRE(frags.has_value());
    CHECK(frags->empty());

    // An allowed instruction is accepted. An id that does not exist is no longer accepted here
    // (WP06 F4, D5 reverses #8662's "unknown instruction allowed"): the author is authorised for
    // the pair the id resolves to, and an unknown id has none, so the route answers 400. G01's
    // advisory check above still treats an unknown id as allowed; the authoriser is what refuses.
    auto ok = r.sink.Post("/api/policy-fragments", fragment_yaml("ok fragment", allowed), "text/plain");
    REQUIRE(ok);
    CHECK(ok->status == 201);
    auto unknown = r.sink.Post("/api/policy-fragments",
                               fragment_yaml("pack fragment", "defined.later"), "text/plain");
    REQUIRE(unknown);
    CHECK(unknown->status == 400);
    CHECK(unknown->body.find("unknown instruction") != std::string::npos);

    // A fragment that reached the store another way (a pack install does not run the check):
    // policy create and enable both refuse it.
    const auto stored = r.fragment("stored gated", gated);
    auto policy_yaml = "apiVersion: yuzu.io/v1alpha1\nkind: Policy\ndisplayName: p\nspec:\n  fragment: " +
                       stored + "\n  managementGroups:\n    - " + r.group_id + "\n";
    auto created = r.sink.Post("/api/policies", policy_yaml, "text/plain");
    REQUIRE(created);
    CHECK(created->status == 400);
    CHECK(r.audit_calls.back().action == "policy.create");
    CHECK(r.audit_calls.back().result == "denied");

    const auto pid = r.policy("pack policy", stored, r.group_id); // as a pack install would
    auto enabled = r.sink.Post("/api/policies/" + pid + "/enable", "");
    REQUIRE(enabled);
    CHECK(enabled->status == 400);
    CHECK(r.audit_calls.back().action == "policy.enable");
    CHECK(r.audit_calls.back().result == "denied");
    CHECK(r.audit_calls.back().target_id == pid);
    CHECK(r.dispatch_calls == 0);
}

TEST_CASE("authoring routes answer 503, never an accept or a 400, when the instruction lookup "
          "cannot be answered",
          "[pg][policy][admin][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    // An evaluator with no registry reads every lookup as degraded.
    RefusalRoutes r(db.dsn(), nullptr);
    const auto allowed = r.define("i.status", "echo", "status");

    auto res = r.sink.Post("/api/policy-fragments", fragment_yaml("any", allowed), "text/plain");
    REQUIRE(res);
    CHECK(res->status == 503);
    {
        // The A4 envelope. An evaluator with no registry is a wiring condition no retry
        // clears, so the body carries a null retry hint (a transient store failure carries
        // 5000: the next test).
        const auto body = nlohmann::json::parse(res->body);
        const auto& err = body.at("error");
        CHECK(err.at("code") == 503);
        // No "try again": the null hint and the message agree that a retry will not help.
        CHECK(err.at("message") == "instruction lookup unavailable");
        CHECK(err.contains("correlation_id"));
        CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
        REQUIRE(err.contains("retry_after_ms"));
        CHECK(err.at("retry_after_ms").is_null());
        CHECK(body.at("meta").at("api_version") == "v1");
    }
    auto frags = r.ps.query_fragments();
    REQUIRE(frags.has_value());
    CHECK(frags->empty());
    // A degraded lookup is not an operator denial: no denied row.
    for (const auto& c : r.audit_calls)
        CHECK(c.result != "denied");
}

TEST_CASE("authoring routes carry retry_after_ms on a 503 only when the instruction lookup failed "
          "transiently",
          "[pg][policy][admin][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry()); // wired: the lookup can only fail transiently
    const auto allowed = r.define("i.status", "echo", "status");

    // The instruction table becomes unreadable: a store failure, not a wiring condition.
    {
        auto lease = r.pool.try_acquire_for(std::chrono::milliseconds{2000});
        REQUIRE(lease);
        auto q = yuzu::server::pg::exec_params(
            lease.get(),
            "ALTER TABLE instruction_store.instruction_definitions RENAME TO "
            "instruction_definitions_gone",
            std::vector<std::string>{});
        REQUIRE(q.status() == PGRES_COMMAND_OK);
    }

    auto res = r.sink.Post("/api/policy-fragments", fragment_yaml("any", allowed), "text/plain");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto body = nlohmann::json::parse(res->body);
    const auto& err = body.at("error");
    CHECK(err.at("message") == "instruction lookup unavailable, try again");
    CHECK_FALSE(res->get_header_value("X-Correlation-Id").empty());
    REQUIRE(err.contains("retry_after_ms"));
    CHECK(err.at("retry_after_ms") == 5000);
    for (const auto& c : r.audit_calls)
        CHECK(c.result != "denied");
}

TEST_CASE("authoring routes refuse a fragment, policy or enable whose FIX or POST-CHECK instruction "
          "is refused, and accept the same shape when all three are allowed",
          "[pg][policy][admin][dispatch_approval]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto fix_ok = r.define("i.status.fix", "echo", "status");
    const auto post_ok = r.define("i.status.post", "echo", "status");
    const auto fix_gated = r.define("i.gated.fix", "content_dist", "execute_staged");
    const auto post_destructive = r.define("i.destructive.post", "echo", "purge_source");

    const auto policy_yaml = [&](const std::string& fragment_id) {
        return "apiVersion: yuzu.io/v1alpha1\nkind: Policy\ndisplayName: p-" + fragment_id +
               "\nspec:\n  fragment: " + fragment_id + "\n  managementGroups:\n    - " + r.group_id + "\n";
    };
    const auto last_denied = [&](const char* verb, const std::string& token, const std::string& instr) {
        REQUIRE_FALSE(r.audit_calls.empty());
        const auto& c = r.audit_calls.back();
        CHECK(c.action == verb);
        CHECK(c.result == "denied");
        CHECK(c.detail.find("reason=" + token) != std::string::npos);
        CHECK(c.detail.find("instruction=" + instr) != std::string::npos);
    };
    const auto refused_body = [](const std::unique_ptr<httplib::Response>& res, const std::string& token,
                                 const std::string& instr) {
        REQUIRE(res);
        CHECK(res->status == 400);
        const auto msg = nlohmann::json::parse(res->body).at("error").at("message").get<std::string>();
        CHECK(msg.find("instruction " + instr + " ") != std::string::npos);
        CHECK(msg.find("(" + token + ")") != std::string::npos);
    };

    // Positive control: an allowed check, fix and post-check are accepted on all three routes,
    // so the refusals below are the id list's doing and not the shape's.
    {
        auto frag = r.sink.Post("/api/policy-fragments",
                                fragment_yaml3("all allowed", check, fix_ok, post_ok), "text/plain");
        REQUIRE(frag);
        CHECK(frag->status == 201);
        const auto stored = r.fragment("all allowed stored", check, fix_ok, post_ok);
        auto created = r.sink.Post("/api/policies", policy_yaml(stored), "text/plain");
        REQUIRE(created);
        CHECK(created->status == 201);
        const auto pid = r.policy("all allowed policy", stored, r.group_id);
        auto enabled = r.sink.Post("/api/policies/" + pid + "/enable", "");
        REQUIRE(enabled);
        CHECK(enabled->status == 200);
    }

    // A refused FIX instruction, behind an allowed check.
    {
        auto frag = r.sink.Post("/api/policy-fragments",
                                fragment_yaml3("gated fix", check, fix_gated, ""), "text/plain");
        refused_body(frag, "gated", fix_gated);
        last_denied("policy_fragment.create", "gated", fix_gated);

        const auto stored = r.fragment("gated fix stored", check, fix_gated);
        auto created = r.sink.Post("/api/policies", policy_yaml(stored), "text/plain");
        refused_body(created, "gated", fix_gated);
        last_denied("policy.create", "gated", fix_gated);

        const auto pid = r.policy("gated fix policy", stored, r.group_id);
        auto enabled = r.sink.Post("/api/policies/" + pid + "/enable", "");
        refused_body(enabled, "gated", fix_gated);
        last_denied("policy.enable", "gated", fix_gated);
    }

    // A refused POST-CHECK instruction, behind an allowed check and an allowed fix.
    {
        auto frag = r.sink.Post("/api/policy-fragments",
                                fragment_yaml3("destructive post", check, fix_ok, post_destructive),
                                "text/plain");
        refused_body(frag, "destructive", post_destructive);
        last_denied("policy_fragment.create", "destructive", post_destructive);

        const auto stored = r.fragment("destructive post stored", check, fix_ok, post_destructive);
        auto created = r.sink.Post("/api/policies", policy_yaml(stored), "text/plain");
        refused_body(created, "destructive", post_destructive);
        last_denied("policy.create", "destructive", post_destructive);

        const auto pid = r.policy("destructive post policy", stored, r.group_id);
        auto enabled = r.sink.Post("/api/policies/" + pid + "/enable", "");
        refused_body(enabled, "destructive", post_destructive);
        last_denied("policy.enable", "destructive", post_destructive);
    }
    CHECK(r.dispatch_calls == 0);
}

TEST_CASE("authoring and dispatch routes refuse a definition whose approval_mode is not auto, "
          "with the approval_required reason",
          "[pg][policy][admin][dispatch_approval][approval_mode]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    // echo.status is an allowed pair: only the definition's approval_mode refuses it.
    const auto check = r.define("i.status", "echo", "status");
    const auto always = r.define("i.status.always", "echo", "status", "always");
    const auto role_gated = r.define("i.status.rg", "echo", "status", "role-gated");

    // Authoring: fragment create, policy create and policy enable answer 400 naming the reason.
    for (const auto& [name, def, token] :
         {std::tuple<std::string, std::string, std::string>{"always fragment", always, "always"},
          std::tuple<std::string, std::string, std::string>{"role-gated fragment", role_gated, "role-gated"}}) {
        INFO("definition mode " << token);
        auto bad = r.sink.Post("/api/policy-fragments", fragment_yaml(name, def), "text/plain");
        REQUIRE(bad);
        CHECK(bad->status == 400);
        const auto body = nlohmann::json::parse(bad->body);
        const auto msg = body.at("error").at("message").get<std::string>();
        CHECK(msg.find("(approval_required)") != std::string::npos);
        CHECK(msg.find(def) != std::string::npos);
        const auto rem = body.at("error").at("remediation").get<std::string>();
        CHECK(rem.rfind("policy_dispatch_refused: approval_required", 0) == 0);
        REQUIRE_FALSE(r.audit_calls.empty());
        CHECK(r.audit_calls.back().action == "policy_fragment.create");
        CHECK(r.audit_calls.back().result == "denied");
        CHECK(r.audit_calls.back().detail == "reason=approval_required instruction=" + def);
    }
    // The allowed definition is accepted (the control).
    auto ok = r.sink.Post("/api/policy-fragments", fragment_yaml("ok fragment", check), "text/plain");
    REQUIRE(ok);
    CHECK(ok->status == 201);

    // A fragment that reached the store another way: policy create and enable refuse it.
    const auto stored = r.fragment("stored always", always);
    auto created = r.sink.Post("/api/policies",
                               "apiVersion: yuzu.io/v1alpha1\nkind: Policy\ndisplayName: p\nspec:\n  fragment: " +
                                   stored + "\n  managementGroups:\n    - " + r.group_id + "\n",
                               "text/plain");
    REQUIRE(created);
    CHECK(created->status == 400);
    CHECK(r.audit_calls.back().action == "policy.create");
    CHECK(r.audit_calls.back().detail.find("reason=approval_required") != std::string::npos);

    const auto pid = r.policy("always policy", stored, r.group_id);
    auto enabled = r.sink.Post("/api/policies/" + pid + "/enable", "");
    REQUIRE(enabled);
    CHECK(enabled->status == 400);
    CHECK(r.audit_calls.back().action == "policy.enable");
    CHECK(r.audit_calls.back().detail.find("reason=approval_required") != std::string::npos);

    // Dispatch: evaluate answers a 409 of its own with the reason, and nothing is sent.
    auto ev = r.sink.Post("/api/policies/" + pid + "/evaluate", "");
    REQUIRE(ev);
    CHECK(ev->status == 409);
    const auto err = nlohmann::json::parse(ev->body).at("error");
    CHECK(err.at("message") == "policy dispatch refused");
    const auto rem = err.at("remediation").get<std::string>();
    CHECK(rem.rfind("policy_dispatch_refused: approval_required", 0) == 0);
    // The text names the approval mode, not an action, and says what to do.
    CHECK(rem.find("approval mode") != std::string::npos);
    CHECK(r.dispatch_calls == 0);
}

// sg10 / UP-1: a fragment whose check, fix or postCheck parameter key holds a control byte is a 400,
// audited and counted; nothing is stored.
TEST_CASE("POST /api/policy-fragments: a hostile parameter key in check, fix or postCheck is refused 400, "
          "audited and counted (sg10)",
          "[compliance][admin][sg10]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};

    const std::string bad_key = std::string("bad\x07key");
    const std::string sections[3] = {
        "  check:\n    instruction: get_service_status\n    compliance: \"result.status == 'running'\"\n"
        "    parameters:\n      " + bad_key + ": v\n",
        "  check:\n    instruction: get_service_status\n    compliance: \"result.status == 'running'\"\n"
        "  fix:\n    instruction: fix_it\n    parameters:\n      " + bad_key + ": v\n",
        "  check:\n    instruction: get_service_status\n    compliance: \"result.status == 'running'\"\n"
        "  postCheck:\n    instruction: get_service_status\n    compliance: \"result.status == 'running'\"\n"
        "    parameters:\n      " + bad_key + ": v\n"};
    for (const auto& spec : sections) {
        h.audit_calls.clear();
        const std::string yaml = "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n"
                                 "displayName: Hostile\nspec:\n" + spec;
        auto res = h.sink.Post("/api/policy-fragments", yaml, "text/plain");
        REQUIRE(res);
        CHECK(res->status == 400);
        bool saw = false;
        for (const auto& a : h.audit_calls)
            if (a.action == "policy_fragment.create" && a.result == "denied" &&
                a.detail == "reason=param_key_invalid")
                saw = true;
        CHECK(saw);
    }
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "policy_fragment"}, {"reason", "param_key_invalid"}})
              .value() == 3.0);
    // Nothing was stored by any of the three refused creates.
    auto stored = store.query_fragments();
    REQUIRE(stored.has_value());
    CHECK(stored->empty());
}

// G01 and sg10 together. A fragment that BOTH names an instruction policy evaluation does not
// dispatch AND holds a parameter key with a control byte is refused by G01's authoring check,
// which runs before the store parses the fragment (and so before every store-side validation,
// the parameter-key rule included). The caller gets G01's 400 and exactly one denied audit row,
// `reason=gated instruction=<id>`; no `param_key_invalid` row is written and the param_key_invalid
// counter does not move. The same key with an allowed instruction is the sg10 refusal (control).
TEST_CASE("POST /api/policy-fragments: a fragment that is both refused by G01 and holds a hostile "
          "parameter key gets the G01 400 and one G01 audit row, not param_key_invalid",
          "[pg][policy][admin][dispatch_approval][sg10]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto gated = r.define("i.gated", "content_dist", "execute_staged");
    const auto allowed = r.define("i.status", "echo", "status");
    const std::string bad_key = std::string("bad\x07key");
    const auto with_bad_key = [&](const std::string& name, const std::string& check) {
        return fragment_yaml(name, check) + "    parameters:\n      " + bad_key + ": v\n";
    };
    const auto key_counter = [&] {
        return r.metrics
            .counter("yuzu_server_dispatch_target_rejected_total",
                     {{"route", "policy_fragment"}, {"reason", "param_key_invalid"}})
            .value();
    };

    auto both = r.sink.Post("/api/policy-fragments", with_bad_key("both", gated), "text/plain");
    REQUIRE(both);
    CHECK(both->status == 400);
    {
        const auto err = nlohmann::json::parse(both->body).at("error");
        CHECK(err.at("message").get<std::string>().find("(gated)") != std::string::npos);
        CHECK(err.at("remediation").get<std::string>().rfind("policy_dispatch_refused: gated", 0) == 0);
    }
    REQUIRE(r.audit_calls.size() == 1);
    CHECK(r.audit_calls[0].action == "policy_fragment.create");
    CHECK(r.audit_calls[0].result == "denied");
    CHECK(r.audit_calls[0].target_id == "both");
    CHECK(r.audit_calls[0].detail == "reason=gated instruction=i.gated");
    CHECK(key_counter() == 0.0);

    // Control: the same key with an allowed instruction reaches the store and is the sg10 refusal.
    r.audit_calls.clear();
    auto key_only = r.sink.Post("/api/policy-fragments", with_bad_key("key only", allowed), "text/plain");
    REQUIRE(key_only);
    CHECK(key_only->status == 400);
    CHECK(key_only->body.find("param_key_invalid") != std::string::npos);
    REQUIRE(r.audit_calls.size() == 1);
    CHECK(r.audit_calls[0].action == "policy_fragment.create");
    CHECK(r.audit_calls[0].result == "denied");
    CHECK(r.audit_calls[0].detail == "reason=param_key_invalid");
    CHECK(key_counter() == 1.0);

    auto frags = r.ps.query_fragments();
    REQUIRE(frags.has_value());
    CHECK(frags->empty());
}

// ── WP06 F4 on G01 (D5, D8): authoring-time authorisation on POST /api/policy-fragments ──────────
//
// The route asks the authoriser (server.cpp's closure in production) about EVERY instruction the
// YAML names, in check, fix, postCheck order, before the fragment is stored, and stores the pairs
// it was told as the snapshot, two fields each. Unwired is refused. A fragment that names no
// instruction needs no authoriser. G01's advisory check runs first and is unchanged.

namespace {

const std::string kThreeInstructionFragment = R"(
apiVersion: yuzu.io/v1alpha1
kind: PolicyFragment
displayName: Authorised Fragment
spec:
  check:
    instruction: snap.check
    compliance: "result.ok == 'yes'"
  fix:
    instruction: snap.fix
  postCheck:
    instruction: snap.verify
    compliance: "result.ok == 'yes'"
)";

InstructionAuthority authority_ok(std::string plugin, std::string action) {
    InstructionAuthority a;
    a.ok = true;
    a.status = 200;
    a.plugin = std::move(plugin);
    a.action = std::move(action);
    return a;
}

InstructionAuthority authority_refused(int status, std::string message) {
    InstructionAuthority a;
    a.ok = false;
    a.status = status;
    a.message = std::move(message);
    return a;
}

size_t stored_fragment_count(PolicyStore& store) {
    auto frags = store.query_fragments();
    REQUIRE(frags.has_value());
    return frags->size();
}

bool last_audit_has(const PolicyAdminHarness& h, const std::string& needle) {
    return !h.audit_calls.empty() &&
           h.audit_calls.back().detail.find(needle) != std::string::npos;
}

} // namespace

TEST_CASE("POST /api/policy-fragments (D5): an unknown instruction is refused 400, audited, "
          "and nothing is stored",
          "[compliance][admin][pg][authoring][d5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    h.routes.set_authorize_instruction_fn(
        [](const httplib::Request&, const std::string& id) {
            return authority_refused(400, "unknown instruction (or one with no plugin.action): " + id);
        });

    auto res = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("unknown instruction") != std::string::npos);
    REQUIRE(!h.audit_calls.empty());
    CHECK(h.audit_calls.back().action == "policy_fragment.create");
    CHECK(h.audit_calls.back().result == "denied");
    CHECK(last_audit_has(h, "reason=instruction_unknown")); // told apart from a refusal
    CHECK(last_audit_has(h, "role=check"));
    CHECK(stored_fragment_count(store) == 0);
}

TEST_CASE("POST /api/policy-fragments (D5): an unwired authoriser refuses 503, never admits",
          "[compliance][admin][pg][authoring][d5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    h.routes.set_authorize_instruction_fn({}); // unwired

    auto res = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.audit_calls.back().result == "error"); // an outage, never a denial
    CHECK(last_audit_has(h, "reason=authorize_unwired"));
    CHECK(stored_fragment_count(store) == 0);
}

TEST_CASE("POST /api/policy-fragments (D5): a caller the authoriser refuses is answered with the "
          "authoriser's status and nothing is stored",
          "[compliance][admin][pg][authoring][d5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return authority_refused(403, "instruction x (p.a): you may not run this");
    });

    auto res = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("you may not run this") != std::string::npos);
    CHECK(h.audit_calls.back().result == "denied");
    CHECK(stored_fragment_count(store) == 0);
}

TEST_CASE("POST /api/policy-fragments (D8): an answer with no plugin or no action is refused 503",
          "[compliance][admin][pg][authoring][d8]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};

    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return authority_ok("p", ""); // no action
    });
    auto no_action = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(no_action);
    CHECK(no_action->status == 503);
    CHECK(h.audit_calls.back().result == "error");
    CHECK(last_audit_has(h, "reason=authorize_no_pair"));

    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return authority_ok("", "a"); // no plugin
    });
    auto no_plugin = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(no_plugin);
    CHECK(no_plugin->status == 503);
    CHECK(stored_fragment_count(store) == 0);
}

TEST_CASE("POST /api/policy-fragments (D5, D8): every instruction is asked in check, fix, "
          "postCheck order and the answers are stored as the snapshot, two fields each",
          "[compliance][admin][pg][authoring][d5][d8]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    std::vector<std::string> asked;
    h.routes.set_authorize_instruction_fn(
        [&asked](const httplib::Request&, const std::string& id) {
            asked.push_back(id);
            if (id == "snap.check")
                return authority_ok("pc.x", "ac");
            if (id == "snap.fix")
                return authority_ok("pf", "af.y");
            return authority_ok("pv", "av");
        });

    auto res = h.sink.Post("/api/policy-fragments", kThreeInstructionFragment, "text/plain");
    REQUIRE(res);
    REQUIRE(res->status == 201);
    CHECK(asked == std::vector<std::string>{"snap.check", "snap.fix", "snap.verify"});

    auto frags = store.query_fragments();
    REQUIRE(frags.has_value());
    REQUIRE(frags->size() == 1);
    const auto snapshot = nlohmann::json::parse((*frags)[0].instruction_pairs, nullptr, false);
    const auto expected = nlohmann::json{
        {"snap.check", {{"plugin", "pc.x"}, {"action", "ac"}}},
        {"snap.fix", {{"plugin", "pf"}, {"action", "af.y"}}},
        {"snap.verify", {{"plugin", "pv"}, {"action", "av"}}}};
    CHECK(snapshot == expected);
}

TEST_CASE("POST /api/policy-fragments (D5): the first refused instruction stops the walk and is "
          "named by its section",
          "[compliance][admin][pg][authoring][d5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    std::vector<std::string> asked;
    h.routes.set_authorize_instruction_fn(
        [&asked](const httplib::Request&, const std::string& id) {
            asked.push_back(id);
            if (id == "snap.fix")
                return authority_refused(403, "no");
            return authority_ok("p", "a");
        });

    auto res = h.sink.Post("/api/policy-fragments", kThreeInstructionFragment, "text/plain");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(asked == std::vector<std::string>{"snap.check", "snap.fix"}); // never asks postCheck
    CHECK(last_audit_has(h, "role=fix"));
    CHECK(stored_fragment_count(store) == 0);
}

TEST_CASE("POST /api/policy-fragments (D5): a fragment that names no instruction needs no "
          "authoriser and stores no snapshot",
          "[compliance][admin][pg][authoring][d5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    h.routes.set_authorize_instruction_fn({}); // unwired, and nothing asks it

    auto res = h.sink.Post("/api/policy-fragments",
                           "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n"
                           "displayName: No Instruction\n",
                           "text/plain");
    REQUIRE(res);
    CHECK(res->status == 201);
    auto frags = store.query_fragments();
    REQUIRE(frags.has_value());
    REQUIRE(frags->size() == 1);
    CHECK((*frags)[0].instruction_pairs.empty());
}

// ── WP06 F4 on G01 (F1, D2, D4): the operator of a manual remediation, and the new refusals ───────
//
// The order at /remediate is: the dispatch gate (409 and `blocked`, as G01), then the operator
// (the authoriser's status, no status row), then the snapshot (409 and `blocked`). The fix reaches
// only the devices the operator may execute on. The new refusal reasons are G01's own 409.

namespace {

// A policy whose check is echo.status and whose fix is `fix_plugin.fix_action`, with agentA and
// agentB already `non_compliant`. Returns the policy id.
std::string non_compliant_policy(RefusalRoutes& r, const std::string& fix_plugin,
                                 const std::string& fix_action) {
    const auto check = r.define("i.status", "echo", "status");
    const auto fix = r.define("i.fix", fix_plugin, fix_action);
    const auto fid = r.fragment("f1 fragment", check, fix);
    const auto pid = r.policy("f1 policy", fid, r.group_id);
    for (const char* agent : {"agentA", "agentB"})
        REQUIRE(r.ps.update_agent_status(pid, agent, "non_compliant").has_value());
    return pid;
}

std::string status_row(RefusalRoutes& r, const std::string& pid, const std::string& agent) {
    auto s = r.ps.get_agent_status(pid, agent);
    if (!s || !*s)
        return "<none>";
    return (*s)->status;
}

const AuditCall* remediate_audit(const RefusalRoutes& r) {
    for (const auto& c : r.audit_calls)
        if (c.action == "policy.remediate")
            return &c;
    return nullptr;
}

InstructionAuthority refused_authority(int status, std::string message) {
    InstructionAuthority a;
    a.ok = false;
    a.status = status;
    a.message = std::move(message);
    return a;
}

} // namespace

TEST_CASE("POST /api/policies/:id/remediate (F1): an operator the authoriser refuses gets its "
          "status, nothing is sent and no status row is written",
          "[pg][policy][admin][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.routes.set_authorize_instruction_fn(
        [](const httplib::Request&, const std::string&) {
            return refused_authority(403, "you may not run tags.set");
        });

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(r.dispatch_calls == 0);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("code") == 403);
    CHECK(err.at("message") == "you may not run tags.set");
    CHECK(status_row(r, pid, "agentA") == "non_compliant"); // not blocked, not fixing
    const auto* audit = remediate_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
    CHECK(audit->detail == "reason=fix_instruction_not_authorized");
}

TEST_CASE("POST /api/policies/:id/remediate (F1): an authoriser that cannot answer is a 503, "
          "and an unwired one refuses",
          "[pg][policy][admin][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");

    r.routes.set_authorize_instruction_fn(
        [](const httplib::Request&, const std::string&) {
            return refused_authority(503, "instruction store degraded");
        });
    auto degraded = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                                "application/json");
    REQUIRE(degraded);
    CHECK(degraded->status == 503);
    {
        const auto* audit = remediate_audit(r);
        REQUIRE(audit != nullptr);
        CHECK(audit->result == "error"); // an infrastructure fault is not an operator denial
    }

    r.routes.set_authorize_instruction_fn(nullptr);
    auto unwired = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                               "application/json");
    REQUIRE(unwired);
    CHECK(unwired->status == 503);
    CHECK(r.dispatch_calls == 0);
    CHECK(status_row(r, pid, "agentA") == "non_compliant");
}

TEST_CASE("POST /api/policies/:id/remediate (F1): the gate is decided before the operator, so a "
          "gated fix is still G01's 409 and blocked for a refused operator",
          "[pg][policy][admin][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "content_dist", "execute_staged");
    int asked = 0;
    r.routes.set_authorize_instruction_fn(
        [&asked](const httplib::Request&, const std::string&) {
            ++asked;
            return refused_authority(403, "no");
        });

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(asked == 0);
    CHECK(nlohmann::json::parse(res->body).at("error").at("remediation").get<std::string>().rfind(
              "policy_dispatch_refused: gated", 0) == 0);
    CHECK(status_row(r, pid, "agentA") == "blocked");
}

TEST_CASE("POST /api/policies/:id/remediate (F1): the operator is authorised for the pair the "
          "evaluator will dispatch, not one resolved a moment later",
          "[pg][policy][admin][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    // The authoriser resolves the id to a different pair than the evaluator did (the definition
    // was edited between the two reads): the operator was authorised for the wrong pair.
    r.routes.set_authorize_instruction_fn(
        [](const httplib::Request&, const std::string&) {
            InstructionAuthority a;
            a.ok = true;
            a.status = 200;
            a.plugin = "tags";
            a.action = "other_set";
            return a;
        });
    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);
    CHECK(status_row(r, pid, "agentA") == "non_compliant");
    // A definition edited mid-request is its own reason, not "not authorized".
    CHECK(nlohmann::json::parse(res->body).at("error").at("reason") == "fix_instruction_changed");
    const auto* audit = remediate_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
    CHECK(audit->detail == "reason=fix_instruction_changed");
}

TEST_CASE("POST /api/policies/:id/remediate (F1): an authorised operator is dispatched to, and "
          "only on the devices they may execute on",
          "[pg][policy][admin][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.routes.set_caller_visible_fn([](const httplib::Request&) -> CallerVisibility {
        return CallerVisibility{true, authz::VisibleSet{std::unordered_set<std::string>{"agentA"}}};
    });

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", "{}", "application/json");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(r.dispatch_calls == 1);
    CHECK(nlohmann::json::parse(res->body).at("agents") == 1);
    CHECK(status_row(r, pid, "agentA") == "fixing");
    CHECK(status_row(r, pid, "agentB") == "non_compliant"); // never claimed
}

TEST_CASE("POST /api/policies/:id/remediate (F1): an unwired visibility function means no "
          "devices, never all of them",
          "[pg][policy][admin][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.routes.set_caller_visible_fn(nullptr);

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", "{}", "application/json");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->body.find("no in-scope agents") != std::string::npos);
    CHECK(r.dispatch_calls == 0);
    CHECK(status_row(r, pid, "agentA") == "non_compliant");
}

TEST_CASE("POST /api/policies/:id/remediate (D2): a fix whose definition now resolves to another "
          "pair than the author was authorised for is G01's 409 with its own reason, and blocked",
          "[pg][policy][admin][snapshot][d2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    // Repoint the fix instruction after the fragment was stored, to another allowed pair.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult upd{PQexec(conn.get(),
                            "UPDATE instruction_store.instruction_definitions SET action = 'status', "
                            "plugin = 'echo' WHERE id = 'i.fix'")};
        REQUIRE(upd.ok());
    }

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("message") == "policy dispatch refused");
    CHECK(err.at("remediation").get<std::string>().rfind(
              "policy_dispatch_refused: instruction_pair_mismatch", 0) == 0);
    // Its own wording, not G01's "names an action that policy evaluation does not dispatch".
    CHECK(err.at("remediation").get<std::string>().find("authorised for when the fragment was stored") !=
          std::string::npos);
    // C-2: the reason is machine-readable; er-2: the path names the real fragment, not "{id}".
    CHECK(err.at("reason") == "instruction_pair_mismatch");
    CHECK(err.at("remediation").get<std::string>().find("{id}") == std::string::npos);
    CHECK(status_row(r, pid, "agentA") == "blocked");
    const auto* audit = remediate_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
    CHECK(audit->detail == "reason=instruction_pair_mismatch");
}

TEST_CASE("POST /api/policies/:id/evaluate (D4): a fragment with no snapshot is G01's 409 with "
          "its own reason, not a mismatch",
          "[pg][policy][admin][snapshot][d4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto fid = r.fragment("legacy", check);
    const auto pid = r.policy("legacy policy", fid, r.group_id);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult upd{PQexec(conn.get(), "UPDATE policy_store.policy_fragments SET instruction_pairs = '', approved_by = '', approved_at = 0")};
        REQUIRE(upd.ok());
    }

    auto res = r.sink.Post("/api/policies/" + pid + "/evaluate", "");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("remediation").get<std::string>().rfind("policy_dispatch_refused: snapshot_missing",
                                                         0) == 0);
    CHECK(err.at("remediation").get<std::string>().find("has no record of the actions its "
                                                        "instructions were approved for") !=
          std::string::npos);
    CHECK(err.at("reason") == "snapshot_missing");
    CHECK(err.at("remediation").get<std::string>().find("POST /api/policy-fragments/" + fid +
                                                        "/reapprove") != std::string::npos);
    const auto* found = [&]() -> const AuditCall* {
        for (const auto& c : r.audit_calls)
            if (c.action == "policy.evaluate")
                return &c;
        return nullptr;
    }();
    REQUIRE(found != nullptr);
    CHECK(found->result == "denied");
    CHECK(found->detail == "reason=snapshot_missing");
}

TEST_CASE("POST /api/policies/:id/evaluate (F2): a deleted check instruction is a 409 with the "
          "A4 reason instruction_missing, audited, and the devices are recorded as error",
          "[pg][policy][admin][snapshot][d3][f2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto fid = r.fragment("missing", check);
    const auto pid = r.policy("missing policy", fid, r.group_id);
    REQUIRE(r.is.delete_definition(check).has_value());

    auto res = r.sink.Post("/api/policies/" + pid + "/evaluate", "");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("code") == 409);
    CHECK(err.at("reason") == "instruction_missing"); // the machine token, not the "no agents" 409
    CHECK(err.at("message").get<std::string>().find("no longer exists") != std::string::npos);
    CHECK(err.contains("correlation_id"));
    CHECK(res->get_header_value("X-Correlation-Id") != "");
    CHECK(status_row(r, pid, "agentA") == "error");
    CHECK(status_row(r, pid, "agentB") == "error");
    const AuditCall* found = nullptr;
    for (const auto& c : r.audit_calls)
        if (c.action == "policy.evaluate")
            found = &c;
    REQUIRE(found != nullptr);
    CHECK(found->result == "denied");
    CHECK(found->detail == "reason=instruction_missing");
}

TEST_CASE("POST /api/policies/:id/remediate (F2): a deleted fix instruction is the same 409 and "
          "reason, audited, and the claimed devices are recorded as error",
          "[pg][policy][admin][snapshot][d3][f2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    REQUIRE(r.is.delete_definition("i.fix").has_value());

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("code") == 409);
    CHECK(err.at("reason") == "instruction_missing");
    CHECK(status_row(r, pid, "agentA") == "error");
    CHECK(status_row(r, pid, "agentB") == "non_compliant"); // not asked for
    const auto* audit = remediate_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
    CHECK(audit->detail == "reason=instruction_missing");
}

// ── WP06 F4 (D4, F7): POST /api/policy-fragments/{id}/reapprove ───────────────────────────────────
//
// The one way a stored fragment's authorised-pair snapshot changes. Same permission as fragment
// create (Policy:Write) PLUS the caller authorised for every instruction the fragment names, through
// the same authoriser.

namespace {

// A fragment whose snapshot is blank, as a database that predates the snapshot holds it, plus the
// policy that uses it. Returns {fragment id, policy id}.
std::pair<std::string, std::string> legacy_fragment_and_policy(RefusalRoutes& r, const std::string& dsn,
                                                               const std::string& check,
                                                               const std::string& fix = {}) {
    const auto fid = r.fragment("legacy " + check, check, fix);
    const auto pid = r.policy("legacy policy " + check, fid, r.group_id);
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult upd{PQexec(
        conn.get(), ("UPDATE policy_store.policy_fragments SET instruction_pairs = '', approved_by = '', approved_at = 0 WHERE id = '" +
                     fid + "'")
                        .c_str())};
    REQUIRE(upd.ok());
    return {fid, pid};
}

std::string stored_snapshot(RefusalRoutes& r, const std::string& fid) {
    auto frag = r.ps.get_fragment(fid);
    REQUIRE(frag.has_value());
    REQUIRE(frag->has_value());
    return (*frag)->instruction_pairs;
}

// The status of a re-approve call, or -1 when nothing answered (the route is not registered).
int reapprove_status(RefusalRoutes& r, const std::string& fid) {
    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    return res ? res->status : -1;
}

const AuditCall* reapprove_audit(const RefusalRoutes& r) {
    const AuditCall* last = nullptr;
    for (const auto& c : r.audit_calls)
        if (c.action == "policy_fragment.reapprove")
            last = &c;
    return last;
}

} // namespace

TEST_CASE("POST /api/policy-fragments/:id/reapprove (D4): an authorised caller stores the pairs "
          "they were authorised for, it is audited with the old and new, and the policy then runs",
          "[pg][policy][admin][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);

    // Blocked until then.
    auto refused = r.sink.Post("/api/policies/" + pid + "/evaluate", "");
    REQUIRE(refused);
    CHECK(refused->status == 409);
    CHECK(r.dispatch_calls == 0);

    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body.at("status") == "reapproved");
    CHECK(body.at("id") == fid);
    const auto snap = nlohmann::json::parse(stored_snapshot(r, fid));
    CHECK(snap.at("i.status").at("plugin") == "echo");
    CHECK(snap.at("i.status").at("action") == "status"); // two fields, never joined
    CHECK(r.perm_asked.back() == "Policy:Write");

    const auto* audit = reapprove_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "success");
    CHECK(audit->target_type == "policy_fragment");
    CHECK(audit->target_id == fid);
    CHECK(audit->detail.find("changed=true") != std::string::npos);
    CHECK(audit->detail.find("old=") != std::string::npos);
    CHECK(audit->detail.find(R"("plugin":"echo")") != std::string::npos); // the new pair is in it

    auto ok = r.sink.Post("/api/policies/" + pid + "/evaluate", "");
    REQUIRE(ok);
    CHECK(ok->status == 202); // the policy runs again
    CHECK(r.dispatch_calls == 1);
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (D4): a second call changes nothing and says so",
          "[pg][policy][admin][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);
    REQUIRE(reapprove_status(r, fid) == 200);
    const auto first = stored_snapshot(r, fid);

    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(nlohmann::json::parse(res->body).at("status") == "unchanged");
    CHECK(stored_snapshot(r, fid) == first);
    const auto* audit = reapprove_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "success");
    CHECK(audit->detail.find("changed=false") != std::string::npos);
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (D4): a caller the authoriser refuses, or "
          "that cannot be asked, stores nothing",
          "[pg][policy][admin][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);

    r.routes.set_authorize_instruction_fn(
        [](const httplib::Request&, const std::string&) { return refused_authority(403, "not yours"); });
    auto forbidden = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(forbidden);
    CHECK(forbidden->status == 403);
    CHECK(stored_snapshot(r, fid).empty());
    {
        const auto* audit = reapprove_audit(r);
        REQUIRE(audit != nullptr);
        CHECK(audit->result == "denied");
        CHECK(audit->target_id == fid);
        CHECK(audit->detail == "reason=instruction_not_authorized role=check");
    }

    r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return refused_authority(400, "unknown instruction");
    });
    CHECK(reapprove_status(r, fid) == 400);

    r.routes.set_authorize_instruction_fn(
        [](const httplib::Request&, const std::string&) { return refused_authority(503, "degraded"); });
    CHECK(reapprove_status(r, fid) == 503);

    r.routes.set_authorize_instruction_fn(nullptr); // unwired: refused, never admitted
    auto unwired = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(unwired);
    CHECK(unwired->status == 503);
    CHECK(stored_snapshot(r, fid).empty());
}

// ── #9402: a check on a Forensics-tier action needs the global Forensics:Read permission. The
// authoriser here is the PRODUCTION decision over a fake resolver, so the refusal each route sees is
// the one the real closure returns.
namespace {

InstructionAuthority forensics_authority(ForensicsVisibility answer) {
    const auto refusal = restricted_verdict_refusal(&yuzu::server::test::forensics_plugin_set(),
                                                    "certificates", "discover",
                                                    [&] { return answer; });
    if (refusal)
        return *refusal;
    InstructionAuthority a;
    a.ok = true;
    a.status = 200;
    a.plugin = "certificates";
    a.action = "discover";
    return a;
}

const ForensicsVisibility kForensicsDenied{authz::deny_all()};
const ForensicsVisibility kForensicsUnavailable{std::unexpected(ForensicsUnknown::RbacUnavailable)};

} // namespace

TEST_CASE("POST /api/policy-fragments (#9402): a caller without Forensics:Read is refused 403, audited with "
          "the reason, and nothing is stored",
          "[compliance][admin][pg][authoring]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return forensics_authority(kForensicsDenied);
    });

    auto res = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_calls.back().result == "denied");
    CHECK(last_audit_has(h, "reason=instruction_not_authorized"));
    CHECK(last_audit_has(h, "dispatch_reason=forensics_read_required"));
    CHECK(stored_fragment_count(store) == 0);
}

TEST_CASE("POST /api/policy-fragments (#9402): a Forensics:Read answer that could not be had is a retryable "
          "503, audited as an error",
          "[compliance][admin][pg][authoring]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return forensics_authority(kForensicsUnavailable);
    });

    auto res = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("retry_after_ms") != std::string::npos);
    CHECK(h.audit_calls.back().result == "error");
    CHECK(last_audit_has(h, "reason=authorization_unavailable"));
    CHECK(stored_fragment_count(store) == 0);
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (#9402): the same Forensics:Read refusals, nothing stored",
          "[pg][policy][admin][snapshot][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);

    r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return forensics_authority(kForensicsDenied);
    });
    CHECK(reapprove_status(r, fid) == 403);
    {
        const auto* audit = reapprove_audit(r);
        REQUIRE(audit != nullptr);
        CHECK(audit->result == "denied");
        CHECK(audit->detail.find("dispatch_reason=forensics_read_required") != std::string::npos);
    }
    CHECK(stored_snapshot(r, fid).empty());

    r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return forensics_authority(kForensicsUnavailable);
    });
    CHECK(reapprove_status(r, fid) == 503);
    {
        const auto* audit = reapprove_audit(r);
        REQUIRE(audit != nullptr);
        CHECK(audit->result == "error");
        CHECK(audit->detail.find("reason=authorization_unavailable") != std::string::npos);
    }
    CHECK(stored_snapshot(r, fid).empty());
}

// ── #9402: creating a policy on a fragment that checks a restricted action ─────────────────────────
namespace {

constexpr const char* kRestrictedSnapshot =
    R"({"get_service_status":{"plugin":"certificates","action":"discover"}})";
constexpr const char* kOrdinarySnapshot =
    R"({"get_service_status":{"plugin":"shellexec","action":"run"}})";

// A policy document that uses `fragment_id`.
std::string policy_on(const std::string& fragment_id) {
    return "apiVersion: yuzu.io/v1alpha1\nkind: Policy\ndisplayName: Binding Policy\n"
           "fragment: " +
           fragment_id + "\nscope:\n  selector:\n    platform: LiNuX\n";
}

size_t stored_policy_count(PolicyStore& store) {
    auto pols = store.query_policies();
    REQUIRE(pols.has_value());
    return pols->size();
}

} // namespace

TEST_CASE("POST /api/policies (#9402): a 403 binding refusal stores no policy and audits the reason",
          "[compliance][admin][pg][authoring]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    auto frag = store.create_fragment(kFragmentYaml, kRestrictedSnapshot, "test-approver");
    REQUIRE(frag.has_value());
    PolicyAdminHarness h{&store};
    std::string seen_snapshot;
    h.routes.set_policy_binding_refusal_fn(
        [&](const httplib::Request&, const std::string& pairs) -> std::optional<InstructionAuthority> {
            seen_snapshot = pairs;
            return forensics_authority(kForensicsDenied);
        });

    auto res = h.sink.Post("/api/policies", policy_on(*frag), "text/plain");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(seen_snapshot == kRestrictedSnapshot); // the stored snapshot, verbatim
    CHECK(stored_policy_count(store) == 0);
    CHECK(h.audit_calls.back().action == "policy.create");
    CHECK(h.audit_calls.back().result == "denied");
    CHECK(last_audit_has(h, "reason=instruction_not_authorized"));
    CHECK(last_audit_has(h, "dispatch_reason=forensics_read_required"));
}

TEST_CASE("POST /api/policies (#9402): a 503 binding refusal is a retryable error, audited, nothing stored",
          "[compliance][admin][pg][authoring]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    auto frag = store.create_fragment(kFragmentYaml, kRestrictedSnapshot, "test-approver");
    REQUIRE(frag.has_value());
    PolicyAdminHarness h{&store};
    h.routes.set_policy_binding_refusal_fn(
        [](const httplib::Request&, const std::string&) -> std::optional<InstructionAuthority> {
            return forensics_authority(kForensicsUnavailable);
        });

    auto res = h.sink.Post("/api/policies", policy_on(*frag), "text/plain");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("retry_after_ms") != std::string::npos);
    CHECK(h.audit_calls.back().result == "error");
    CHECK(last_audit_has(h, "reason=authorization_unavailable"));
    CHECK(stored_policy_count(store) == 0);
}

TEST_CASE("POST /api/policies (#9402): an unwired binding function refuses a fragment with a snapshot, "
          "and a fragment with none is not asked",
          "[compliance][admin][pg][authoring]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    auto with_snapshot = store.create_fragment(kFragmentYaml, kOrdinarySnapshot, "test-approver");
    REQUIRE(with_snapshot.has_value());
    PolicyAdminHarness h{&store};
    h.routes.set_policy_binding_refusal_fn({});

    auto res = h.sink.Post("/api/policies", policy_on(*with_snapshot), "text/plain");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.audit_calls.back().result == "error");
    CHECK(last_audit_has(h, "reason=authorize_unwired"));
    CHECK(stored_policy_count(store) == 0);

    // A fragment that names no instruction has no snapshot and nothing to ask.
    auto no_snapshot = store.create_fragment("apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\n"
                                             "displayName: No Instruction\n",
                                             "", "test-approver");
    REQUIRE(no_snapshot.has_value());
    bool asked = false;
    h.routes.set_policy_binding_refusal_fn(
        [&](const httplib::Request&, const std::string&) -> std::optional<InstructionAuthority> {
            asked = true;
            return std::nullopt;
        });
    auto ok = h.sink.Post("/api/policies", policy_on(*no_snapshot), "text/plain");
    REQUIRE(ok);
    CHECK(ok->status == 201);
    CHECK_FALSE(asked);
}

TEST_CASE("POST /api/policies (#9402): an unknown fragment is a 400 as the store words it, nothing is "
          "stored and the binding function is not asked",
          "[compliance][admin][pg][authoring]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};
    bool asked = false;
    h.routes.set_policy_binding_refusal_fn(
        [&](const httplib::Request&, const std::string&) -> std::optional<InstructionAuthority> {
            asked = true;
            return std::nullopt;
        });

    auto res = h.sink.Post("/api/policies", policy_on("no-such-fragment"), "text/plain");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(nlohmann::json::parse(res->body)["error"] == "fragment 'no-such-fragment' not found");
    CHECK_FALSE(asked);
    CHECK(stored_policy_count(store) == 0);
    CHECK(h.audit_calls.empty()); // a validation failure leaves no audit row
}

TEST_CASE("POST /api/policies (#9402): through the production decision, Denied is 403, Unknown is 503, the "
          "global grant is 201, and an ordinary fragment is 201 under a Denied answer",
          "[compliance][admin][pg][authoring]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    std::string other_name = kFragmentYaml; // fragment names are unique
    other_name.replace(other_name.find("Admin Route Fragment"), 20, "Admin Route Fragment Two");
    auto restricted = store.create_fragment(kFragmentYaml, kRestrictedSnapshot, "test-approver");
    auto ordinary = store.create_fragment(other_name, kOrdinarySnapshot, "test-approver");
    REQUIRE(restricted.has_value());
    REQUIRE(ordinary.has_value());
    PolicyAdminHarness h{&store};
    ForensicsVisibility answer = kForensicsDenied;
    h.routes.set_policy_binding_refusal_fn(
        [&](const httplib::Request&, const std::string& pairs) {
            return restricted_binding_refusal(&yuzu::server::test::forensics_plugin_set(), pairs,
                                              [&] { return answer; });
        });

    const auto status_for = [&](const std::string& fragment_id) {
        auto res = h.sink.Post("/api/policies", policy_on(fragment_id), "text/plain");
        REQUIRE(res);
        return res->status;
    };
    CHECK(status_for(*restricted) == 403);
    answer = kForensicsUnavailable;
    CHECK(status_for(*restricted) == 503);
    answer = ForensicsVisibility{std::nullopt};
    CHECK(status_for(*restricted) == 201);
    answer = kForensicsDenied;
    CHECK(status_for(*ordinary) == 201);
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (D4): the permission is Policy:Write, and a "
          "refusal by the gate stops everything",
          "[pg][policy][admin][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);
    r.perm_allows = false;

    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 403);
    REQUIRE_FALSE(r.perm_asked.empty());
    CHECK(r.perm_asked.back() == "Policy:Write");
    CHECK(stored_snapshot(r, fid).empty());
    CHECK(reapprove_audit(r) == nullptr); // the gate answered; the route wrote nothing
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (D4): an unknown fragment is a 404, and a "
          "fragment that names no instruction is unchanged without asking the authoriser",
          "[pg][policy][admin][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    int asked = 0;
    r.routes.set_authorize_instruction_fn([&asked](const httplib::Request&, const std::string&) {
        ++asked;
        return refused_authority(403, "no");
    });

    auto missing = r.sink.Post("/api/policy-fragments/no-such-fragment/reapprove", "");
    REQUIRE(missing);
    CHECK(missing->status == 404);

    auto none = yuzu::test::create_fragment_for_test(
        r.ps, "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\ndisplayName: Names Nothing\n", &r.is);
    REQUIRE(none.has_value());
    auto res = r.sink.Post("/api/policy-fragments/" + *none + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(nlohmann::json::parse(res->body).at("status") == "unchanged");
    CHECK(asked == 0);
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (D4): an approval that raced a newer one is a "
          "409 and the newer one stands",
          "[pg][policy][admin][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);
    // While this caller is being authorised, another approver re-approves the same fragment.
    const std::string competitor = R"({"i.status":{"plugin":"echo","action":"other_read"}})";
    r.routes.set_authorize_instruction_fn(
        [&](const httplib::Request&, const std::string&) -> InstructionAuthority {
            auto won = r.ps.reapprove_fragment(fid, "", competitor, "test-approver");
            REQUIRE(won.has_value());
            InstructionAuthority a;
            a.ok = true;
            a.status = 200;
            a.plugin = "echo";
            a.action = "status";
            return a;
        });

    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(stored_snapshot(r, fid) == competitor);
    const auto* audit = reapprove_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
    CHECK(audit->detail == "reason=stale");
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (D4): a fragment naming an action policy "
          "evaluation will not run is refused by G01's advisory check before anything is stored",
          "[pg][policy][admin][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto gated = r.define("i.gated", "content_dist", "execute_staged");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), gated);

    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(nlohmann::json::parse(res->body).at("error").at("remediation").get<std::string>().rfind(
              "policy_dispatch_refused: gated", 0) == 0);
    CHECK(stored_snapshot(r, fid).empty());
    const auto* audit = reapprove_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
}

// ── WP06 F4 (C-1, UP-1, UP-2): an outage is never a denial ─────────────────────────────────────
//
// When the authoriser or a store it reads cannot answer, every surface answers 503 with a retry
// hint and audits an `error` with reason `authorization_unavailable`; only a definite answer about
// the caller or the instruction is `denied`.

TEST_CASE("POST /api/policy-fragments (C-1): an authoriser that cannot answer is an error in the "
          "audit with a retry hint, and a definite refusal carries the dispatch reason",
          "[compliance][admin][pg][authoring][outage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};

    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return authority_refused(503, "authorization could not be checked, try again");
    });
    auto outage = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(outage);
    CHECK(outage->status == 503);
    CHECK(nlohmann::json::parse(outage->body).at("error").at("retry_after_ms") == 5000);
    CHECK(nlohmann::json::parse(outage->body).at("error").value("reason", "") ==
          "authorization_unavailable"); // CDX-07: the token four-eyes.md publishes
    CHECK(h.audit_calls.back().result == "error");
    CHECK(h.audit_calls.back().detail == "reason=authorization_unavailable role=check");
    CHECK(stored_fragment_count(store) == 0);

    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        auto a = authority_refused(403, "instruction x (p.a): switched off");
        a.denial_reason = "kill_switched";
        return a;
    });
    auto refused = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(refused);
    CHECK(refused->status == 403);
    CHECK(nlohmann::json::parse(refused->body).at("error").at("retry_after_ms").is_null());
    CHECK(nlohmann::json::parse(refused->body).at("error").value("reason", "") == "kill_switched");
    CHECK(h.audit_calls.back().result == "denied");
    CHECK(h.audit_calls.back().detail ==
          "reason=instruction_not_authorized role=check dispatch_reason=kill_switched");
}

// CDX-07: docs/user-manual/four-eyes.md "Refusals while you author" publishes the tokens; the
// refusal now carries them in `error.reason`, not only in the text and the audit detail.
TEST_CASE("POST /api/policy-fragments (four-eyes): a second-person refusal answers 403 with "
          "error.reason=second_person_required, an unreadable four-eyes state 503 with "
          "authorization_unavailable",
          "[compliance][admin][pg][authoring][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    PolicyStore store{pool};
    REQUIRE(store.is_open());
    PolicyAdminHarness h{&store};

    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        auto a = authority_refused(403, "instruction x (p.a): second person required");
        a.denial_reason = "second_person_required";
        return a;
    });
    auto refused = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(refused);
    CHECK(refused->status == 403);
    CHECK(nlohmann::json::parse(refused->body).at("error").value("reason", "") ==
          "second_person_required");
    CHECK(h.audit_calls.back().result == "denied");

    // The four-eyes state read failed: the authorizer reports an outage (no denial reason), 503.
    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return authority_refused(503, "authorization could not be checked, try again");
    });
    auto unknown = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(unknown);
    CHECK(unknown->status == 503);
    CHECK(nlohmann::json::parse(unknown->body).at("error").value("reason", "") ==
          "authorization_unavailable");
    CHECK(stored_fragment_count(store) == 0);

    // The no-pair 503 is a server defect a retry cannot clear: it carries no reason token.
    h.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return authority_ok("p", ""); // no action
    });
    auto defect = h.sink.Post("/api/policy-fragments", kFragmentYaml, "text/plain");
    REQUIRE(defect);
    CHECK(defect->status == 503);
    CHECK_FALSE(nlohmann::json::parse(defect->body).at("error").contains("reason"));
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (four-eyes): the same refusal carries "
          "error.reason=second_person_required",
          "[pg][policy][admin][snapshot][reapprove][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);
    r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        auto a = refused_authority(403, "second person required");
        a.denial_reason = "second_person_required";
        return a;
    });

    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body).at("error").value("reason", "") ==
          "second_person_required");
    CHECK(stored_snapshot(r, fid).empty());
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (C-1): an authoriser that cannot answer is an "
          "error in the audit, never a denial",
          "[pg][policy][admin][snapshot][reapprove][outage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);
    r.routes.set_authorize_instruction_fn(
        [](const httplib::Request&, const std::string&) { return refused_authority(503, "degraded"); });

    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(nlohmann::json::parse(res->body).at("error").at("retry_after_ms") == 5000);
    const auto* audit = reapprove_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "error");
    CHECK(audit->detail == "reason=authorization_unavailable role=check");
    CHECK(stored_snapshot(r, fid).empty());
}

TEST_CASE("POST /api/policies/:id/remediate (UP-1): a visible-device read that failed is a 503 "
          "audited as an error, never \"outside your visible device scope\"",
          "[pg][policy][admin][snapshot][f1][outage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    int asked = 0;
    r.routes.set_authorize_instruction_fn([&asked](const httplib::Request&, const std::string&) {
        ++asked;
        return refused_authority(403, "never reached");
    });
    r.routes.set_caller_visible_fn(
        [](const httplib::Request&) -> CallerVisibility { return CallerVisibility{}; });

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", "{}", "application/json");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("reason") == "visibility_unavailable");
    CHECK(err.at("retry_after_ms") == 5000);
    CHECK(res->body.find("outside your visible device scope") == std::string::npos);
    CHECK(asked == 0);           // decided before the evaluator runs
    CHECK(r.dispatch_calls == 0);
    CHECK(status_row(r, pid, "agentA") == "non_compliant"); // nothing claimed or written
    CHECK(status_row(r, pid, "agentB") == "non_compliant");
    const auto* audit = remediate_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "error");
    CHECK(audit->detail == "reason=visibility_unavailable");
}

TEST_CASE("POST /api/policies/:id/remediate (C-1): an authoriser outage answers 503 in the A4 "
          "envelope with a reason and a retry hint",
          "[pg][policy][admin][snapshot][f1][outage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return refused_authority(503, "authorization could not be checked, try again");
    });

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("reason") == "fix_instruction_authorization_unavailable");
    CHECK(err.at("retry_after_ms") == 5000);
    CHECK(err.contains("correlation_id"));
    CHECK(status_row(r, pid, "agentA") == "non_compliant");
}

TEST_CASE("POST /api/policies/:id/remediate (sec-g8-1): an authoriser 401 is audited "
          "fix_instruction_unauthenticated, never fix_instruction_not_authorized",
          "[pg][policy][admin][snapshot][f1][outage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        return refused_authority(401, "sign in");
    });

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 401);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("reason") == "fix_instruction_unauthenticated");
    CHECK(r.dispatch_calls == 0); // no fix was sent
    CHECK(status_row(r, pid, "agentA") == "non_compliant");
    const auto* audit = remediate_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
    CHECK(audit->detail.find("reason=fix_instruction_unauthenticated") != std::string::npos);
}

TEST_CASE("POST /api/policies/:id/remediate (UP-g8b-1): a remediation that fails after the fix "
          "may have been sent answers 500 and writes a policy.remediate error row",
          "[pg][policy][admin][snapshot][f1]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.throw_after_send = true;

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(nlohmann::json::parse(res->body).contains("error"));
    CHECK(r.dispatch_calls == 1);
    const auto* audit = remediate_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "error");
    CHECK(audit->detail == "reason=remediate_failed");
}

TEST_CASE("policy fragment routes (cpp-g8-2): an unwired session lookup refuses 503 with no retry "
          "hint, never a call through an empty function, and stores nothing",
          "[pg][policy][admin][snapshot][d4][reapprove]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry(), /*with_auth_fn=*/false);
    const auto check = r.define("i.status", "echo", "status");

    auto created = r.sink.Post("/api/policy-fragments", fragment_yaml("unwired session", check),
                               "text/plain");
    REQUIRE(created);
    CHECK(created->status == 503);
    CHECK(nlohmann::json::parse(created->body).at("error").at("retry_after_ms").is_null());
    REQUIRE_FALSE(r.audit_calls.empty());
    CHECK(r.audit_calls.back().action == "policy_fragment.create");
    CHECK(r.audit_calls.back().result == "error");
    CHECK(r.audit_calls.back().detail == "reason=session_unwired");

    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);
    r.audit_calls.clear();
    auto reapproved = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(reapproved);
    CHECK(reapproved->status == 503);
    CHECK(nlohmann::json::parse(reapproved->body).at("error").at("retry_after_ms").is_null());
    CHECK(stored_snapshot(r, fid).empty());
    const auto* audit = reapprove_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "error");
    CHECK(audit->detail == "reason=session_unwired");
}

TEST_CASE("policy fragment and remediate routes (C-g8-4): a 503 a retry cannot clear (no "
          "authoriser wired, or an answer with no pair) carries no retry hint; an outage keeps it",
          "[pg][policy][admin][snapshot][outage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("c84.status", "echo", "status");
    const auto hint = [](const auto& res) {
        return nlohmann::json::parse(res->body).at("error").at("retry_after_ms");
    };

    // Fragment create.
    r.routes.set_authorize_instruction_fn(nullptr);
    auto unwired = r.sink.Post("/api/policy-fragments", fragment_yaml("c-g8-4 a", check), "text/plain");
    REQUIRE(unwired);
    CHECK(unwired->status == 503);
    CHECK(hint(unwired).is_null());
    r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
        InstructionAuthority a;
        a.ok = true;
        a.status = 200;
        a.plugin = "echo"; // no action
        return a;
    });
    auto no_pair = r.sink.Post("/api/policy-fragments", fragment_yaml("c-g8-4 b", check), "text/plain");
    REQUIRE(no_pair);
    CHECK(no_pair->status == 503);
    CHECK(hint(no_pair).is_null());
    r.routes.set_authorize_instruction_fn(
        [](const httplib::Request&, const std::string&) { return refused_authority(503, "degraded"); });
    auto outage = r.sink.Post("/api/policy-fragments", fragment_yaml("c-g8-4 c", check), "text/plain");
    REQUIRE(outage);
    CHECK(outage->status == 503);
    CHECK(hint(outage) == 5000);

    // Re-approve.
    const auto [fid, lpid] = legacy_fragment_and_policy(r, db.dsn(), check);
    r.routes.set_authorize_instruction_fn(nullptr);
    auto re_unwired = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(re_unwired);
    CHECK(re_unwired->status == 503);
    CHECK(hint(re_unwired).is_null());

    // Remediate: the fix's authoriser unwired.
    r.routes.set_authorize_instruction_fn(nullptr);
    const auto pid = non_compliant_policy(r, "tags", "set");
    auto rem = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(rem);
    CHECK(rem->status == 503);
    CHECK(hint(rem).is_null());
    CHECK(r.dispatch_calls == 0);
}

TEST_CASE("classify_authority_refusal and dispatch_denial_is_outage: one mapping for every surface",
          "[policy][admin][outage]") {
    using yuzu::server::classify_authority_refusal;
    using yuzu::server::dispatch_denial_is_outage;
    using R = yuzu::server::detail::DispatchDenialReason;
    CHECK(classify_authority_refusal(503).result == "error");
    CHECK(classify_authority_refusal(503).reason == "authorization_unavailable");
    CHECK(classify_authority_refusal(503).retryable);
    CHECK(classify_authority_refusal(403).result == "denied");
    CHECK(classify_authority_refusal(403).reason == "instruction_not_authorized");
    CHECK(classify_authority_refusal(400).reason == "instruction_unknown");
    CHECK(classify_authority_refusal(401).reason == "unauthenticated");
    CHECK_FALSE(classify_authority_refusal(401).retryable);

    // Only a reason that rests on a read can be an outage, and only when that read failed.
    CHECK(dispatch_denial_is_outage(R::Forbidden, true, false));
    CHECK_FALSE(dispatch_denial_is_outage(R::Forbidden, false, true));
    CHECK(dispatch_denial_is_outage(R::KillSwitched, false, true));
    CHECK_FALSE(dispatch_denial_is_outage(R::KillSwitched, true, false));
    for (const auto reason : {R::Unclassified, R::Ambiguous, R::AnonymousOperator, R::ApprovalRequired,
                              R::SecretNotConfigured, R::SecretUnavailable, R::SecretNotUtf8})
        CHECK_FALSE(dispatch_denial_is_outage(reason, true, true));
    // Four-eyes: an unreadable state is an outage whatever the other reads say (the server
    // enforces until a read succeeds); a second-person refusal is a definite answer.
    CHECK(dispatch_denial_is_outage(R::FourEyesStateUnknown, false, false));
    CHECK(dispatch_denial_is_outage(R::FourEyesStateUnknown, true, true));
    CHECK_FALSE(dispatch_denial_is_outage(R::SecondPersonRequired, true, true));
}

TEST_CASE("decide_exec_visible_reads_available (clause 4): availability comes from the reads "
          "derive_exec_visible makes, never the cached enforcement label",
          "[policy][admin][outage]") {
    using yuzu::server::ExecVisibleReads;
    using yuzu::server::decide_exec_visible_reads_available;
    int reads = 0;
    const auto ok_grant = [&](bool v) {
        return [&reads, v]() -> std::optional<bool> { ++reads; return v; };
    };
    const auto failed_grant = [&]() -> std::optional<bool> { ++reads; return std::nullopt; };
    const auto scoped = [&](bool ok) { return [&reads, ok] { ++reads; return ok; }; };

    SECTION("a stale view over a working store is not an outage: the reads answer") {
        // rbac_enforcement_in_effect() is true for a stale "disabled" view; the grant read works.
        ExecVisibleReads r{.enforcement_in_effect = true, .store_open = true, .engine = false,
                           .elevated = false, .global_grant = ok_grant(true), .scoped_read_ok = {}};
        CHECK(decide_exec_visible_reads_available(r));
        r.global_grant = ok_grant(false);
        r.scoped_read_ok = scoped(true);
        CHECK(decide_exec_visible_reads_available(r));
    }
    SECTION("legacy-open is decided without a read") {
        ExecVisibleReads r{.enforcement_in_effect = false, .store_open = true, .engine = true,
                           .elevated = false, .global_grant = failed_grant,
                           .scoped_read_ok = scoped(false)};
        CHECK(decide_exec_visible_reads_available(r));
        CHECK(reads == 0);
    }
    SECTION("a missing or closed store is an outage") {
        ExecVisibleReads r{.enforcement_in_effect = true, .store_open = false, .engine = false,
                           .elevated = true, .global_grant = ok_grant(true),
                           .scoped_read_ok = scoped(true)};
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        CHECK(reads == 0);
    }
    SECTION("an elevated human needs no read; an elevated engine does") {
        ExecVisibleReads r{.enforcement_in_effect = true, .store_open = true, .engine = false,
                           .elevated = true, .global_grant = failed_grant,
                           .scoped_read_ok = scoped(false)};
        CHECK(decide_exec_visible_reads_available(r));
        CHECK(reads == 0);
        r.engine = true;
        CHECK_FALSE(decide_exec_visible_reads_available(r)); // the grant read failed
    }
    SECTION("a failed grant read, or a failed scoped read after a definite no, is an outage") {
        ExecVisibleReads r{.enforcement_in_effect = true, .store_open = true, .engine = false,
                           .elevated = false, .global_grant = failed_grant,
                           .scoped_read_ok = scoped(true)};
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        r.global_grant = ok_grant(false);
        r.scoped_read_ok = scoped(false);
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        r.scoped_read_ok = {};
        CHECK_FALSE(decide_exec_visible_reads_available(r)); // unwired read: never available
    }
}

TEST_CASE("decide_exec_visible_reads_available: a service-scoped session needs the tag read, the "
          "minting account and that account's grant reads",
          "[policy][admin][outage][service]") {
    using yuzu::server::ExecVisibleReads;
    using yuzu::server::decide_exec_visible_reads_available;
    int grant_reads = 0;
    ExecVisibleReads r;
    r.enforcement_in_effect = true;
    r.store_open = true;
    r.service_scoped = true;
    r.tag_read_ok = [] { return true; };
    r.minter_active = [] { return std::optional<bool>{true}; };
    r.global_grant = [&]() -> std::optional<bool> { ++grant_reads; return true; };
    r.scoped_read_ok = [&] { ++grant_reads; return true; };

    SECTION("every read answered") { CHECK(decide_exec_visible_reads_available(r)); }
    SECTION("a failed or unwired tag read is an outage") {
        r.tag_read_ok = [] { return false; };
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        r.tag_read_ok = {};
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        CHECK(grant_reads == 0);
    }
    SECTION("an unreadable or unwired minter account is an outage") {
        r.minter_active = [] { return std::optional<bool>{}; };
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        r.minter_active = {};
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        CHECK(grant_reads == 0);
    }
    SECTION("an inactive minter is a definite none, decided without a grant read") {
        r.minter_active = [] { return std::optional<bool>{false}; };
        r.store_open = false;
        CHECK(decide_exec_visible_reads_available(r));
        CHECK(grant_reads == 0);
    }
    SECTION("legacy-open is a definite none, decided without a grant read") {
        r.enforcement_in_effect = false;
        CHECK(decide_exec_visible_reads_available(r));
        CHECK(grant_reads == 0);
    }
    SECTION("a closed RBAC store is an outage") {
        r.store_open = false;
        CHECK_FALSE(decide_exec_visible_reads_available(r));
    }
    SECTION("the minter's failed grant reads are an outage, elevated or not") {
        r.elevated = true; // never a shortcut for a service-scoped session
        r.global_grant = []() -> std::optional<bool> { return std::nullopt; };
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        r.global_grant = []() -> std::optional<bool> { return false; };
        r.scoped_read_ok = [] { return false; };
        CHECK_FALSE(decide_exec_visible_reads_available(r));
        r.scoped_read_ok = [] { return true; };
        CHECK(decide_exec_visible_reads_available(r));
    }
}

TEST_CASE("decide_rbac_read_unavailable (clause 4): 503 only for a closed store or a failed read "
          "of the named grant",
          "[policy][admin][outage]") {
    using yuzu::server::decide_rbac_read_unavailable;
    int reads = 0;
    const auto read = [&](bool ok) { return [&reads, ok] { ++reads; return ok; }; };
    CHECK(decide_rbac_read_unavailable(false, true, read(true)));
    CHECK(reads == 0);
    CHECK_FALSE(decide_rbac_read_unavailable(true, false, read(false))); // no grant decided it
    CHECK(reads == 0);
    CHECK_FALSE(decide_rbac_read_unavailable(true, true, read(true)));  // a definite 403
    CHECK(decide_rbac_read_unavailable(true, true, read(false)));       // the read failed
    CHECK(decide_rbac_read_unavailable(true, true, {}));                // unwired: unavailable
}

// ── WP06 F4 (comp-1): re-approval writes nothing it cannot audit ───────────────────────────────

TEST_CASE("POST /api/policy-fragments/:id/reapprove (comp-1): an attempted row is written before the "
          "snapshot changes, and when it cannot be stored nothing changes",
          "[pg][policy][admin][snapshot][reapprove][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);

    r.audit_fail_result = "attempted";
    auto refused = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(refused);
    CHECK(refused->status == 503);
    CHECK(refused->get_header_value("Sec-Audit-Failed") == "true");
    const auto err = nlohmann::json::parse(refused->body).at("error");
    CHECK(err.at("retry_after_ms") == 5000);
    CHECK(err.at("reason") == "audit_unavailable");
    CHECK(stored_snapshot(r, fid).empty()); // nothing stored
    for (const auto& c : r.audit_calls)
        CHECK_FALSE((c.action == "policy_fragment.reapprove" && c.result == "success"));

    // With the audit store back, the attempted row precedes the outcome row.
    r.audit_fail_result.clear();
    r.audit_calls.clear();
    auto ok = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    std::vector<std::string> results;
    for (const auto& c : r.audit_calls)
        if (c.action == "policy_fragment.reapprove")
            results.push_back(c.result);
    CHECK(results == std::vector<std::string>{"attempted", "success"});
    CHECK_FALSE(stored_snapshot(r, fid).empty());
}

TEST_CASE("POST /api/policy-fragments/:id/reapprove (comp-1): a lost outcome row does not undo the "
          "approval, and the caller is told",
          "[pg][policy][admin][snapshot][reapprove][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");
    const auto [fid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);

    r.audit_fail_result = "success";
    auto res = r.sink.Post("/api/policy-fragments/" + fid + "/reapprove", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(nlohmann::json::parse(res->body).at("audit_persisted") == false);
    CHECK_FALSE(stored_snapshot(r, fid).empty());
}

// ── WP06 F4 (comp-2): the snapshot records who approved it ─────────────────────────────────────

TEST_CASE("POST /api/policy-fragments and /reapprove (comp-2): the snapshot is stored in the name of "
          "the principal who was authorised",
          "[pg][policy][admin][snapshot][reapprove][comp2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.status", "echo", "status");

    auto created = r.sink.Post("/api/policy-fragments", fragment_yaml("comp2 fragment", check),
                               "text/plain");
    REQUIRE(created);
    REQUIRE(created->status == 201);
    const auto fid = nlohmann::json::parse(created->body).at("id").get<std::string>();
    {
        auto f = r.ps.get_fragment(fid);
        REQUIRE(f.has_value());
        REQUIRE(f->has_value());
        CHECK((*f)->approved_by == "tester"); // the RefusalRoutes session
        CHECK((*f)->approved_at > 0);
    }

    const auto [lfid, pid] = legacy_fragment_and_policy(r, db.dsn(), check);
    auto res = r.sink.Post("/api/policy-fragments/" + lfid + "/reapprove", "");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto f = r.ps.get_fragment(lfid);
    REQUIRE(f.has_value());
    REQUIRE(f->has_value());
    CHECK((*f)->approved_by == "tester");
    CHECK((*f)->approved_at > 0);
}

// ── Four-eyes P2 (ADR-1009, owner ruling D2 A): /remediate while four-eyes is enforcing ──────────
TEST_CASE("POST /api/policies/:id/remediate (four-eyes P2): enforcing answers 403 "
          "fix_blocked_four_eyes, sends nothing and the devices show blocked with that reason",
          "[pg][policy][admin][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.four_eyes_mode = yuzu::server::FourEyesMode::Enforcing;
    SECTION("the operator's dry run also answers second_person_required, as production's does") {
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            InstructionAuthority a = refused_authority(403, "second person required");
            a.denial_reason = "second_person_required";
            a.plugin = "tags"; // production names the pair it refused
            a.action = "set";
            return a;
        });
    }
    SECTION("the operator's dry run admits (the rig authoriser)") {}

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(r.dispatch_calls == 0);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("reason") == "fix_blocked_four_eyes");
    CHECK(err.at("retry_after_ms").is_null());
    CHECK(status_row(r, pid, "agentA") == "blocked");
    CHECK(status_row(r, pid, "agentB") == "non_compliant"); // not a target
    const auto* audit = remediate_audit(r);
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
    CHECK(audit->detail == "reason=fix_blocked_four_eyes");
}

TEST_CASE("POST /api/policies/:id/remediate (four-eyes P2): a four-eyes refusal about another "
          "pair (the fix was repointed between the two reads) is the changed-instruction 409, and "
          "nothing is written",
          "[pg][policy][admin][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.four_eyes_mode = yuzu::server::FourEyesMode::Enforcing;
    SECTION("the refusal names another pair") {
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            InstructionAuthority a = refused_authority(403, "second person required");
            a.denial_reason = "second_person_required";
            a.plugin = "agent_actions";
            a.action = "set_log_level";
            return a;
        });
    }
    SECTION("the refusal names no pair") {
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            InstructionAuthority a = refused_authority(403, "second person required");
            a.denial_reason = "second_person_required";
            return a;
        });
    }
    // PR #10923 governance: the operator's read found the four-eyes state unreadable while the
    // evaluator's own read found it enforcing. That refusal is about another pair too, so it is
    // not taken as authority over the fix and nothing is written.
    SECTION("an unreadable-state refusal names another pair") {
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            InstructionAuthority a = refused_authority(503, "four-eyes state unknown");
            a.denial_reason = "four_eyes_state_unknown";
            a.plugin = "agent_actions";
            a.action = "set_log_level";
            return a;
        });
    }
    SECTION("an unreadable-state refusal names no pair") {
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            InstructionAuthority a = refused_authority(503, "four-eyes state unknown");
            a.denial_reason = "four_eyes_state_unknown";
            return a;
        });
    }

    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(r.dispatch_calls == 0);
    CHECK(status_row(r, pid, "agentA") == "non_compliant");
}

TEST_CASE("POST /api/policies/:id/evaluate and /remediate (four-eyes P2): a refusal the send gate "
          "makes after the early check admitted is answered as the early refusal",
          "[pg][policy][admin][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    // NotEnforcing: the early check admits; the send gate then refuses.
    SECTION("/evaluate, enforcing at the send: 403 check_blocked_four_eyes, devices blocked") {
        const auto check = r.define("i.tagcheck", "tags", "set");
        const auto pid =
            r.policy("tag check policy", r.fragment("tag check fragment", check), r.group_id);
        r.send_gate_refusal = yuzu::server::detail::DispatchDenialReason::SecondPersonRequired;
        auto res = r.sink.Post("/api/policies/" + pid + "/evaluate", "", "application/json");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body).at("error").at("reason") ==
              "check_blocked_four_eyes");
        CHECK(status_row(r, pid, "agentA") == "blocked");
        const std::string reason = "second_person_required";
        CHECK(r.metrics
                  .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                           {{"automation", "policy_check"}, {"reason", reason}})
                  .value() == 1.0);
    }
    SECTION("/evaluate, state unreadable at the send: 503, no status written") {
        const auto check = r.define("i.tagcheck", "tags", "set");
        const auto pid =
            r.policy("tag check policy", r.fragment("tag check fragment", check), r.group_id);
        r.send_gate_refusal = yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown;
        auto res = r.sink.Post("/api/policies/" + pid + "/evaluate", "", "application/json");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(nlohmann::json::parse(res->body).at("error").at("reason") ==
              "four_eyes_state_unknown");
        CHECK(status_row(r, pid, "agentA") == "<none>");
    }
    SECTION("/remediate, enforcing at the send: 403 fix_blocked_four_eyes, the device blocked") {
        const auto pid = non_compliant_policy(r, "tags", "set");
        r.send_gate_refusal = yuzu::server::detail::DispatchDenialReason::SecondPersonRequired;
        auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                               "application/json");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body).at("error").at("reason") == "fix_blocked_four_eyes");
        CHECK(status_row(r, pid, "agentA") == "blocked");
        const std::string reason = "second_person_required";
        CHECK(r.metrics
                  .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                           {{"automation", "policy_remediation"}, {"reason", reason}})
                  .value() == 1.0);
    }
    SECTION("/remediate, the operator's dry run answers second_person_required after the early "
            "check admitted: 403 fix_blocked_four_eyes, the device blocked, nothing sent") {
        const auto pid = non_compliant_policy(r, "tags", "set");
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            InstructionAuthority a = refused_authority(403, "second person required");
            a.denial_reason = "second_person_required";
            a.plugin = "tags";
            a.action = "set";
            return a;
        });
        auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                               "application/json");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body).at("error").at("reason") == "fix_blocked_four_eyes");
        CHECK(r.dispatch_calls == 0);
        CHECK(status_row(r, pid, "agentA") == "blocked");
        const std::string reason = "second_person_required";
        CHECK(r.metrics
                  .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                           {{"automation", "policy_remediation"}, {"reason", reason}})
                  .value() == 1.0);
    }
    SECTION("/remediate, a repointed fix the dry run refuses for four-eyes: the stored-pair 409 "
            "outranks it, and nothing is counted as four-eyes") {
        const auto pid = non_compliant_policy(r, "tags", "set");
        {
            yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
            REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
            yuzu::server::pg::PgResult upd{
                PQexec(conn.get(), "UPDATE instruction_store.instruction_definitions SET action = "
                                   "'status', plugin = 'echo' WHERE id = 'i.fix'")};
            REQUIRE(upd.ok());
        }
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            InstructionAuthority a = refused_authority(403, "second person required");
            a.denial_reason = "second_person_required";
            a.plugin = "echo";
            a.action = "status";
            return a;
        });
        auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                               "application/json");
        REQUIRE(res);
        CHECK(res->status == 409);
        CHECK(nlohmann::json::parse(res->body).at("error").at("reason") ==
              "instruction_pair_mismatch");
        CHECK(r.dispatch_calls == 0);
        const std::string reason = "second_person_required";
        CHECK(r.metrics
                  .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                           {{"automation", "policy_remediation"}, {"reason", reason}})
                  .value() == 0.0);
    }
    SECTION("/remediate, the four-eyes state unreadable at the operator's dry run: the retryable "
            "503 of an authorization that could not be answered, nothing written") {
        const auto pid = non_compliant_policy(r, "tags", "set");
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            // Production leaves denial_reason empty on an outage (server.cpp
            // authorize_instruction).
            return refused_authority(503, "four-eyes state unreadable");
        });
        auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                               "application/json");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(nlohmann::json::parse(res->body).at("error").at("reason") ==
              "fix_instruction_authorization_unavailable");
        CHECK(nlohmann::json::parse(res->body).at("error").at("retry_after_ms") == 5000);
        CHECK(r.dispatch_calls == 0);
        CHECK(status_row(r, pid, "agentA") == "non_compliant");
        r.routes.set_authorize_instruction_fn([](const httplib::Request&, const std::string&) {
            return authority_ok("tags", "set");
        });
        auto again = r.sink.Post("/api/policies/" + pid + "/remediate",
                                 R"({"agent_ids":["agentA"]})", "application/json");
        REQUIRE(again);
        CHECK(again->status == 202); // the claim was released
    }
    SECTION("/remediate, state unreadable at the send: 503, the claim released, nothing written") {
        const auto pid = non_compliant_policy(r, "tags", "set");
        r.send_gate_refusal = yuzu::server::detail::DispatchDenialReason::FourEyesStateUnknown;
        auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                               "application/json");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(nlohmann::json::parse(res->body).at("error").at("reason") ==
              "four_eyes_state_unknown");
        CHECK(status_row(r, pid, "agentA") == "non_compliant");
        // The claim was released: once the gate admits, the same remediation is sent.
        r.send_gate_refusal.reset();
        auto again = r.sink.Post("/api/policies/" + pid + "/remediate",
                                 R"({"agent_ids":["agentA"]})", "application/json");
        REQUIRE(again);
        CHECK(again->status == 202);
    }
}

// ── Four-eyes P2 (CA-M1): /evaluate on a check that changes a device ─────────────────────────────
TEST_CASE("POST /api/policies/:id/evaluate (four-eyes P2, CA-M1): a check that changes a device "
          "answers 403 check_blocked_four_eyes while enforcing, 503 four_eyes_state_unknown while "
          "the state is unreadable, and sends nothing",
          "[pg][policy][admin][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto check = r.define("i.tagcheck", "tags", "set");
    const auto fid = r.fragment("tag check fragment", check);
    const auto pid = r.policy("tag check policy", fid, r.group_id);

    r.four_eyes_mode = yuzu::server::FourEyesMode::Enforcing;
    auto res = r.sink.Post("/api/policies/" + pid + "/evaluate", "", "application/json");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(r.dispatch_calls == 0);
    auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("reason") == "check_blocked_four_eyes");
    CHECK(err.at("retry_after_ms").is_null());
    CHECK(status_row(r, pid, "agentA") == "blocked");
    const AuditCall* audit = nullptr;
    for (const auto& c : r.audit_calls)
        if (c.action == "policy.evaluate")
            audit = &c;
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "denied");
    CHECK(audit->detail == "reason=check_blocked_four_eyes");

    r.four_eyes_mode = yuzu::server::FourEyesMode::StateUnknown;
    res = r.sink.Post("/api/policies/" + pid + "/evaluate", "", "application/json");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(r.dispatch_calls == 0);
    err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("reason") == "four_eyes_state_unknown");
    CHECK_FALSE(err.at("retry_after_ms").is_null());
    audit = nullptr;
    for (const auto& c : r.audit_calls)
        if (c.action == "policy.evaluate")
            audit = &c;
    REQUIRE(audit != nullptr);
    CHECK(audit->result == "error");
    CHECK(audit->detail == "reason=four_eyes_state_unknown");

    r.four_eyes_mode = yuzu::server::FourEyesMode::NotEnforcing;
    res = r.sink.Post("/api/policies/" + pid + "/evaluate", "", "application/json");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(r.dispatch_calls == 1);
}

TEST_CASE("POST /api/policies/:id/remediate (four-eyes P2): an unreadable four-eyes state is a "
          "retryable 503 and writes nothing; not enforcing is 202",
          "[pg][policy][admin][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_admin_store_tpl);
    RefusalRoutes r(db.dsn(), &route_full_registry());
    const auto pid = non_compliant_policy(r, "tags", "set");
    r.four_eyes_mode = yuzu::server::FourEyesMode::StateUnknown;
    auto res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                           "application/json");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto err = nlohmann::json::parse(res->body).at("error");
    CHECK(err.at("reason") == "four_eyes_state_unknown");
    CHECK_FALSE(err.at("retry_after_ms").is_null());
    CHECK(r.dispatch_calls == 0);
    CHECK(status_row(r, pid, "agentA") == "non_compliant");

    r.four_eyes_mode = yuzu::server::FourEyesMode::NotEnforcing;
    res = r.sink.Post("/api/policies/" + pid + "/remediate", R"({"agent_ids":["agentA"]})",
                      "application/json");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(r.dispatch_calls == 1);
    CHECK(status_row(r, pid, "agentA") == "fixing");
}
