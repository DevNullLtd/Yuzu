/**
 * test_rest_bundle.cpp — HTTP-level coverage for the live-query bundle REST
 * routes (ADR-0011, slice 2b):
 *
 *   POST /api/v1/bundles                 -> dispatch (async), 202 + execution_id
 *   GET  /api/v1/bundles/{correlation}   -> collate, server-grouped result
 *
 * Driven via the TestRouteSink in-process pattern (#438) with a REAL
 * ResponseStore and a FAKE command-dispatch closure that records its args and
 * returns deterministic command_ids. Asserts the route contract: 202 dispatch
 * shape + per-command fan-out + per-step audit verbs, the collated GET result,
 * the ownership (IDOR) 404, the validation 400s, and the 503 when dispatch is
 * unwired. The orchestration logic itself is covered in
 * test_bundle_orchestrator.cpp; this file asserts the REST wiring.
 */

#include "agent_registry.hpp"        // classify_and_authorize_dispatch: the REAL chokepoint decision
#include "capability_fragments.hpp"  // the SHIPPED composed catalogue
#include "engine_aware_visibility.hpp" // dispatch_permission_for_caller (the shared decision)
#include "pg/pg_pool.hpp"
#include "response_store.hpp"
#include "rest_api_v1.hpp"
#include "exec_visible_facts.hpp"
#include "test_execution_owner_scope_rig.hpp" // ExecutionOwnerRig: the real gates over real stores
#include "test_response_execution_authz_pg_helper.hpp" // response_execution_authz_tpl
#include "test_forensics_tier_fixture.hpp" // #4990
#include "test_rbac_store_pg_helper.hpp"
#include "test_route_sink.hpp"
#include "test_principal_lock_gate.hpp" // yuzu::test::SqlFault: a REAL store fault for the grant read

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <expected>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;

namespace {

// ResponseStore is now a migrated Postgres store (ADR-0039) — shares the
// "responsestore" template key with test_response_store.cpp (identical setup).
yuzu::test::PgTestTemplate responsestore_tpl{"responsestore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ResponseStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("responsestore template: store failed to migrate");
}};

struct DispatchCall {
    std::string plugin, action, scope_expr, execution_id;
    std::vector<std::string> agent_ids;
    yuzu::server::DispatchCaller caller;
};

struct AuditRow {
    std::string verb, result, type, id, detail;
};

struct BundleHarness {
    ResponseStore store;
    yuzu::server::test::TestRouteSink sink;
    yuzu::MetricsRegistry metrics;
    RestApiV1 api;

    /// #4990: the caller's Forensics visibility for the collate read (admin by default).
    yuzu::server::test::ForensicsCaller forensics;
    std::vector<DispatchCall> calls;
    std::vector<AuditRow> audits;
    /// #4990: when set, the audit write for THIS verb fails (returns false); others persist.
    std::string fail_audit_verb;
    std::string principal = "alice";
    /// #7815: when >= 0, only the first `auth_live_calls` look-ups counted in `auth_calls` resolve
    /// (401 after that): a credential that stops resolving part-way through a request.
    int auth_live_calls = -1;
    int auth_calls = 0;
    bool is_admin = true;
    /// #9162: non-empty makes the harness session a service-scoped API token.
    std::string token_scope_service;
    /// When set, the dry run asks THIS instead of the stub: the tests that need the real chokepoint
    /// decision over `dispatch_permission_for_caller` on a real RbacStore (the ITServiceOwner
    /// ceiling). The server.cpp binder that wraps that call is not under test here; the bundle
    /// lexical gate pins it.
    std::function<std::expected<yuzu::server::CommandCapability, yuzu::server::detail::DispatchDenial>(
        const yuzu::server::DispatchCaller&, std::string_view, std::string_view)>
        real_authorizer;
    /// The dry-run authorizer the route runs on every step before it sends any (#9164 review). A
    /// step whose `plugin.action` equals `deny_step` is refused Forbidden (a missing grant or the
    /// ceiling); `wire_authorizer=false` leaves it unwired (the route then fails CLOSED).
    std::string deny_step;
    /// A step whose `plugin.action` equals this declares `secret_ref` as its secret parameter
    /// (ADR-3011): the dry run returns that row, so the route can judge the reference.
    std::string secret_ref_step;
    bool wire_authorizer = true; ///< set by the constructor (routes are registered there)
    std::vector<std::string> authorized; ///< every `plugin.action` the authorizer was asked about
    int dispatch_sent = 1;
    bool wire_dispatch = true;
    // K-R6-01: the REST bundle route now gates per-target on scoped_perm_fn.
    // Default permissive so existing tests dispatch; a confinement test flips
    // scope_allow=false to assert an out-of-scope target is denied.
    bool scope_allow = true;
    std::string last_scoped_agent;
    // Gate-3-architect-F1: the SECOND, independent VisibleSet confinement
    // check threaded into BundleOrchestrator::dispatch. std::nullopt (default)
    // = unfiltered, matching every pre-existing test's expectation; a
    // defense-in-depth test sets an explicit set that excludes the bundle's
    // target to prove the adapter refuses dispatch even when scoped_perm_fn
    // (the primary gate) would have allowed it.
    std::optional<std::unordered_set<std::string>> exec_visible_override;
    /// Leave `exec_visible_fn` EMPTY at registration, modelling a deployment
    /// that never wired the derivation. Distinct from `exec_visible_override`
    /// being nullopt: that is a callback ANSWERING "unfiltered", this is no
    /// callback at all, which fails CLOSED (present-empty). See the case pair
    /// at the bottom of this file.
    bool wire_exec_visible{true};
    /// When set, the per-device scoped gate is THIS (a real `AuthRoutes` gate).
    std::function<bool(const httplib::Request&, httplib::Response&, const std::string&,
                       const std::string&, const std::string&)>
        real_scoped_gate;
    /// When set, the derived VisibleSet is computed by THIS from the session.
    std::function<yuzu::server::authz::VisibleSet(const auth::Session&)> real_exec_visible;

    explicit BundleHarness(pg::PgPool& pool, bool with_dispatch = true, bool with_scope = true,
                           bool with_exec_visible = true, bool with_authorizer = true)
        : store(pool), wire_dispatch(with_dispatch), wire_exec_visible(with_exec_visible),
          wire_authorizer(with_authorizer) {
        REQUIRE(store.is_open());

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response& res) -> std::optional<auth::Session> {
            ++auth_calls;
            if (auth_live_calls >= 0 && auth_calls > auth_live_calls) {
                res.status = 401;
                return std::nullopt;
            }
            auth::Session s;
            s.username = principal;
            s.role = is_admin ? auth::Role::admin : auth::Role::user;
            s.token_scope_service = token_scope_service;
            return s;
        };
        auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                          const std::string&) -> bool { return true; };
        auto audit_fn = [this](const httplib::Request&, const std::string& verb,
                               const std::string& result, const std::string& type,
                               const std::string& id, const std::string& detail) -> bool {
            audits.push_back({verb, result, type, id, detail});
            return verb != fail_audit_verb;
        };

        RestApiV1::CommandDispatchFn dispatch_fn;
        if (wire_dispatch) {
            dispatch_fn = [this](const std::string& plugin, const std::string& action,
                                 const std::vector<std::string>& agent_ids,
                                 const std::string& scope_expr,
                                 const std::unordered_map<std::string, std::string>&,
                                 const std::string& exec_id,
                                 const yuzu::server::DispatchCaller& caller)
                -> yuzu::server::ConfinedDispatchOutcome {
                calls.push_back({plugin, action, scope_expr, exec_id, agent_ids, caller});
                return {.sent = dispatch_sent, .command_id = "cmd-" + plugin + "-" + action};
            };
        }

        RestApiV1::ScopedPermFn scoped_perm_fn;  // left EMPTY when with_scope=false
        if (with_scope) {
            scoped_perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                                    const std::string& securable, const std::string& op,
                                    const std::string& agent_id) -> bool {
                last_scoped_agent = agent_id;
                if (real_scoped_gate)
                    return real_scoped_gate(req, res, securable, op, agent_id);
                if (scope_allow)
                    return true;
                res.status = 403;
                return false;
            };
        }

        yuzu::server::test::wire_forensics(api, forensics);
        api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr, /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr, store.is_open() ? &store : nullptr,
                            /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
                            /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr, /*audit_store=*/nullptr,
                            /*tag_push_fn=*/{}, /*inventory_store=*/nullptr,
                            /*product_pack_store=*/nullptr, /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr, /*license_store=*/nullptr,
                            /*guaranteed_state_store=*/nullptr, &metrics, /*session_revoke_fn=*/{},
                            /*execution_event_bus=*/nullptr, /*result_set_store=*/nullptr,
                            dispatch_fn, /*step_up_fn=*/{}, /*guardian_push_fn=*/{},
                            /*dex_perf_fn=*/{}, /*network_api=*/{}, /*lockout_clear_fn=*/{},
                            /*baseline_store=*/nullptr, /*scoped_perm_fn=*/scoped_perm_fn,
                            /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr, /*access_review_store=*/nullptr,
                            /*auth_db=*/nullptr, /*directory_sync=*/nullptr,
                            /*stream_budget=*/nullptr,
                            wire_exec_visible
                                ? RestApiV1::ExecVisibleFn{[this](const auth::Session& s)
                                                               -> yuzu::server::authz::VisibleSet {
                                      if (real_exec_visible)
                                          return real_exec_visible(s);
                                      return exec_visible_override;
                                  }}
                                : RestApiV1::ExecVisibleFn{},
                            /*list_read_fn=*/{}, /*fleet_read_fn=*/{}, /*agents_fn=*/{},
                            /*response_visible_set_fn=*/{}, /*verify_api=*/nullptr,
                            /*device_api=*/nullptr, /*dex_api=*/nullptr, /*dex_perf_api=*/nullptr,
                            /*guardian_api=*/nullptr, /*tier_policy_fn=*/{},
                            wire_authorizer
                                ? RestApiV1::AuthorizeDispatchFn{[this](
                                      const yuzu::server::DispatchCaller& caller,
                                      std::string_view plugin, std::string_view action)
                                      -> std::expected<yuzu::server::CommandCapability,
                                                       yuzu::server::detail::DispatchDenial> {
                                      authorized.push_back(std::string(plugin) + "." +
                                                           std::string(action));
                                      last_pre_caller = caller;
                                      if (real_authorizer)
                                          return real_authorizer(caller, plugin, action);
                                      if (!deny_step.empty() && authorized.back() == deny_step)
                                          return std::unexpected(yuzu::server::detail::DispatchDenial{
                                              yuzu::server::detail::DispatchDenialReason::Forbidden,
                                              "UserManagement", yuzu::server::authz::Operation::Read});
                                      yuzu::server::CommandCapability cap{
                                          .plugin = "unused",
                                          .action = "unused",
                                          .dispatch_class = yuzu::server::DispatchClass::ReadOnly,
                                          .mutability = yuzu::server::Mutability::None,
                                          .securable = "Execution",
                                          .operation = yuzu::server::authz::Operation::Read,
                                          .risk_tier = yuzu::server::authz::RiskTier::Low,
                                          .system_reserved = false,
                                          .execute_gate = yuzu::server::ExecuteGate::None};
                                      if (!secret_ref_step.empty() &&
                                          authorized.back() == secret_ref_step)
                                          cap.secret_param = "secret_ref";
                                      return cap;
                                  }}
                                : RestApiV1::AuthorizeDispatchFn{});
    }
    yuzu::server::DispatchCaller last_pre_caller; ///< the caller the pre-check was given

    nlohmann::json post(const std::string& path, const std::string& body, int& status) {
        auto res = sink.dispatch("POST", path, body);
        REQUIRE(res != nullptr);
        status = res->status;
        return nlohmann::json::parse(res->body, nullptr, false);
    }
    nlohmann::json get(const std::string& path, int& status) {
        auto res = sink.dispatch("GET", path, "");
        REQUIRE(res != nullptr);
        status = res->status;
        return nlohmann::json::parse(res->body, nullptr, false);
    }

    void put_response(const std::string& correlation, const std::string& command_id, int st,
                      const std::string& output, const std::string& plugin = {}) {
        StoredResponse r;
        r.plugin = plugin;
        r.execution_id = correlation;
        r.instruction_id = command_id;
        r.agent_id = "agent-1";
        r.status = st;
        r.output = output;
        r.timestamp = 100;
        store.store(r);
    }
};

bool has_audit(const std::vector<AuditRow>& a, const std::string& verb, const std::string& type) {
    for (const auto& r : a)
        if (r.verb == verb && r.type == type)
            return true;
    return false;
}

} // namespace

TEST_CASE("POST /api/v1/bundles dispatches each step and returns 202 + execution_id, "
          "carrying the caller's principal (PLAN-006 parity)",
          "[pg][bundle][rest]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto j = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"},{"plugin":"os_info","action":"os_name"}]})",
        status);
    REQUIRE(status == 202);
    auto data = j["data"];
    auto exec_id = data["bundle_id"].get<std::string>();
    CHECK(exec_id.rfind("bundle-", 0) == 0); // bundle- prefix → notify_exec_tracker skips it
    CHECK(data["expected"] == 2);

    REQUIRE(h.calls.size() == 2);
    CHECK(h.calls[0].plugin == "os_info");
    CHECK(h.calls[0].agent_ids == std::vector<std::string>{"agent-1"});
    CHECK(h.calls[0].execution_id == exec_id); // all steps share the correlation id
    CHECK(h.calls[1].execution_id == exec_id);

    // M11 (review finding, post-merge round): sibling dispatch surfaces
    // (workflow, dashboard, REST purge) each have an explicit PLAN-006 case
    // asserting the authenticated caller's PRINCIPAL reaches dispatch — the
    // bundle surface, one of the two paths the original CRITICAL fix
    // repaired, did not. The harness's dispatch_fn now captures `caller`
    // (was previously an unnamed, ignored parameter), so a future
    // regression that silently drops the principal on this surface fails
    // here.
    CHECK(h.calls[0].caller.principal == h.principal);
    CHECK_FALSE(h.calls[0].caller.system);
    CHECK(h.calls[1].caller.principal == h.principal);

    // Per-step audit verbs, device-scoped (governance F1), + the dispatch envelope.
    CHECK(has_audit(h.audits, "bundle.os_info.uptime", "Agent"));
    CHECK(has_audit(h.audits, "bundle.os_info.os_name", "Agent"));
    CHECK(has_audit(h.audits, "bundle.dispatch", "Execution"));
    CHECK(h.last_scoped_agent == "agent-1"); // per-target scoped gate ran on the parsed agent
}

// #1398 (quality-engineer, governance Gate 3): the MCP twin of this test
// (test_mcp_server.cpp, "MCP execute_bundle threads the caller's
// principal_is_admin into DispatchFn") was added when the adversarial review
// caught BundleOrchestrator::dispatch() silently dropping principal_is_admin/
// approval_provenance per step. The REST handler got the same fix
// (rest_api_v1.cpp:1761/1830) but had no test of its own — same defect
// class, same surface pair (REST/MCP) as #1398's own PLAN-006 precedent
// (principal-threading), just caught on only one twin. This is that missing
// falsifier: an admin caller's bundle step must carry
// caller.principal_is_admin == true all the way to DispatchFn, and a
// non-admin caller's must carry false — either polarity silently reverting
// would readmit the original bug (admin refused) or open the gate for
// everyone (non-admin admitted) on every AdminOrApproval-gated bundle step.
TEST_CASE("POST /api/v1/bundles threads the caller's principal_is_admin into DispatchFn (#1398)",
          "[pg][bundle][rest][1398]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    h.is_admin = true;
    int status = 0;
    auto j = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
    REQUIRE(status == 202);
    REQUIRE(h.calls.size() == 1);
    CHECK(h.calls[0].caller.principal_is_admin);
    (void)j;
}

TEST_CASE("POST /api/v1/bundles: a non-admin caller's principal_is_admin stays false (#1398)",
          "[pg][bundle][rest][1398]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    h.is_admin = false;
    int status = 0;
    auto j = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
    REQUIRE(status == 202);
    REQUIRE(h.calls.size() == 1);
    CHECK_FALSE(h.calls[0].caller.principal_is_admin);
    (void)j;
}

TEST_CASE("POST /api/v1/bundles stamps service_scoped on every step of a service-scoped token (#9162)",
          "[pg][bundle][rest][9162]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SECTION("a service-scoped token's steps carry the flag, so the chokepoint adds the ceiling") {
        BundleHarness h(pool);
        h.token_scope_service = "payments";
        int status = 0;
        h.post("/api/v1/bundles",
               R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
        REQUIRE(status == 202);
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0].caller.service_scoped);
    }
    SECTION("an ordinary session's steps do not") {
        BundleHarness h(pool);
        int status = 0;
        h.post("/api/v1/bundles",
               R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
        REQUIRE(status == 202);
        REQUIRE(h.calls.size() == 1);
        CHECK_FALSE(h.calls[0].caller.service_scoped);
    }
}

TEST_CASE("POST /api/v1/bundles refuses the WHOLE bundle when the dry run refuses any step: nothing is sent (#9164 review)",
          "[pg][bundle][rest][9162]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    const std::string body =
        R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"},{"plugin":"users","action":"logged_on"}]})";
    SECTION("an admitted bundle asks the authorizer about every step with the caller the dispatch carries") {
        BundleHarness h(pool);
        h.token_scope_service = "payments";
        int status = 0;
        h.post("/api/v1/bundles", body, status);
        CHECK(status == 202);
        CHECK(h.authorized == std::vector<std::string>{"os_info.uptime", "users.logged_on"});
        CHECK(h.last_pre_caller.service_scoped);
        CHECK(h.last_pre_caller.principal == "alice");
        CHECK(h.calls.size() == 2);
    }
    SECTION("the second step refused: 403, no step sent, one denied audit row naming the pair") {
        BundleHarness h(pool);
        h.deny_step = "users.logged_on";
        int status = 0;
        auto j = h.post("/api/v1/bundles", body, status);
        CHECK(status == 403);
        CHECK(h.calls.empty()); // the first, admitted step was NOT sent either
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].verb == "bundle.dispatch");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].detail.find("reason=forbidden users:logged_on") != std::string::npos);
        CHECK(h.audits[0].detail.find("service_scoped") == std::string::npos);
        (void)j;
    }
    SECTION("a service-scoped token's refusal names the ceiling and no grant") {
        BundleHarness h(pool);
        h.token_scope_service = "payments";
        h.deny_step = "users.logged_on";
        int status = 0;
        auto j = h.post("/api/v1/bundles", body, status);
        CHECK(status == 403);
        CHECK(h.calls.empty());
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].detail.find("service_scoped=true") != std::string::npos);
        const std::string dumped = j.dump();
        CHECK(dumped.find("ITServiceOwner ceiling") != std::string::npos);
        CHECK(dumped.find("\"permission\"") == std::string::npos); // clause 5: no grant is named
    }
    SECTION("an unwired authorizer fails CLOSED: 500, nothing sent") {
        // The routes are registered at construction, so the authorizer is left empty there.
        BundleHarness unwired(pool, /*with_dispatch=*/true, /*with_scope=*/true,
                              /*with_exec_visible=*/true, /*with_authorizer=*/false);
        int status = 0;
        unwired.post("/api/v1/bundles", body, status);
        CHECK(status == 500);
        CHECK(unwired.calls.empty());
    }
}

// The REST twin of the MCP execute_bundle check (ADR-3011): a value typed into a step's
// secret-reference field is refused with the whole bundle, before any step is sent or recorded.
TEST_CASE("POST /api/v1/bundles refuses the whole bundle when a step's secret reference is "
          "malformed: nothing is sent and the value is stored nowhere",
          "[pg][bundle][rest][dispatch_secrets][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    h.secret_ref_step = "users.logged_on";
    int status = 0;
    auto j = h.post("/api/v1/bundles",
                    R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"},)"
                    R"({"plugin":"users","action":"logged_on","params":{"secret_ref":"Hunter2 Sentinel-LITERAL"}}]})",
                    status);
    CHECK(status == 400);
    CHECK(h.calls.empty()); // the first, admitted step was NOT sent either
    CHECK(j["error"]["reason"] == "secret_not_configured");
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].verb == "bundle.dispatch");
    CHECK(h.audits[0].result == "denied");
    CHECK(h.audits[0].detail.find("reason=secret_not_configured users:logged_on") !=
          std::string::npos);
    CHECK(h.metrics.counter("yuzu_server_dispatch_denied_total",
                            {{"reason", "secret_not_configured"}}).value() == 1.0);
    for (const auto& a : h.audits)
        CHECK(a.detail.find("Sentinel-LITERAL") == std::string::npos);
    CHECK(j.dump().find("Sentinel-LITERAL") == std::string::npos);
    CHECK(j.dump().find("Hunter2") == std::string::npos);
}

TEST_CASE("POST /api/v1/bundles holds a service-scoped token to the ITServiceOwner ceiling through the REAL chokepoint (#9162)",
          "[pg][bundle][rest][9162][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    yuzu::test::RbacStorePg rbac_bundle;
    RbacStore& rbac = *rbac_bundle;
    rbac.set_rbac_enabled(true);
    // The minter holds every pair either step needs; only the token's ceiling differs. The ceiling
    // (ITServiceOwner) holds Infrastructure:Read and not UserManagement:Read.
    REQUIRE(rbac.create_role({"BundleMinter9162", "", false, 0}).has_value());
    for (const auto& [sec, op] : std::vector<std::pair<const char*, const char*>>{
             {"Execution", "Execute"}, {"Infrastructure", "Read"}, {"UserManagement", "Read"}})
        REQUIRE(rbac.set_permission({"BundleMinter9162", sec, op, "allow"}).has_value());
    REQUIRE(rbac.assign_role({"user", "alice", "BundleMinter9162"}).has_value());
    const auto real = [&rbac](const yuzu::server::DispatchCaller& caller, std::string_view plugin,
                              std::string_view action)
        -> std::expected<yuzu::server::CommandCapability, yuzu::server::detail::DispatchDenial> {
        static const yuzu::server::CommandCapabilityRegistry registry{YUZU_ALL_CAPABILITY_FRAGMENTS};
        return yuzu::server::detail::classify_and_authorize_dispatch(
            registry, caller, plugin, action,
            [&rbac, &caller](std::string_view principal, std::string_view sec,
                             yuzu::server::authz::Operation op) {
                return yuzu::server::visibility::dispatch_permission_for_caller(
                    &rbac, principal, sec, op, caller.service_scoped);
            });
    };
    const std::string inside =
        R"({"agent_id":"agent-1","steps":[{"plugin":"network_diag","action":"connections"}]})";
    const std::string outside =
        R"({"agent_id":"agent-1","steps":[{"plugin":"network_diag","action":"connections"},{"plugin":"users","action":"logged_on"}]})";
    SECTION("a service-scoped token with a step outside the ceiling: 403, nothing sent") {
        BundleHarness h(pool);
        h.real_authorizer = real;
        h.is_admin = false;
        h.token_scope_service = "payments";
        int status = 0;
        const auto body = h.post("/api/v1/bundles", outside, status);
        CHECK(status == 403);
        CHECK(h.calls.empty());
        CHECK(body.dump().find("UserManagement") == std::string::npos); // names no grant
    }
    SECTION("the same token with only steps inside the ceiling is accepted") {
        BundleHarness h(pool);
        h.real_authorizer = real;
        h.is_admin = false;
        h.token_scope_service = "payments";
        int status = 0;
        h.post("/api/v1/bundles", inside, status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 1);
    }
    SECTION("the same minter without a service scope is accepted with the outside step too") {
        BundleHarness h(pool);
        h.real_authorizer = real;
        h.is_admin = false;
        int status = 0;
        h.post("/api/v1/bundles", outside, status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 2);
    }
}

TEST_CASE("POST /api/v1/bundles: a service-scoped token is refused when its minting account lacks "
          "Execution:Execute or is removed, and nothing is sent",
          "[pg][bundle][rest][service_scope][minter]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::test::ExecutionOwnerRig r{db.dsn()};
    REQUIRE(r.rbac.create_role({"BundleExec", "", false, 0}).has_value());
    REQUIRE(r.rbac.set_permission({"BundleExec", "Execution", "Execute", "allow"}).has_value());
    BundleHarness h(r.pool);
    h.principal = "mina";
    h.is_admin = false;
    h.token_scope_service = "A";
    h.real_scoped_gate = [&](const httplib::Request& req, httplib::Response& res,
                             const std::string& sec, const std::string& op,
                             const std::string& agent) {
        return r.auth->require_scoped_permission(req, res, sec, op, agent);
    };
    // The route's second bound, the dispatch reach, is the production gathering too.
    int reach_reads = 0;
    yuzu::server::authz::VisibleSet reach;
    h.real_exec_visible = [&](const auth::Session& s) {
        ++reach_reads;
        reach = yuzu::server::authz::gather_exec_visible(
            s, {.auth_mgr = r.auth_mgr, .rbac = &r.rbac, .mgmt = &r.mgmt, .tags = &r.tags});
        return reach;
    };
    h.sink.default_headers["Authorization"] = "Bearer " + r.mint("mina", "A");
    const std::string body =
        R"({"agent_id":"a1","steps":[{"plugin":"os_info","action":"uptime"}]})";

    const auto check_refused = [&](const std::string& reason) {
        int status = 0;
        const auto j = h.post("/api/v1/bundles", body, status);
        CHECK(status == 403);
        CHECK(j.value("error", nlohmann::json::object()).value("reason", "") == reason);
        CHECK(h.calls.empty());
    };
    SECTION("the minting account does not hold the pair") {
        check_refused("minter_grant_missing");
    }
    SECTION("the minting account is removed though its grant survives") {
        REQUIRE(r.rbac.assign_role({"user", "mina", "BundleExec"}).has_value());
        REQUIRE(r.auth_mgr.remove_user("mina"));
        check_refused("minter_account_inactive");
    }
    SECTION("the minting account's grants cannot be read: a retryable 503, nothing is sent") {
        REQUIRE(r.rbac.assign_role({"user", "mina", "BundleExec"}).has_value());
        yuzu::test::SqlFault fault{
            r.pool, "ALTER TABLE rbac_store.principal_roles RENAME TO principal_roles_gone",
            "ALTER TABLE rbac_store.principal_roles_gone RENAME TO principal_roles"};
        fault.arm();
        int status = 0;
        const auto j = h.post("/api/v1/bundles", body, status);
        CHECK(status == 503);
        const auto error = j.value("error", nlohmann::json::object());
        CHECK(error.value("retry_after_ms", 0) == 5000);
        CHECK_FALSE(error.contains("permission"));
        CHECK(h.calls.empty());
    }
    SECTION("the refusal on the minting account comes before any four-eyes decision") {
        // A dry run that refuses every step as a four-eyes gate would. It must never be asked:
        // the answer names the minting account, not second_person_required.
        h.real_authorizer = [](const yuzu::server::DispatchCaller&, std::string_view,
                               std::string_view)
            -> std::expected<yuzu::server::CommandCapability, yuzu::server::detail::DispatchDenial> {
            return std::unexpected(yuzu::server::detail::DispatchDenial{
                yuzu::server::detail::DispatchDenialReason::SecondPersonRequired, "Execution",
                yuzu::server::authz::Operation::Execute});
        };
        REQUIRE(r.rbac.assign_role({"user", "mina", "BundleExec"}).has_value());
        REQUIRE(r.auth_mgr.remove_user("mina"));
        check_refused("minter_account_inactive");
        CHECK(h.authorized.empty());
    }
    SECTION("control: an active minting account that holds it is admitted and the step is sent") {
        REQUIRE(r.rbac.assign_role({"user", "mina", "BundleExec"}).has_value());
        int status = 0;
        h.post("/api/v1/bundles", body, status);
        CHECK(status == 202);
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0].agent_ids == std::vector<std::string>{"a1"});
        CHECK(reach_reads >= 1);
        CHECK(reach == std::unordered_set<std::string>{"a1", "a2"}); // service A, not b1
    }
    SECTION("the dispatch reach alone holds the bundle when the minter does not hold the pair") {
        h.real_scoped_gate = {};
        int status = 0;
        h.post("/api/v1/bundles", body, status);
        CHECK(status == 202); // the bundle is accepted; no step leaves
        CHECK(reach_reads >= 1);
        REQUIRE(reach.has_value());
        CHECK(reach->empty());
        CHECK(h.calls.empty());
    }
}

TEST_CASE("POST /api/v1/bundles: the dry run answers the two four-eyes reasons by cause, the "
          "unreadable-state one retryable with retry_after_ms 5000, and sends nothing",
          "[pg][bundle][rest][four_eyes]") {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    struct Row {
        Reason reason;
        int status;
        const char* token;
        bool retryable;
    };
    const Row rows[] = {
        {Reason::SecondPersonRequired, 403, "second_person_required", false},
        {Reason::FourEyesStateUnknown, 500, "four_eyes_state_unknown", true},
    };
    for (const auto& row : rows) {
        INFO(row.token);
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        BundleHarness h(pool);
        h.real_authorizer = [&row](const yuzu::server::DispatchCaller&, std::string_view,
                                   std::string_view)
            -> std::expected<yuzu::server::CommandCapability, yuzu::server::detail::DispatchDenial> {
            return std::unexpected(yuzu::server::detail::DispatchDenial{
                row.reason, "Execution", yuzu::server::authz::Operation::Execute});
        };
        int status = 0;
        const auto j = h.post(
            "/api/v1/bundles",
            R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
        CHECK(status == row.status);
        REQUIRE(j.contains("error"));
        CHECK(j["error"]["reason"] == row.token);
        if (row.retryable)
            CHECK(j["error"]["retry_after_ms"] == 5000);
        else
            CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK_FALSE(j["error"].contains("permission"));
        CHECK(h.calls.empty());
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].verb == "bundle.dispatch");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].detail.find(std::string("reason=") + row.token) != std::string::npos);
    }
}

TEST_CASE("POST /api/v1/bundles: while four-eyes is enforcing, a three-step bundle whose third "
          "step changes a device is refused whole and sends nothing for steps one and two "
          "(four-eyes P2)",
          "[pg][bundle][rest][four_eyes]") {
    using yuzu::server::FourEyesMode;
    const std::string body =
        R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"},)"
        R"({"plugin":"network_diag","action":"connections"},)"
        R"({"plugin":"content_dist","action":"stage"}]})";
    const auto authorizer = [](FourEyesMode mode) {
        return
            [mode](const yuzu::server::DispatchCaller& caller, std::string_view plugin,
                   std::string_view action) -> std::expected<yuzu::server::CommandCapability,
                                                             yuzu::server::detail::DispatchDenial> {
                static const yuzu::server::CommandCapabilityRegistry registry{
                    YUZU_ALL_CAPABILITY_FRAGMENTS};
                // The real chokepoint decision, every grant held: only four-eyes can refuse.
                return yuzu::server::detail::classify_and_authorize_dispatch(
                    registry, caller, plugin, action,
                    [](std::string_view, std::string_view, yuzu::server::authz::Operation) {
                        return true;
                    },
                    nullptr, mode);
            };
    };
    SECTION("enforcing: 403 second_person_required, nothing sent") {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        BundleHarness h(pool);
        h.real_authorizer = authorizer(FourEyesMode::Enforcing);
        int status = 0;
        const auto j = h.post("/api/v1/bundles", body, status);
        CHECK(status == 403);
        REQUIRE(j.contains("error"));
        CHECK(j["error"]["reason"] == "second_person_required");
        CHECK(h.calls.empty());
    }
    SECTION("not enforcing: the same bundle sends all three steps") {
        YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        BundleHarness h(pool);
        h.real_authorizer = authorizer(FourEyesMode::NotEnforcing);
        int status = 0;
        h.post("/api/v1/bundles", body, status);
        CHECK(status == 202);
        CHECK(h.calls.size() == 3);
    }
}

TEST_CASE("POST /api/v1/bundles denies an out-of-scope target agent, no dispatch (K-R6-01)",
          "[pg][bundle][rest][scope]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    h.scope_allow = false; // the per-target scoped gate denies this agent
    int status = 0;
    auto j = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-B","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
    CHECK(status == 403);                        // denied by the scoped gate
    CHECK(h.last_scoped_agent == "agent-B");     // scoped on the PARSED target
    CHECK(h.calls.empty());                      // never dispatched
    (void)j;
}

TEST_CASE("POST /api/v1/bundles fails CLOSED (500) when the scope gate is unwired (K-R6-01/B4)",
          "[pg][bundle][rest][scope]") {
    // Register the route WITHOUT scoped_perm_fn (genuinely unwired) -> the route
    // must 500 and NEVER dispatch, never falling back to a global gate.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool, /*with_dispatch=*/true, /*with_scope=*/false);
    int status = 0;
    h.post("/api/v1/bundles",
           R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
    CHECK(status == 500);       // "scope gate not configured", not a silent global fallback
    CHECK(h.calls.empty());     // never dispatched
}

TEST_CASE("POST /api/v1/bundles: the derived VisibleSet is a SECOND, independent confinement "
          "check even when scoped_perm_fn admits the target (Gate-3-architect-F1)",
          "[pg][bundle][rest][scope]") {
    // scoped_perm_fn (the PRIMARY gate) admits agent-B, but the derived
    // exec_visible excludes it -- proving the orchestrator adapter's in_scope
    // check is a real, independent enforcement point (defense-in-depth to
    // match the MCP execute_bundle twin), not decorative plumbing.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    h.scope_allow = true; // primary gate would admit
    h.exec_visible_override = std::unordered_set<std::string>{"agent-other"}; // agent-B NOT in it
    int status = 0;
    auto j = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-B","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
    CHECK(status == 202);       // the handler still accepts (async correlation id minted)
    CHECK(h.calls.empty());    // but the adapter refused to reach command_dispatch_fn
    (void)j;
}

TEST_CASE("POST /api/v1/bundles: an unfiltered (nullopt) VisibleSet still dispatches normally "
          "(Gate-3-architect-F1 non-regression)",
          "[pg][bundle][rest][scope]") {
    // A wired callback ANSWERING nullopt: a genuine global administrator, whose
    // full-fleet reach is their actual authority rather than a bypass.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool); // exec_visible_override defaults to nullopt (unfiltered)
    int status = 0;
    h.post("/api/v1/bundles",
           R"({"agent_id":"agent-B","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
    CHECK(status == 202);
    REQUIRE(h.calls.size() == 1);
    CHECK(h.calls[0].agent_ids == std::vector<std::string>{"agent-B"});
}

TEST_CASE("POST /api/v1/bundles: an UNWIRED ExecVisibleFn fails CLOSED, it does not fall back to "
          "unfiltered",
          "[pg][bundle][rest][scope][fail-closed][1788]") {
    // This case previously asserted the OPPOSITE, and asserting it is how the
    // defect held: the route's fallback was `VisibleSet{}`, which
    // default-constructs the optional to NULLOPT — i.e. UNFILTERED — so a
    // deployment that never wired the derivation silently lost the whole
    // defense-in-depth layer while a green test said the behaviour was intended.
    //
    // ADR-0033 §1 is explicit that the two states are not interchangeable:
    // nullopt means unfiltered, a present-empty set means deny-all, and a
    // MISSING derivation must never be read as "no filter applies". Every
    // sibling confined surface (dashboard execute, MCP execute_instruction /
    // execute_bundle) already substituted present-empty here; this route was
    // the one that inverted it.
    //
    // The per-target scoped_perm_fn gate is left ADMITTING on purpose, so the
    // only thing that can refuse this dispatch is the fallback under test.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool, /*with_dispatch=*/true, /*with_scope=*/true, /*with_exec_visible=*/false);
    h.scope_allow = true;
    int status = 0;
    h.post("/api/v1/bundles",
           R"({"agent_id":"agent-B","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
    CHECK(status == 202);   // handler still mints the async correlation id
    CHECK(h.calls.empty()); // THE assertion: deny-all, so nothing was reached
}

TEST_CASE("GET /api/v1/bundles/{id} collates the responses", "[pg][bundle][rest]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto disp = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"},{"plugin":"os_info","action":"os_name"}]})",
        status);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();

    // Before responses: complete=false.
    auto a0 = h.get("/api/v1/bundles/" + exec_id, status);
    REQUIRE(status == 200);
    CHECK(a0["data"]["complete"] == false);

    h.put_response(exec_id, "cmd-os_info-os_name", 1, "os_name|Win");
    h.put_response(exec_id, "cmd-os_info-uptime", 1, "up 3d");

    auto a1 = h.get("/api/v1/bundles/" + exec_id, status);
    REQUIRE(status == 200);
    auto data = a1["data"];
    CHECK(data["complete"] == true);
    CHECK(data["received"] == 2);
    REQUIRE(data["steps"].size() == 2);
    CHECK(data["steps"][0]["action"] == "uptime"); // request order
    CHECK(data["steps"][0]["output"] == "up 3d");
}

TEST_CASE("GET collate is 404 for a non-owner (IDOR guard)", "[pg][bundle][rest]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto disp = h.post("/api/v1/bundles",
                       R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})",
                       status);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();

    // Collate as a different, non-admin principal → 404 (same as not-found).
    h.principal = "mallory";
    h.is_admin = false;
    h.get("/api/v1/bundles/" + exec_id, status);
    CHECK(status == 404);

    // Owner still gets it.
    h.principal = "alice";
    h.is_admin = true;
    h.get("/api/v1/bundles/" + exec_id, status);
    CHECK(status == 200);
}

TEST_CASE("POST /api/v1/bundles validation 400s", "[pg][bundle][rest][unhappy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    h.post("/api/v1/bundles", "not json", status);
    CHECK(status == 400);
    h.post("/api/v1/bundles", R"({"steps":[{"plugin":"p","action":"a"}]})", status); // no agent_id
    CHECK(status == 400);
    h.post("/api/v1/bundles", R"({"agent_id":"a","steps":[]})", status); // empty steps
    CHECK(status == 400);
    h.post("/api/v1/bundles", R"({"agent_id":"a","steps":[{"plugin":"p p","action":"a"}]})",
           status); // unsafe identifier
    CHECK(status == 400);
}

TEST_CASE("bundle routes 503 when dispatch is unwired", "[pg][bundle][rest][unhappy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool, /*with_dispatch=*/false);
    int status = 0;
    h.post("/api/v1/bundles",
           R"({"agent_id":"a","steps":[{"plugin":"os_info","action":"uptime"}]})", status);
    CHECK(status == 503);
}

TEST_CASE("REST collate surfaces dispatch_failed when a step reached no agent",
          "[pg][bundle][rest]") {
    // governance QE-S2: the dispatch-failed path through the HTTP wrapper.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    h.dispatch_sent = 0; // every step reaches 0 agents
    int status = 0;
    auto disp = h.post("/api/v1/bundles",
                       R"({"agent_id":"a","steps":[{"plugin":"os_info","action":"uptime"}]})",
                       status);
    REQUIRE(status == 202);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();

    auto a = h.get("/api/v1/bundles/" + exec_id, status);
    REQUIRE(status == 200);
    CHECK(a["data"]["complete"] == true); // dispatch-failed is terminal
    CHECK(a["data"]["received"] == 0);
    CHECK(a["data"]["succeeded"] == 0); // complete != success
    REQUIRE(a["data"]["steps"].size() == 1);
    CHECK(a["data"]["steps"][0]["state"] == "dispatch_failed");
}

TEST_CASE("REST collate tolerates non-UTF-8 plugin output (no 500)", "[pg][bundle][rest]") {
    // governance review #1593 blocker 1: a 0xff byte in plugin output must not
    // make aggregate_to_json's dump() throw → 500; collate must return 200.
    //
    // ADR-0039 addendum (Postgres cutover): TEXT columns require valid
    // server-encoding, unlike SQLite's permissive TEXT affinity — ResponseStore
    // sanitizes untrusted output/error_detail to U+FFFD (sanitize_utf8_strict,
    // utf8_sanitize.hpp) BEFORE the insert, so the row still LANDS (never
    // silently dropped by a fail-soft encoding rejection) — preserving, not
    // narrowing, the #1593 guarantee: the malformed-but-real result surfaces to
    // the operator, defanged.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto disp = h.post("/api/v1/bundles",
                       R"({"agent_id":"a","steps":[{"plugin":"files","action":"read"}]})", status);
    REQUIRE(status == 202);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();
    h.put_response(exec_id, "cmd-files-read", 1, std::string(1, '\xff') + "binary");
    auto a = h.get("/api/v1/bundles/" + exec_id, status);
    REQUIRE(status == 200); // NOT 500
    CHECK(a["data"]["complete"] == true);
    CHECK(a["data"]["steps"][0]["state"] == "responded"); // row present, not dropped
    // The 0xff byte is replaced with U+FFFD (EF BF BD); "binary" survives
    // untouched. The round-trip through nlohmann::json succeeding at all is
    // itself proof the stored bytes are valid UTF-8 (invalid input would have
    // thrown on dump/parse well before this assertion).
    const std::string output = a["data"]["steps"][0]["output"].get<std::string>();
    CHECK(output == "\xEF\xBF\xBD" "binary");
}

TEST_CASE("REST bundle routes are in the OpenAPI spec (A1 discoverability)", "[pg][bundle][rest]") {
    // governance review #1593 should-fix: REST surface must be machine-discoverable.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto spec = h.get("/api/v1/openapi.json", status);
    REQUIRE(status == 200);
    REQUIRE(spec.contains("paths"));
    CHECK(spec["paths"].contains("/bundles"));
    CHECK(spec["paths"]["/bundles"].contains("post"));
    CHECK(spec["paths"].contains("/bundles/{id}"));
    CHECK(spec["paths"]["/bundles/{id}"].contains("get"));
}

TEST_CASE("REST POST rejects empty agent_id", "[pg][bundle][rest][unhappy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    h.post("/api/v1/bundles", R"({"agent_id":"","steps":[{"plugin":"os_info","action":"uptime"}]})",
           status);
    CHECK(status == 400);
}

// #7811: the bundle's agent id reaches the scoped gate's denial audit and `target_id` on the
// per-step and `bundle.dispatch` rows, so an over-long or control-byte id is refused with a 400
// before the gate, any audit row and any dispatch. The gate admits every device, so a 400 with no
// gate call proves the id check runs first.
TEST_CASE("POST /api/v1/bundles: an unsafe agent id is a 400 before the scoped gate, any audit "
          "row or dispatch",
          "[pg][bundle][rest][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    const std::vector<std::string> bad = {std::string(257, 'a'), std::string("dev\0A", 5),
                                          "dev\r\nA", "dev\nA", "dev\tA"};
    for (const auto& id : bad) {
        INFO(id.substr(0, 16));
        int status = 0;
        auto j = h.post("/api/v1/bundles",
                        nlohmann::json{{"agent_id", id},
                                       {"steps", nlohmann::json::array(
                                                     {{{"plugin", "os_info"}, {"action", "uptime"}}})}}
                            .dump(),
                        status);
        CHECK(status == 400);
        REQUIRE(j.is_object());
        CHECK(j["error"]["message"] == "Invalid device id.");
    }
    CHECK(h.last_scoped_agent.empty()); // the scoped gate was never asked
    CHECK(h.calls.empty());
    CHECK(h.audits.empty());

    // A 256-byte printable id is safe and reaches the scoped gate.
    int status = 0;
    h.post("/api/v1/bundles",
           nlohmann::json{{"agent_id", std::string(256, 'a')},
                          {"steps", nlohmann::json::array({{{"plugin", "os_info"}, {"action", "uptime"}}})}}
               .dump(),
           status);
    CHECK(h.last_scoped_agent.size() == 256);
}

// ═══════════════════════════════════════════════════════════════════════════
// json-dump-depth-guard fix (#2437-class): nlohmann::json::dump() is
// unboundedly recursive. The REST handler's OWN guard checks the RAW body
// as a whole BEFORE any parse - this test's deep structure sits in a decoy
// top-level field, deliberately NOT inside "steps", so it isolates THIS
// guard from validate_bundle_steps's own independent depth check
// (bundle_service.cpp, covered directly in test_bundle_service.cpp): with
// only this route-level guard removed, "steps" itself stays shallow and
// valid, so the request would proceed all the way to a real dispatch rather
// than being caught a second time downstream. depth 40 is trivially safe to
// build/dump directly in this test process; the real attack depth this
// guard exists for is many orders of magnitude higher (~100,000 levels).
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("POST /api/v1/bundles: a body nested past the depth limit is rejected "
          "before dispatch",
          "[pg][bundle][rest][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    const std::string deep_array = std::string(40, '[') + std::string(40, ']');
    const std::string body =
        R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}],"junk":)" +
        deep_array + "}";
    h.post("/api/v1/bundles", body, status);
    CHECK(status == 400);
    CHECK(h.calls.empty()); // never reached command_dispatch_fn
}

TEST_CASE("GET /api/v1/bundles/{id}: a Forensics step's output follows the caller's Forensics tier "
          "(#4990)",
          "[pg][bundle][rest][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto disp = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-1","steps":[{"plugin":"browser_inventory","action":"profiles"},{"plugin":"os_info","action":"uptime"}]})",
        status);
    REQUIRE(status == 202);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();
    h.put_response(exec_id, "cmd-browser_inventory-profiles", 1, "marker-4990-rest-bundle",
                   yuzu::server::test::kForensicsPlugin);
    h.put_response(exec_id, "cmd-os_info-uptime", 1, "up 3d", "os_info");

    SECTION("a dispatcher without Forensics:Read: the Forensics step shows no output") {
        h.forensics.viewer();
        auto a = h.get("/api/v1/bundles/" + exec_id, status);
        REQUIRE(status == 200);
        CHECK(a["data"]["steps"][0]["output"] == "");
        CHECK(a["data"]["steps"][1]["output"] == "up 3d");
        CHECK(a["data"]["received"] == 1);
    }
    SECTION("a holder sees the output") {
        h.forensics.admin();
        auto a = h.get("/api/v1/bundles/" + exec_id, status);
        REQUIRE(status == 200);
        CHECK(a["data"]["steps"][0]["output"] == "marker-4990-rest-bundle");
        CHECK(a["data"]["steps"][1]["output"] == "up 3d");
    }
}

TEST_CASE("GET /api/v1/bundles/{id}: an Unknown Forensics decision is a retryable 503, not a hidden step "
          "(#4990)",
          "[pg][bundle][rest][forensics_tier]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto disp = h.post("/api/v1/bundles",
                       R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})",
                       status);
    REQUIRE(status == 202);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();
    h.put_response(exec_id, "cmd-os_info-uptime", 1, "up 3d", "os_info");

    h.forensics.unknown();
    auto refused = h.get("/api/v1/bundles/" + exec_id, status);
    REQUIRE(status == 503);
    CHECK(refused["error"]["retry_after_ms"] == 5000);
    CHECK(refused.dump().find("up 3d") == std::string::npos);

    h.forensics.viewer(); // control: a Denied decision collates the ordinary step
    auto ok = h.get("/api/v1/bundles/" + exec_id, status);
    CHECK(status == 200);
    CHECK(ok["data"]["steps"][0]["output"] == "up 3d");
}

// ── #4990: bundle collation audits a served Forensics step (surface=bundle) ─────────────────────

namespace {

std::vector<AuditRow> forensics_audit_rows(const std::vector<AuditRow>& a) {
    std::vector<AuditRow> out;
    for (const auto& r : a)
        if (r.verb == "response.forensics.read")
            out.push_back(r);
    return out;
}

/// Dispatch a two-step bundle (one Forensics step, one ordinary step) and store both responses.
std::string forensics_bundle(BundleHarness& h) {
    int status = 0;
    auto disp = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-1","steps":[{"plugin":"browser_inventory","action":"profiles"},{"plugin":"os_info","action":"uptime"}]})",
        status);
    REQUIRE(status == 202);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();
    h.put_response(exec_id, "cmd-browser_inventory-profiles", 1, "marker-4990-rest-audit",
                   yuzu::server::test::kForensicsPlugin);
    h.put_response(exec_id, "cmd-os_info-uptime", 1, "up 3d", "os_info");
    return exec_id;
}

} // namespace

TEST_CASE("GET /api/v1/bundles/{id}: serving a Forensics step writes exactly one "
          "response.forensics.read row with surface=bundle (#4990)",
          "[pg][bundle][rest][forensics_tier][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    const auto exec_id = forensics_bundle(h);
    int status = 0;

    SECTION("a holder gets the output and exactly one audit row") {
        h.forensics.admin();
        h.audits.clear();
        auto a = h.get("/api/v1/bundles/" + exec_id, status);
        REQUIRE(status == 200);
        CHECK(a["data"]["steps"][0]["output"] == "marker-4990-rest-audit");
        const auto rows = forensics_audit_rows(h.audits);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "success");
        CHECK(rows[0].type == "Execution");
        CHECK(rows[0].id == exec_id);
        CHECK(rows[0].detail == "forensics_rows=1 plugins=browser_inventory surface=bundle");
    }
    SECTION("a non-holder gets no Forensics output and no audit row") {
        h.forensics.viewer();
        h.audits.clear();
        auto a = h.get("/api/v1/bundles/" + exec_id, status);
        REQUIRE(status == 200);
        CHECK(a["data"]["steps"][0]["output"] == "");
        CHECK(a["data"]["steps"][1]["output"] == "up 3d");
        CHECK(forensics_audit_rows(h.audits).empty());
    }
    SECTION("a failed audit write is a 503 with Sec-Audit-Failed and no output") {
        h.forensics.admin();
        h.fail_audit_verb = "response.forensics.read";
        auto res = h.sink.dispatch("GET", "/api/v1/bundles/" + exec_id, "");
        REQUIRE(res != nullptr);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(res->body.find("marker-4990-rest-audit") == std::string::npos);
        CHECK(res->body.find("up 3d") == std::string::npos);
    }
    SECTION("a failed audit write does not refuse a collation that served no Forensics output") {
        h.forensics.viewer();
        h.fail_audit_verb = "response.forensics.read";
        auto a = h.get("/api/v1/bundles/" + exec_id, status);
        CHECK(status == 200);
        CHECK(a["data"]["steps"][1]["output"] == "up 3d");
    }
}

TEST_CASE("GET /api/v1/bundles/{id}: a bundle with no Forensics step writes no "
          "response.forensics.read row (#4990)",
          "[pg][bundle][rest][forensics_tier][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto disp = h.post("/api/v1/bundles",
                       R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})",
                       status);
    REQUIRE(status == 202);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();
    h.put_response(exec_id, "cmd-os_info-uptime", 1, "up 3d", "os_info");

    h.forensics.admin();
    h.audits.clear();
    auto a = h.get("/api/v1/bundles/" + exec_id, status);
    REQUIRE(status == 200);
    CHECK(a["data"]["steps"][0]["output"] == "up 3d");
    CHECK(forensics_audit_rows(h.audits).empty());
    CHECK(has_audit(h.audits, "bundle.collate", "Execution")); // the ordinary row is unchanged
}

TEST_CASE("GET /api/v1/bundles/{id}: a Forensics step with no response yet writes no row (#4990)",
          "[pg][bundle][rest][forensics_tier][audit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    int status = 0;
    auto disp = h.post(
        "/api/v1/bundles",
        R"({"agent_id":"agent-1","steps":[{"plugin":"browser_inventory","action":"profiles"}]})",
        status);
    REQUIRE(status == 202);
    auto exec_id = disp["data"]["bundle_id"].get<std::string>();
    h.forensics.admin();
    h.audits.clear();
    auto a = h.get("/api/v1/bundles/" + exec_id, status);
    REQUIRE(status == 200);
    CHECK(a["data"]["steps"][0]["state"] == "pending");
    CHECK(forensics_audit_rows(h.audits).empty()); // nothing was served, so nothing is audited
}

// sg10 / UP-1: a step whose params key the agent would truncate is a 400, audited and counted, and
// nothing is dispatched.
TEST_CASE("POST /api/v1/bundles: a step params key with a NUL or control byte is refused 400, audited "
          "and counted (sg10)",
          "[pg][bundle][rest][sg10]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    for (const char* key : {"targets\\u0000x", "a\\u0007b"}) {
        int status = 0;
        h.audits.clear();
        (void)h.post("/api/v1/bundles",
                     std::string(R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime",)") +
                         R"("params":{")" + key + R"(":"h"}}]})",
                     status);
        CHECK(status == 400);
        bool saw = false;
        for (const auto& a : h.audits)
            if (a.verb == "bundle.dispatch" && a.result == "denied" &&
                a.detail == "reason=param_key_invalid")
                saw = true;
        CHECK(saw);
    }
    CHECK(h.calls.empty());
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "bundle"}, {"reason", "param_key_invalid"}})
              .value() == 2.0);
}

// #7815: both bundle routes resolve the caller again for the principal they dispatch or collate
// as; when that yields nothing they stop, and never carry on as an empty principal.
TEST_CASE("bundle routes stop when the caller no longer resolves", "[pg][bundle][rest][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BundleHarness h(pool);
    const char* body = R"({"agent_id":"agent-1","steps":[{"plugin":"os_info","action":"uptime"}]})";
    int status = 0;
    const auto exec_id =
        h.post("/api/v1/bundles", body, status)["data"]["bundle_id"].get<std::string>();
    REQUIRE(status == 202);
    h.calls.clear();

    h.auth_calls = 0;
    h.auth_live_calls =
        1; // the POST route's first look-up resolves; the one it dispatches as does not
    (void)h.post("/api/v1/bundles", body, status);
    CHECK(h.auth_calls == 2);
    CHECK(status == 401);
    CHECK(h.calls.empty());

    h.auth_calls = 0;
    h.auth_live_calls = 0;
    (void)h.get("/api/v1/bundles/" + exec_id, status);
    CHECK(h.auth_calls == 1);
    CHECK(status == 401);
}
