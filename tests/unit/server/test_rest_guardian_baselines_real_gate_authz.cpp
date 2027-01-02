/**
 * test_rest_guardian_baselines_real_gate_authz.cpp -- GET /api/v1/guaranteed-state/baselines and
 * GET /api/v1/guaranteed-state/baselines/{baseline_id} over the REAL AuthRoutes gates, a real
 * Postgres RbacStore, ManagementGroupStore, ApiTokenStore, TagStore, GuaranteedStateStore,
 * BaselineStore and AuditStore.
 *
 * Why a separate file and not RestGsHarness in test_rest_guaranteed_state.cpp: that harness
 * stands a stub `perm_fn` ("grants unless grant_perms is off") and a stub session in front of
 * these routes, so it cannot show that a management-group-confined caller is refused, which
 * denial row is written, or that a service-scoped token's 403 names no permission that would
 * not admit it. Pattern: test_guardian_guard_page_real_gate_authz.cpp.
 *
 * Disclosed fake: the audit SEAM only (`audit_fn` persists to the real AuditStore, or reports a
 * failed persist when `audit_ok` is false). The gates, session resolution, stores and handlers
 * are real.
 *
 * The routes' posture (ruled): GLOBAL `GuaranteedState:Read` only. A Baseline is fleet-wide
 * configuration and its detail carries a per-device verdict census, so a caller whose Read is
 * only through a management group is refused (it is NOT admit-then-filter), a service-scoped
 * token is refused, and the detail read (not the list) writes `guaranteed_state.baseline.view`.
 */

#include "audit_store.hpp"
#include <yuzu/server/auth.hpp>
#include "auth_routes.hpp"
#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_api_local.hpp"
#include "pg/pg_pool.hpp"
#include "rest_api_v1.hpp"
#include "tag_store.hpp"
#include "test_response_execution_authz_pg_helper.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <initializer_list>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;
using nlohmann::json;

namespace {

yuzu::test::PgTestTemplate bl_rest_tpl{"s3_baseline_rest_authz", [](const std::string& dsn) {
    pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    RbacStore rbac{pool};
    GuaranteedStateStore gs{pool};
    BaselineStore baselines{pool};
    TagStore tags{pool};
    AuditStore audit{pool};
    if (!rbac.is_open() || !gs.is_open() || !baselines.is_open() || !tags.is_open() ||
        !audit.is_open())
        throw std::runtime_error("s3_baseline_rest_authz template: a store failed to migrate");
}};

constexpr const char* kRuleId = "g-bl-rest";
constexpr const char* kBaselineId = "a1b2c3d4e5f6";
constexpr const char* kBaselineName = "BASELINE-NAME-MARKER-REST";
constexpr const char* kRuleName = "RULE-NAME-MARKER-REST";
constexpr const char* kSpecMarker = "SPEC-MARKER-REST";
constexpr const char* kYamlMarker = "YAML-MARKER-REST";
constexpr const char* kEventMarker = "EVENT-MARKER-REST";

struct Rig {
    yuzu::test::ResponseExecutionAuthzPgRig rig;
    GuaranteedStateStore gs;
    BaselineStore baselines;
    TagStore tags;
    pg::PgPool audit_pool;
    AuditStore audit_store;
    std::unique_ptr<AuthRoutes> auth;
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink; // declared AFTER the route owner it registers

    bool audit_ok{true}; // false models a sink that cannot persist

    explicit Rig(const std::string& dsn)
        : rig{dsn}, gs{rig.pool}, baselines{rig.pool}, tags{rig.pool},
          audit_pool{{.conninfo = dsn, .size = 2}}, audit_store{audit_pool} {
        REQUIRE(gs.is_open());
        REQUIRE(baselines.is_open());
        REQUIRE(tags.is_open());
        REQUIRE(audit_store.is_open());

        // gary: GLOBAL Read. bob: Read only through his management group (and a legacy admin
        // role, which RBAC enforcement ignores). dave: nothing.
        REQUIRE(rig.rbac.create_role({"BaselineReaderRest", "", false, 0}).has_value());
        REQUIRE(rig.rbac.set_permission({"BaselineReaderRest", "GuaranteedState", "Read", "allow"})
                    .has_value());
        REQUIRE(rig.rbac.assign_role({"user", "gary", "BaselineReaderRest"}).has_value());
        REQUIRE(rig.mgmt.assign_role({rig.bob_group, "user", "bob", "BaselineReaderRest"})
                    .has_value());
        for (const char* u : {"gary", "dave"})
            REQUIRE(rig.auth_mgr.upsert_user(u, "correct-horse-battery-staple", auth::Role::user));

        auth = std::make_unique<AuthRoutes>(rig.cfg, rig.auth_mgr, &rig.rbac, rig.api_tokens.get(),
                                            &audit_store, &rig.mgmt, &tags, nullptr, rig.oidc_mu,
                                            rig.oidc_provider);
        seed();
        register_routes();
    }

    void register_routes() {
        auto auth_fn = [this](const httplib::Request& req,
                              httplib::Response& res) -> std::optional<auth::Session> {
            return auth->require_auth(req, res);
        };
        // Production's perm_fn is exactly `require_permission` (server.cpp).
        auto perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            return auth->require_permission(req, res, type, op);
        };
        auto audit_fn = [this](const httplib::Request& req, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            if (!audit_ok)
                return false;
            httplib::Response scratch;
            auto session = auth->require_auth(req, scratch);
            AuditEvent ev;
            ev.principal = session ? session->username : std::string{};
            ev.action = action;
            ev.result = result;
            ev.target_type = target_type;
            ev.target_id = target_id;
            ev.detail = detail;
            return audit_store.log(ev);
        };
        std::shared_ptr<const GuardianApi> guardian_api =
            make_local_guardian_api(&gs, &baselines, [] {
                return std::optional{std::vector<std::string>{}};
            });
        api.register_routes(sink, auth_fn, perm_fn, audit_fn, &rig.rbac, &rig.mgmt,
                            /*token_store=*/nullptr, /*quarantine_store=*/nullptr,
                            /*response_store=*/nullptr, /*instruction_store=*/nullptr,
                            /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr,
                            /*approval_manager=*/nullptr, &tags, &audit_store,
                            /*tag_push_fn=*/{}, /*inventory_store=*/nullptr,
                            /*product_pack_store=*/nullptr, /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr, /*license_store=*/nullptr, &gs,
                            /*metrics_registry=*/nullptr, /*session_revoke_fn=*/{},
                            /*execution_event_bus=*/nullptr, /*result_set_store=*/nullptr,
                            /*command_dispatch_fn=*/{}, /*step_up_fn=*/{},
                            /*guardian_push_fn=*/{}, /*dex_perf_fn=*/{}, /*network_api=*/nullptr,
                            /*lockout_clear_fn=*/{}, &baselines, /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr, /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr, /*access_review_store=*/nullptr,
                            /*auth_db=*/nullptr, /*directory_sync=*/nullptr,
                            /*stream_budget=*/nullptr, /*exec_visible_fn=*/{},
                            /*list_read_fn=*/{}, /*fleet_read_fn=*/{}, /*agents_fn=*/{},
                            /*response_visible_set_fn=*/{}, /*verify_api=*/nullptr,
                            /*device_api=*/nullptr, /*dex_api=*/nullptr,
                            /*dex_perf_api=*/nullptr, guardian_api);
    }

    // One Guard carrying markers in its definition, one DEPLOYED Baseline delivering it, and one
    // event whose text must never reach a Baseline read.
    void seed() {
        GuaranteedStateRuleRow r;
        r.rule_id = kRuleId;
        r.name = kRuleName;
        r.yaml_source = std::string("apiVersion: yuzu.io/v1alpha1\n# ") + kYamlMarker + "\n";
        r.version = 1;
        r.enabled = true;
        r.enforcement_mode = "enforce";
        r.severity = "high";
        r.spec_json = std::string(R"({"spark":{"type":"registry-change","params":{}},)") +
                      R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM",)" +
                      R"("key":"SOFTWARE\\YuzuTest","value_name":"Flag","value_type":"REG_DWORD",)" +
                      R"("expected":")" + kSpecMarker + R"("}},"remediation":{"type":"alert-only"}})";
        r.created_at = "2026-06-05T12:00:00Z";
        r.updated_at = "2026-06-05T12:00:00Z";
        r.created_by = "alice";
        r.updated_by = "alice";
        REQUIRE(gs.create_rule(r));

        Baseline b;
        b.baseline_id = kBaselineId;
        b.name = kBaselineName;
        b.lifecycle = kBaselineDeployed;
        b.deployed_snapshot = std::string("[\"") + kRuleId + "\"]";
        REQUIRE(baselines.create_baseline(b));
        REQUIRE(baselines.set_members(kBaselineId, {kRuleId}));

        GuaranteedStateEventRow e;
        e.event_id = "e1";
        e.rule_id = kRuleId;
        e.agent_id = "bob-agent";
        e.event_type = "drift.detected";
        e.severity = "info";
        e.detail_json = std::string("{\"note\":\"") + kEventMarker + "\"}";
        e.timestamp = "2026-09-01T00:00:00Z";
        e.agent_ns = yuzu::test::iso8601_to_ns(e.timestamp);
        REQUIRE(gs.insert_event(e).has_value());
    }

    std::string mint(const std::string& user, const std::string& service = {}) {
        const auto expires = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count() +
                             3600;
        auto t = rig.api_tokens->create_token("s3-baseline-rest", user, expires, service);
        REQUIRE(t.has_value());
        return *t;
    }

    struct Resp {
        int status{0};
        std::string body;
        bool audit_failed_header{false}; // `Sec-Audit-Failed: true` present
    };
    Resp get(const std::string& token, const std::string& path) {
        std::unordered_map<std::string, std::string> hdrs;
        if (!token.empty())
            hdrs = {{"Authorization", "Bearer " + token}};
        auto res = sink.dispatch("GET", path, {}, "application/json", hdrs);
        REQUIRE(res);
        return {res->status, res->body, res->get_header_value("Sec-Audit-Failed") == "true"};
    }
    Resp list(const std::string& token) { return get(token, "/api/v1/guaranteed-state/baselines"); }
    Resp detail(const std::string& token, const std::string& id = kBaselineId) {
        return get(token, "/api/v1/guaranteed-state/baselines/" + id);
    }

    std::vector<AuditEvent> audit_rows(const std::string& action) {
        std::vector<AuditEvent> out;
        AuditQuery q;
        q.action = action;
        q.limit = 1000;
        auto rows = audit_store.query(q);
        REQUIRE(rows.has_value());
        for (const auto& row : *rows)
            if (row.action == action)
                out.push_back(row);
        return out;
    }
};

bool has_none_of(const std::string& body, std::initializer_list<const char*> needles) {
    return std::none_of(needles.begin(), needles.end(),
                        [&](const char* n) { return body.find(n) != std::string::npos; });
}

} // namespace

TEST_CASE("baseline REST: a global Read caller gets the list and the detail",
          "[guardian][baseline_rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_rest_tpl);
    Rig r{db.dsn()};
    const auto gary = r.mint("gary");

    auto l = r.list(gary);
    REQUIRE(l.status == 200);
    const json lj = json::parse(l.body);
    REQUIRE(lj["data"].size() == 1);
    CHECK(lj["data"][0]["baseline_id"] == kBaselineId);
    CHECK(lj["data"][0]["name"] == kBaselineName);
    CHECK(lj["pagination"]["truncated"] == false);
    // The list is configuration only and is not audited.
    CHECK(r.audit_rows("guaranteed_state.baseline.view").empty());

    auto d = r.detail(gary);
    REQUIRE(d.status == 200);
    const json dj = json::parse(d.body);
    CHECK(dj["data"]["baseline_id"] == kBaselineId);
    CHECK(dj["data"]["census_basis"] == "raw");
    REQUIRE(dj["data"]["members"].size() == 1);
    CHECK(dj["data"]["members"][0]["rule_id"] == kRuleId);
    // The detail names the member and its census, never the rule's definition or an event.
    CHECK(has_none_of(d.body, {kSpecMarker, kYamlMarker, kEventMarker, "spec_json", "yaml_source",
                               "detail_json", "bob-agent"}));
    CHECK(has_none_of(l.body, {kRuleName, kSpecMarker, kYamlMarker, kEventMarker}));

    auto rows = r.audit_rows("guaranteed_state.baseline.view");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].principal == "gary");
    CHECK(rows[0].result == "success");
    CHECK(rows[0].target_type == "GuaranteedState");
    CHECK(rows[0].target_id == kBaselineId);
}

// A caller whose Read is only through a management group is REFUSED, not filtered: the census
// names every device's verdicts and a Baseline is fleet-wide configuration.
TEST_CASE("baseline REST: a group-confined Read caller is refused on both routes",
          "[guardian][baseline_rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_rest_tpl);
    Rig r{db.dsn()};
    const auto bob = r.mint("bob");

    // Positive control: bob's group grant is REAL (the role reaches his group's device) and is
    // NOT global, so the refusals below are the confinement rule and not a missing grant.
    REQUIRE(r.rig.rbac.check_scoped_permission("bob", "GuaranteedState", "Read", "bob-agent",
                                               &r.rig.mgmt));
    REQUIRE_FALSE(r.rig.rbac.check_permission("bob", "GuaranteedState", "Read"));
    REQUIRE(r.rig.rbac.check_permission("gary", "GuaranteedState", "Read"));

    for (const auto& res : {r.list(bob), r.detail(bob)}) {
        CHECK(res.status == 403);
        CHECK(has_none_of(res.body, {kBaselineName, kRuleName, kBaselineId, "members"}));
    }
    CHECK(r.audit_rows("guaranteed_state.baseline.view").empty());
    CHECK(r.audit_rows("auth.permission_required").size() == 2);
}

TEST_CASE("baseline REST: no grant at all is a 403 with a denial row and no view row",
          "[guardian][baseline_rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_rest_tpl);
    Rig r{db.dsn()};
    const auto dave = r.mint("dave");

    CHECK(r.list(dave).status == 403);
    auto res = r.detail(dave);
    CHECK(res.status == 403);
    CHECK(has_none_of(res.body, {kBaselineName, kRuleName, "members"}));
    auto denied = r.audit_rows("auth.permission_required");
    REQUIRE(denied.size() == 2);
    CHECK(denied[0].principal == "dave");
    CHECK(denied[0].result == "denied");
    CHECK(r.audit_rows("guaranteed_state.baseline.view").empty());
}

// A service-scoped token is refused before the permission gate on both routes, with the
// fleet-wide denial row; its A4 body names no permission (Read would not admit it).
TEST_CASE("baseline REST: a service-scoped token is refused and its 403 names no permission",
          "[guardian][baseline_rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_rest_tpl);
    Rig r{db.dsn()};
    // gary holds a global Read grant: the token is refused anyway, because it is scoped.
    const auto scoped = r.mint("gary", "printers");

    auto l = r.list(scoped);
    auto d = r.detail(scoped);
    for (const auto& res : {l, d}) {
        CHECK(res.status == 403);
        const json body = json::parse(res.body, nullptr, /*allow_exceptions=*/false);
        REQUIRE(body.is_object());
        REQUIRE(body.contains("error"));
        CHECK(body["error"].contains("correlation_id"));
        CHECK_FALSE(body["error"].contains("permission"));
        CHECK(res.body.find("GuaranteedState:Read") == std::string::npos);
        CHECK(has_none_of(res.body, {kBaselineName, kRuleName, "members"}));
    }
    auto denied = r.audit_rows("guaranteed_state.baseline.read");
    REQUIRE(denied.size() == 2);
    for (const auto& row : denied) {
        CHECK(row.result == "denied");
        CHECK(row.target_type == "GuaranteedState");
    }
    // The detail denial names the id (it passed the shape check); the list denial names none.
    const bool one_names_id =
        (denied[0].target_id == kBaselineId) != (denied[1].target_id == kBaselineId);
    CHECK(one_names_id);
    CHECK(r.audit_rows("guaranteed_state.baseline.view").empty());
}

// The id segment is attacker-shaped (the route regex is `[^/]+`): a malformed one must never
// reach an audit row. The service-scoped refusal runs BEFORE the shape check, so its row exists
// and its target_id must be exactly empty.
TEST_CASE("baseline REST: a service-scoped token with a malformed id is refused 403 and its "
          "denial row carries an empty target_id",
          "[guardian][baseline_rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_rest_tpl);
    Rig r{db.dsn()};
    const auto scoped = r.mint("gary", "printers");

    auto res = r.detail(scoped, "A1B2%0AFAKE");
    CHECK(res.status == 403);
    auto denied = r.audit_rows("guaranteed_state.baseline.read");
    REQUIRE(denied.size() == 1);
    CHECK(denied[0].result == "denied");
    CHECK(denied[0].target_id.empty());
    CHECK(denied[0].target_type == "GuaranteedState");
    CHECK(r.audit_rows("guaranteed_state.baseline.view").empty());
}

TEST_CASE("baseline REST: the detail read fails closed when its audit row cannot persist",
          "[guardian][baseline_rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_rest_tpl);
    Rig r{db.dsn()};
    const auto gary = r.mint("gary");
    r.audit_ok = false;

    auto d = r.detail(gary);
    CHECK(d.status == 503);
    CHECK(d.audit_failed_header);
    CHECK(has_none_of(d.body, {kBaselineName, kRuleName, "members"}));

    // An unknown id is audited BEFORE the 404, so an audit outage never reveals existence.
    auto miss = r.detail(gary, "ffffffffffff");
    CHECK(miss.status == 503);
    CHECK(miss.audit_failed_header);

    // The list writes no row, so an audit outage does not touch it.
    auto l = r.list(gary);
    CHECK(l.status == 200);
    CHECK_FALSE(l.audit_failed_header);
}

TEST_CASE("baseline REST: an unknown id is a 404 audited as not_found, a malformed id a 400 with "
          "no audit row",
          "[guardian][baseline_rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_rest_tpl);
    Rig r{db.dsn()};
    const auto gary = r.mint("gary");

    auto miss = r.detail(gary, "ffffffffffff");
    CHECK(miss.status == 404);
    auto rows = r.audit_rows("guaranteed_state.baseline.view");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "not_found");
    CHECK(rows[0].target_id == "ffffffffffff");

    for (const char* bad : {"short", "A1B2C3D4E5F6", "a1b2c3d4e5f6a", "a1b2c3d4e5fg"}) {
        INFO(bad);
        auto res = r.detail(gary, bad);
        CHECK(res.status == 400);
    }
    // The 400s wrote nothing: still exactly the one not_found row.
    CHECK(r.audit_rows("guaranteed_state.baseline.view").size() == 1);
}

// RBAC off is a supported configuration: the Baseline routes answer exactly as the rules routes
// do for the same caller.
TEST_CASE("baseline REST: with RBAC off the Baseline routes behave like the rules routes",
          "[guardian][baseline_rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_rest_tpl);
    Rig r{db.dsn()};
    r.rig.rbac.set_rbac_enabled(false);

    for (const char* user : {"bob", "gary", "dave"}) {
        INFO(user);
        const auto token = r.mint(user);
        const auto rules = r.get(token, "/api/v1/guaranteed-state/rules");
        const auto bl = r.list(token);
        CHECK(bl.status == rules.status);
        const auto bl_detail = r.detail(token);
        CHECK(bl_detail.status == rules.status);
    }
    // And bob (a legacy administrator) is admitted.
    CHECK(r.detail(r.mint("bob")).status == 200);
}
