/**
 * test_rest_guardian_baseline_writes_real_gate_authz.cpp -- POST /api/v1/guaranteed-state/baselines
 * and PUT /api/v1/guaranteed-state/baselines/{baseline_id} over the REAL AuthRoutes gates, a real
 * Postgres RbacStore, ManagementGroupStore, ApiTokenStore, TagStore, GuaranteedStateStore,
 * BaselineStore and AuditStore.
 *
 * Why a separate file: test_rest_guardian_baseline_writes.cpp stands stub gates in front of the
 * routes, so it cannot show that a management-group-confined caller is refused, which denial row
 * is written, that a token's tier decides, or how an engine principal fares. Pattern:
 * test_rest_guardian_baselines_real_gate_authz.cpp.
 *
 * Disclosed fake: the audit SEAM only (`audit_fn` persists to the real AuditStore, or reports a
 * failed persist when `audit_ok` is false). The gates, session resolution, stores and handlers are
 * real; the MFA step-up function is left unwired (its chokepoint has its own tests).
 *
 * The routes' posture (ruled): GLOBAL `GuaranteedState:Write` only. A Baseline is fleet-wide
 * configuration, so a caller whose Write is only through a management group is refused (it is NOT
 * admit-then-filter), a service-scoped token is refused, and a token's tier must admit the write.
 */

#include "audit_store.hpp"
#include "auth_routes.hpp"
#include "baseline_store.hpp"
#include "engine_principal_store.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_api_local.hpp"
#include "pg/pg_pool.hpp"
#include "rest_api_v1.hpp"
#include "step_up_gate.hpp"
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

yuzu::test::PgTestTemplate bl_write_tpl{
    "s3_baseline_write_authz", [](const std::string& dsn) {
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        RbacStore rbac{pool};
        GuaranteedStateStore gs{pool};
        BaselineStore baselines{pool};
        TagStore tags{pool};
        AuditStore audit{pool};
        if (!rbac.is_open() || !gs.is_open() || !baselines.is_open() || !tags.is_open() ||
            !audit.is_open())
            throw std::runtime_error("s3_baseline_write_authz template: a store failed to migrate");
    }};

constexpr const char* kBaselines = "/api/v1/guaranteed-state/baselines";
constexpr const char* kRuleId = "g-bl-write";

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

        // gary: GLOBAL Write. bob: Write only through his management group. dave: nothing.
        REQUIRE(rig.rbac.create_role({"BaselineWriterRest", "", false, 0}).has_value());
        REQUIRE(rig.rbac.set_permission({"BaselineWriterRest", "GuaranteedState", "Write", "allow"})
                    .has_value());
        REQUIRE(rig.rbac.assign_role({"user", "gary", "BaselineWriterRest"}).has_value());
        REQUIRE(
            rig.mgmt.assign_role({rig.bob_group, "user", "bob", "BaselineWriterRest"}).has_value());
        // pete: GLOBAL Push only. dora: GLOBAL Delete only. Deploy and delete have a permission
        // each, and neither admits the other.
        REQUIRE(rig.rbac.create_role({"BaselinePusherRest", "", false, 0}).has_value());
        REQUIRE(rig.rbac.set_permission({"BaselinePusherRest", "GuaranteedState", "Push", "allow"})
                    .has_value());
        REQUIRE(rig.rbac.assign_role({"user", "pete", "BaselinePusherRest"}).has_value());
        REQUIRE(rig.rbac.create_role({"BaselineDeleterRest", "", false, 0}).has_value());
        REQUIRE(
            rig.rbac.set_permission({"BaselineDeleterRest", "GuaranteedState", "Delete", "allow"})
                .has_value());
        REQUIRE(rig.rbac.assign_role({"user", "dora", "BaselineDeleterRest"}).has_value());
        for (const char* u : {"gary", "dave"})
            REQUIRE(rig.auth_mgr.upsert_user(u, "correct-horse-battery-staple", auth::Role::user));

        auth = std::make_unique<AuthRoutes>(rig.cfg, rig.auth_mgr, &rig.rbac, rig.api_tokens.get(),
                                            &audit_store, &rig.mgmt, &tags, nullptr, rig.oidc_mu,
                                            rig.oidc_provider);
        seed();
        register_routes();
    }

    // The in-handler step-up as production wires it, for the one class of caller this rig can
    // judge without an MFA store: an engine principal is refused by the pure decision before any
    // store read, and every other caller is left to the (separately tested) MFA gate.
    StepUpFn step_up_fn() {
        return [](const httplib::Request& req, httplib::Response& res, const auth::Session& session,
                  const std::string&) -> bool {
            if (!session.is_engine())
                return true;
            const auto verdict = decide_step_up(
                session, MfaStatusFn{}, DurableProofReadFn{}, 300, "", StepUpClass::kRequired);
            render_step_up_refusal(req, res, verdict, StepUpSurface::kRest);
            return false;
        };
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
                            /*command_dispatch_fn=*/{}, step_up_fn(),
                            /*guardian_push_fn=*/{}, /*dex_perf_fn=*/{}, /*network_api=*/nullptr,
                            /*lockout_clear_fn=*/{}, &baselines, /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr, /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr, /*access_review_store=*/nullptr,
                            /*auth_db=*/nullptr, /*directory_sync=*/nullptr,
                            /*stream_budget=*/nullptr, /*exec_visible_fn=*/{},
                            /*list_read_fn=*/{}, /*fleet_read_fn=*/{}, /*agents_fn=*/{},
                            /*response_visible_set_fn=*/{}, /*verify_api=*/nullptr,
                            /*device_api=*/nullptr, /*dex_api=*/nullptr,
                            /*dex_perf_api=*/nullptr, /*guardian_api=*/nullptr);
    }

    // One Guard and one pre-existing Baseline, so an update has a target and a create can collide.
    void seed() {
        GuaranteedStateRuleRow r;
        r.rule_id = kRuleId;
        r.name = "rule";
        r.yaml_source = "apiVersion: yuzu.io/v1alpha1\n";
        r.version = 1;
        r.enabled = true;
        r.enforcement_mode = "enforce";
        r.severity = "high";
        r.created_at = "2026-06-05T12:00:00Z";
        r.updated_at = "2026-06-05T12:00:00Z";
        r.created_by = "alice";
        r.updated_by = "alice";
        REQUIRE(gs.create_rule(r));
        Baseline b;
        b.name = "Existing";
        b.description = "seed";
        auto id = baselines.create_baseline(b);
        REQUIRE(id.has_value());
        existing_id = *id;
    }
    std::string existing_id;

    std::string mint(const std::string& user, const std::string& service = {},
                     const std::string& tier = {}) {
        const auto expires = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count() +
                             3600;
        auto t = rig.api_tokens->create_token("s3-baseline-write", user, expires, service, tier);
        REQUIRE(t.has_value());
        return *t;
    }

    struct Resp {
        int status{0};
        std::string body;
        bool audit_failed_header{false};
    };
    Resp send(const std::string& token, const std::string& method, const std::string& path,
              const std::string& body) {
        std::unordered_map<std::string, std::string> hdrs;
        if (!token.empty())
            hdrs = {{"Authorization", "Bearer " + token}};
        auto res = sink.dispatch(method, path, body, "application/json", hdrs);
        REQUIRE(res);
        return {res->status, res->body, res->get_header_value("Sec-Audit-Failed") == "true"};
    }
    Resp create(const std::string& token, const std::string& name) {
        return send(token, "POST", kBaselines, json{{"name", name}}.dump());
    }
    Resp deploy(const std::string& token, const std::string& id, const std::string& body = {}) {
        return send(token, "POST", std::string(kBaselines) + "/" + id + "/deploy", body);
    }
    Resp del(const std::string& token, const std::string& id, const std::string& query = {}) {
        return send(token, "DELETE",
                    std::string(kBaselines) + "/" + id + (query.empty() ? "" : "?" + query), "");
    }
    Resp update(const std::string& token, const std::string& id, const std::string& name) {
        return send(token, "PUT", std::string(kBaselines) + "/" + id, json{{"name", name}}.dump());
    }

    std::size_t baseline_count() { return baselines.list_baselines().size(); }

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

TEST_CASE("baseline write REST: a global Write caller creates and updates, with attempted and "
          "success rows under their own name",
          "[guardian][baseline_write][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    const auto gary = r.mint("gary");

    auto c = r.create(gary, "Created");
    REQUIRE(c.status == 201);
    const json cj = json::parse(c.body);
    const std::string id = cj["data"]["baseline_id"];
    auto created_rows = r.audit_rows("guaranteed_state.baseline.create");
    REQUIRE(created_rows.size() == 2);
    // newest first
    CHECK(created_rows[0].result == "success");
    CHECK(created_rows[0].principal == "gary");
    CHECK(created_rows[0].target_id == id);
    CHECK(created_rows[1].result == "attempted");
    CHECK(created_rows[1].principal == "gary");

    auto u = r.update(gary, id, "Renamed");
    REQUIRE(u.status == 200);
    CHECK(json::parse(u.body)["data"]["name"] == "Renamed");
    auto updated_rows = r.audit_rows("guaranteed_state.baseline.update");
    REQUIRE(updated_rows.size() == 2);
    CHECK(updated_rows[0].result == "success");
    CHECK(updated_rows[1].result == "attempted");
    CHECK(updated_rows[1].target_id == id);
    CHECK(r.baselines.get_baseline(id)->updated_by == "gary");
}

// A caller whose Write is only through a management group is REFUSED, not filtered.
TEST_CASE("baseline write REST: a group-confined Write caller is refused on both routes",
          "[guardian][baseline_write][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    const auto bob = r.mint("bob");

    // Positive control: bob's group grant is REAL and is NOT global.
    REQUIRE(r.rig.rbac.check_scoped_permission("bob", "GuaranteedState", "Write", "bob-agent",
                                               &r.rig.mgmt));
    REQUIRE_FALSE(r.rig.rbac.check_permission("bob", "GuaranteedState", "Write"));
    REQUIRE(r.rig.rbac.check_permission("gary", "GuaranteedState", "Write"));

    auto c = r.create(bob, "Nope");
    auto u = r.update(bob, r.existing_id, "Nope");
    for (const auto& res : {c, u}) {
        CHECK(res.status == 403);
        CHECK(has_none_of(res.body, {"Existing", r.existing_id.c_str()}));
    }
    CHECK(r.baseline_count() == 1);
    CHECK(r.baselines.get_baseline(r.existing_id)->name == "Existing");
    CHECK(r.audit_rows("auth.permission_required").size() == 2);
    CHECK(r.audit_rows("guaranteed_state.baseline.create").empty());
    CHECK(r.audit_rows("guaranteed_state.baseline.update").empty());
}

TEST_CASE("baseline write REST: no grant at all is a 403 with a denial row and no change",
          "[guardian][baseline_write][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    const auto dave = r.mint("dave");

    CHECK(r.create(dave, "Nope").status == 403);
    CHECK(r.update(dave, r.existing_id, "Nope").status == 403);
    auto denied = r.audit_rows("auth.permission_required");
    REQUIRE(denied.size() == 2);
    CHECK(denied[0].principal == "dave");
    CHECK(denied[0].result == "denied");
    CHECK(r.baseline_count() == 1);
}

// A service-scoped token is refused before the permission gate, with the fleet-wide denial row;
// its A4 body names no permission (Write would not admit it).
TEST_CASE("baseline write REST: a service-scoped token is refused and its 403 names no permission",
          "[guardian][baseline_write][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    // gary holds a global Write grant: the token is refused anyway, because it is scoped.
    const auto scoped = r.mint("gary", "printers");

    auto c = r.create(scoped, "Nope");
    auto u = r.update(scoped, r.existing_id, "Nope");
    auto bad = r.update(scoped, "A1B2%0AFAKE", "Nope");
    for (const auto& res : {c, u, bad}) {
        CHECK(res.status == 403);
        const json body = json::parse(res.body, nullptr, /*allow_exceptions=*/false);
        REQUIRE(body.is_object());
        REQUIRE(body.contains("error"));
        CHECK(body["error"].contains("correlation_id"));
        CHECK_FALSE(body["error"].contains("permission"));
        CHECK(res.body.find("GuaranteedState:Write") == std::string::npos);
    }
    auto created = r.audit_rows("guaranteed_state.baseline.create");
    REQUIRE(created.size() == 1);
    CHECK(created[0].result == "denied");
    CHECK(created[0].target_type == "GuaranteedState");
    CHECK(created[0].target_id.empty());
    auto updated = r.audit_rows("guaranteed_state.baseline.update");
    REQUIRE(updated.size() == 2);
    // The well-formed id is named; the malformed one never reaches a row.
    const bool one_names_id =
        (updated[0].target_id == r.existing_id) != (updated[1].target_id == r.existing_id);
    CHECK(one_names_id);
    const bool one_empty = updated[0].target_id.empty() != updated[1].target_id.empty();
    CHECK(one_empty);
    CHECK(r.baseline_count() == 1);
    CHECK(r.baselines.get_baseline(r.existing_id)->name == "Existing");
}

// The token's MCP tier decides for a bearer: supervised carries Write, the lower tiers do not.
TEST_CASE("baseline write REST: a token's tier must admit GuaranteedState:Write",
          "[guardian][baseline_write][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};

    CHECK(r.create(r.mint("gary", "", "supervised"), "FromSupervised").status == 201);
    for (const char* tier : {"readonly", "operator"}) {
        INFO(tier);
        const auto token = r.mint("gary", "", tier);
        auto c = r.create(token, std::string("From-") + tier);
        CHECK(c.status == 403);
        CHECK(r.update(token, r.existing_id, std::string("From-") + tier).status == 403);
    }
    CHECK(r.baseline_count() == 2); // the seed and the supervised create only
    CHECK(r.baselines.get_baseline(r.existing_id)->name == "Existing");
}

// Engine principals are default-deny and RBAC-only: no grant is a refusal, a global grant admits.
TEST_CASE("baseline write REST: an engine principal is refused by the step-up even with a Write grant",
          "[guardian][baseline_write][authz][pg][engine_principal][stepup]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    EnginePrincipalStore engines{r.rig.pool};
    REQUIRE(engines.is_open());
    r.rig.api_tokens->set_engine_referent_check(
        [&engines](const std::string& id) { return engines.get_for_auth(id).status; });
    r.auth->set_engine_principal_store(&engines);
    struct Unhook {
        Rig& r;
        ~Unhook() {
            r.rig.api_tokens->set_engine_referent_check({});
            r.auth->set_engine_principal_store(nullptr);
        }
    } unhook{r};

    REQUIRE(
        engines.create("Baseline Engine", "mina", "baseline rig", "internal", "admin", "engine:bl")
            .has_value());
    const auto expires = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count() +
                         3600;
    // An engine token cannot be minted above the readonly tier. The permission gate's engine
    // branch decides on the RBAC grant alone, so the grant is what admits the engine to the
    // handler; the step-up that follows refuses every engine principal.
    auto minted = r.rig.api_tokens->create_token("engine-readonly", "engine:bl", expires, "",
                                                 "readonly", "engine");
    REQUIRE(minted.has_value());
    REQUIRE_FALSE(
        r.rig.api_tokens
            ->create_token("engine-supervised", "engine:bl", expires, "", "supervised", "engine")
            .has_value());
    SECTION("no grant: refused and nothing changes") {
        CHECK(r.create(*minted, "ByEngine").status == 403);
        CHECK(r.update(*minted, r.existing_id, "ByEngine").status == 403);
        CHECK(r.baseline_count() == 1);
        CHECK(r.baselines.get_baseline(r.existing_id)->name == "Existing");
        CHECK(r.audit_rows("guaranteed_state.baseline.create").empty());
        CHECK(r.audit_rows("guaranteed_state.baseline.update").empty());
    }
    SECTION("a global Write grant gets past the permission gate and is refused by the step-up") {
        REQUIRE(r.rig.rbac.assign_role({"engine", "engine:bl", "BaselineWriterRest"}).has_value());
        auto c = r.create(*minted, "ByEngine");
        auto u = r.update(*minted, r.existing_id, "RenamedByEngine");
        CHECK(c.status == 403);
        CHECK(u.status == 403);
        CHECK(r.baseline_count() == 1);
        CHECK(r.baselines.get_baseline(r.existing_id)->name == "Existing");
        // The refusal came before any attempted row.
        CHECK(r.audit_rows("guaranteed_state.baseline.create").empty());
        CHECK(r.audit_rows("guaranteed_state.baseline.update").empty());
    }
}

// With the real gate in front, an attempted row that cannot be stored still changes nothing.
TEST_CASE("baseline write REST: an audit outage refuses the change with 503 and Sec-Audit-Failed",
          "[guardian][baseline_write][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    const auto gary = r.mint("gary");
    r.audit_ok = false;

    auto c = r.create(gary, "Nope");
    CHECK(c.status == 503);
    CHECK(c.audit_failed_header);
    auto u = r.update(gary, r.existing_id, "Nope");
    CHECK(u.status == 503);
    CHECK(u.audit_failed_header);
    CHECK(r.baseline_count() == 1);
    CHECK(r.baselines.get_baseline(r.existing_id)->name == "Existing");
}

// RBAC off is a supported configuration: the Baseline write routes answer exactly as the rule
// create route does for the same caller (an empty body shows the gate decision alone: 400 means
// admitted, 403 refused).
TEST_CASE("baseline write REST: with RBAC off the Baseline routes admit exactly who the rules "
          "route admits",
          "[guardian][baseline_write][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    r.rig.rbac.set_rbac_enabled(false);

    for (const char* user : {"bob", "gary", "dave"}) {
        INFO(user);
        const auto token = r.mint(user);
        const auto rules = r.send(token, "POST", "/api/v1/guaranteed-state/rules", "{}");
        const auto bl = r.send(token, "POST", kBaselines, "{}");
        const auto bl_put =
            r.send(token, "PUT", std::string(kBaselines) + "/" + r.existing_id, "{}");
        CHECK(bl.status == rules.status);
        CHECK(bl_put.status == rules.status);
    }
    // Absolute anchors, so the comparison above cannot agree on a wrong answer: an empty body
    // from an admitted caller is a 400 (the gate passed, the body did not), a refused one is 403.
    // With RBAC off the legacy rule applies: an Administrator is admitted, a plain account is not.
    REQUIRE(r.rig.auth_mgr.upsert_user("root", "correct-horse-battery-staple",
                                        auth::Role::admin));
    const auto root_token = r.mint("root");
    CHECK(r.send(root_token, "POST", kBaselines, "{}").status == 400);
    CHECK(r.send(root_token, "PUT", std::string(kBaselines) + "/" + r.existing_id, "{}").status ==
          400);
    CHECK(r.send(r.mint("dave"), "POST", kBaselines, "{}").status == 403);
    CHECK(r.send(r.mint("gary"), "PUT", std::string(kBaselines) + "/" + r.existing_id, "{}")
              .status == 403);
    CHECK(r.baseline_count() == 1);
}

// Deploy asks for GuaranteedState:Push and delete for GuaranteedState:Delete, each global, and
// neither admits the other: a Push-only caller cannot delete and a Delete-only caller cannot
// deploy.
TEST_CASE("baseline lifecycle REST: deploy needs Push and delete needs Delete, each on its own",
          "[guardian][baseline_lifecycle][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    const auto pete = r.mint("pete");
    const auto dora = r.mint("dora");
    const auto dave = r.mint("dave");
    const std::string ack = json{{"acknowledge_empty_rule_set", true}}.dump();

    // Nothing is granted to dave; Delete-only dora cannot deploy.
    CHECK(r.deploy(dave, r.existing_id, ack).status == 403);
    CHECK(r.deploy(dora, r.existing_id, ack).status == 403);
    CHECK(r.baselines.get_baseline(r.existing_id)->lifecycle == "draft");
    CHECK(r.audit_rows("guaranteed_state.baseline.deploy").empty());

    auto dep = r.deploy(pete, r.existing_id, ack);
    REQUIRE(dep.status == 200);
    CHECK(r.baselines.get_baseline(r.existing_id)->lifecycle == "deployed");
    auto deploy_rows = r.audit_rows("guaranteed_state.baseline.deploy");
    REQUIRE(deploy_rows.size() == 2);
    CHECK(deploy_rows[0].result == "success");
    CHECK(deploy_rows[0].principal == "pete");
    CHECK(deploy_rows[1].result == "attempted");

    // Push-only pete cannot delete; Delete-only dora can, with the acknowledgement.
    CHECK(r.del(pete, r.existing_id, "acknowledge_empty_rule_set=true").status == 403);
    CHECK(r.del(dave, r.existing_id, "acknowledge_empty_rule_set=true").status == 403);
    CHECK(r.baselines.get_baseline(r.existing_id).has_value());
    auto no_ack = r.del(dora, r.existing_id);
    CHECK(no_ack.status == 400);
    CHECK(r.baselines.get_baseline(r.existing_id).has_value());
    auto del = r.del(dora, r.existing_id, "acknowledge_empty_rule_set=true");
    REQUIRE(del.status == 200);
    CHECK_FALSE(r.baselines.get_baseline(r.existing_id).has_value());
    auto delete_rows = r.audit_rows("guaranteed_state.baseline.delete");
    // newest first: success, attempted, the denied row of the missing acknowledgement
    REQUIRE(delete_rows.size() == 3);
    CHECK(delete_rows[0].result == "success");
    CHECK(delete_rows[0].principal == "dora");
    CHECK(delete_rows[1].result == "attempted");
    CHECK(delete_rows[2].result == "denied");
    CHECK(r.audit_rows("auth.permission_required").size() == 4);
}

// A token that carries an MCP tier is refused on both routes whatever it is granted: the MCP tools
// are its path, and a deploy there needs an approval ticket unless every member (and, for a
// redeploy, every dropped previous member) is in audit mode.
TEST_CASE("baseline lifecycle REST: a token with an MCP tier is refused on deploy and delete",
          "[guardian][baseline_lifecycle][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    const std::string ack = json{{"acknowledge_empty_rule_set", true}}.dump();
    for (const char* tier : {"readonly", "operator", "supervised"}) {
        INFO(tier);
        const auto token = r.mint("gary", "", tier);
        auto dep = r.deploy(token, r.existing_id, ack);
        auto del = r.del(token, r.existing_id, "acknowledge_empty_rule_set=true");
        CHECK(dep.status == 403);
        CHECK(del.status == 403);
        CHECK(dep.body.find("deploy_guardian_baseline") != std::string::npos);
        CHECK(del.body.find("delete_guardian_baseline") != std::string::npos);
    }
    CHECK(r.baselines.get_baseline(r.existing_id)->lifecycle == "draft");
    const auto deploy_rows = r.audit_rows("guaranteed_state.baseline.deploy");
    REQUIRE(deploy_rows.size() == 3);
    for (const auto& row : deploy_rows)
        CHECK(row.result == "denied");
    CHECK(r.audit_rows("guaranteed_state.baseline.delete").size() == 3);
    // The same user with a plain (untiered) token reaches the permission gate: gary holds Write
    // alone, so Push is refused there.
    CHECK(r.deploy(r.mint("gary"), r.existing_id, ack).status == 403);
}

// With an audit sink that cannot persist, neither route changes anything.
TEST_CASE("baseline lifecycle REST: an audit outage refuses the deploy and the delete with a 503",
          "[guardian][baseline_lifecycle][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, bl_write_tpl);
    Rig r{db.dsn()};
    const auto pete = r.mint("pete");
    const auto dora = r.mint("dora");
    r.audit_ok = false;
    auto dep = r.deploy(pete, r.existing_id, json{{"acknowledge_empty_rule_set", true}}.dump());
    auto del = r.del(dora, r.existing_id);
    CHECK(dep.status == 503);
    CHECK(dep.audit_failed_header);
    CHECK(del.status == 503);
    CHECK(del.audit_failed_header);
    CHECK(r.baselines.get_baseline(r.existing_id)->lifecycle == "draft");
}
