/// @file test_hardware_actions_routes.cpp
/// GET /api/v1/hardware/{id}/actions, the action catalogue of one device as data, driven through
/// TestRouteSink. Two rigs: fake gates (the handler's own behaviour) and the REAL
/// `AuthRoutes::require_scoped_permission` over Postgres (which principals the two gates admit:
/// one grant of the two, management-group scope, MCP tier, service scope, and the
/// definition-parameter rule wired as server.cpp wires it).

#include "analytics_event_store.hpp"
#include "api_token_store.hpp"
#include "audit_store.hpp"
#include "auth_routes.hpp"
#include "hardware_routes.hpp"
#include "management_group_store.hpp"
#include "oidc_provider.hpp"
#include "pg/pg_pool.hpp"
#include "rbac_store.hpp"
#include "tag_store.hpp"
#include "test_api_token_pg_helper.hpp"
#include "test_mgmt_group_pg_helper.hpp"
#include "test_route_sink.hpp"
#include "test_tag_store_pg_helper.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <httplib.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <memory>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;

namespace {

/// The catalogue providers and the audit sink, shared by both rigs. `demo.typed` takes its
/// parameter from a definition schema, `demo.hinted` from the manifest.
struct ActionsFakes {
    bool online = true;
    bool audit_ok = true;
    int actions_calls = 0;
    int schema_calls = 0;
    std::vector<std::string> audits; // "action|result|type|id|detail"

    void wire(HardwareRoutes::Deps& deps) {
        deps.actions_fn =
            [this](const std::string&) -> std::optional<std::vector<HwPluginActions>> {
            ++actions_calls;
            if (!online)
                return std::nullopt;
            return std::vector<HwPluginActions>{
                {.name = "demo", .version = "1", .actions = {"typed", "hinted"}},
                {.name = "firewall", .version = "1", .actions = {"quarantine"}}};
        };
        deps.classify_fn = [](std::string_view plugin, std::string_view action)
            -> std::expected<CommandCapability, ClassificationError> {
            return CommandCapability{.plugin = plugin,
                                     .action = action,
                                     .dispatch_class = DispatchClass::ReadOnly,
                                     .mutability = Mutability::None,
                                     .securable = "Execution",
                                     .operation = authz::Operation::Execute,
                                     .risk_tier = authz::RiskTier::Low,
                                     .execute_gate = ExecuteGate::None};
        };
        deps.schema_fn = [this](const std::string& plugin) {
            ++schema_calls;
            std::unordered_map<std::string, std::string> out;
            if (plugin == "demo")
                out["typed"] = R"({"type":"object","properties":{"mode":{"type":"string"}}})";
            return out;
        };
        deps.manifest_fn = [](const std::string& plugin) -> std::optional<std::string> {
            if (plugin != "demo")
                return std::nullopt;
            return std::string(R"({"actions":[{"action":"hinted","definition_ids":["d"]}],)"
                               R"("inputs":[{"definition_id":"d","name":"path","type":"string"}]})");
        };
        deps.audit_fn = [this](const httplib::Request&, const std::string& a, const std::string& r,
                               const std::string& tt, const std::string& tid,
                               const std::string& detail) {
            audits.push_back(a + "|" + r + "|" + tt + "|" + tid + "|" + detail);
            return audit_ok;
        };
    }
};

/// The parameter names of `plugin.action` in a served body; fails when the action is absent.
std::vector<std::string> param_names(const json& data, const std::string& plugin,
                                     const std::string& action) {
    for (const auto& a : data.at("actions")) {
        if (a.at("plugin") != plugin || a.at("action") != action)
            continue;
        std::vector<std::string> names;
        for (const auto& p : a.at("parameters"))
            names.push_back(p.at("name").get<std::string>());
        return names;
    }
    FAIL("no action " << plugin << "." << action);
    return {};
}

// ── Fake gates ──────────────────────────────────────────────────────────────

struct FakeGateRig {
    ActionsFakes fakes;
    bool authenticated = true;
    bool allow_inventory = true;
    bool allow_execute = true;
    bool allow_definition_read = true;
    std::vector<std::string> gates; // "Type:Op:agent", in call order
    test::TestRouteSink sink;
    HardwareRoutes routes;

    enum class Unwire { None, Actions, ScopedPerm, DefinitionRead, Auth };

    explicit FakeGateRig(Unwire unwire = Unwire::None) {
        HardwareRoutes::Deps deps;
        fakes.wire(deps);
        deps.auth_fn = [this](const httplib::Request&,
                              httplib::Response& res) -> std::optional<auth::Session> {
            if (!authenticated) {
                res.status = 401;
                return std::nullopt;
            }
            auth::Session s;
            s.username = "alice";
            return s;
        };
        deps.scoped_perm_fn = [this](const httplib::Request&, httplib::Response& res,
                                     const std::string& type, const std::string& op,
                                     const std::string& id) {
            gates.push_back(type + ":" + op + ":" + id);
            const bool ok = authenticated && (type == "Inventory" ? allow_inventory : allow_execute);
            if (!ok)
                res.status = authenticated ? 403 : 401;
            return ok;
        };
        deps.definition_read_fn = [this](const auth::Session&) { return allow_definition_read; };
        // The lens's own probe for Execution:Execute.
        deps.scoped_probe_fn = [this](const httplib::Request&, const std::string&,
                                      const std::string&, const std::string&) {
            return allow_execute;
        };
        // The lens hides containment actions; the twin must not.
        deps.containment_ui = false;
        if (unwire == Unwire::Actions)
            deps.actions_fn = nullptr;
        if (unwire == Unwire::ScopedPerm)
            deps.scoped_perm_fn = nullptr;
        if (unwire == Unwire::DefinitionRead)
            deps.definition_read_fn = nullptr;
        if (unwire == Unwire::Auth)
            deps.auth_fn = nullptr;
        routes.register_routes(sink, std::move(deps));
    }

    std::unique_ptr<httplib::Response> get(const std::string& path) { return sink.Get(path); }
};

// ── Real gate ───────────────────────────────────────────────────────────────

yuzu::test::PgTestTemplate hw_actions_rbac_tpl{
    "rbacstore_hwactions", [](const std::string& dsn) {
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        RbacStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("rbac (hw actions) template: store failed to migrate/seed");
    }};

std::int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct RealGateRig {
    Config cfg{};
    yuzu::MetricsRegistry metrics;
    auth::AuthManager auth_mgr{};
    pg::PgPool pool;
    RbacStore rbac;
    yuzu::test::ManagementGroupStorePg mgmt_bundle;
    ManagementGroupStore& mgmt = *mgmt_bundle;
    yuzu::test::ApiTokenStorePg api_tokens;
    yuzu::test::TagStorePg tag_bundle;
    TagStore& tags = *tag_bundle;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;
    ActionsFakes fakes;
    test::TestRouteSink sink;
    HardwareRoutes routes;

    explicit RealGateRig(const std::string& dsn) : pool{{.conninfo = dsn, .size = 4}}, rbac{pool} {
        REQUIRE(pool.valid());
        REQUIRE(rbac.is_open());
        rbac.set_rbac_enabled(true);
        auth_mgr.set_metrics_registry(&metrics);
        REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(),
                                          /*audit_store=*/nullptr, &mgmt, &tags,
                                          /*analytics_store=*/nullptr, oidc_mu, oidc_provider);

        HardwareRoutes::Deps deps;
        fakes.wire(deps);
        deps.auth_fn = [this](const httplib::Request& req, httplib::Response& res) {
            return ar->require_auth(req, res);
        };
        deps.scoped_perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                                     const std::string& type, const std::string& op,
                                     const std::string& id) {
            return ar->require_scoped_permission(req, res, type, op, id);
        };
        // As server.cpp wires it.
        deps.definition_read_fn = [this](const auth::Session& session) {
            return may_read_hw_definition_parameters(session, [this](const std::string& user) {
                return rbac.is_open() &&
                       rbac.check_permission(user, "InstructionDefinition", "Read");
            });
        };
        routes.register_routes(sink, std::move(deps));
    }

    void role(const std::string& name,
              const std::vector<std::pair<std::string, std::string>>& grants) {
        REQUIRE(rbac.create_role({name, "", false, 0}).has_value());
        for (const auto& [type, op] : grants)
            REQUIRE(rbac.set_permission({name, type, op, "allow"}).has_value());
    }
    void grant_global(const std::string& name,
                      const std::vector<std::pair<std::string, std::string>>& grants) {
        role(name, grants);
        REQUIRE(rbac.assign_role({"user", "minter", name}).has_value());
    }

    std::unique_ptr<httplib::Response> get(const std::string& agent_id,
                                           const std::string& scope_service = {},
                                           const std::string& mcp_tier = {}) {
        auto raw = api_tokens->create_token("hw-actions", "minter", now_epoch() + 3600,
                                            scope_service, mcp_tier);
        REQUIRE(raw.has_value());
        return sink.dispatch("GET", "/api/v1/hardware/" + agent_id + "/actions", "", "",
                             {{"Authorization", "Bearer " + *raw}});
    }
};

const std::vector<std::pair<std::string, std::string>> kBothGrants{{"Inventory", "Read"},
                                                                   {"Execution", "Execute"}};

} // namespace

TEST_CASE("route: GET actions - both gates, scoped to the device, then the full catalogue",
          "[hardware][route][actions]") {
    FakeGateRig rig;
    auto res = rig.get("/api/v1/hardware/agent-1/actions");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(rig.gates == std::vector<std::string>{"Inventory:Read:agent-1",
                                                "Execution:Execute:agent-1"});
    const auto body = json::parse(res->body);
    CHECK(body.at("meta").at("api_version") == "v1");
    const auto& data = body.at("data");
    CHECK(data.at("agent_id") == "agent-1");
    CHECK(data.at("state") == "ready");
    CHECK(data.at("definition_parameters_included") == true);
    // Containment actions are listed even though this server hides them on the tab.
    REQUIRE(data.at("actions").size() == 3);
    CHECK(data.at("actions")[2].at("action") == "quarantine");
    CHECK(param_names(data, "demo", "typed") == std::vector<std::string>{"mode"});
    CHECK(param_names(data, "demo", "hinted") == std::vector<std::string>{"path"});
    REQUIRE(rig.fakes.audits.size() == 1);
    CHECK(rig.fakes.audits[0] ==
          "hardware.actions.view|success|Agent|agent-1|actions catalogue: 3 rows (REST)");
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
}

TEST_CASE("route: GET actions - a refusal of either gate serves nothing and reads nothing",
          "[hardware][route][actions]") {
    FakeGateRig rig;
    SECTION("no session") {
        rig.authenticated = false;
    }
    SECTION("no Inventory:Read (also the out-of-scope device)") {
        rig.allow_inventory = false;
    }
    SECTION("Inventory:Read without Execution:Execute") {
        rig.allow_execute = false;
    }
    auto res = rig.get("/api/v1/hardware/agent-1/actions");
    REQUIRE(res);
    CHECK(res->status == (rig.authenticated ? 403 : 401));
    CHECK(res->body.find("demo") == std::string::npos);
    CHECK(rig.fakes.actions_calls == 0);
    CHECK(rig.fakes.audits.empty());
}

TEST_CASE("route: GET actions - offline is an explicit state and is not audited",
          "[hardware][route][actions]") {
    FakeGateRig rig;
    rig.fakes.online = false;
    auto res = rig.get("/api/v1/hardware/agent-1/actions");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto data = json::parse(res->body).at("data");
    CHECK(data.at("state") == "offline");
    CHECK(data.at("actions") == json::array());
    CHECK(rig.fakes.audits.empty());
}

TEST_CASE("route: GET actions - the plugin filter narrows the list and the audited row count",
          "[hardware][route][actions]") {
    FakeGateRig rig;
    auto res = rig.get("/api/v1/hardware/agent-1/actions?plugin=firewall");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto data = json::parse(res->body).at("data");
    REQUIRE(data.at("actions").size() == 1);
    CHECK(data.at("actions")[0].at("plugin") == "firewall");
    REQUIRE(rig.fakes.audits.size() == 1);
    CHECK(rig.fakes.audits[0].ends_with("actions catalogue: 1 rows (REST)"));
}

TEST_CASE("route: GET actions - without InstructionDefinition:Read only the manifest hints remain",
          "[hardware][route][actions]") {
    const bool unwired = GENERATE(false, true);
    FakeGateRig rig(unwired ? FakeGateRig::Unwire::DefinitionRead : FakeGateRig::Unwire::None);
    rig.allow_definition_read = false;
    auto res = rig.get("/api/v1/hardware/agent-1/actions");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto data = json::parse(res->body).at("data");
    CHECK(data.at("definition_parameters_included") == false);
    CHECK(rig.fakes.schema_calls == 0);
    CHECK(param_names(data, "demo", "typed").empty());
    CHECK(param_names(data, "demo", "hinted") == std::vector<std::string>{"path"});
}

constexpr const char* kDefinitionsNote =
    "Parameter details from instruction definitions are not shown.";

TEST_CASE("route: actions lens - a permitted caller gets the definition parameters and no note",
          "[hardware][route][actions]") {
    FakeGateRig rig;
    auto res = rig.get("/fragments/hardware/ci/actions?id=agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(rig.fakes.schema_calls > 0);
    CHECK(res->body.find("name=\"p_mode\"") != std::string::npos);
    CHECK(res->body.find("name=\"p_path\"") != std::string::npos);
    CHECK(res->body.find(kDefinitionsNote) == std::string::npos);
    // The lens's containment filter is unchanged.
    CHECK(res->body.find("data-action=\"quarantine\"") == std::string::npos);
}

TEST_CASE("route: actions lens - without InstructionDefinition:Read no definition is read",
          "[hardware][route][actions]") {
    FakeGateRig rig;
    rig.allow_definition_read = false;
    auto res = rig.get("/fragments/hardware/ci/actions?id=agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(rig.fakes.schema_calls == 0);
    CHECK(res->body.find("name=\"p_mode\"") == std::string::npos);
    CHECK(res->body.find("name=\"p_path\"") != std::string::npos);
    CHECK(res->body.find(kDefinitionsNote) != std::string::npos);
    CHECK(res->body.find("InstructionDefinition:Read") != std::string::npos);
}

TEST_CASE("route: actions lens - an unwired definition rule or auth hook reads no definition",
          "[hardware][route][actions]") {
    const auto unwire = GENERATE(FakeGateRig::Unwire::DefinitionRead, FakeGateRig::Unwire::Auth);
    FakeGateRig rig(unwire);
    auto res = rig.get("/fragments/hardware/ci/actions?id=agent-1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(rig.fakes.schema_calls == 0);
    CHECK(res->body.find("name=\"p_mode\"") == std::string::npos);
    CHECK(res->body.find("name=\"p_path\"") != std::string::npos);
    // Not a refused caller, so no permission note.
    CHECK(res->body.find(kDefinitionsNote) == std::string::npos);
}

TEST_CASE("route: GET actions - a failed audit write serves the list and flags the gap",
          "[hardware][route][actions]") {
    FakeGateRig rig;
    rig.fakes.audit_ok = false;
    auto res = rig.get("/api/v1/hardware/agent-1/actions");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(json::parse(res->body).at("data").at("actions").size() == 3);
}

TEST_CASE("route: GET actions - a bad device id is refused before any gate",
          "[hardware][route][actions]") {
    FakeGateRig rig;
    auto res = rig.get("/api/v1/hardware/" + std::string(auth::kMaxAgentIdLength + 1, 'a') +
                       "/actions");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(rig.gates.empty());
    CHECK(rig.fakes.audits.empty());
}

TEST_CASE("route: GET actions - an unwired provider or gate is a 503, never an empty list",
          "[hardware][route][actions]") {
    const auto unwire = GENERATE(FakeGateRig::Unwire::Actions, FakeGateRig::Unwire::ScopedPerm);
    FakeGateRig rig(unwire);
    auto res = rig.get("/api/v1/hardware/agent-1/actions");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("\"actions\"") == std::string::npos);
    CHECK(rig.fakes.audits.empty());
}

TEST_CASE("route: GET actions real gate - one of the two grants is not enough",
          "[pg][hardware][route][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_rbac_tpl);
    RealGateRig rig(db.dsn());
    std::vector<std::pair<std::string, std::string>> grants;
    std::string missing;
    SECTION("Inventory:Read only") {
        grants = {{"Inventory", "Read"}};
        missing = "Execution:Execute";
    }
    SECTION("Execution:Execute only") {
        grants = {{"Execution", "Execute"}};
        missing = "Inventory:Read";
    }
    rig.grant_global("OneGrant", grants);
    auto res = rig.get("agent-1");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find(missing) != std::string::npos);
    CHECK(rig.fakes.actions_calls == 0);
}

TEST_CASE("route: GET actions real gate - a management-group grant reaches its own devices only",
          "[pg][hardware][route][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_rbac_tpl);
    RealGateRig rig(db.dsn());
    rig.role("GroupActions", kBothGrants);
    ManagementGroup g;
    g.name = "HwActions";
    g.membership_type = "static";
    const auto group = rig.mgmt.create_group(g);
    REQUIRE(group.has_value());
    REQUIRE(rig.mgmt.add_member(*group, "agent-in").has_value());
    REQUIRE(rig.mgmt.assign_role({*group, "user", "minter", "GroupActions"}).has_value());

    auto in = rig.get("agent-in");
    REQUIRE(in);
    CHECK(in->status == 200);
    auto out = rig.get("agent-out");
    REQUIRE(out);
    CHECK(out->status == 403);
    CHECK(rig.fakes.actions_calls == 1);
}

TEST_CASE("route: GET actions real gate - MCP tiers: only the operator tier is served",
          "[pg][hardware][route][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_rbac_tpl);
    RealGateRig rig(db.dsn());
    rig.grant_global("BothGrants", kBothGrants);

    auto op = rig.get("agent-1", "", "operator");
    REQUIRE(op);
    CHECK(op->status == 200);

    // Execution:Execute is approval-gated for this tier on every non-MCP transport.
    auto supervised = rig.get("agent-1", "", "supervised");
    REQUIRE(supervised);
    CHECK(supervised->status == 403);
    CHECK(supervised->body.find("operation requires approval") != std::string::npos);

    auto readonly = rig.get("agent-1", "", "readonly");
    REQUIRE(readonly);
    CHECK(readonly->status == 403);
    CHECK(readonly->body.find("MCP token tier does not allow Execution:Execute") !=
          std::string::npos);
    CHECK(rig.fakes.actions_calls == 1);
}

TEST_CASE("route: GET actions real gate - a service token reaches its service, without "
          "definition parameters",
          "[pg][hardware][route][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_rbac_tpl);
    RealGateRig rig(db.dsn());
    for (const auto& [type, op] : kBothGrants)
        REQUIRE(rig.rbac.set_permission({"ITServiceOwner", type, op, "allow"}).has_value());
    // The minter itself holds the definition read, so only the service scope withholds it.
    rig.grant_global("BothAndDefinitions", {{"Inventory", "Read"},
                                            {"Execution", "Execute"},
                                            {"InstructionDefinition", "Read"}});
    REQUIRE(rig.tags.set_tag("agent-pay", "service", "payments").has_value());
    REQUIRE(rig.tags.set_tag("agent-hr", "service", "hr").has_value());

    auto user = rig.get("agent-pay");
    REQUIRE(user);
    REQUIRE(user->status == 200);
    CHECK(json::parse(user->body).at("data").at("definition_parameters_included") == true);

    auto in = rig.get("agent-pay", "payments");
    REQUIRE(in);
    REQUIRE(in->status == 200);
    const auto data = json::parse(in->body).at("data");
    CHECK(data.at("definition_parameters_included") == false);
    CHECK(param_names(data, "demo", "typed").empty());

    auto out = rig.get("agent-hr", "payments");
    REQUIRE(out);
    CHECK(out->status == 403);
    CHECK(rig.fakes.actions_calls == 2);
}
