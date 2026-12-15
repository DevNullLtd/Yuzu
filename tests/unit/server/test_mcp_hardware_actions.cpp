/// @file test_mcp_hardware_actions.cpp
/// The MCP tool `list_device_actions`, the twin of GET /api/v1/hardware/{id}/actions.
///
/// One rig feeds the SAME catalogue fakes into a real `HardwareRoutes` (driven through
/// TestRouteSink) and a real `McpServer` (driven through its in-process handler), so the
/// "same object" cases compare two transports over one data set. Two gate modes: fake gates
/// (the handler's own behaviour) and the REAL `AuthRoutes::require_scoped_permission` over
/// Postgres (which principals the two transports admit: one grant of the two, management-group
/// scope, MCP tier, service scope). The real-gate cases matter for the supervised tier: the
/// scoped gate skips the approval check on /mcp/v1/, so only the handler refuses it there.

#include "analytics_event_store.hpp"
#include "api_token_store.hpp"
#include "audit_store.hpp"
#include "auth_routes.hpp"
#include "engine_principal_store.hpp"
#include "hardware_routes.hpp"
#include "management_group_store.hpp"
#include "mcp_jsonrpc.hpp"
#include "mcp_server.hpp"
#include "oidc_provider.hpp"
#include "pg/pg_pool.hpp"
#include "rbac_store.hpp"
#include "rest_a4_envelope_http.hpp"
#include "tag_store.hpp"
#include "test_api_token_pg_helper.hpp"
#include "test_json_schema_subset.hpp"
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
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;

namespace {

/// The catalogue providers and the audit sink, one instance behind both transports.
/// `demo.typed` takes its parameter from a definition schema, `demo.hinted` from the manifest,
/// whose captured example differs by OS.
struct Catalog {
    bool online = true;
    std::string failing_verb; // the audit action whose write fails; "" = none
    bool definition_read = true;
    std::string demo_version = "1";
    bool extra_plugins = false;  // two more plugins, so a third and a fourth definition read
    int failing_schema_call = 0; // 1-based definition read that fails; 0 = none
    int actions_calls = 0;
    int schema_calls = 0;
    std::vector<std::string> audits; // "action|result|type|id|detail"
    std::unordered_map<std::string, std::string> descriptions{{"demo.typed", "Typed demo"}};

    HwActionsFn actions_fn() {
        return [this](const std::string&) -> std::optional<std::vector<HwPluginActions>> {
            ++actions_calls;
            if (!online)
                return std::nullopt;
            std::vector<HwPluginActions> out{
                {.name = "demo", .version = demo_version, .actions = {"typed", "hinted"}},
                {.name = "firewall", .version = "1", .actions = {"quarantine"}}};
            if (extra_plugins) {
                out.push_back({.name = "extra", .version = "1", .actions = {"x"}});
                out.push_back({.name = "last", .version = "1", .actions = {"x"}});
            }
            return out;
        };
    }
    static HwClassifyFn classify_fn() {
        return [](std::string_view plugin, std::string_view action)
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
    }
    HwSchemaFn schema_fn() {
        return [this](const std::string& plugin)
                   -> std::optional<std::unordered_map<std::string, std::string>> {
            if (++schema_calls == failing_schema_call)
                return std::nullopt;
            std::unordered_map<std::string, std::string> out;
            if (plugin == "demo")
                out["typed"] = R"({"type":"object","properties":{"mode":{"type":"string"}}})";
            return out;
        };
    }
    static HwManifestFn manifest_fn() {
        return [](const std::string& plugin) -> std::optional<std::string> {
            if (plugin != "demo")
                return std::nullopt;
            return std::string(
                R"({"actions":[{"action":"hinted","definition_ids":["d"]}],)"
                R"("inputs":[{"definition_id":"d","name":"path","type":"string"}],)"
                R"("samples":{"linux":{"actions":[{"action":"hinted","params":"path=/tmp"}]},)"
                R"("windows":{"actions":[{"action":"hinted","params":"path=C:\\"}]}}})");
        };
    }
    static HardwareRoutes::CiDetailFn ci_detail_fn() {
        return [](const std::string& id, CiRead) {
            HardwareCiDetail d;
            InventoryDeviceRow row;
            row.agent_id = id;
            row.os = "windows";
            d.identity = row;
            return d;
        };
    }
    HardwareRoutes::AuditFn audit_fn() {
        return [this](const httplib::Request&, const std::string& a, const std::string& r,
                      const std::string& tt, const std::string& tid, const std::string& detail) {
            audits.push_back(a + "|" + r + "|" + tt + "|" + tid + "|" + detail);
            return a != failing_verb;
        };
    }

    /// The rows of the domain verb, in order.
    std::vector<std::string> domain_rows() const {
        std::vector<std::string> out;
        for (const auto& a : audits)
            if (a.starts_with("hardware.actions.view|"))
                out.push_back(a);
        return out;
    }
};

/// The REST route and the MCP server over one `Catalog`. The gates and the auth hook are the
/// caller's.
struct Twin {
    Catalog cat;
    test::TestRouteSink sink;
    HardwareRoutes routes;
    mcp::McpServer server;
    mcp::McpServer::HandlerFn handler;
    bool read_only = false;
    bool disabled = false;

    struct Wiring {
        HardwareRoutes::AuthFn auth;
        HardwareRoutes::ScopedPermFn scoped;
        HardwareRoutes::DefinitionReadFn definition_read;
        bool wire_sources = true;
    };

    void wire(const Wiring& w) {
        HardwareRoutes::Deps deps;
        deps.auth_fn = w.auth;
        deps.scoped_perm_fn = w.scoped;
        deps.actions_fn = cat.actions_fn();
        deps.classify_fn = Catalog::classify_fn();
        deps.schema_fn = cat.schema_fn();
        deps.manifest_fn = Catalog::manifest_fn();
        deps.ci_detail_fn = Catalog::ci_detail_fn();
        deps.action_descriptions = &cat.descriptions;
        deps.audit_fn = cat.audit_fn();
        deps.definition_read_fn = w.definition_read;
        routes.register_routes(sink, std::move(deps));

        // As server.cpp wires the MCP side.
        if (w.wire_sources)
            server.set_hardware_action_sources(
                HwActionSources{
                    .actions_fn = cat.actions_fn(),
                    .agent_os_fn = HardwareRoutes::agent_os_from_ci(Catalog::ci_detail_fn()),
                    .classify_fn = Catalog::classify_fn(),
                    .schema_fn = cat.schema_fn(),
                    .manifest_fn = Catalog::manifest_fn(),
                    .action_descriptions = &cat.descriptions},
                w.definition_read);
        handler = server.build_handler(
            w.auth,
            [](const httplib::Request&, httplib::Response&, const std::string&,
               const std::string&) { return true; }, // never this tool's gate
            cat.audit_fn(), [] { return json::array(); }, /*rbac_store=*/nullptr,
            /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
            /*response_store=*/nullptr, /*audit_store=*/nullptr, /*tag_store=*/nullptr,
            /*inventory_store=*/nullptr, /*policy_store=*/nullptr, /*mgmt_store=*/nullptr,
            /*approval_manager=*/nullptr, /*schedule_engine=*/nullptr, read_only, disabled,
            /*dispatch_fn=*/nullptr, /*ca_store=*/nullptr, /*publish_crl_fn=*/nullptr,
            /*guaranteed_state_store=*/nullptr, /*dex_perf_fn=*/{}, /*network_api=*/nullptr,
            /*response_scope_fn=*/{}, /*software_inventory_store=*/nullptr, /*metrics=*/nullptr,
            /*quarantine_store=*/nullptr, /*tag_push_fn=*/{}, /*agent_registry=*/nullptr,
            w.scoped);
    }

    std::unique_ptr<httplib::Response> mcp_call(const json& arguments,
                                                const std::string& bearer = {}) {
        httplib::Request req;
        req.method = "POST";
        req.path = "/mcp/v1/";
        req.set_header("Content-Type", "application/json");
        if (!bearer.empty())
            req.set_header("Authorization", "Bearer " + bearer);
        req.body = json{{"jsonrpc", "2.0"},
                        {"method", "tools/call"},
                        {"id", 7},
                        {"params", {{"name", "list_device_actions"}, {"arguments", arguments}}}}
                       .dump();
        auto res = std::make_unique<httplib::Response>();
        res->status = 200;
        handler(req, *res);
        return res;
    }

    std::unique_ptr<httplib::Response> rest(const std::string& path_and_query,
                                            const std::string& bearer = {}) {
        if (bearer.empty())
            return sink.Get(path_and_query);
        return sink.dispatch("GET", path_and_query, "", "",
                             {{"Authorization", "Bearer " + bearer}});
    }
};

/// The structured result of a served call; the text content must be the same object.
json structured(const std::unique_ptr<httplib::Response>& res) {
    REQUIRE(res);
    INFO(res->body);
    const auto body = json::parse(res->body);
    REQUIRE(body.contains("result"));
    const auto& result = body.at("result");
    REQUIRE(result.contains("structuredContent"));
    CHECK(json::parse(result.at("content")[0].at("text").get<std::string>()) ==
          result.at("structuredContent"));
    return result.at("structuredContent");
}

int error_code(const std::unique_ptr<httplib::Response>& res) {
    REQUIRE(res);
    INFO(res->body);
    const auto body = json::parse(res->body);
    REQUIRE(body.contains("error"));
    return body.at("error").at("code").get<int>();
}

/// A scoped-gate refusal as this tool answers it: a JSON-RPC error for request 7, on HTTP 200.
/// Returns the `error` object.
json gate_refusal(const std::unique_ptr<httplib::Response>& res, int code) {
    REQUIRE(res);
    INFO(res->body);
    CHECK(res->status == 200);
    const auto body = json::parse(res->body);
    CHECK(body.at("jsonrpc") == "2.0");
    CHECK(body.at("id") == 7);
    CHECK_FALSE(body.contains("meta"));
    const auto& error = body.at("error");
    CHECK(error.at("code") == code);
    CHECK_FALSE(error.at("data").at("correlation_id").get<std::string>().empty());
    CHECK(error.at("data").contains("retry_after_ms"));
    return error;
}

/// The parameter names of `plugin.action`; fails when the action is absent.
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

struct FakeGateTwin {
    Twin t;
    std::string tier = "operator";
    std::string service_scope;
    bool authenticated = true;
    bool allow_inventory = true;
    bool allow_execute = true;
    std::vector<std::string> gates; // "Type:Op:agent", in call order

    enum class Unwire { None, Sources, ScopedPerm, DefinitionRead };

    explicit FakeGateTwin(Unwire unwire = Unwire::None) {
        Twin::Wiring w;
        w.auth = [this](const httplib::Request&,
                        httplib::Response& res) -> std::optional<auth::Session> {
            if (!authenticated) {
                res.status = 401;
                return std::nullopt;
            }
            auth::Session s;
            s.username = "alice";
            s.mcp_tier = tier;
            s.token_scope_service = service_scope;
            return s;
        };
        if (unwire != Unwire::ScopedPerm)
            w.scoped = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op,
                              const std::string& id) {
                gates.push_back(type + ":" + op + ":" + id);
                const bool ok = type == "Inventory" ? allow_inventory : allow_execute;
                if (!ok)
                    res.status = 403;
                return ok;
            };
        if (unwire != Unwire::DefinitionRead)
            w.definition_read = [this](const auth::Session&) { return t.cat.definition_read; };
        w.wire_sources = unwire != Unwire::Sources;
        t.wire(w);
    }
};

// ── Real gate ───────────────────────────────────────────────────────────────

yuzu::test::PgTestTemplate hw_actions_mcp_rbac_tpl{
    "rbacstore_hwactions_mcp", [](const std::string& dsn) {
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        RbacStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("rbac (mcp hw actions) template: store failed to migrate/seed");
    }};

std::int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct RealGateTwin {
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
    Twin t;

    /// `wire_tags == false` leaves the gate without a tag store: a service token's scope then
    /// cannot be checked, the gate's degraded answer.
    explicit RealGateTwin(const std::string& dsn, bool wire_tags = true)
        : pool{{.conninfo = dsn, .size = 4}}, rbac{pool} {
        REQUIRE(pool.valid());
        REQUIRE(rbac.is_open());
        rbac.set_rbac_enabled(true);
        auth_mgr.set_metrics_registry(&metrics);
        REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(),
                                          /*audit_store=*/nullptr, &mgmt,
                                          wire_tags ? &tags : nullptr,
                                          /*analytics_store=*/nullptr, oidc_mu, oidc_provider);
        Twin::Wiring w;
        w.auth = [this](const httplib::Request& req, httplib::Response& res) {
            return ar->require_auth(req, res);
        };
        w.scoped = [this](const httplib::Request& req, httplib::Response& res,
                          const std::string& type, const std::string& op, const std::string& id) {
            return ar->require_scoped_permission(req, res, type, op, id);
        };
        // As server.cpp wires it.
        w.definition_read = [this](const auth::Session& session) {
            return may_read_hw_definition_parameters(session, [this](const std::string& user) {
                return rbac.is_open() &&
                       rbac.check_permission(user, "InstructionDefinition", "Read");
            });
        };
        t.wire(w);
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
    std::string token(const std::string& scope_service = {},
                      const std::string& mcp_tier = "operator") {
        auto raw = api_tokens->create_token("hw-actions", "minter", now_epoch() + 3600,
                                            scope_service, mcp_tier);
        REQUIRE(raw.has_value());
        return *raw;
    }
};

const std::vector<std::pair<std::string, std::string>> kBothGrants{{"Inventory", "Read"},
                                                                   {"Execution", "Execute"}};

const json kAgent1 = {{"agent_id", "agent-1"}};

} // namespace

TEST_CASE("MCP list_device_actions: both gates on the device, then the object the REST route serves",
          "[mcp][hardware][actions]") {
    const bool definition_read = GENERATE(true, false);
    const std::string plugin = GENERATE(std::string{}, std::string{"demo"}, std::string{"absent"});
    FakeGateTwin rig;
    rig.t.cat.definition_read = definition_read;

    json args = kAgent1;
    if (!plugin.empty())
        args["plugin"] = plugin;
    const auto data = structured(rig.t.mcp_call(args));
    CHECK(rig.gates == std::vector<std::string>{"Inventory:Read:agent-1",
                                                "Execution:Execute:agent-1"});
    CHECK(data.at("state") == "ready");
    CHECK(data.at("definition_parameters_included") == definition_read);
    CHECK_FALSE(data.contains("audit_persisted"));
    const std::size_t rows = plugin.empty() ? 3 : (plugin == "demo" ? 2 : 0);
    REQUIRE(data.at("actions").size() == rows);
    if (rows > 0) {
        CHECK(param_names(data, "demo", "typed") ==
              (definition_read ? std::vector<std::string>{"mode"} : std::vector<std::string>{}));
        CHECK(param_names(data, "demo", "hinted") == std::vector<std::string>{"path"});
        // The agent-OS provider picked the Windows example.
        CHECK(data.at("actions")[1].at("example") == "path=C:\\");
    }
    CHECK(rig.t.cat.schema_calls == (definition_read && rows > 0 ? (rows == 3 ? 2 : 1) : 0));
    CHECK(rig.t.cat.domain_rows() ==
          std::vector<std::string>{"hardware.actions.view|success|Agent|agent-1|actions catalogue: " +
                                   std::to_string(rows) + " rows (MCP)"});
    REQUIRE(rig.t.cat.audits.size() == 2);
    CHECK(rig.t.cat.audits[1].starts_with("mcp.list_device_actions|success|"));

    auto rest = rig.t.rest("/api/v1/hardware/agent-1/actions" +
                           (plugin.empty() ? std::string{} : "?plugin=" + plugin));
    REQUIRE(rest);
    REQUIRE(rest->status == 200);
    CHECK(json::parse(rest->body).at("data") == data);
}

TEST_CASE("MCP list_device_actions: the served result fits the served output schema",
          "[mcp][hardware][actions]") {
    const bool online = GENERATE(true, false);
    FakeGateTwin rig;
    rig.t.cat.online = online;
    const auto data = structured(rig.t.mcp_call(kAgent1));

    httplib::Request req;
    req.method = "POST";
    req.path = "/mcp/v1/";
    req.set_header("Content-Type", "application/json");
    req.body = R"({"jsonrpc":"2.0","method":"tools/list","id":1})";
    httplib::Response res;
    res.status = 200;
    rig.t.handler(req, res);
    const auto tools = json::parse(res.body).at("result").at("tools");
    bool found = false;
    for (const auto& tool : tools) {
        if (tool.at("name") != "list_device_actions")
            continue;
        found = true;
        CHECK(yuzu::test::schema_violation(tool.at("outputSchema"), data) == "");
        CHECK(tool.at("annotations").at("readOnlyHint") == true);
        CHECK(tool.at("description").get<std::string>().find("list_agents") != std::string::npos);
    }
    CHECK(found);
}

TEST_CASE("MCP list_device_actions: a refusal of either gate serves nothing and reads nothing",
          "[mcp][hardware][actions]") {
    FakeGateTwin rig;
    SECTION("no Inventory:Read (also the out-of-scope device)") {
        rig.allow_inventory = false;
    }
    SECTION("Inventory:Read without Execution:Execute") {
        rig.allow_execute = false;
    }
    SECTION("no session") {
        rig.authenticated = false;
    }
    const auto res = rig.t.mcp_call(kAgent1);
    if (rig.authenticated)
        gate_refusal(res, mcp::kPermissionDenied);
    else
        CHECK(res->status == 401); // refused before the tool is reached
    CHECK(res->body.find("demo") == std::string::npos);
    CHECK(rig.t.cat.actions_calls == 0);
    CHECK(rig.t.cat.domain_rows().empty());
}

// What the real gate writes, one case per shape the translation reads.
TEST_CASE("MCP list_device_actions: a gate's REST refusal is answered as a JSON-RPC error",
          "[mcp][hardware][actions]") {
    struct Shape {
        int status;
        int code;
        std::optional<std::int64_t> gate_retry;
        json retry;
    };
    const auto shape = GENERATE(Shape{401, mcp::kPermissionDenied, std::nullopt, nullptr},
                                Shape{403, mcp::kPermissionDenied, std::nullopt, nullptr},
                                Shape{503, mcp::kInternalError, 7000, 7000},
                                Shape{503, mcp::kInternalError, std::nullopt,
                                      mcp::kMcpStoreFaultRetryMs});
    const bool second_gate = GENERATE(false, true);
    Twin::Wiring w;
    w.auth = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "alice";
        s.mcp_tier = "operator";
        return s;
    };
    w.scoped = [&](const httplib::Request&, httplib::Response& res, const std::string& type,
                   const std::string&, const std::string&) {
        if (second_gate && type == "Inventory")
            return true;
        res.status = shape.status;
        res.set_content(yuzu::server::detail::a4_denial(
                            res, shape.status, "gate said no",
                            {.retry_after_ms = shape.gate_retry, .remediation = "gate advice"}),
                        "application/json");
        return false;
    };
    Twin t;
    t.wire(w);

    const auto error = gate_refusal(t.mcp_call(kAgent1), shape.code);
    CHECK(error.at("message") == "gate said no");
    CHECK(error.at("data").at("remediation") == "gate advice");
    CHECK(error.at("data").at("retry_after_ms") == shape.retry);
    CHECK(t.cat.actions_calls == 0);
    CHECK(t.cat.audits.empty()); // the gate audits its own refusal
}

TEST_CASE("MCP list_device_actions: readonly is refused at the tier check, supervised by the "
          "handler after the gates",
          "[mcp][hardware][actions]") {
    FakeGateTwin rig;
    std::size_t gates = 0;
    SECTION("readonly") {
        rig.tier = "readonly";
    }
    SECTION("supervised") {
        rig.tier = "supervised";
        gates = 2;
    }
    const auto res = rig.t.mcp_call(kAgent1);
    CHECK(error_code(res) == mcp::kTierDenied);
    CHECK(rig.gates.size() == gates);
    CHECK(rig.t.cat.actions_calls == 0);
    CHECK(rig.t.cat.domain_rows().empty());
    REQUIRE(rig.t.cat.audits.size() == 1);
    CHECK(rig.t.cat.audits[0].starts_with("mcp.list_device_actions|denied|"));
}

TEST_CASE("MCP list_device_actions: offline is an explicit state with no row of the verb",
          "[mcp][hardware][actions]") {
    FakeGateTwin rig;
    rig.t.cat.online = false;
    const auto data = structured(rig.t.mcp_call(kAgent1));
    CHECK(data.at("state") == "offline");
    CHECK(data.at("actions") == json::array());
    CHECK(rig.t.cat.domain_rows().empty());
    auto rest = rig.t.rest("/api/v1/hardware/agent-1/actions");
    REQUIRE(rest);
    CHECK(json::parse(rest->body).at("data") == data);
}

TEST_CASE("MCP list_device_actions: an unwired definition rule omits the definition parameters",
          "[mcp][hardware][actions]") {
    FakeGateTwin rig(FakeGateTwin::Unwire::DefinitionRead);
    const auto data = structured(rig.t.mcp_call(kAgent1));
    CHECK(data.at("definition_parameters_included") == false);
    CHECK(rig.t.cat.schema_calls == 0);
    CHECK(param_names(data, "demo", "typed").empty());
}

TEST_CASE("MCP list_device_actions: --mcp-read-only still serves this read",
          "[mcp][hardware][actions]") {
    FakeGateTwin rig;
    rig.t.read_only = true;
    CHECK(structured(rig.t.mcp_call(kAgent1)).at("actions").size() == 3);
}

TEST_CASE("MCP list_device_actions: a failed write of either audit row serves the list and says so",
          "[mcp][hardware][actions]") {
    // One case per term: the verb's own row, and the per-call mcp row.
    const std::string failing = GENERATE("hardware.actions.view", "mcp.list_device_actions");
    FakeGateTwin rig;
    rig.t.cat.failing_verb = failing;
    const auto data = structured(rig.t.mcp_call(kAgent1));
    INFO("failing verb: " << failing);
    CHECK(data.at("audit_persisted") == false);
    CHECK(data.at("actions").size() == 3);
}

TEST_CASE("MCP list_device_actions: a failed third definition read drops them all on both twins",
          "[mcp][hardware][actions]") {
    FakeGateTwin rig;
    rig.t.cat.extra_plugins = true;
    rig.t.cat.failing_schema_call = 3;

    const auto data = structured(rig.t.mcp_call(kAgent1));
    CHECK(rig.t.cat.schema_calls == 3); // the fourth plugin is never asked
    CHECK(data.at("state") == "ready");
    CHECK(data.at("definition_parameters_included") == false);
    CHECK(data.at("actions").size() == 5);
    CHECK(param_names(data, "demo", "typed").empty());
    CHECK(param_names(data, "demo", "hinted") == std::vector<std::string>{"path"});

    rig.t.cat.schema_calls = 0;
    auto rest = rig.t.rest("/api/v1/hardware/agent-1/actions");
    REQUIRE(rest);
    REQUIRE(rest->status == 200);
    CHECK(rig.t.cat.schema_calls == 3);
    CHECK(json::parse(rest->body).at("data") == data);
}

TEST_CASE(
    "MCP list_device_actions: a plugin version that is not valid UTF-8 is served on both twins",
    "[mcp][hardware][actions]") {
    FakeGateTwin rig;
    rig.t.cat.demo_version = "1\xff";
    const auto data = structured(rig.t.mcp_call(kAgent1));
    CHECK(data.at("actions")[0].at("plugin_version") == "1\xEF\xBF\xBD");
    auto rest = rig.t.rest("/api/v1/hardware/agent-1/actions");
    REQUIRE(rest);
    REQUIRE(rest->status == 200);
    CHECK(json::parse(rest->body).at("data") == data);
}

TEST_CASE("MCP list_device_actions: strict arguments are refused before any gate",
          "[mcp][hardware][actions]") {
    FakeGateTwin rig;
    const json bad = GENERATE(
        json::object(), json{{"agent_id", 7}}, json{{"agent_id", ""}},
        json{{"agent_id", "__all__"}}, json{{"agent_id", std::string(257, 'a')}},
        json{{"agent_id", "a\nb"}}, json{{"agent_id", "agent-1"}, {"plugin", 7}},
        json{{"agent_id", "agent-1"}, {"plugin", std::string(129, 'p')}},
        json{{"agent_id", "agent-1"}, {"action", "typed"}});
    INFO(bad.dump());
    CHECK(error_code(rig.t.mcp_call(bad)) == mcp::kInvalidParams);
    CHECK(rig.gates.empty());
    CHECK(rig.t.cat.actions_calls == 0);
    CHECK(rig.t.cat.audits.empty());
}

TEST_CASE("MCP list_device_actions: an unwired provider or gate is an error, never an empty list",
          "[mcp][hardware][actions]") {
    const auto unwire = GENERATE(FakeGateTwin::Unwire::Sources, FakeGateTwin::Unwire::ScopedPerm);
    FakeGateTwin rig(unwire);
    const auto res = rig.t.mcp_call(kAgent1);
    CHECK(error_code(res) == mcp::kInternalError);
    CHECK(res->body.find("\"actions\"") == std::string::npos);
    CHECK(rig.t.cat.domain_rows().empty());
}

TEST_CASE("MCP list_device_actions real gate: one of the two grants is not enough",
          "[pg][mcp][hardware][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_mcp_rbac_tpl);
    RealGateTwin rig(db.dsn());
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
    const auto error = gate_refusal(rig.t.mcp_call(kAgent1, rig.token()), mcp::kPermissionDenied);
    CHECK(error.at("message").get<std::string>().find(missing) != std::string::npos);
    CHECK(rig.t.cat.actions_calls == 0);
}

TEST_CASE("MCP list_device_actions real gate: a management-group grant reaches its own devices only",
          "[pg][mcp][hardware][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_mcp_rbac_tpl);
    RealGateTwin rig(db.dsn());
    auto group_grants = kBothGrants;
    group_grants.emplace_back("InstructionDefinition", "Read");
    rig.role("GroupActions", group_grants);
    ManagementGroup g;
    g.name = "HwActions";
    g.membership_type = "static";
    const auto group = rig.mgmt.create_group(g);
    REQUIRE(group.has_value());
    REQUIRE(rig.mgmt.add_member(*group, "agent-in").has_value());
    REQUIRE(rig.mgmt.assign_role({*group, "user", "minter", "GroupActions"}).has_value());
    const auto token = rig.token();

    const auto in = structured(rig.t.mcp_call({{"agent_id", "agent-in"}}, token));
    CHECK(in.at("state") == "ready");
    // The group role's InstructionDefinition:Read is not a global grant.
    CHECK(in.at("definition_parameters_included") == false);
    gate_refusal(rig.t.mcp_call({{"agent_id", "agent-out"}}, token), mcp::kPermissionDenied);
    CHECK(rig.t.cat.actions_calls == 1);
}

TEST_CASE("MCP list_device_actions real gate: the two transports admit the same MCP tiers",
          "[pg][mcp][hardware][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_mcp_rbac_tpl);
    RealGateTwin rig(db.dsn());
    rig.grant_global("BothGrants", kBothGrants);

    const auto op = rig.token({}, "operator");
    CHECK(structured(rig.t.mcp_call(kAgent1, op)).at("state") == "ready");
    CHECK(rig.t.rest("/api/v1/hardware/agent-1/actions", op)->status == 200);

    // The scoped gate skips the approval check on /mcp/v1/: the handler's refusal is what holds.
    const auto supervised = rig.token({}, "supervised");
    CHECK(error_code(rig.t.mcp_call(kAgent1, supervised)) == mcp::kTierDenied);
    CHECK(rig.t.rest("/api/v1/hardware/agent-1/actions", supervised)->status == 403);

    const auto readonly = rig.token({}, "readonly");
    CHECK(error_code(rig.t.mcp_call(kAgent1, readonly)) == mcp::kTierDenied);
    CHECK(rig.t.rest("/api/v1/hardware/agent-1/actions", readonly)->status == 403);
    CHECK(rig.t.cat.actions_calls == 2);
}

TEST_CASE("MCP list_device_actions real gate: a service token reaches its service, without "
          "definition parameters, as on REST",
          "[pg][mcp][hardware][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_mcp_rbac_tpl);
    RealGateTwin rig(db.dsn());
    for (const auto& [type, op] : kBothGrants)
        REQUIRE(rig.rbac.set_permission({"ITServiceOwner", type, op, "allow"}).has_value());
    // The minter itself holds the definition read, so only the service scope withholds it.
    rig.grant_global("BothAndDefinitions", {{"Inventory", "Read"},
                                            {"Execution", "Execute"},
                                            {"InstructionDefinition", "Read"}});
    REQUIRE(rig.tags.set_tag("agent-pay", "service", "payments").has_value());
    REQUIRE(rig.tags.set_tag("agent-hr", "service", "hr").has_value());

    const auto unscoped = structured(rig.t.mcp_call({{"agent_id", "agent-pay"}}, rig.token()));
    CHECK(unscoped.at("definition_parameters_included") == true);

    const auto token = rig.token("payments");
    const auto in = structured(rig.t.mcp_call({{"agent_id", "agent-pay"}}, token));
    CHECK(in.at("definition_parameters_included") == false);
    CHECK(param_names(in, "demo", "typed").empty());
    auto rest = rig.t.rest("/api/v1/hardware/agent-pay/actions", token);
    REQUIRE(rest);
    REQUIRE(rest->status == 200);
    CHECK(json::parse(rest->body).at("data") == in);

    gate_refusal(rig.t.mcp_call({{"agent_id", "agent-hr"}}, token), mcp::kPermissionDenied);
    CHECK(rig.t.cat.actions_calls == 3);
}

TEST_CASE("MCP list_device_actions real gate: a scope check that cannot be made is a retryable "
          "error",
          "[pg][mcp][hardware][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_mcp_rbac_tpl);
    RealGateTwin rig(db.dsn(), /*wire_tags=*/false);
    for (const auto& [type, op] : kBothGrants)
        REQUIRE(rig.rbac.set_permission({"ITServiceOwner", type, op, "allow"}).has_value());
    rig.grant_global("BothGrants", kBothGrants);

    const auto error =
        gate_refusal(rig.t.mcp_call(kAgent1, rig.token("payments")), mcp::kInternalError);
    CHECK(error.at("data").at("retry_after_ms") == 5000);
    CHECK(rig.t.cat.actions_calls == 0);
}

// An engine credential's tier is always `readonly`. The route's scoped gate decides it by RBAC
// grants before any tier check; the MCP handler's tier check refuses it.
TEST_CASE("MCP list_device_actions real gate: an engine credential is served on REST by its "
          "grants and refused on MCP",
          "[pg][mcp][hardware][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_mcp_rbac_tpl);
    const bool granted = GENERATE(true, false);
    RealGateTwin rig(db.dsn());
    EnginePrincipalStore engines{rig.pool};
    REQUIRE(engines.is_open());
    REQUIRE(engines.create("Actions reader", "minter", "test", "internal", "admin", "engine:hw")
                .has_value());
    rig.api_tokens->set_engine_referent_check(
        [&](const std::string& id) { return engines.get_for_auth(id).status; });
    rig.ar->set_engine_principal_store(&engines);
    rig.role("EngineActions", kBothGrants);
    if (granted)
        REQUIRE(rig.rbac.assign_role({"engine", "engine:hw", "EngineActions"}).has_value());
    const auto token = rig.api_tokens->create_token("hw-engine", "engine:hw", now_epoch() + 3600,
                                                    "", "readonly", "engine");
    REQUIRE(token.has_value());

    auto rest = rig.t.rest("/api/v1/hardware/agent-1/actions", *token);
    REQUIRE(rest);
    INFO("granted=" << granted << " " << rest->body);
    CHECK(rest->status == (granted ? 200 : 403));
    if (granted)
        CHECK(json::parse(rest->body).at("data").at("actions").size() == 3);
    CHECK(rig.t.cat.actions_calls == (granted ? 1 : 0));

    CHECK(error_code(rig.t.mcp_call(kAgent1, *token)) == mcp::kTierDenied);
    CHECK(rig.t.cat.actions_calls == (granted ? 1 : 0));
}

TEST_CASE("MCP list_device_actions real gate: with RBAC off an administrator is served, without "
          "definition parameters, on both transports",
          "[pg][mcp][hardware][actions]") {
    YUZU_REQUIRE_PG_DB_TPL(db, hw_actions_mcp_rbac_tpl);
    RealGateTwin rig(db.dsn());
    rig.rbac.set_rbac_enabled(false);

    // No role row, so the definition rule (a global RBAC grant) answers no.
    const auto admin = rig.token();
    const auto data = structured(rig.t.mcp_call(kAgent1, admin));
    CHECK(data.at("state") == "ready");
    CHECK(data.at("definition_parameters_included") == false);
    CHECK(param_names(data, "demo", "typed").empty());
    auto rest = rig.t.rest("/api/v1/hardware/agent-1/actions", admin);
    REQUIRE(rest);
    REQUIRE(rest->status == 200);
    CHECK(json::parse(rest->body).at("data") == data);

    // Legacy Execution:Execute is admin only.
    REQUIRE(rig.auth_mgr.upsert_user("plain", "correct-horse-battery-staple", auth::Role::user));
    const auto user =
        rig.api_tokens->create_token("hw-plain", "plain", now_epoch() + 3600, "", "operator");
    REQUIRE(user.has_value());
    gate_refusal(rig.t.mcp_call(kAgent1, *user), mcp::kPermissionDenied);
    CHECK(rig.t.rest("/api/v1/hardware/agent-1/actions", *user)->status == 403);
    CHECK(rig.t.cat.actions_calls == 2);
}
