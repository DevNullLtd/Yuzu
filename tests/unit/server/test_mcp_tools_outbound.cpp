/**
 * test_mcp_tools_outbound.cpp -- PR 1.4: the registry tools `list_outbound_connections` and
 * `get_outbound_connection`, the only MCP surface of an outbound connection, and the health read
 * `list_outbound_connection_health` (read-only, twin of GET /api/v1/outbound/connections/health).
 * Dispatches JSON-RPC through McpServer::build_handler() with fake ToolDeps closures; the leak
 * case reads a real Postgres store.
 *
 * It also holds the PR 1.8 cases for the registry tools `submit_outbound_request`,
 * `list_outbound_requests` and `get_outbound_request` and the approval ticket of the submit (in
 * `namespace outbound_request_tools`, below): fake ToolDeps closures for the enqueue service and
 * the request store; the cases that mint and consume a real approval ticket run against Postgres.
 *
 * And the PR 1.9 cases for the registry tools `cancel_outbound_request` and
 * `resolve_outbound_request`, the MCP twins of POST /api/v1/outbound/requests/{id}/cancel and
 * .../resolve (in `namespace outbound_resolution_tools`, below): fake ToolDeps closures for
 * ResolutionService; the cases that mint, approve and consume a real approval ticket carry [pg].
 *
 * The cases for `submit_outbound_request_batch` (many submits in one call, one approval) sit in the
 * same namespace as the single submit's, over the same fake closures: its tool record, its
 * handler called directly, and its approval ticket against Postgres.
 *
 * The PR 2.4 cases for `replay_outbound_request` (approval-gated like the two above, its ticket
 * binding the preview token) and `preview_outbound_request` (a read of what the next send would be,
 * also approval-gated at the supervised tier, its ticket naming the request) sit in the same
 * namespace, over the same fake closures.
 */
#include "mcp_server.hpp"
#include "mcp_server_testonly.hpp"
#include "mcp_tool_deps.hpp"
#include "outbound_connection_admin.hpp"
#include "outbound_connection_health.hpp"
#include "openapi_spec_access.hpp"
#include "outbound_registry.hpp"

#include "outbound_connection_pg_support.hpp"
#include "outbound_enqueue_service.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_support.hpp"
#include "outbound_request_visibility.hpp"
#include "approval_manager.hpp"
#include "mcp_jsonrpc.hpp"
#include "mcp_policy.hpp"
#include "outbound_resolution_routes.hpp"
#include "outbound_resolution_service.hpp"
#include "outbound_submit_batch.hpp"
#include "outbound_submit_batch_ticket.hpp"
#include "outbound_submit_common.hpp"
#include "outbound_submit_ticket.hpp"
#include "step_up_mcp_policy.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "test_approval_manager_pg_helper.hpp"
#include "test_json_schema_subset.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <httplib.h>
#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::mcp;
namespace ob = yuzu::server::outbound;
using json = nlohmann::json;

namespace {

constexpr const char* kList = "list_outbound_connections";
constexpr const char* kGet = "get_outbound_connection";
constexpr const char* kHealth = "list_outbound_connection_health";

ob::Connection make_connection(std::int64_t id, const std::string& slug) {
    ob::Connection c;
    c.id = id;
    c.spec = yuzu::test::spec_for(ob::AuthScheme::ApiKeyHeader, slug);
    c.revision = 1;
    c.created_at = 1;
    c.updated_at = 2;
    return c;
}

/// An oauth2_client_credentials connection with every oauth field set to a marker, so a test can
/// look for the token endpoint in an answer.
ob::Connection make_oauth_connection(std::int64_t id, const std::string& slug) {
    ob::Connection c;
    c.id = id;
    c.spec = yuzu::test::spec_for(ob::AuthScheme::None, slug);
    c.spec.auth = ob::AuthScheme::OAuth2ClientCredentials;
    c.spec.oauth.token_host = "token-host-marker.example.com";
    c.spec.oauth.token_port = 9443;
    c.spec.oauth.token_path = "/token-path-marker";
    c.spec.oauth.client_auth = ob::OAuthClientAuth::Form;
    c.spec.oauth.scope = "scope-marker";
    c.spec.oauth.extra = {{"audience", "extra-value-marker"}};
    c.revision = 1;
    c.created_at = 1;
    c.updated_at = 2;
    return c;
}

struct Harness {
    McpServer mcp;
    McpServer::HandlerFn handler;

    std::string tier{"readonly"};
    std::vector<std::string> audit_log; // "action|result"
    bool audit_succeeds{true};
    bool perm_result{true};
    std::optional<std::string> deny_securable; // perm_fn refuses only this securable
    std::vector<std::string> perm_calls;

    std::vector<ob::Connection> connections{make_connection(1, "first"),
                                            make_connection(2, "second")};
    std::optional<ob::ConnectionError> store_error;
    ob::OutboundConnectionStore* store{nullptr}; // when set, the closures read it
    bool wire_list{true};
    bool wire_get{true};
    bool wire_health{true};
    ob::HealthReport health_report;
    std::optional<ob::ConnectionError> health_error;
    int health_calls{0};

    void start() {
        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "alice";
            s.role = auth::Role::admin;
            s.mcp_tier = tier;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            perm_calls.push_back(type + ":" + op);
            const bool allowed = perm_result && !(deny_securable && *deny_securable == type);
            if (!allowed) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"gate says no"}})",
                                "application/json");
            }
            return allowed;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string&, const std::string&,
                               const std::string&) -> bool {
            audit_log.push_back(action + "|" + result);
            return audit_succeeds;
        };
        auto agents_fn = []() -> json {
            return json::array();
        };

        ToolDeps deps;
        if (wire_health)
            deps.outbound_health_fn =
                [this]() -> std::expected<ob::HealthReport, ob::ConnectionError> {
                ++health_calls;
                if (health_error)
                    return std::unexpected(*health_error);
                return health_report;
            };
        if (wire_list)
            deps.outbound_list_fn =
                [this]() -> std::expected<std::vector<ob::Connection>, ob::ConnectionError> {
                if (store_error)
                    return std::unexpected(*store_error);
                if (store)
                    return store->list();
                return connections;
            };
        if (wire_get)
            deps.outbound_get_fn =
                [this](std::int64_t id) -> std::expected<ob::Connection, ob::ConnectionError> {
                if (store_error)
                    return std::unexpected(*store_error);
                if (store)
                    return store->get(id);
                for (const auto& c : connections)
                    if (c.id == id)
                        return c;
                return std::unexpected(ob::ConnectionError::NotFound);
            };
        mcp.set_tool_deps(std::move(deps));

        handler = mcp.build_handler(
            std::move(auth_fn), std::move(perm_fn), std::move(audit_fn), std::move(agents_fn),
            /*rbac_store=*/nullptr, /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
            /*response_store=*/nullptr, /*audit_store=*/nullptr, /*tag_store=*/nullptr,
            /*inventory_store=*/nullptr, /*policy_store=*/nullptr, /*mgmt_store=*/nullptr,
            /*approval_manager=*/nullptr, /*schedule_engine=*/nullptr, read_only_mode_,
            mcp_disabled_, /*dispatch_fn=*/nullptr);
    }

    std::unique_ptr<httplib::Response> rpc(const json& req) {
        if (!handler)
            start();
        httplib::Request r;
        r.method = "POST";
        r.path = "/mcp/v1/";
        r.body = req.dump();
        r.set_header("Content-Type", "application/json");
        auto res = std::make_unique<httplib::Response>();
        res->status = 200;
        handler(r, *res);
        return res;
    }

    std::unique_ptr<httplib::Response> call(const char* tool, const json& args) {
        return rpc({{"jsonrpc", "2.0"},
                    {"id", 1},
                    {"method", "tools/call"},
                    {"params", {{"name", tool}, {"arguments", args}}}});
    }

    json served_tool(const char* name) {
        const auto res = rpc({{"jsonrpc", "2.0"}, {"id", 2}, {"method", "tools/list"}});
        for (const auto& t : json::parse(res->body)["result"]["tools"])
            if (t["name"] == name)
                return t;
        return json{};
    }

    [[nodiscard]] std::vector<std::string> audit_rows_of(const char* tool) const {
        std::vector<std::string> out;
        const std::string prefix = std::string{"mcp."} + tool + "|";
        for (const auto& a : audit_log)
            if (a.rfind(prefix, 0) == 0)
                out.push_back(a.substr(prefix.size()));
        return out;
    }

private:
    bool read_only_mode_{false};
    bool mcp_disabled_{false};
};

json structured_of(const httplib::Response& res) {
    const auto body = json::parse(res.body);
    INFO(res.body);
    REQUIRE(body.contains("result"));
    return body["result"]["structuredContent"];
}

json error_of(const httplib::Response& res) {
    const auto body = json::parse(res.body);
    INFO(res.body);
    REQUIRE(body.contains("error"));
    return body["error"];
}

/// True when the error carries a machine reason in its data.
bool names_reason(const json& error) {
    return error.contains("data") && error["data"].contains("reason");
}

} // namespace

TEST_CASE("outbound tools: three reads and no tool that changes a connection",
          "[mcp][outbound_connection]") {
    const auto rows = tool_security_rows_for_test();
    const auto writes = write_tool_names_for_test();
    for (const char* tool : {kList, kGet, kHealth}) {
        const auto it = std::find_if(rows.begin(), rows.end(),
                                     [&](const ToolSecurityRow& r) { return r.name == tool; });
        REQUIRE(it != rows.end());
        CHECK(it->securable == "OutboundConnection");
        CHECK(it->operation == "Read");
        CHECK(it->service_scope == ServiceScopeClassForTest::kDenied);
        CHECK(std::find(writes.begin(), writes.end(), tool) == writes.end());
    }
    for (const auto& name : tool_names_for_test()) {
        const std::string n{name};
        if (n.find("outbound_connection") == std::string::npos)
            continue;
        INFO(n);
        CHECK((n == kList || n == kGet || n == kHealth));
    }
}

TEST_CASE("outbound tools: every tier reads the projection, matching the served schema",
          "[mcp][outbound_connection]") {
    for (const std::string tier : {"readonly", "operator", "supervised"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        const auto list = h.call("list_outbound_connections", json::object());
        const auto listed = structured_of(*list);
        CHECK(listed.at("total") == 2);
        CHECK(listed.at("connections").at(0) == ob::connection_projection(h.connections[0]));
        CHECK(yuzu::test::schema_violation(
                  h.served_tool("list_outbound_connections")["outputSchema"], listed) == "");
        CHECK(h.audit_rows_of("list_outbound_connections") == std::vector<std::string>{"success"});

        const auto one = h.call("get_outbound_connection", {{"id", 2}});
        const auto got = structured_of(*one);
        CHECK(got == ob::connection_projection(h.connections[1]));
        CHECK(yuzu::test::schema_violation(h.served_tool("get_outbound_connection")["outputSchema"],
                                           got) == "");
        CHECK(h.audit_rows_of("get_outbound_connection") == std::vector<std::string>{"success"});
        CHECK_FALSE(got.contains("audit_persisted"));
        CHECK(h.perm_calls ==
              std::vector<std::string>{"OutboundConnection:Read", "OutboundConnection:Read"});
    }
}

TEST_CASE("outbound tools: an oauth connection shows the scheme name and no token endpoint",
          "[mcp][outbound_connection]") {
    Harness h;
    h.connections.push_back(make_oauth_connection(3, "tokens"));
    const auto listed = structured_of(*h.call(kList, json::object()));
    REQUIRE(listed.at("total") == 3);
    const auto got = structured_of(*h.call(kGet, {{"id", 3}}));
    CHECK(got.at("auth_scheme") == "oauth2_client_credentials");
    CHECK(got == ob::connection_projection(h.connections[2]));
    CHECK(listed.at("connections").at(2) == got);
    // Both answers satisfy the served output schemas, so the schemas list the new scheme name.
    CHECK(yuzu::test::schema_violation(h.served_tool(kList)["outputSchema"], listed) == "");
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], got) == "");
    // The projection keeps its eight keys: the token endpoint, style, scope and fields stay out.
    CHECK(got.size() == 8);
    const auto text = listed.dump() + got.dump();
    for (const std::string needle :
         {"token-host-marker", "9443", "token-path-marker", "scope-marker", "extra-value-marker",
          "client_auth", "has_credential", "oauth\""})
        CHECK(text.find(needle) == std::string::npos);
}

TEST_CASE("outbound tools: tls is a summary, null without settings, never a certificate or a pin",
          "[mcp][outbound_connection][outbound_tls]") {
    const std::string pem_marker = "ca-pem-marker-zzz";
    const std::string pin_a = "1wIqvuIJSf7rsW1LTfLX8jbTLE4WASkBMsehAfuGBT4=";
    const std::string pin_b = "5mw8kLRA7ehzkxJDEeJV/byMn6iHelQagW8vPOv4BRU=";
    Harness h;
    // 3: a custom CA, two pins and the floor 1.3. 4: pins only. 5: the floor only.
    h.connections.push_back(make_connection(3, "narrowed"));
    h.connections.back().spec.tls = ob::TlsSettings{"-----BEGIN CERTIFICATE-----\n" + pem_marker +
                                                        "\n-----END CERTIFICATE-----\n",
                                                    {pin_a, pin_b},
                                                    ob::TlsFloor::Tls13};
    h.connections.push_back(make_connection(4, "pinned"));
    h.connections.back().spec.tls = ob::TlsSettings{"", {pin_a}, ob::TlsFloor::Tls12};
    h.connections.push_back(make_connection(5, "floored"));
    h.connections.back().spec.tls = ob::TlsSettings{"", {}, ob::TlsFloor::Tls13};

    const auto listed = structured_of(*h.call(kList, json::object()));
    REQUIRE(listed.at("total") == 5);
    const auto summary = [](bool custom_ca, int pins, const char* floor) {
        json s = json::object();
        s["custom_ca"] = custom_ca;
        s["spki_pins"] = pins;
        s["min_version"] = floor;
        s["client_certificate"] = false;
        s["client_certificate_not_after"] = nullptr;
        return s;
    };
    // Without settings: null, so a caller can tell none from the defaults written out.
    CHECK(listed.at("connections").at(0).at("tls").is_null());
    CHECK(listed.at("connections").at(1).at("tls").is_null());
    CHECK(listed.at("connections").at(2).at("tls") == summary(true, 2, "1.3"));
    CHECK(listed.at("connections").at(3).at("tls") == summary(false, 1, "1.2"));
    CHECK(listed.at("connections").at(4).at("tls") == summary(false, 0, "1.3"));

    const auto got = structured_of(*h.call(kGet, {{"id", 3}}));
    CHECK(got.at("tls") == summary(true, 2, "1.3"));
    CHECK(got == ob::connection_projection(h.connections[2]));
    CHECK(got.at("tls").size() == 5);

    // Both answers satisfy the served schemas, and none holds the certificate text or a pin.
    CHECK(yuzu::test::schema_violation(h.served_tool(kList)["outputSchema"], listed) == "");
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], got) == "");
    const auto text = listed.dump() + got.dump();
    for (const std::string& needle : {pem_marker, pin_a, pin_b, std::string{"BEGIN"}})
        CHECK(text.find(needle) == std::string::npos);

    // Both schemas require the key; the get schema types its members.
    const auto schema = h.served_tool(kGet)["outputSchema"];
    const auto required = schema.at("required").get<std::vector<std::string>>();
    CHECK(std::find(required.begin(), required.end(), "tls") != required.end());
    const auto list_item =
        h.served_tool(kList)["outputSchema"].at("properties").at("connections").at("items");
    const auto list_required = list_item.at("required").get<std::vector<std::string>>();
    CHECK(std::find(list_required.begin(), list_required.end(), "tls") != list_required.end());
    CHECK(list_item.at("properties").at("tls") == schema.at("properties").at("tls"));
    const auto tls = schema.at("properties").at("tls");
    CHECK(tls.at("type") == json::array({"object", "null"}));
    CHECK(tls.at("properties").at("custom_ca").at("type") == "boolean");
    CHECK(tls.at("properties").at("spki_pins").at("type") == "integer");
    CHECK(tls.at("properties").at("min_version").at("enum") == json::array({"1.2", "1.3"}));
    CHECK(tls.at("properties").at("client_certificate").at("type") == "boolean");
    CHECK(tls.at("properties").at("client_certificate_not_after").at("type") ==
          json::array({"integer", "null"}));
    CHECK(tls.at("required").get<std::vector<std::string>>() ==
          std::vector<std::string>{"custom_ca", "spki_pins", "min_version", "client_certificate",
                                   "client_certificate_not_after"});
    CHECK(tls.at("additionalProperties") == false);
    // A summary with a certificate member would not pass.
    auto leaked = got;
    leaked["tls"]["ca_pem"] = pem_marker;
    CHECK(yuzu::test::schema_violation(schema, leaked) != "");
    auto no_tls = got;
    no_tls.erase("tls");
    CHECK(yuzu::test::schema_violation(schema, no_tls) != "");

    // The audit rows of the reads name no setting.
    for (const auto& row : h.audit_log) {
        CHECK(row.find(pem_marker) == std::string::npos);
        CHECK(row.find(pin_a) == std::string::npos);
    }
}

TEST_CASE("outbound tools: the quota group is read through both twins and named by the schema",
          "[mcp][outbound_connection]") {
    Harness h;
    h.connections[0].spec.quota_group = "vendor_a";
    h.connections[1].spec.quota_group.clear();

    const auto listed = structured_of(*h.call(kList, json::object()));
    CHECK(listed.at("connections").at(0).at("quota_group") == "vendor_a");
    CHECK(listed.at("connections").at(1).at("quota_group") == "");
    CHECK(yuzu::test::schema_violation(h.served_tool(kList)["outputSchema"], listed) == "");

    const auto got = structured_of(*h.call(kGet, {{"id", 1}}));
    CHECK(got.at("quota_group") == "vendor_a");
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], got) == "");

    // The field is a required property of both schemas, and the schemas stay closed.
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto schema = h.served_tool(tool)["outputSchema"];
        const auto& item = std::string{tool} == kList
                               ? schema.at("properties").at("connections").at("items")
                               : schema;
        CHECK(item.at("properties").at("quota_group").at("type") == "string");
        CHECK(std::find(item.at("required").begin(), item.at("required").end(), "quota_group") !=
              item.at("required").end());
        CHECK(item["additionalProperties"] == false);
    }
}

TEST_CASE("outbound tools: the permission gate decides", "[mcp][outbound_connection]") {
    Harness h;
    h.perm_result = false;
    for (const char* tool : {kList, kGet}) {
        const auto res = h.call(tool, tool == kGet ? json{{"id", 1}} : json::object());
        CHECK(res->status == 403);
        CHECK(res->body.find("gate says no") != std::string::npos);
        CHECK(res->body.find("first") == std::string::npos);
    }
}

TEST_CASE("outbound tools: arguments are strict", "[mcp][outbound_connection]") {
    Harness h;
    CHECK(error_of(*h.call(kList, {{"limit", 1}}))["code"] == kInvalidParams);
    for (const json& args : {json::object(), json{{"id", "1"}}, json{{"id", 0}}, json{{"id", -1}},
                             json{{"id", 1.5}}, json{{"id", 1}, {"extra", 1}}}) {
        INFO(args.dump());
        CHECK(error_of(*h.call(kGet, args))["code"] == kInvalidParams);
    }
    CHECK(h.audit_rows_of(kList) == std::vector<std::string>{"denied"});
}

TEST_CASE("outbound tools: not found is a caller fault, a store fault carries a retry hint",
          "[mcp][outbound_connection]") {
    Harness h;
    const auto missing = error_of(*h.call(kGet, {{"id", 99}}));
    CHECK(missing["code"] == kInvalidParams);
    CHECK(missing["data"]["retry_after_ms"].is_null());
    for (const auto error : {ob::ConnectionError::StoreUnavailable, ob::ConnectionError::DbError}) {
        h.store_error = error;
        for (const char* tool : {kList, kGet}) {
            const auto e = error_of(*h.call(tool, tool == kGet ? json{{"id", 1}} : json::object()));
            CHECK(e["code"] == kInternalError);
            CHECK(e["data"]["retry_after_ms"] == 5000);
        }
    }
}

TEST_CASE("outbound tools: a lost audit row is reported", "[mcp][outbound_connection]") {
    Harness h;
    h.audit_succeeds = false;
    CHECK(structured_of(*h.call(kList, json::object()))["audit_persisted"] == false);
    const auto one = structured_of(*h.call(kGet, {{"id", 1}}));
    CHECK(one["audit_persisted"] == false);
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], one) == "");
}

TEST_CASE("outbound tools: unwired closures answer an internal error, never an empty list",
          "[mcp][outbound_connection]") {
    Harness h;
    h.wire_list = false;
    h.wire_get = false;
    for (const char* tool : {kList, kGet}) {
        const auto e = error_of(*h.call(tool, tool == kGet ? json{{"id", 1}} : json::object()));
        CHECK(e["code"] == kInternalError);
        CHECK(h.audit_rows_of(tool) == std::vector<std::string>{"failure"});
    }
}

namespace {

/// Two connections: one held on a known circuit, one with an open circuit.
ob::HealthReport sample_health() {
    ob::HealthReport report;
    report.circuit_known = true;
    ob::ConnectionHealth held;
    held.id = 1;
    held.slug = "first";
    held.origin = "https://records.example.com:443";
    held.auth_scheme = "bearer_static";
    held.queue.pending = 4;
    held.queue.needs_resolution = 2;
    held.circuit.known = true;
    held.health = ob::Health::NeedsResolution;
    ob::ConnectionHealth open;
    open.id = 2;
    open.slug = "second";
    open.origin = "https://other.example.com:8443";
    open.auth_scheme = "none";
    open.quota_group = "vendor_a";
    open.circuit.known = true;
    open.circuit.state = ob::CircuitState::Open;
    open.circuit.failures = 5;
    open.circuit.retry_in = std::chrono::seconds{12};
    open.health = ob::Health::CircuitOpen;
    report.connections = {held, open};
    return report;
}

} // namespace

TEST_CASE("outbound health tool: every tier reads the shared view, matching the served schema",
          "[mcp][outbound_connection][outbound_connection_health]") {
    for (const std::string tier : {"readonly", "operator", "supervised"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        h.health_report = sample_health();
        const auto body = structured_of(*h.call("list_outbound_connection_health", json::object()));
        CHECK(h.health_calls == 1);
        // The same body the REST route answers inside `data`.
        CHECK(body["connections"] == ob::health_json(h.health_report)["connections"]);
        CHECK(body["total"] == 2);
        CHECK(body["connections"][0]["auth_scheme"] == "bearer_static");
        CHECK(body["connections"][1]["auth_scheme"] == "none");
        CHECK(body["circuit_known"] == true);
        CHECK(yuzu::test::schema_violation(
                  h.served_tool("list_outbound_connection_health")["outputSchema"], body) == "");
        CHECK_FALSE(body.contains("audit_persisted"));
        CHECK(h.audit_rows_of("list_outbound_connection_health") ==
              std::vector<std::string>{"success"});
    }
}

TEST_CASE("outbound health tool: a replica that is not the leader answers unavailable, valid "
          "against the schema",
          "[mcp][outbound_connection][outbound_connection_health]") {
    Harness h;
    h.health_report = sample_health();
    h.health_report.circuit_known = false;
    for (auto& c : h.health_report.connections) {
        c.circuit = {};
        c.health = ob::Health::Unknown;
    }
    const auto body = structured_of(*h.call(kHealth, json::object()));
    CHECK(body["circuit_known"] == false);
    CHECK(body["connections"][0]["circuit"] == json{{"state", "unavailable"}});
    CHECK(body["connections"][0]["health"] == "unknown");
    CHECK(yuzu::test::schema_violation(h.served_tool(kHealth)["outputSchema"], body) == "");
}

TEST_CASE("outbound health tool: read-only, no arguments, both permissions",
          "[mcp][outbound_connection][outbound_connection_health]") {
    const auto rows = tool_security_rows_for_test();
    const auto writes = write_tool_names_for_test();
    const auto it = std::find_if(rows.begin(), rows.end(),
                                 [&](const ToolSecurityRow& r) { return r.name == kHealth; });
    REQUIRE(it != rows.end());
    CHECK(it->securable == "OutboundConnection");
    CHECK(it->operation == "Read");
    CHECK(std::find(writes.begin(), writes.end(), kHealth) == writes.end());

    Harness h;
    const auto tool = h.served_tool(kHealth);
    CHECK(tool["inputSchema"]["additionalProperties"] == false);
    CHECK(tool["inputSchema"]["properties"].empty());
    CHECK(tool["annotations"]["readOnlyHint"] == true);
    CHECK(tool["description"].get<std::string>().find("OutboundRequestAll:Read") !=
          std::string::npos);

    // A call that names an argument is a caller fault and reads nothing.
    CHECK(error_of(*h.call(kHealth, {{"limit", 1}}))["code"] == kInvalidParams);
    CHECK(h.health_calls == 0);
    CHECK(h.audit_rows_of(kHealth) == std::vector<std::string>{"denied"});
}

TEST_CASE("outbound health tool: the connection read and the all-submitters read are both needed",
          "[mcp][outbound_connection][outbound_connection_health]") {
    SECTION("both pass: both are asked, in order") {
        Harness h;
        h.health_report = sample_health();
        REQUIRE(h.call(kHealth, json::object())->status == 200);
        CHECK(h.perm_calls ==
              std::vector<std::string>{"OutboundConnection:Read", "OutboundRequestAll:Read"});
    }
    SECTION("no OutboundConnection:Read") {
        Harness h;
        h.deny_securable = "OutboundConnection";
        const auto res = h.call(kHealth, json::object());
        CHECK(res->status == 403);
        CHECK(h.health_calls == 0);
        CHECK(res->body.find("first") == std::string::npos);
    }
    SECTION("no OutboundRequestAll:Read: the counts cover every submitter") {
        Harness h;
        h.health_report = sample_health();
        h.deny_securable = "OutboundRequestAll";
        const auto res = h.call(kHealth, json::object());
        CHECK(res->status == 403);
        CHECK(h.health_calls == 0);
        CHECK(res->body.find("first") == std::string::npos);
        CHECK(h.perm_calls ==
              std::vector<std::string>{"OutboundConnection:Read", "OutboundRequestAll:Read"});
    }
    SECTION("OutboundRequest:Read is not asked: refusing only it changes nothing") {
        Harness h;
        h.health_report = sample_health();
        h.deny_securable = "OutboundRequest";
        const auto res = h.call(kHealth, json::object());
        CHECK(res->status == 200);
        CHECK(h.health_calls == 1);
        CHECK(h.perm_calls ==
              std::vector<std::string>{"OutboundConnection:Read", "OutboundRequestAll:Read"});
    }
}

TEST_CASE(
    "outbound health tool: the all-submitters read is a read at every tier, never approval-gated",
    "[mcp][outbound_connection][outbound_connection_health]") {
    for (const char* tier : {"readonly", "operator", "supervised"}) {
        INFO("tier: " << tier);
        CHECK(tier_allows(tier, "OutboundRequestAll", "Read"));
        CHECK_FALSE(requires_approval(tier, "OutboundRequestAll", "Read"));
    }
    for (const std::string tier : {"readonly", "operator", "supervised"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        h.health_report = sample_health();
        CHECK(h.call(kHealth, json::object())->status == 200);
        CHECK(h.health_calls == 1);
    }
}

TEST_CASE(
    "outbound health tool: a store fault carries a retry hint, an unwired closure fails closed",
    "[mcp][outbound_connection][outbound_connection_health]") {
    SECTION("store fault") {
        Harness h;
        for (const auto error :
             {ob::ConnectionError::StoreUnavailable, ob::ConnectionError::DbError}) {
            h.health_error = error;
            const auto e = error_of(*h.call(kHealth, json::object()));
            CHECK(e["code"] == kInternalError);
            CHECK(e["data"]["retry_after_ms"] == 5000);
        }
    }
    SECTION("unwired") {
        Harness h;
        h.wire_health = false;
        const auto e = error_of(*h.call(kHealth, json::object()));
        CHECK(e["code"] == kInternalError);
        CHECK(h.audit_rows_of(kHealth) == std::vector<std::string>{"failure"});
        CHECK(h.perm_calls.empty()); // refused before any permission is spent
    }
}

TEST_CASE("outbound health tool: a lost audit row is reported",
          "[mcp][outbound_connection][outbound_connection_health]") {
    Harness h;
    h.health_report = sample_health();
    h.audit_succeeds = false;
    const auto body = structured_of(*h.call(kHealth, json::object()));
    CHECK(body["audit_persisted"] == false);
    CHECK(yuzu::test::schema_violation(h.served_tool(kHealth)["outputSchema"], body) == "");
}

TEST_CASE("outbound tools[pg]: T-LEAK the projection holds no credential, path or header name",
          "[pg][mcp][outbound_connection][security]") {
    yuzu::test::AdminStoreFixture pg;
    const std::string user = "leak-user-name";
    const std::string secret = "Leak+S3cret/value==&?";
    std::vector<std::int64_t> ids;
    for (const auto scheme :
         {ob::AuthScheme::Basic, ob::AuthScheme::BearerStatic, ob::AuthScheme::ApiKeyHeader,
          ob::AuthScheme::OAuth2ClientCredentials}) {
        auto spec =
            yuzu::test::spec_for(scheme, "leak_" + std::to_string(static_cast<int>(scheme)));
        spec.path_prefix = "/prefix-marker";
        if (scheme == ob::AuthScheme::OAuth2ClientCredentials) {
            spec.oauth.token_host = "token-host-marker.example.com";
            spec.oauth.token_path = "/token-path-marker";
            spec.oauth.client_auth = ob::OAuthClientAuth::Form;
            spec.oauth.scope = "scope-marker";
            spec.oauth.extra = {{"audience", "extra-value-marker"}};
        }
        const std::string u =
            scheme == ob::AuthScheme::Basic || scheme == ob::AuthScheme::OAuth2ClientCredentials
                ? user
                : std::string{};
        const auto id = pg.store->create(
            spec, ob::CredentialInput{yuzu::test::as_bytes(u), yuzu::test::as_bytes(secret)});
        REQUIRE(id.has_value());
        ids.push_back(*id);
    }
    Harness h;
    h.store = pg.store.get();
    std::string replies = h.call(kList, json::object())->body;
    for (const auto id : ids)
        replies += h.call(kGet, {{"id", id}})->body;
    replies += h.call(kGet, {{"id", 999999}})->body;
    REQUIRE(replies.find("leak_1") != std::string::npos);
    REQUIRE(replies.find("oauth2_client_credentials") != std::string::npos);
    for (const std::string& needle :
         {user, secret, std::string{"prefix-marker"}, std::string{"X-Service-Key"},
          std::string{"has_credential"}, std::string{"token-host-marker"},
          std::string{"token-path-marker"}, std::string{"scope-marker"},
          std::string{"extra-value-marker"}, std::string{"client_auth"}}) {
        INFO(needle);
        CHECK(replies.find(needle) == std::string::npos);
    }
}

// ---- PR 1.8: submit_outbound_request, list_outbound_requests, get_outbound_request ----

namespace outbound_request_tools {

using namespace yuzu::server;
using namespace yuzu::server::mcp;
namespace ob = yuzu::server::outbound;
using json = nlohmann::json;

namespace {

constexpr const char* kSubmit = "submit_outbound_request";
constexpr const char* kList = "list_outbound_requests";
constexpr const char* kGet = "get_outbound_request";
constexpr const char* kRequestId = "0b0c4f60-1111-4222-8333-000000000001";

json submit_args() {
    return {{"connection_id", 3},
            {"pack", "fixture"},
            {"definition_id", "create_ticket"},
            {"variables", {{"summary", "VARIABLE-MARKER"}, {"priority", "2"}}},
            {"caller_key", "CALLER-KEY-MARKER"}};
}

ob::RequestRecord make_record(const std::string& id, ob::RequestState state) {
    ob::RequestRecord r;
    r.id = id;
    r.connection_id = 3;
    r.pack = "fixture";
    r.pack_version = 1;
    r.pack_digest_hex = std::string(64, 'a');
    r.definition_id = "create_ticket";
    r.submitter = "alice";
    r.namespace_key_hex = std::string(64, 'b');
    r.caller_key = "CALLER-KEY-MARKER";
    r.payload_digest_hex = std::string(64, 'c');
    r.variables = "VARIABLE-MARKER";
    r.state = state;
    r.attempt_no = 2;
    r.attempt_token = "TOKEN-MARKER";
    r.claim_expires_at_ms = 5;
    r.next_attempt_at_ms = 10;
    r.expires_at_ms = 20;
    r.created_at_ms = 1000;
    r.updated_at_ms = 2000;
    r.outcome = "failed";
    r.outcome_reason = "credential_mismatch";
    r.external_ref = "VENDOR-REF-MARKER";
    r.audit_owed = true;
    return r;
}

/// Declaration order: the approvals pointer is set before start().
struct Harness {
    McpServer mcp;
    McpServer::HandlerFn handler;
    ApprovalManager* approvals{nullptr};

    std::string tier{"supervised"};
    std::string username{"alice"};
    std::string token_id{"tok-1"};
    bool perm_result{true};
    std::vector<std::string> perm_calls;
    std::vector<std::string> audit_log; // "action|result"
    bool audit_succeeds{true};

    // The fake enqueue service and request store.
    int dry_run_calls{0};
    int submit_calls{0};
    std::optional<ob::RequestError> dry_error;
    std::optional<ob::RequestError> submit_error;
    std::optional<ob::KeyMatch> existing;
    /// When set, the dry run and the submit go to this real service and the two errors above are
    /// not used.
    ob::OutboundEnqueueService* service{nullptr};
    ob::SubmitRequest last_submit;

    // The batch tool. The dry run fails for the item with caller key `dry_fail_key` and answers an
    // existing request for the item with caller key `existing_key`; `content_digest` makes the
    // payload digest depend on the item (the single tool's tests keep one constant digest).
    // `batch_room` and the batch runner are fakes too: the runner answers `batch_outcome`, or one
    // queued entry per item when that holds none.
    bool content_digest{false};
    std::optional<std::string> dry_fail_key;
    std::optional<ob::RequestError> dry_fail_error;
    std::optional<std::string> existing_key;
    std::int32_t dry_body_bytes{10};
    bool wire_batch{true};
    bool wire_stopping{true};
    bool stop_now{false}; // the server is stopping
    int stop_calls{0};
    int room_calls{0};
    std::optional<ob::RequestError> room_error;
    std::int64_t last_room_bytes{-1};
    std::int64_t last_room_requests{-1};
    std::string last_room_submitter;
    int batch_calls{0};
    ob::BatchArguments last_batch;
    std::chrono::seconds last_batch_ttl{0};
    ob::BatchCaller last_batch_caller;
    ob::BatchOutcome batch_outcome;

    std::vector<ob::RequestRecord> records;
    std::optional<ob::RequestError> read_error;
    ob::ListFilter last_filter;
    std::optional<ob::ListCursor> last_after;
    std::size_t last_limit{0};
    bool wire_ports{true};

    // The read scope. Own resolves to the session's username, All to every submitter, and
    // Unavailable to the store-unavailable error. The list and get ports keep only the rows the
    // scope they are handed allows, as the store does.
    enum class ScopeMode { Own, All, Unavailable };
    ScopeMode scope_mode{ScopeMode::Own};
    bool wire_scope{true};
    bool wire_session{true};
    std::vector<std::string> scope_usernames; // the username each resolution was given
    int store_reads{0};                       // calls of the list and get ports
    std::optional<ob::RequestReadScope> last_scope;

    void start() {
        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = username;
            s.role = auth::Role::admin;
            s.mcp_tier = tier;
            s.api_token_id = token_id;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            perm_calls.push_back(type + ":" + op);
            if (!perm_result) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"gate says no"}})",
                                "application/json");
            }
            return perm_result;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string&, const std::string&,
                               const std::string&) -> bool {
            audit_log.push_back(action + "|" + result);
            return audit_succeeds;
        };
        auto agents_fn = []() -> json {
            return json::array();
        };

        ToolDeps deps;
        deps.session_fn = [this](const httplib::Request&) -> std::optional<auth::Session> {
            if (!wire_session)
                return std::nullopt;
            auth::Session s;
            s.username = username;
            s.role = auth::Role::admin;
            s.mcp_tier = tier;
            s.api_token_id = token_id;
            return s;
        };
        if (wire_ports) {
            auto& p = deps.outbound_request_ports;
            p.dry_run = [this](const ob::SubmitRequest& r)
                -> std::expected<ob::DryRunResult, ob::RequestError> {
                ++dry_run_calls;
                if (service != nullptr)
                    return service->dry_run(r);
                if (dry_error)
                    return std::unexpected(*dry_error);
                if (dry_fail_key && r.caller_key == dry_fail_key)
                    return std::unexpected(dry_fail_error.value_or(ob::RequestError::BadVariables));
                ob::DryRunResult out;
                out.payload_digest[0] = 0x77;
                if (content_digest) {
                    std::string text =
                        r.pack + "|" + r.definition_id + "|" + std::to_string(r.connection_id) +
                        "|" + r.ordering_key.value_or("-") + "|" + r.caller_key.value_or("-");
                    for (const auto& [name, value] : r.variables)
                        text += "|" + name + "=" + value;
                    if (const auto d = ob::digest_fields(
                            std::vector<std::string_view>{std::string_view{text}}))
                        out.payload_digest = *d;
                }
                out.body_bytes = dry_body_bytes;
                out.existing = existing;
                if (existing_key && r.caller_key == existing_key)
                    out.existing = ob::KeyMatch{kRequestId, ob::RequestState::Pending};
                return out;
            };
            p.batch_room = [this](std::string_view submitter, std::int64_t bytes,
                                  std::int64_t requests) -> std::expected<bool, ob::RequestError> {
                ++room_calls;
                last_room_submitter = std::string{submitter};
                last_room_bytes = bytes;
                last_room_requests = requests;
                if (room_error)
                    return std::unexpected(*room_error);
                return true;
            };
            if (wire_stopping)
                p.stopping = [this] {
                    ++stop_calls;
                    return stop_now;
                };
            if (wire_batch)
                p.submit_batch = [this](const ob::BatchArguments& batch, std::chrono::seconds ttl,
                                        const ob::BatchCaller& caller) {
                    ++batch_calls;
                    last_batch = batch;
                    last_batch_ttl = ttl;
                    last_batch_caller = caller;
                    ob::BatchOutcome out = batch_outcome;
                    if (out.entries.empty() && !out.call_error) {
                        for (std::size_t i = 0; i < batch.items.size(); ++i) {
                            ob::BatchEntry e;
                            e.result = ob::BatchResult::Queued;
                            e.request_id = "req-" + std::to_string(i + 1);
                            out.entries.push_back(e);
                        }
                    }
                    return out;
                };
            p.attribution = [](const httplib::Request&) {
                return ob::SubmitAttribution{"agent", "203.0.113.9", "mcp-client", "", "admin"};
            };
            p.submit =
                [this](
                    const ob::SubmitRequest& r) -> std::expected<ob::Accepted, ob::RequestError> {
                ++submit_calls;
                last_submit = r;
                if (service != nullptr)
                    return service->submit(r);
                if (submit_error)
                    return std::unexpected(*submit_error);
                ob::Accepted a;
                a.request_id = kRequestId;
                a.state = ob::RequestState::Pending;
                return a;
            };
            if (wire_scope)
                p.read_scope = [this](const httplib::Request&, const std::string& user)
                    -> std::expected<ob::RequestReadScope, ob::RequestError> {
                    scope_usernames.push_back(user);
                    switch (scope_mode) {
                    case ScopeMode::All:
                        return ob::RequestReadScope::all();
                    case ScopeMode::Unavailable:
                        return std::unexpected(ob::RequestError::Unavailable);
                    case ScopeMode::Own:
                        break;
                    }
                    return ob::RequestReadScope::own(user);
                };
            p.list = [this](const ob::RequestReadScope& scope, const ob::ListFilter& f,
                            const std::optional<ob::ListCursor>& after,
                            std::size_t limit) -> std::expected<ob::ListPage, ob::RequestError> {
                ++store_reads;
                last_scope = scope;
                last_filter = f;
                last_after = after;
                last_limit = limit;
                if (read_error)
                    return std::unexpected(*read_error);
                ob::ListPage page;
                for (const auto& r : records)
                    if (!scope.submitter() || *scope.submitter() == r.submitter)
                        page.rows.push_back(r);
                if (page.rows.size() >= 2)
                    page.next = ob::ListCursor{1000, kRequestId};
                return page;
            };
            p.get = [this](std::string_view id, const ob::RequestReadScope& scope)
                -> std::expected<ob::RequestRecord, ob::RequestError> {
                ++store_reads;
                last_scope = scope;
                if (read_error)
                    return std::unexpected(*read_error);
                for (const auto& r : records)
                    if (r.id == id && (!scope.submitter() || *scope.submitter() == r.submitter))
                        return r;
                return std::unexpected(ob::RequestError::NotFound);
            };
            p.connection_slug = [](std::int64_t id) -> std::optional<std::string> {
                if (id == 3)
                    return std::string{"vendor_prod"};
                return std::nullopt;
            };
        }
        mcp.set_tool_deps(std::move(deps));

        handler = mcp.build_handler(
            std::move(auth_fn), std::move(perm_fn), std::move(audit_fn), std::move(agents_fn),
            /*rbac_store=*/nullptr, /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
            /*response_store=*/nullptr, /*audit_store=*/nullptr, /*tag_store=*/nullptr,
            /*inventory_store=*/nullptr, /*policy_store=*/nullptr, /*mgmt_store=*/nullptr,
            approvals, /*schedule_engine=*/nullptr, /*read_only_mode=*/false_,
            /*mcp_disabled=*/false_, /*dispatch_fn=*/nullptr);
    }

    std::unique_ptr<httplib::Response> rpc(const json& req) {
        if (!handler)
            start();
        httplib::Request r;
        r.method = "POST";
        r.path = "/mcp/v1/";
        r.body = req.dump();
        r.set_header("Content-Type", "application/json");
        auto res = std::make_unique<httplib::Response>();
        res->status = 200;
        handler(r, *res);
        return res;
    }

    json call(const char* tool, const json& args) {
        const auto res = rpc({{"jsonrpc", "2.0"},
                              {"id", 1},
                              {"method", "tools/call"},
                              {"params", {{"name", tool}, {"arguments", args}}}});
        return json::parse(res->body);
    }

    json served_tool(const char* name) {
        const auto res = rpc({{"jsonrpc", "2.0"}, {"id", 2}, {"method", "tools/list"}});
        for (const auto& t : json::parse(res->body)["result"]["tools"])
            if (t["name"] == name)
                return t;
        return json{};
    }

    [[nodiscard]] std::vector<std::string> audit_rows_of(const char* tool) const {
        std::vector<std::string> out;
        const std::string prefix = std::string{"mcp."} + tool + "|";
        for (const auto& a : audit_log)
            if (a.rfind(prefix, 0) == 0)
                out.push_back(a.substr(prefix.size()));
        return out;
    }

private:
    bool false_{false};
};

json structured_of(const json& body) {
    INFO(body.dump());
    REQUIRE(body.contains("result"));
    return body["result"]["structuredContent"];
}

json error_of(const json& body) {
    INFO(body.dump());
    REQUIRE(body.contains("error"));
    return body["error"];
}

} // namespace

TEST_CASE("outbound request tools: classification, annotations and the write set",
          "[mcp][outbound_request]") {
    const auto rows = tool_security_rows_for_test();
    const auto writes = write_tool_names_for_test();
    struct Expect {
        const char* tool;
        const char* operation;
        bool write;
    };
    for (const auto& e : {Expect{kSubmit, "Execute", true}, Expect{kList, "Read", false},
                          Expect{kGet, "Read", false}}) {
        INFO(e.tool);
        const auto it = std::find_if(rows.begin(), rows.end(),
                                     [&](const ToolSecurityRow& r) { return r.name == e.tool; });
        REQUIRE(it != rows.end());
        CHECK(it->securable == "OutboundRequest");
        CHECK(it->operation == e.operation);
        CHECK(it->service_scope == ServiceScopeClassForTest::kDenied);
        const bool in_writes = std::find(writes.begin(), writes.end(), e.tool) != writes.end();
        CHECK(in_writes == e.write);
    }
    Harness h;
    const auto submit = h.served_tool(kSubmit);
    REQUIRE_FALSE(submit.empty());
    CHECK(submit["annotations"]["readOnlyHint"] == false);
    CHECK(submit["annotations"]["destructiveHint"] == true);
    // One static bool per tool: a caller key does not make a submit idempotent.
    CHECK(submit["annotations"]["idempotentHint"] == false);
    for (const char* tool : {kList, kGet}) {
        const auto t = h.served_tool(tool);
        REQUIRE_FALSE(t.empty());
        CHECK(t["annotations"]["readOnlyHint"] == true);
        CHECK(t["annotations"]["destructiveHint"] == false);
    }
}

TEST_CASE(
    "outbound request tools: the submit's input schema bounds the lifetime and requires a key",
    "[mcp][outbound_request]") {
    Harness h;
    const auto tool = h.served_tool(kSubmit);
    const auto& schema = tool["inputSchema"];
    CHECK(schema["properties"]["ttl_seconds"]["maximum"] == 86400);
    CHECK(schema["properties"]["ttl_seconds"]["minimum"] == 1);
    CHECK(schema["properties"]["approval_id"]["type"] == "string");
    CHECK(schema["additionalProperties"] == false);
    const auto& required = schema["required"];
    for (const char* key : {"connection_id", "pack", "definition_id", "variables", "caller_key"})
        CHECK(std::find(required.begin(), required.end(), key) != required.end());
    // The description carries the questions an agentic worker asks.
    const std::string description = tool["description"].get<std::string>();
    for (const char* needle : {"approval_id", "not the send", "queued, not delivered", "caller_key",
                               "key_conflict", "retry_after_ms", "ttl_seconds"})
        CHECK(description.find(needle) != std::string::npos);
    CHECK(description.find("Nothing sends") == std::string::npos);
    // The retention rule: a repeat of the key after the request was deleted still answers the
    // original request, and a read by that id does not.
    CHECK(description.find("after the request was deleted (180 days after it ended) still returns "
                           "the original request id and final state for another 30 days (210 days "
                           "in all); a read by that id answers not found") != std::string::npos);
    const std::string read_description = h.served_tool(kGet)["description"].get<std::string>();
    CHECK(read_description.find("a read by that id answers not found") != std::string::npos);
}

TEST_CASE("outbound request tools: the submit schema offers an optional ordering_key and says what "
          "it does not promise",
          "[mcp][outbound_request][outbound_ordering]") {
    Harness h;
    const auto tool = h.served_tool(kSubmit);
    const auto& props = tool["inputSchema"]["properties"];
    REQUIRE(props.contains("ordering_key"));
    CHECK(props["ordering_key"]["type"] == "string");
    CHECK(props["ordering_key"]["minLength"] == 1);
    CHECK(props["ordering_key"]["maxLength"] == 128);
    CHECK(props["ordering_key"]["pattern"] == "^[A-Za-z0-9._:-]{1,128}$");
    // Optional: the caller key is the only key the tool requires.
    const auto& required = tool["inputSchema"]["required"];
    CHECK(std::find(required.begin(), required.end(), "ordering_key") == required.end());
    // The guarantee and its limits are in the property text and in the tool text.
    const std::string property_text = props["ordering_key"]["description"].get<std::string>();
    for (const char* needle :
         {"does not start sending", "same submitter", "same connection", "dead", "needs_resolution",
          "operator cancels it, or replays it and it then ends", "operator resolves it", "expire",
          "does not promise", "in flight", "not ordered against each other"})
        CHECK(property_text.find(needle) != std::string::npos);
    const std::string description = tool["description"].get<std::string>();
    for (const char* needle : {"ordering_key", "does not promise the order", "bad_ordering_key"})
        CHECK(description.find(needle) != std::string::npos);
    // The key never appears in the tool's own output schema.
    CHECK(tool["outputSchema"]["properties"].contains("ordering_key") == false);
}

TEST_CASE("outbound request tools: get shows has_ordering_key and blocked_by, never the key",
          "[mcp][outbound_request][outbound_ordering]") {
    Harness h;
    auto unkeyed = make_record(kRequestId, ob::RequestState::Delivered);
    auto head = make_record("0b0c4f60-1111-4222-8333-000000000002", ob::RequestState::Dead);
    head.ordering_key = "ORDERING-KEY-MARKER";
    head.ordering_seq = 1;
    auto waiting = make_record("0b0c4f60-1111-4222-8333-000000000003", ob::RequestState::Pending);
    waiting.ordering_key = "ORDERING-KEY-MARKER";
    waiting.ordering_seq = 2;
    waiting.blocked_by = "0b0c4f60-1111-4222-8333-000000000002";
    h.records = {unkeyed, head, waiting};
    const auto schema = h.served_tool(kGet)["outputSchema"];
    CHECK(schema["properties"].contains("has_ordering_key"));
    CHECK(schema["properties"]["blocked_by"]["type"] == "string");
    CHECK(std::find(schema["required"].begin(), schema["required"].end(), "has_ordering_key") !=
          schema["required"].end());
    CHECK(std::find(schema["required"].begin(), schema["required"].end(), "blocked_by") ==
          schema["required"].end());

    const auto got_unkeyed = h.call(kGet, {{"id", kRequestId}});
    const auto a = structured_of(got_unkeyed);
    CHECK(yuzu::test::schema_violation(schema, a) == "");
    CHECK(a["has_ordering_key"] == false);
    CHECK_FALSE(a.contains("blocked_by"));

    const auto got_head = h.call(kGet, {{"id", head.id}});
    const auto b = structured_of(got_head);
    CHECK(yuzu::test::schema_violation(schema, b) == "");
    CHECK(b["has_ordering_key"] == true);
    CHECK_FALSE(b.contains("blocked_by"));
    // A dead request with a key has two operator actions: cancel releases the key, and replay
    // sends the request again.
    CHECK(b["accepted_actions"] == json::array({"cancel", "replay"}));

    const auto got_waiting = h.call(kGet, {{"id", waiting.id}});
    const auto c = structured_of(got_waiting);
    CHECK(yuzu::test::schema_violation(schema, c) == "");
    CHECK(c["has_ordering_key"] == true);
    CHECK(c["blocked_by"] == head.id);

    for (const auto* body : {&got_unkeyed, &got_head, &got_waiting})
        CHECK(body->dump().find("ORDERING-KEY-MARKER") == std::string::npos);
    // The list items carry neither field.
    const auto listed = structured_of(h.call(kList, json::object()));
    for (const auto& item : listed["requests"]) {
        CHECK_FALSE(item.contains("has_ordering_key"));
        CHECK_FALSE(item.contains("blocked_by"));
    }
}

TEST_CASE("outbound request tools: a dead request on which a check found more than one row "
          "offers no replay",
          "[mcp][outbound_request][outbound_probe]") {
    Harness h;
    auto plain = make_record(kRequestId, ob::RequestState::Dead);
    auto flagged = make_record("0b0c4f60-1111-4222-8333-000000000004", ob::RequestState::Dead);
    flagged.duplicate_found = true;
    auto keyed = make_record("0b0c4f60-1111-4222-8333-000000000005", ob::RequestState::Dead);
    keyed.duplicate_found = true;
    keyed.ordering_key = "k";
    keyed.ordering_seq = 1;
    h.records = {plain, flagged, keyed};
    const auto schema = h.served_tool(kGet)["outputSchema"];

    const auto a = structured_of(h.call(kGet, {{"id", plain.id}}));
    CHECK(yuzu::test::schema_violation(schema, a) == "");
    CHECK(a["accepted_actions"] == json::array({"replay"}));

    const auto b = structured_of(h.call(kGet, {{"id", flagged.id}}));
    CHECK(yuzu::test::schema_violation(schema, b) == "");
    CHECK(b["accepted_actions"] == json::array());
    REQUIRE(b.contains("check"));
    CHECK(b["check"] == json{{"open", false}, {"duplicate_found", true}});

    const auto c = structured_of(h.call(kGet, {{"id", keyed.id}}));
    CHECK(yuzu::test::schema_violation(schema, c) == "");
    CHECK(c["accepted_actions"] == json::array({"cancel"}));
}

TEST_CASE("outbound request tools: get shows the check only while it is open or found more than "
          "one row",
          "[mcp][outbound_request][outbound_probe]") {
    Harness h;
    auto plain = make_record(kRequestId, ob::RequestState::NeedsResolution);
    auto open =
        make_record("0b0c4f60-1111-4222-8333-000000000002", ob::RequestState::NeedsResolution);
    open.probe_deadline_ms = 1'800'000'000'000;
    auto many =
        make_record("0b0c4f60-1111-4222-8333-000000000003", ob::RequestState::NeedsResolution);
    many.duplicate_found = true;
    h.records = {plain, open, many};
    const auto schema = h.served_tool(kGet)["outputSchema"];
    REQUIRE(schema["properties"].contains("check"));
    const auto& check_schema = schema["properties"]["check"];
    CHECK(check_schema["additionalProperties"] == false);
    CHECK(check_schema["required"] == json::array({"open", "duplicate_found"}));
    CHECK(check_schema["properties"]["deadline_ms"]["type"] == "integer");
    // The check is not a required field of the request.
    CHECK(std::find(schema["required"].begin(), schema["required"].end(), "check") ==
          schema["required"].end());

    const auto a = structured_of(h.call(kGet, {{"id", plain.id}}));
    CHECK(yuzu::test::schema_violation(schema, a) == "");
    CHECK_FALSE(a.contains("check"));
    CHECK(a["accepted_actions"] == json::array({"delivered", "send_again", "abandon"}));

    const auto b = structured_of(h.call(kGet, {{"id", open.id}}));
    CHECK(yuzu::test::schema_violation(schema, b) == "");
    REQUIRE(b.contains("check"));
    CHECK(b["check"] ==
          json{{"open", true}, {"deadline_ms", 1'800'000'000'000}, {"duplicate_found", false}});
    CHECK(b["accepted_actions"] == json::array({"delivered", "abandon"}));

    const auto c = structured_of(h.call(kGet, {{"id", many.id}}));
    CHECK(yuzu::test::schema_violation(schema, c) == "");
    REQUIRE(c.contains("check"));
    CHECK(c["check"] == json{{"open", false}, {"duplicate_found", true}});
    CHECK_FALSE(c["check"].contains("deadline_ms"));
    CHECK(c["accepted_actions"] == json::array({"delivered", "abandon"}));

    // The list rows carry no check.
    const auto listed = structured_of(h.call(kList, json::object()));
    for (const auto& item : listed["requests"])
        CHECK_FALSE(item.contains("check"));
}

TEST_CASE("outbound request tools: get shows the check of a delivered request that the duplicate "
          "look flagged, and offers no action",
          "[mcp][outbound_request][outbound_duplicate]") {
    Harness h;
    auto plain = make_record(kRequestId, ob::RequestState::Delivered);
    auto flagged = make_record("0b0c4f60-1111-4222-8333-000000000006", ob::RequestState::Delivered);
    flagged.duplicate_found = true;
    h.records = {plain, flagged};
    const auto schema = h.served_tool(kGet)["outputSchema"];

    // The schema's own text says where a delivered request's flag comes from.
    REQUIRE(schema["properties"].contains("check"));
    const auto& check_schema = schema["properties"]["check"];
    REQUIRE(check_schema.contains("description"));
    CHECK(check_schema["description"].get<std::string>().find("duplicate look") !=
          std::string::npos);
    CHECK(check_schema["properties"]["duplicate_found"]["description"].get<std::string>().find(
              "duplicate look") != std::string::npos);

    // Only a class C request is looked at, and both texts say so.
    CHECK(check_schema["description"].get<std::string>().find(
              "Only a request of guarantee class C (a definition that declares probe_reconcile) is "
              "looked at") != std::string::npos);

    const std::string get_text = h.served_tool(kGet)["description"].get<std::string>();
    CHECK(get_text.find("delivered request with check.duplicate_found true") != std::string::npos);
    CHECK(get_text.find("of a class C (probe_reconcile) request sent more than once") !=
          std::string::npos);

    const auto a = structured_of(h.call(kGet, {{"id", plain.id}}));
    CHECK(yuzu::test::schema_violation(schema, a) == "");
    CHECK_FALSE(a.contains("check"));
    CHECK(a["state"] == "delivered");
    CHECK(a["accepted_actions"] == json::array());

    const auto b = structured_of(h.call(kGet, {{"id", flagged.id}}));
    CHECK(yuzu::test::schema_violation(schema, b) == "");
    REQUIRE(b.contains("check"));
    CHECK(b["check"] == json{{"open", false}, {"duplicate_found", true}});
    CHECK_FALSE(b["check"].contains("deadline_ms"));
    CHECK(b["state"] == a["state"]);
    CHECK(b["outcome_reason"] == a["outcome_reason"]);
    CHECK(b["external_ref"] == a["external_ref"]);
    CHECK(b["updated_at_ms"] == a["updated_at_ms"]);
    CHECK(b["accepted_actions"] == json::array());

    // The list rows carry no check.
    const auto listed = structured_of(h.call(kList, json::object()));
    for (const auto& item : listed["requests"])
        CHECK_FALSE(item.contains("check"));
}

TEST_CASE("outbound request tools: operator and readonly tokens are refused a submit",
          "[mcp][outbound_request]") {
    for (const std::string tier : {"readonly", "operator"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        const auto e = error_of(h.call(kSubmit, submit_args()));
        CHECK(e["code"] == kTierDenied);
        CHECK(h.submit_calls == 0);
        CHECK(h.dry_run_calls == 0);
    }
}

TEST_CASE("outbound request tools: the supervised tier needs an approval ticket",
          "[mcp][outbound_request]") {
    // The approval policy table, which the generic gate and the REST mirror both read.
    CHECK(requires_approval("supervised", "OutboundRequest", "Execute"));
    CHECK_FALSE(requires_approval("supervised", "OutboundRequest", "Read"));
    // PR 1.9: Write (cancel and resolve) is approval-gated at the supervised tier too.
    CHECK(requires_approval("supervised", "OutboundRequest", "Write"));
    CHECK_FALSE(requires_approval("operator", "OutboundRequest", "Execute"));
    CHECK_FALSE(requires_approval("readonly", "OutboundRequest", "Execute"));
    CHECK_FALSE(tier_allows("operator", "OutboundRequest", "Execute"));
    CHECK_FALSE(tier_allows("readonly", "OutboundRequest", "Execute"));
    CHECK(tier_allows("operator", "OutboundRequest", "Read"));
    CHECK(tier_allows("readonly", "OutboundRequest", "Read"));
    CHECK(tier_allows("supervised", "OutboundRequest", "Execute"));
    CHECK_FALSE(tool_exempt_from_approval(kSubmit));
    CHECK(requires_approval_for_tool("supervised", kSubmit, "OutboundRequest", "Execute"));
    // A supervised call with no approval manager wired mints nothing and sends nothing.
    Harness h;
    const auto e = error_of(h.call(kSubmit, submit_args()));
    CHECK(e["code"] == kTierDenied);
    CHECK(h.submit_calls == 0);
}

TEST_CASE("outbound request tools: the reads work for every tier, with views that hide the payload",
          "[mcp][outbound_request]") {
    for (const std::string tier : {"readonly", "operator", "supervised"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        h.records = {make_record(kRequestId, ob::RequestState::Delivered),
                     make_record("0b0c4f60-1111-4222-8333-000000000002", ob::RequestState::Dead)};

        const auto list_body = h.call(kList, json::object());
        const auto listed = structured_of(list_body);
        REQUIRE(listed["requests"].size() == 2);
        CHECK(listed.contains("next_cursor"));
        CHECK(yuzu::test::schema_violation(h.served_tool("list_outbound_requests")["outputSchema"],
                                           listed) == "");
        CHECK(listed["requests"][0]["connection_slug"] == "vendor_prod");
        CHECK(listed["requests"][0]["has_ref"] == true);
        CHECK(listed["requests"][0]["outcome_reason"] == "credential_problem");
        CHECK(h.last_limit == 50);

        const auto get_body = h.call(kGet, {{"id", kRequestId}});
        const auto got = structured_of(get_body);
        CHECK(yuzu::test::schema_violation(h.served_tool("get_outbound_request")["outputSchema"],
                                           got) == "");
        CHECK(got["external_ref"] == "VENDOR-REF-MARKER");
        CHECK(got["audit_pending"] == true);
        CHECK(got["has_caller_key"] == true);

        // Neither answer holds the variables, the caller key, the attempt token or a list-level
        // vendor reference.
        for (const auto* needle : {"VARIABLE-MARKER", "CALLER-KEY-MARKER", "TOKEN-MARKER"}) {
            INFO(needle);
            CHECK(list_body.dump().find(needle) == std::string::npos);
            CHECK(get_body.dump().find(needle) == std::string::npos);
        }
        CHECK(list_body.dump().find("VENDOR-REF-MARKER") == std::string::npos);
        CHECK(h.perm_calls ==
              std::vector<std::string>{"OutboundRequest:Read", "OutboundRequest:Read"});
        CHECK(h.audit_rows_of("list_outbound_requests") == std::vector<std::string>{"success"});
        CHECK(h.audit_rows_of("get_outbound_request") == std::vector<std::string>{"success"});
    }
}

TEST_CASE("outbound request tools: the credential reasons of a check show as one neutral reason",
          "[mcp][outbound_request][outbound_probe][security]") {
    Harness h;
    const char* stored[] = {"probe_credential_unavailable", "probe_credential_mismatch",
                            "probe_credential_missing"};
    for (const char* reason : stored) {
        auto r = make_record(kRequestId, ob::RequestState::NeedsResolution);
        r.outcome_reason = reason;
        h.records = {r};

        const auto listed = structured_of(h.call(kList, json::object()));
        INFO(reason);
        REQUIRE(listed.contains("requests"));
        REQUIRE(listed["requests"].size() == 1);
        REQUIRE(listed["requests"][0].contains("outcome_reason"));
        CHECK(listed["requests"][0]["outcome_reason"] == "probe_credential_problem");

        const auto got = structured_of(h.call(kGet, {{"id", kRequestId}}));
        REQUIRE(got.contains("outcome_reason"));
        CHECK(got["outcome_reason"] == "probe_credential_problem");
        CHECK(got.dump().find(reason) == std::string::npos);
    }
}

TEST_CASE("outbound request tools: the list arguments are strict and reach the store",
          "[mcp][outbound_request]") {
    Harness h;
    h.records = {make_record(kRequestId, ob::RequestState::Pending)};
    const auto ok = h.call(kList, {{"state", "dead"}, {"connection_id", 3}, {"limit", 7}});
    REQUIRE(ok.contains("result"));
    CHECK(h.last_filter.state == ob::RequestState::Dead);
    CHECK(h.last_filter.connection_id == 3);
    CHECK(h.last_limit == 7);

    const auto cursor = ob::encode_list_cursor(ob::ListCursor{1234, kRequestId});
    REQUIRE(h.call(kList, {{"cursor", cursor}}).contains("result"));
    REQUIRE(h.last_after.has_value());
    CHECK(h.last_after->created_at_ms == 1234);

    for (const json& args :
         {json{{"state", "nope"}}, json{{"limit", 0}}, json{{"limit", 101}},
          json{{"connection_id", 0}}, json{{"cursor", "not-a-cursor"}}, json{{"extra", 1}}}) {
        INFO(args.dump());
        CHECK(error_of(h.call(kList, args))["code"] == kInvalidParams);
    }
}

TEST_CASE("outbound request tools: get refuses a malformed id and answers an unknown one as "
          "invalid params",
          "[mcp][outbound_request]") {
    Harness h;
    for (const json& args : {json::object(), json{{"id", 5}}, json{{"id", ""}},
                             json{{"id", "has space"}}, json{{"id", kRequestId}, {"x", 1}}}) {
        INFO(args.dump());
        CHECK(error_of(h.call(kGet, args))["code"] == kInvalidParams);
    }
    const auto missing = error_of(h.call(kGet, {{"id", "0b0c4f60-1111-4222-8333-0000000000ff"}}));
    CHECK(missing["code"] == kInvalidParams);
    CHECK(missing["data"]["retry_after_ms"].is_null());
}

TEST_CASE("outbound request tools: a store fault on a read carries the fixed wait",
          "[mcp][outbound_request]") {
    Harness h;
    h.records = {make_record(kRequestId, ob::RequestState::Pending)};
    for (const auto error : {ob::RequestError::DbError, ob::RequestError::UnreadableRow,
                             ob::RequestError::Unavailable, ob::RequestError::Busy}) {
        h.read_error = error;
        for (const char* tool : {kList, kGet}) {
            const auto e =
                error_of(h.call(tool, tool == kGet ? json{{"id", kRequestId}} : json::object()));
            CHECK(e["code"] == kInternalError);
            CHECK(e["data"]["retry_after_ms"] == 5000);
        }
    }
}

TEST_CASE("outbound request tools: the permission gate decides, and unwired ports answer an "
          "internal error",
          "[mcp][outbound_request]") {
    {
        Harness h;
        h.tier = "readonly";
        h.perm_result = false;
        h.records = {make_record(kRequestId, ob::RequestState::Pending)};
        for (const char* tool : {kList, kGet}) {
            const auto res = h.rpc(
                {{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "tools/call"},
                 {"params",
                  {{"name", tool},
                   {"arguments", tool == kGet ? json{{"id", kRequestId}} : json::object()}}}});
            CHECK(res->status == 403);
            CHECK(res->body.find("vendor_prod") == std::string::npos);
        }
    }
    {
        Harness h;
        h.tier = "readonly";
        h.wire_ports = false;
        for (const char* tool : {kList, kGet}) {
            const auto e =
                error_of(h.call(tool, tool == kGet ? json{{"id", kRequestId}} : json::object()));
            CHECK(e["code"] == kInternalError);
            CHECK(h.audit_rows_of(tool) == std::vector<std::string>{"failure"});
        }
    }
}

TEST_CASE("outbound request tools: a lost audit row on a read is reported",
          "[mcp][outbound_request]") {
    Harness h;
    h.tier = "readonly";
    h.audit_succeeds = false;
    h.records = {make_record(kRequestId, ob::RequestState::Pending)};
    CHECK(structured_of(h.call(kList, json::object()))["audit_persisted"] == false);
    const auto got = structured_of(h.call(kGet, {{"id", kRequestId}}));
    CHECK(got["audit_persisted"] == false);
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], got) == "");
}

// ---- the read scope: which submitters' rows a read returns ------------------------------------

namespace {

constexpr const char* kBobRequestId = "0b0c4f60-1111-4222-8333-0000000000b0";

/// alice owns two rows, bob one. The harness user is alice.
void fill_two_submitters(Harness& h) {
    h.records = {make_record(kRequestId, ob::RequestState::Delivered),
                 make_record("0b0c4f60-1111-4222-8333-000000000002", ob::RequestState::Dead),
                 make_record(kBobRequestId, ob::RequestState::Pending)};
    h.records[2].submitter = "bob";
}

json args_for(const char* tool, const std::string& id) {
    return std::string{tool} == kGet ? json{{"id", id}} : json::object();
}

std::vector<std::string> ids_of(const json& listed) {
    std::vector<std::string> out;
    REQUIRE(listed.contains("requests"));
    for (const auto& item : listed["requests"]) {
        REQUIRE(item.contains("id"));
        out.push_back(item["id"].get<std::string>());
    }
    return out;
}

} // namespace

TEST_CASE("outbound request tools: a caller without the all-submitters read sees its own rows",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    h.tier = "readonly";
    h.username = "alice";
    fill_two_submitters(h);

    const auto listed = structured_of(h.call(kList, json::object()));
    CHECK(ids_of(listed) ==
          std::vector<std::string>{kRequestId, "0b0c4f60-1111-4222-8333-000000000002"});
    REQUIRE(h.last_scope.has_value());
    REQUIRE(h.last_scope->submitter().has_value());
    CHECK(*h.last_scope->submitter() == "alice");

    const auto own = structured_of(h.call(kGet, {{"id", kRequestId}}));
    CHECK(own["id"] == kRequestId);
    CHECK(own["submitter"] == "alice");

    const auto other = h.call(kGet, {{"id", kBobRequestId}});
    CHECK(error_of(other)["code"] == kInvalidParams);
    // The username each resolution received is the session's: once per call.
    CHECK(h.scope_usernames == std::vector<std::string>{"alice", "alice", "alice"});
    CHECK(h.store_reads == 3);
}

TEST_CASE("outbound request tools: the username handed to the scope is the session's",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    h.username = "carol";
    h.records = {make_record(kRequestId, ob::RequestState::Delivered)};
    h.records[0].submitter = "carol";
    const auto listed = structured_of(h.call(kList, json::object()));
    CHECK(ids_of(listed) == std::vector<std::string>{kRequestId});
    REQUIRE(h.last_scope.has_value());
    REQUIRE(h.last_scope->submitter().has_value());
    CHECK(*h.last_scope->submitter() == "carol");
    CHECK(h.scope_usernames == std::vector<std::string>{"carol"});
}

TEST_CASE("outbound request tools: a caller with the all-submitters read sees every row",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    h.scope_mode = Harness::ScopeMode::All;
    fill_two_submitters(h);

    const auto listed = structured_of(h.call(kList, json::object()));
    CHECK(ids_of(listed) == std::vector<std::string>{
                                kRequestId, "0b0c4f60-1111-4222-8333-000000000002", kBobRequestId});
    REQUIRE(h.last_scope.has_value());
    CHECK_FALSE(h.last_scope->submitter().has_value());

    const auto other = structured_of(h.call(kGet, {{"id", kBobRequestId}}));
    CHECK(other["id"] == kBobRequestId);
    CHECK(other["submitter"] == "bob");
    CHECK_FALSE(h.last_scope->submitter().has_value());
}

TEST_CASE("outbound request tools: another submitter's id answers exactly as an unknown id",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    fill_two_submitters(h);
    const std::string unknown = "0b0c4f60-1111-4222-8333-0000000000ff";

    auto strip = [](json e) {
        // The correlation id differs per call by design.
        if (e.contains("data") && e["data"].is_object())
            e["data"].erase("correlation_id");
        return e;
    };
    const auto hidden = strip(error_of(h.call(kGet, {{"id", kBobRequestId}})));
    const auto absent = strip(error_of(h.call(kGet, {{"id", unknown}})));
    CHECK(hidden == absent);
    CHECK(hidden["code"] == kInvalidParams);
    CHECK(hidden.dump().find("bob") == std::string::npos);
    CHECK(hidden.dump().find(kBobRequestId) == std::string::npos);
    // The audit rows of the two calls are the same too.
    const auto rows = h.audit_rows_of("get_outbound_request");
    REQUIRE(rows.size() == 2);
    CHECK(rows[0] == rows[1]);
}

TEST_CASE("outbound request tools: a refused permission asks for no scope and reads nothing",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    h.tier = "readonly";
    h.perm_result = false;
    fill_two_submitters(h);
    for (const char* tool : {kList, kGet}) {
        const auto res =
            h.rpc({{"jsonrpc", "2.0"},
                   {"id", 1},
                   {"method", "tools/call"},
                   {"params", {{"name", tool}, {"arguments", args_for(tool, kRequestId)}}}});
        CHECK(res->status == 403);
    }
    CHECK(h.scope_usernames.empty());
    CHECK(h.store_reads == 0);
    CHECK(h.perm_calls == std::vector<std::string>{"OutboundRequest:Read", "OutboundRequest:Read"});
}

TEST_CASE("outbound request tools: a scope that cannot be resolved fails closed with a retry hint "
          "and reads nothing",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    h.tier = "readonly";
    h.scope_mode = Harness::ScopeMode::Unavailable;
    fill_two_submitters(h);
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto body = h.call(tool, args_for(tool, kRequestId));
        const auto e = error_of(body);
        CHECK(e["code"] == kInternalError);
        REQUIRE(e.contains("data"));
        CHECK(e["data"]["retry_after_ms"] == 5000);
        CHECK(h.audit_rows_of(tool) == std::vector<std::string>{"failure"});
        // Neither answer carries a row.
        CHECK(body.dump().find("vendor_prod") == std::string::npos);
        CHECK(body.dump().find("bob") == std::string::npos);
    }
    CHECK(h.store_reads == 0);
}

TEST_CASE("outbound request tools: no scope closure wired fails closed and reads nothing",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    h.tier = "readonly";
    h.wire_scope = false;
    fill_two_submitters(h);
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto e = error_of(h.call(tool, args_for(tool, kRequestId)));
        CHECK(e["code"] == kInternalError);
        CHECK(h.audit_rows_of(tool) == std::vector<std::string>{"failure"});
    }
    CHECK(h.store_reads == 0);
    CHECK(h.scope_usernames.empty());
}

TEST_CASE("outbound request tools: a session that cannot be read fails closed and reads nothing",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    h.tier = "readonly";
    h.wire_session = false;
    fill_two_submitters(h);
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto e = error_of(h.call(tool, args_for(tool, kRequestId)));
        CHECK(e["code"] == kInternalError);
        REQUIRE(e.contains("data"));
        CHECK(e["data"]["retry_after_ms"] == 5000);
        CHECK(h.audit_rows_of(tool) == std::vector<std::string>{"failure"});
    }
    CHECK(h.store_reads == 0);
    CHECK(h.scope_usernames.empty());
}

TEST_CASE("outbound request tools: the read descriptions say whose rows the caller sees",
          "[mcp][outbound_request][outbound_read_scope]") {
    Harness h;
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto description = h.served_tool(tool)["description"].get<std::string>();
        CHECK(description.find("OutboundRequest:Read") != std::string::npos);
        CHECK(description.find("OutboundRequestAll:Read") != std::string::npos);
    }
    // An empty list is empty for the caller's own view of the queue.
    const auto list_description = h.served_tool(kList)["description"].get<std::string>();
    CHECK(list_description.find("An empty list means no request you may read matches the filter "
                                "now; it does not mean none was ever queued.") !=
          std::string::npos);
}

// ---- the approval ticket, against a real approval store ----------------------------------------

namespace {

/// A supervised fixture with the approval manager wired (its own template database).
struct Supervised {
    yuzu::test::ApprovalManagerPg appr;
    Harness h;
    Supervised() {
        appr->create_tables();
        h.approvals = appr.get();
    }

    /// The first call of a ticketed submit: its approval id, or "" when no ticket was minted.
    std::string mint(const json& args) {
        const auto first = h.call(kSubmit, args);
        if (!first.contains("error") || !first["error"].contains("code") ||
            first["error"]["code"] != kApprovalRequired)
            return {};
        if (!first["error"].contains("data") || !first["error"]["data"].contains("approval_id"))
            return {};
        return first["error"]["data"]["approval_id"].get<std::string>();
    }

    [[nodiscard]] std::size_t pending() const {
        const auto count = appr->pending_count_checked();
        REQUIRE(count.has_value());
        return static_cast<std::size_t>(*count);
    }

    /// Makes the approval `id` look `seconds` older than it is (its creation time moves back).
    void age(const std::string& id, std::int64_t seconds) {
        auto lease = appr.pool().acquire();
        REQUIRE(lease);
        const auto res = yuzu::server::pg::exec_params(
            lease.get(),
            "UPDATE approval_manager.approvals SET submitted_at = submitted_at - $1::bigint "
            "WHERE id = $2",
            std::vector<std::string>{std::to_string(seconds), id});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    [[nodiscard]] std::optional<Approval> ticket(const std::string& id) const {
        const auto r = appr->get_checked(id);
        REQUIRE(r.has_value());
        return *r;
    }
};

} // namespace

TEST_CASE("outbound submit ticket[pg]: the ticket's subject names lengths only, and the mint says "
          "who approves",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    const auto first = s.h.call(kSubmit, submit_args());
    REQUIRE(first.contains("error"));
    REQUIRE(first["error"].contains("code"));
    CHECK(first["error"]["code"] == kApprovalRequired);
    REQUIRE(first["error"].contains("data"));
    REQUIRE(first["error"]["data"].contains("approval_id"));
    REQUIRE(first["error"]["data"].contains("remediation"));
    CHECK(s.h.submit_calls == 0);
    CHECK(s.h.dry_run_calls == 1);
    const std::string id = first["error"]["data"]["approval_id"].get<std::string>();
    const std::string remediation = first["error"]["data"]["remediation"].get<std::string>();
    CHECK(remediation.find("second administrator") != std::string::npos);
    CHECK(remediation.find("MFA") != std::string::npos);

    const auto stored = s.ticket(id);
    REQUIRE(stored.has_value());
    CHECK(stored->definition_id == "mcp.submit_outbound_request");
    CHECK(stored->submitted_by == "alice");
    CHECK(ob::is_submit_subject(stored->scope_expression));
    CHECK(stored->scope_expression.find("summary: 15 bytes") != std::string::npos);
    CHECK(stored->scope_expression.find("caller_key: present") != std::string::npos);
    for (const auto* needle : {"VARIABLE-MARKER", "CALLER-KEY-MARKER"})
        CHECK(stored->scope_expression.find(needle) == std::string::npos);

    // A second call with the same arguments is handed the same ticket, not a new one.
    CHECK(s.mint(submit_args()) == id);
    CHECK(s.pending() == 1);
}

TEST_CASE("outbound submit ticket[pg]: the approved ticket queues the request with what is left of "
          "the lifetime",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    const auto id = s.mint(submit_args());
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));

    // The approval was created an hour ago: 23 hours are left of the 24 asked for.
    s.age(id, 3600);
    auto args = submit_args();
    args["approval_id"] = id;
    const auto reply = s.h.call(kSubmit, args);
    const auto out = structured_of(reply);
    CHECK(out["request_id"] == kRequestId);
    CHECK(out["state"] == "pending");
    CHECK(out["existing"] == false);
    CHECK(yuzu::test::schema_violation(s.h.served_tool("submit_outbound_request")["outputSchema"],
                                       out) == "");

    REQUIRE(s.h.submit_calls == 1);
    const auto& sent = s.h.last_submit;
    CHECK(sent.surface == ob::SubmitSurface::Mcp);
    CHECK(sent.submitter == "alice");
    CHECK(sent.caller_key == "CALLER-KEY-MARKER");
    CHECK(sent.approval_id == id);
    CHECK(sent.token_id == "tok-1");
    CHECK(sent.attribution.principal_class == "agent");
    CHECK(sent.attribution.source_ip == "203.0.113.9");
    CHECK(sent.attribution.principal_role == "admin");
    REQUIRE(sent.ttl.has_value());
    // The remaining lifetime is taken from the aged approval at the gate, so it is within a
    // small tolerance of 23 hours on either side.
    constexpr auto kTtlTolerance = std::chrono::seconds{30};
    CHECK(*sent.ttl <= std::chrono::hours{23} + kTtlTolerance);
    CHECK(*sent.ttl >= std::chrono::hours{23} - kTtlTolerance);
    CHECK(sent.variables.at("summary") == "VARIABLE-MARKER");

    // The ticket was spent: the same call again is refused.
    const auto again = s.h.call(kSubmit, args);
    CHECK(again.contains("error"));
    CHECK(s.h.submit_calls == 1);
}

TEST_CASE("outbound submit ticket[pg]: an approval that outlived the lifetime asked for is refused "
          "before it is consumed",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    auto args = submit_args();
    args["ttl_seconds"] = 60;
    const auto id = s.mint(args);
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    s.age(id, 120);
    args["approval_id"] = id;
    const auto e = error_of(s.h.call(kSubmit, args));
    CHECK(e["code"] == kInvalidParams);
    CHECK(e["data"]["reason"] == "ticket_ttl_elapsed");
    CHECK(e["data"]["retry_after_ms"].is_null());
    CHECK(s.h.submit_calls == 0);
    // Refused before the ticket was consumed: it is not spent.
    const auto after = s.ticket(id);
    REQUIRE(after.has_value());
    CHECK(after->consumed_at == 0);
    REQUIRE_FALSE(s.h.audit_rows_of("submit_outbound_request").empty());
    CHECK(s.h.audit_rows_of("submit_outbound_request").back() == "denied");
}

TEST_CASE("outbound submit ticket[pg]: a lifetime over 24 hours is refused and no ticket is minted",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    auto args = submit_args();
    args["ttl_seconds"] = 86401;
    const auto e = error_of(s.h.call(kSubmit, args));
    CHECK(e["code"] == kInvalidParams);
    CHECK(s.pending() == 0);
    CHECK(s.h.dry_run_calls == 0);
}

TEST_CASE("outbound submit ticket[pg]: a refusal that is already certain mints no ticket",
          "[pg][mcp][outbound_request]") {
    using E = ob::RequestError;
    struct Row {
        E error;
        int code;
        std::int64_t retry_ms; // -1: null
    };
    const Row rows[] = {
        {E::UnknownDefinition, kInvalidParams, -1},  {E::BadVariables, kInvalidParams, -1},
        {E::ConnectionPaused, kInvalidParams, -1},   {E::DefinitionNotAllowed, kInvalidParams, -1},
        {E::KeyConflict, kInvalidParams, -1},        {E::QueueFull, kInternalError, 30000},
        {E::AuditUnavailable, kInternalError, 5000}, {E::Unavailable, kInternalError, 5000},
    };
    for (const auto& row : rows) {
        INFO(ob::request_error_name(row.error));
        Supervised s;
        s.h.dry_error = row.error;
        const auto e = error_of(s.h.call(kSubmit, submit_args()));
        CHECK(e["code"] == row.code);
        CHECK(e["data"]["reason"] == std::string{ob::request_error_name(row.error)});
        if (row.retry_ms < 0)
            CHECK(e["data"]["retry_after_ms"].is_null());
        else
            CHECK(e["data"]["retry_after_ms"] == row.retry_ms);
        CHECK(s.pending() == 0);
        CHECK(s.h.submit_calls == 0);
    }
}

namespace {

/// A class ProbeReconcile mutation and the read that finds its record: the read is a check
/// request, which no submitter queues.
const char* const kCheckRequestPack =
    R"({"pack_format":1,"registry_version":6,"name":"example_api","version":1,"definitions":[)"
    R"({"id":"create_ticket","effect":"mutation","method":"post","path_segments":["records"],)"
    R"("variables":[{"name":"title","type":"string","data_class":"operational","max_len":64}],)"
    R"("body_template":{"ref":{"$wire_key":true},"title":{"$var":"title"}},)"
    R"("guarantee":{"class":"probe_reconcile","body_pointer":"/ref","probe":"find_record",)"
    R"("settle_delay_seconds":30,"on_absent":"hold"}},)"
    R"({"id":"find_record","effect":"read","method":"get","path_segments":["records"],)"
    R"("query":[{"name":"filter","value":{"$key_filter":"ref"}},{"name":"limit","value":"2"}],)"
    R"("matches":{"result_pointer":"/result","key_pointer":"/ref","reference_pointer":"/id"}}]})";

/// The store seam of the real enqueue service with nothing behind it: it holds a connection that
/// allows both definitions of the pack above and counts what the service asks of it.
class CountingBackend final : public ob::SubmitBackend {
public:
    ob::Connection conn = yuzu::test::request_connection();
    mutable int connection_reads = 0;
    int enqueues = 0;

    CountingBackend() {
        conn.spec.allowed = {{"example_api", "create_ticket"}, {"example_api", "find_record"}};
    }

    bool open() const override { return true; }
    std::expected<ob::Connection, ob::ConnectionError> connection(std::int64_t) const override {
        ++connection_reads;
        return conn;
    }
    std::expected<ob::EnqueueOutcome, ob::RequestError> enqueue(const ob::NewRequest&) override {
        ++enqueues;
        return std::unexpected(ob::RequestError::Unavailable);
    }
    std::expected<std::optional<ob::KeyHit>, ob::RequestError>
    find_by_key(const ob::Sha256Digest&, std::string_view) const override {
        return std::optional<ob::KeyHit>{};
    }
    std::expected<bool, ob::RequestError> has_room(std::string_view, std::int64_t,
                                                   std::int64_t) const override {
        return true;
    }
};

} // namespace

TEST_CASE("outbound submit ticket[pg]: a check request is refused by the real service, with no "
          "ticket minted and nothing read or stored",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    CountingBackend backend;
    const auto catalogue = yuzu::test::request_catalogue(kCheckRequestPack);
    std::vector<ob::SubmitAuditRow> audit_rows;
    ob::OutboundEnqueueService service{backend, catalogue,
                                       [&audit_rows](const ob::SubmitAuditRow& row) {
                                           audit_rows.push_back(row);
                                           return true;
                                       }};
    s.h.service = &service;

    auto args = submit_args();
    args["connection_id"] = 7;
    args["pack"] = "example_api";
    args["definition_id"] = "find_record";
    args["variables"] = json::object();
    const auto e = error_of(s.h.call(kSubmit, args));
    CHECK(e["code"] == kInvalidParams);
    CHECK(e["message"] ==
          std::string{ob::request_error_message(ob::RequestError::DefinitionNotAllowed)});
    CHECK(e["data"]["reason"] == "definition_not_allowed");
    CHECK(e["data"]["retry_after_ms"].is_null());
    const auto remediation = e["data"]["remediation"].get<std::string>();
    CHECK(remediation.find(
              "a check request (a read with `matches`) or a job poll (a read that holds a job "
              "reference) cannot be submitted") != std::string::npos);

    // The dry run before the mint refused it: no ticket, no submit, no read of the connection, no
    // stored request and no audit row of the service.
    CHECK(s.h.dry_run_calls == 1);
    CHECK(s.h.submit_calls == 0);
    CHECK(s.pending() == 0);
    CHECK(backend.connection_reads == 0);
    CHECK(backend.enqueues == 0);
    CHECK(audit_rows.empty());

    // The mutation that names the check is not refused by the definition rule: its dry run reads
    // the connection and a ticket is minted for it.
    auto keyed = submit_args();
    keyed["connection_id"] = 7;
    keyed["pack"] = "example_api";
    keyed["definition_id"] = "create_ticket";
    keyed["variables"] = {{"title", "hello"}};
    CHECK_FALSE(s.mint(keyed).empty());
    CHECK(backend.connection_reads > 0);
}

TEST_CASE("outbound submit ticket[pg]: a refusal at the recall does not spend the approval",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    const auto id = s.mint(submit_args());
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    auto args = submit_args();
    args["approval_id"] = id;

    s.h.dry_error = ob::RequestError::QueueFull;
    const auto refused = error_of(s.h.call(kSubmit, args));
    CHECK(refused["code"] == kInternalError);
    CHECK(refused["data"]["retry_after_ms"] == 30000);
    const auto before = s.ticket(id);
    REQUIRE(before.has_value());
    CHECK(before->consumed_at == 0);
    CHECK(s.h.submit_calls == 0);

    // The queue has room again: the same approval is used.
    s.h.dry_error.reset();
    CHECK(structured_of(s.h.call(kSubmit, args))["request_id"] == kRequestId);
    CHECK(s.h.submit_calls == 1);
}

TEST_CASE("outbound submit ticket[pg]: changed arguments get their own answer and spend nothing",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    const auto id = s.mint(submit_args());
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));

    // The caller key, a variable length and the lifetime are each bound by the ticket.
    for (const char* change : {"caller_key", "variables", "ttl_seconds", "connection_id"}) {
        INFO(change);
        auto args = submit_args();
        args["approval_id"] = id;
        if (std::string{change} == "caller_key")
            args["caller_key"] = "ANOTHER-KEY";
        else if (std::string{change} == "variables")
            args["variables"]["summary"] = "a different length";
        else if (std::string{change} == "ttl_seconds")
            args["ttl_seconds"] = 60;
        else
            args["connection_id"] = 4;
        const auto e = error_of(s.h.call(kSubmit, args));
        CHECK(e["code"] == kPermissionDenied);
        CHECK(e["data"]["reason"] == "request_changed");
        CHECK(e["message"] == std::string{ob::kDigestMismatchMessage});
        CHECK(s.h.submit_calls == 0);
        const auto t = s.ticket(id);
        REQUIRE(t.has_value());
        CHECK(t->consumed_at == 0);
    }

    // The ticket still works for the call it was approved for.
    auto args = submit_args();
    args["approval_id"] = id;
    CHECK(structured_of(s.h.call(kSubmit, args))["request_id"] == kRequestId);
}

TEST_CASE("outbound submit ticket[pg]: the ordering key shows as present, never its value, and "
          "reaches the service",
          "[pg][mcp][outbound_request][outbound_ordering]") {
    Supervised s;
    auto args = submit_args();
    args["ordering_key"] = "ORDERING-KEY-MARKER";
    const auto id = s.mint(args);
    REQUIRE_FALSE(id.empty());
    const auto stored = s.ticket(id);
    REQUIRE(stored.has_value());
    CHECK(stored->scope_expression.find("caller_key: present\nordering_key: present") !=
          std::string::npos);
    for (const auto* needle : {"VARIABLE-MARKER", "CALLER-KEY-MARKER", "ORDERING-KEY-MARKER"})
        CHECK(stored->scope_expression.find(needle) == std::string::npos);

    // A request with no ordering key has no such line.
    Supervised plain;
    const auto plain_id = plain.mint(submit_args());
    REQUIRE_FALSE(plain_id.empty());
    CHECK(plain.ticket(plain_id)->scope_expression.find("ordering_key") == std::string::npos);

    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    args["approval_id"] = id;
    CHECK(structured_of(s.h.call(kSubmit, args))["request_id"] == kRequestId);
    REQUIRE(s.h.submit_calls == 1);
    CHECK(s.h.last_submit.ordering_key == "ORDERING-KEY-MARKER");
    CHECK(s.h.last_submit.caller_key == "CALLER-KEY-MARKER");
}

TEST_CASE("outbound submit ticket[pg]: an approval for one ordering key cannot be used with "
          "another, with none, or to add one",
          "[pg][mcp][outbound_request][outbound_ordering]") {
    Supervised s;
    auto keyed = submit_args();
    keyed["ordering_key"] = "record-a";
    const auto id = s.mint(keyed);
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));

    for (const char* change : {"another", "none"}) {
        INFO(change);
        auto args = keyed;
        args["approval_id"] = id;
        if (std::string{change} == "another")
            args["ordering_key"] = "record-b";
        else
            args.erase("ordering_key");
        const auto e = error_of(s.h.call(kSubmit, args));
        CHECK(e["code"] == kPermissionDenied);
        CHECK(e["data"]["reason"] == "request_changed");
        CHECK(s.h.submit_calls == 0);
        const auto t = s.ticket(id);
        REQUIRE(t.has_value());
        CHECK(t->consumed_at == 0);
    }

    // An approval for an unkeyed call cannot be used to add an ordering key.
    Supervised plain;
    const auto plain_id = plain.mint(submit_args());
    REQUIRE_FALSE(plain_id.empty());
    REQUIRE(plain.appr->approve(plain_id, "reviewer-bob", "ok"));
    auto added = submit_args();
    added["ordering_key"] = "record-a";
    added["approval_id"] = plain_id;
    const auto refused = error_of(plain.h.call(kSubmit, added));
    CHECK(refused["code"] == kPermissionDenied);
    CHECK(refused["data"]["reason"] == "request_changed");
    CHECK(plain.h.submit_calls == 0);

    // The ticket still works for the call it was approved for.
    auto same = keyed;
    same["approval_id"] = id;
    CHECK(structured_of(s.h.call(kSubmit, same))["request_id"] == kRequestId);
    CHECK(s.h.last_submit.ordering_key == "record-a");
}

TEST_CASE("outbound submit ticket[pg]: an ordering key the store would refuse mints no ticket",
          "[pg][mcp][outbound_request][outbound_ordering]") {
    Supervised s;
    for (const json& bad : {json("has space"), json(""), json(std::string(129, 'k')), json(5),
                            json::array(), json(nullptr)}) {
        INFO(bad.dump());
        auto args = submit_args();
        args["ordering_key"] = bad;
        const auto e = error_of(s.h.call(kSubmit, args));
        CHECK(e["code"] == kInvalidParams);
        CHECK(s.pending() == 0);
        CHECK(s.h.dry_run_calls == 0);
        CHECK(s.h.submit_calls == 0);
    }
}

TEST_CASE("outbound submit ticket[pg]: a stored request under the same key and payload is the "
          "answer, with no ticket",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    s.h.existing = ob::KeyMatch{kRequestId, ob::RequestState::RetryWait};
    const auto reply = s.h.call(kSubmit, submit_args());
    const auto out = structured_of(reply);
    CHECK(out["request_id"] == kRequestId);
    CHECK(out["state"] == "retry_wait");
    CHECK(out["existing"] == true);
    CHECK(yuzu::test::schema_violation(s.h.served_tool("submit_outbound_request")["outputSchema"],
                                       out) == "");
    CHECK(s.pending() == 0);
    CHECK(s.h.submit_calls == 0);
    CHECK(s.h.audit_rows_of("submit_outbound_request") == std::vector<std::string>{"success"});
}

TEST_CASE("outbound submit ticket[pg]: a key answered from a dedup record of a deleted request is "
          "the answer, with the old id and its final state",
          "[pg][mcp][outbound_request][outbound_retention]") {
    for (const auto state :
         {ob::RequestState::Delivered, ob::RequestState::Dead, ob::RequestState::Cancelled,
          ob::RequestState::Expired, ob::RequestState::Abandoned}) {
        INFO(ob::state_name(state));
        Supervised s;
        s.h.existing = ob::KeyMatch{kRequestId, state};
        const auto out = structured_of(s.h.call(kSubmit, submit_args()));
        CHECK(out["request_id"] == kRequestId);
        CHECK(out["state"] == std::string{ob::state_name(state)});
        CHECK(out["existing"] == true);
        CHECK(s.pending() == 0);
        CHECK(s.h.submit_calls == 0);
    }
}

TEST_CASE("outbound submit ticket[pg]: a federated principal is refused before any ticket",
          "[pg][mcp][outbound_request]") {
    for (const char* who : {"oidc:https://idp.example/u1", "saml:alice", "engine:worker"}) {
        INFO(who);
        Supervised s;
        s.h.username = who;
        const auto e = error_of(s.h.call(kSubmit, submit_args()));
        CHECK(e["code"] == kPermissionDenied);
        CHECK(e["data"]["reason"] == "federated_principal");
        CHECK(e["data"]["retry_after_ms"].is_null());
        CHECK(s.pending() == 0);
        CHECK(s.h.dry_run_calls == 0);
        CHECK(s.h.submit_calls == 0);
    }
}

TEST_CASE("outbound submit ticket[pg]: the permission is checked before the stores are read",
          "[pg][mcp][outbound_request]") {
    Supervised s;
    s.h.perm_result = false;
    const auto res = s.h.rpc({{"jsonrpc", "2.0"},
                              {"id", 1},
                              {"method", "tools/call"},
                              {"params", {{"name", kSubmit}, {"arguments", submit_args()}}}});
    CHECK(res->status == 403);
    CHECK(s.h.dry_run_calls == 0);
    CHECK(s.pending() == 0);
    CHECK(s.h.perm_calls.front() == "OutboundRequest:Execute");
}

TEST_CASE(
    "outbound submit ticket[pg]: a store refusal after the approval is answered and counted once",
    "[pg][mcp][outbound_request]") {
    Supervised s;
    const auto id = s.mint(submit_args());
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    auto args = submit_args();
    args["approval_id"] = id;
    // The dry run passed but the submit itself is refused (the queue filled between the two).
    s.h.submit_error = ob::RequestError::QueueFull;
    const auto e = error_of(s.h.call(kSubmit, args));
    CHECK(e["code"] == kInternalError);
    CHECK(e["data"]["retry_after_ms"] == 30000);
    CHECK(s.h.submit_calls == 1);

    // A lost commit carries no hint: the caller repeats the call with the same key.
    Supervised t;
    const auto id2 = t.mint(submit_args());
    REQUIRE_FALSE(id2.empty());
    REQUIRE(t.appr->approve(id2, "reviewer-bob", "ok"));
    auto args2 = submit_args();
    args2["approval_id"] = id2;
    t.h.submit_error = ob::RequestError::OutcomeUnknown;
    const auto lost = error_of(t.h.call(kSubmit, args2));
    CHECK(lost["code"] == kInternalError);
    CHECK(lost["data"]["retry_after_ms"].is_null());
    CHECK(lost["data"]["remediation"].get<std::string>().find("same caller key") !=
          std::string::npos);
}

// ---- submit_outbound_request_batch --------------------------------------------------------------

namespace {

json batch_item(int n) {
    return {{"connection_id", 3},
            {"pack", "fixture"},
            {"definition_id", "create_ticket"},
            {"variables", {{"summary", "VARIABLE-MARKER-" + std::to_string(n)}, {"priority", "2"}}},
            {"caller_key", "CALLER-KEY-MARKER-" + std::to_string(n)}};
}

json batch_args(int count = 3) {
    json items = json::array();
    for (int i = 1; i <= count; ++i)
        items.push_back(batch_item(i));
    return {{"items", items}};
}

/// What a tool-result wraps is the payload itself, so a direct call is read as JSON.
std::string plain_tool_result(std::string_view payload, const char*) {
    return std::string{payload};
}

/// The handler of the batch tool called with a context built by hand, as the registry calls it:
/// no approval gate in front, so the lifetime that remains is whatever the test passes.
struct DirectCall {
    ob::BatchOutcome outcome;
    int batch_calls{0};
    ob::BatchArguments last_batch;
    std::chrono::seconds last_ttl{0};
    ob::BatchCaller last_caller;
    bool wire_batch{true};
    bool wire_session{true};
    bool wire_attribution{true};
    bool perm_result{true};
    bool audit_succeeds{true};
    std::string tier{"supervised"};
    std::string username{"alice"};
    std::string token_id{"tok-1"};
    std::vector<std::string> perm_calls;
    std::vector<std::string> audits; // "result|detail"
    long last_retry_hint{-2};
    std::string last_error_message;
    std::string last_error_remediation;
    int last_error_code{0};

    json run(const json& args, std::optional<std::chrono::seconds> remaining) {
        ToolDeps deps;
        deps.session_fn = [this](const httplib::Request&) -> std::optional<auth::Session> {
            if (!wire_session)
                return std::nullopt;
            auth::Session s;
            s.username = username;
            s.role = auth::Role::admin;
            s.mcp_tier = tier;
            s.api_token_id = token_id;
            return s;
        };
        deps.outbound_request_ports.submit_batch = nullptr;
        if (wire_batch)
            deps.outbound_request_ports.submit_batch = [this](const ob::BatchArguments& b,
                                                              std::chrono::seconds ttl,
                                                              const ob::BatchCaller& c) {
                ++batch_calls;
                last_batch = b;
                last_ttl = ttl;
                last_caller = c;
                return outcome;
            };
        if (wire_attribution)
            deps.outbound_request_ports.attribution = [](const httplib::Request&) {
                return ob::SubmitAttribution{"agent", "203.0.113.9", "mcp-client", "", "admin"};
            };

        httplib::Request req;
        httplib::Response res;
        res.set_header("X-Correlation-Id", "corr-1");
        const json id = 1;
        const ToolCallContext::PermFn perm = [this](const httplib::Request&, httplib::Response&,
                                                    const std::string& type,
                                                    const std::string& op) {
            perm_calls.push_back(type + ":" + op);
            return perm_result;
        };
        const ToolCallContext::AuditFn audit = [this](const std::string& result,
                                                      const std::string& detail) {
            audits.push_back(result + "|" + detail);
            return audit_succeeds;
        };
        const ToolCallContext::A4ErrorFn a4 = [this](int code, std::string_view message,
                                                     std::string_view remediation, long retry,
                                                     std::string_view, bool audit_ok) {
            last_error_code = code;
            last_error_message = std::string{message};
            last_error_remediation = std::string{remediation};
            last_retry_hint = retry;
            return json{{"error", {{"code", code}, {"audit_ok", audit_ok}}}}.dump();
        };
        const auto records = outbound_tool_records();
        const auto it = std::find_if(records.begin(), records.end(), [](const ToolRecord& r) {
            return std::string_view{r.name} == "submit_outbound_request_batch";
        });
        REQUIRE(it != records.end());
        const ToolCallContext ctx{
            req, res, id, args, tier, perm, audit, a4, &plain_tool_result, &deps, remaining};
        it->handler(ctx);
        // A refused permission is answered by the permission closure, which here writes nothing.
        return res.body.empty() ? json::object() : json::parse(res.body);
    }
};

} // namespace

TEST_CASE("outbound batch tool: classification, annotations and the approver row",
          "[mcp][outbound_request][outbound_batch]") {
    const auto rows = tool_security_rows_for_test();
    const auto it = std::find_if(rows.begin(), rows.end(), [](const ToolSecurityRow& r) {
        return r.name == "submit_outbound_request_batch";
    });
    REQUIRE(it != rows.end());
    CHECK(it->securable == "OutboundRequest");
    CHECK(it->operation == "Execute");
    CHECK(it->service_scope == ServiceScopeClassForTest::kDenied);
    const auto writes = write_tool_names_for_test();
    CHECK(std::find(writes.begin(), writes.end(), "submit_outbound_request_batch") != writes.end());

    Harness h;
    const auto tool = h.served_tool("submit_outbound_request_batch");
    REQUIRE_FALSE(tool.empty());
    // The hints are the single tool's; only the title differs.
    auto hints = tool["annotations"];
    auto single_hints = h.served_tool(kSubmit)["annotations"];
    CHECK(hints["title"] == "Submit outbound request batch");
    hints.erase("title");
    single_hints.erase("title");
    CHECK(tool["annotations"]["readOnlyHint"] == false);
    CHECK(tool["annotations"]["destructiveHint"] == true);
    CHECK(tool["annotations"]["idempotentHint"] == false);
    CHECK(hints == single_hints);

    // Approval-gated at the supervised tier, and no tier below it may call it.
    CHECK(requires_approval_for_tool("supervised", "submit_outbound_request_batch",
                                     "OutboundRequest", "Execute"));
    CHECK_FALSE(tool_exempt_from_approval("submit_outbound_request_batch"));
    // Its ticket is decided only by an approver who holds OutboundRequest:Execute.
    const auto* approver = ob::approver_permission_for("mcp.submit_outbound_request_batch");
    REQUIRE(approver != nullptr);
    CHECK(approver->securable == "OutboundRequest");
    CHECK(approver->operation == "Execute");
}

TEST_CASE("outbound batch tool: operator and readonly tokens are refused and nothing is read",
          "[mcp][outbound_request][outbound_batch]") {
    for (const std::string tier : {"readonly", "operator"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        const auto e = error_of(h.call("submit_outbound_request_batch", batch_args()));
        CHECK(e["code"] == kTierDenied);
        CHECK(h.batch_calls == 0);
        CHECK(h.dry_run_calls == 0);
        CHECK(h.room_calls == 0);
    }
    // A supervised call with no approval manager wired mints nothing and runs nothing.
    Harness h;
    const auto e = error_of(h.call("submit_outbound_request_batch", batch_args()));
    CHECK(e["code"] == kTierDenied);
    CHECK(h.batch_calls == 0);
}

TEST_CASE("outbound batch tool: the input schema bounds the items, requires a key for each and "
          "bounds the lifetime",
          "[mcp][outbound_request][outbound_batch]") {
    Harness h;
    const auto tool = h.served_tool("submit_outbound_request_batch");
    const auto& schema = tool["inputSchema"];
    CHECK(schema["additionalProperties"] == false);
    CHECK(schema["required"] == json::array({"items"}));
    const auto& props = schema["properties"];
    CHECK(props["items"]["type"] == "array");
    CHECK(props["items"]["minItems"] == 1);
    CHECK(props["items"]["maxItems"] == ob::kMcpBatchMaxItems);
    CHECK(props["ttl_seconds"]["minimum"] == 1);
    CHECK(props["ttl_seconds"]["maximum"] == ob::kMcpMaxTtl.count());
    CHECK(props["approval_id"]["type"] == "string");
    const auto& item = props["items"]["items"];
    CHECK(item["type"] == "object");
    CHECK(item["additionalProperties"] == false);
    // The caller key is required here, where a single REST submit may leave it out. An item holds
    // neither a lifetime nor an approval id.
    const auto& required = item["required"];
    for (const char* key : {"connection_id", "pack", "definition_id", "variables", "caller_key"})
        CHECK(std::find(required.begin(), required.end(), key) != required.end());
    CHECK(std::find(required.begin(), required.end(), "ordering_key") == required.end());
    CHECK_FALSE(item["properties"].contains("ttl_seconds"));
    CHECK_FALSE(item["properties"].contains("approval_id"));
    CHECK(item["properties"]["caller_key"]["pattern"] == "^[A-Za-z0-9._:-]{1,128}$");
    CHECK(item["properties"]["ordering_key"]["pattern"] == "^[A-Za-z0-9._:-]{1,128}$");
    CHECK(item["properties"]["variables"]["additionalProperties"]["maxLength"] == 4096);
    // The served output schema is the one the handler and the gate answer with.
    CHECK(tool["outputSchema"] == json::parse(ob::kMcpBatchOutputSchema));
}

TEST_CASE("outbound batch tool: the description answers what an agentic worker asks",
          "[mcp][outbound_request][outbound_batch]") {
    Harness h;
    const auto tool = h.served_tool("submit_outbound_request_batch");
    const std::string d = tool["description"].get<std::string>();
    CHECK(d.size() < 4096);
    for (const char* needle : {"independent",
                               "not one transaction",
                               "not_attempted",
                               "existing",
                               "unknown",
                               "refused",
                               "caller_key",
                               "approval_id",
                               "second administrator",
                               "MFA",
                               "OutboundRequest:Execute",
                               "25 items",
                               "15 seconds",
                               "16 KiB",
                               "same arguments",
                               "never a value",
                               "paused",
                               "spent",
                               "retry_after_ms",
                               "ordering_key"})
        CHECK(d.find(needle) != std::string::npos);
    // Whole phrases: a short word matches anywhere, a phrase pins what the text promises.
    for (const char* phrase :
         {"Sending the same batch again, with the same caller keys, does not queue a stored item "
          "twice",
          "An existing item may have ended unsent, so read its state.",
          "not_attempted means only that this call did not queue the item.",
          "queue_full names an item only when there is no room for that item alone, and carries "
          "retry_after_ms 30000",
          "a store fault or a stopping server 5000",
          "the limit of 15 seconds stopped the batch, the server was stopping, or an earlier item "
          "of the same connection and ordering_key was not queued"})
        CHECK(d.find(phrase) != std::string::npos);
    // The text makes no promise that a repeat is safe.
    CHECK(d.find("is safe") == std::string::npos);
    // The limits the text states are the code's.
    static_assert(ob::kMcpBatchMaxItems == 25);
    static_assert(ob::kBatchTimeLimit == std::chrono::seconds{15});
    static_assert(ob::kBatchSubjectMaxBytes == 16u * 1024);
}

TEST_CASE("outbound batch tool: the handler refuses a call that did not come through the approval "
          "gate",
          "[mcp][outbound_request][outbound_batch][security]") {
    DirectCall c;
    const auto reply = c.run(batch_args(), std::nullopt);
    CHECK(reply["error"]["code"] == kPermissionDenied);
    CHECK(c.last_error_code == kPermissionDenied);
    CHECK(c.batch_calls == 0);
    CHECK(c.audits == std::vector<std::string>{"denied|reason=approval_required"});
    // Its own tier and permission checks ran first.
    REQUIRE_FALSE(c.perm_calls.empty());
    CHECK(c.perm_calls.front() == "OutboundRequest:Execute");
    // The fixed text names no value or key of the call.
    for (const char* needle : {"VARIABLE-MARKER", "CALLER-KEY-MARKER"}) {
        CHECK(c.last_error_message.find(needle) == std::string::npos);
        CHECK(c.last_error_remediation.find(needle) == std::string::npos);
    }
}

TEST_CASE("outbound batch tool: the handler runs the batch with the lifetime that remains, for the "
          "session's principal",
          "[mcp][outbound_request][outbound_batch]") {
    DirectCall c;
    for (int i = 1; i <= 2; ++i) {
        ob::BatchEntry e;
        e.result = i == 1 ? ob::BatchResult::Queued : ob::BatchResult::Existing;
        e.request_id = "req-" + std::to_string(i);
        c.outcome.entries.push_back(e);
    }
    auto args = batch_args(2);
    args["ttl_seconds"] = 7200;
    args["approval_id"] = "abc123";
    const auto reply = c.run(args, std::chrono::seconds{3600});
    REQUIRE(reply.contains("result"));
    CHECK(reply["result"]["queued"] == 1);
    CHECK(reply["result"]["existing"] == 1);
    CHECK(reply["result"]["items"].size() == 2);
    CHECK(yuzu::test::schema_violation(json::parse(ob::kMcpBatchOutputSchema), reply["result"]) ==
          "");

    REQUIRE(c.batch_calls == 1);
    // What is left of the approval's lifetime, not the lifetime asked for.
    CHECK(c.last_ttl == std::chrono::seconds{3600});
    CHECK(c.last_caller.principal == "alice");
    CHECK(c.last_caller.surface == ob::SubmitSurface::Mcp);
    CHECK(c.last_caller.token_id == "tok-1");
    CHECK(c.last_caller.correlation_id == "corr-1");
    CHECK(c.last_caller.attribution.source_ip == "203.0.113.9");
    CHECK(c.last_caller.attribution.principal_role == "admin");
    // The items reach the runner in the order sent, and the approval id with them.
    REQUIRE(c.last_batch.items.size() == 2);
    CHECK(c.last_batch.items[0].caller_key == "CALLER-KEY-MARKER-1");
    CHECK(c.last_batch.items[1].caller_key == "CALLER-KEY-MARKER-2");
    CHECK(c.last_batch.approval_id == "abc123");
    CHECK(c.perm_calls.front() == "OutboundRequest:Execute");

    // The one success row counts the results; it holds no value, key or approval id.
    REQUIRE(c.audits.size() == 1);
    CHECK(c.audits[0].starts_with("success|"));
    CHECK(c.audits[0].find("items=2") != std::string::npos);
    CHECK(c.audits[0].find("queued=1") != std::string::npos);
    CHECK(c.audits[0].find("existing=1") != std::string::npos);
    for (const char* needle : {"VARIABLE-MARKER", "CALLER-KEY-MARKER", "abc123"})
        CHECK(c.audits[0].find(needle) == std::string::npos);
}

TEST_CASE("outbound batch tool: a token id longer than the audit bound is cut",
          "[mcp][outbound_request][outbound_batch]") {
    DirectCall c;
    c.token_id = std::string(ob::kMaxTokenIdBytes + 50, 't');
    (void)c.run(batch_args(1), std::chrono::seconds{60});
    REQUIRE(c.batch_calls == 1);
    CHECK(c.last_caller.token_id.size() == ob::kMaxTokenIdBytes);
}

TEST_CASE("outbound batch tool: a call error answers as a single submit with that error does",
          "[mcp][outbound_request][outbound_batch]") {
    using E = ob::RequestError;
    struct Row {
        E error;
        int code;
        long retry_ms; // -1: none
        const char* audit_result;
    };
    const Row rows[] = {
        {E::QueueFull, kInternalError, 30000, "failure"},
        {E::AuditUnavailable, kInternalError, 5000, "failure"},
        {E::Unavailable, kInternalError, 5000, "failure"},
        {E::OutcomeUnknown, kInternalError, -1, "failure"},
        {E::KeyConflict, kInvalidParams, -1, "denied"},
    };
    for (const auto& row : rows) {
        INFO(ob::request_error_name(row.error));
        DirectCall c;
        c.outcome.call_error = row.error;
        const auto reply = c.run(batch_args(2), std::chrono::seconds{60});
        REQUIRE(reply.contains("error"));
        CHECK_FALSE(reply.contains("result"));
        CHECK(c.last_error_code == row.code);
        CHECK(c.last_retry_hint == row.retry_ms);
        CHECK(c.last_error_message == std::string{ob::request_error_message(row.error)});
        CHECK(c.audits == std::vector<std::string>{std::string{row.audit_result} + "|reason=" +
                                                   std::string{ob::request_error_name(row.error)}});
    }
}

TEST_CASE("outbound batch tool: a call error says when an audit row of the call was lost",
          "[mcp][outbound_request][outbound_batch][audit_flag]") {
    using E = ob::RequestError;
    for (const E error : {E::QueueFull, E::Busy, E::OutcomeUnknown, E::AuditUnavailable,
                          E::KeyConflict}) {
        INFO(ob::request_error_name(error));
        // A row of the call was not stored: the error says so.
        DirectCall lost;
        lost.outcome.call_error = error;
        lost.outcome.audit_persisted = false;
        const auto reply = lost.run(batch_args(2), std::chrono::seconds{60});
        REQUIRE(reply.contains("error"));
        CHECK(reply["error"]["audit_ok"] == false);
        // Every row was stored (and the tool's own row too): it does not.
        DirectCall whole;
        whole.outcome.call_error = error;
        const auto ok = whole.run(batch_args(2), std::chrono::seconds{60});
        REQUIRE(ok.contains("error"));
        CHECK(ok["error"]["audit_ok"] == true);
        // The tool's own row not stored says so as it did before.
        DirectCall own;
        own.outcome.call_error = error;
        own.audit_succeeds = false;
        CHECK(own.run(batch_args(2), std::chrono::seconds{60})["error"]["audit_ok"] == false);
    }
}

TEST_CASE("outbound batch tool: a lost success row is reported in the answer",
          "[mcp][outbound_request][outbound_batch]") {
    DirectCall c;
    c.audit_succeeds = false;
    const auto reply = c.run(batch_args(1), std::chrono::seconds{60});
    REQUIRE(reply.contains("result"));
    CHECK(reply["result"]["audit_persisted"] == false);

    // A row the runner could not store is reported the same way, from the outcome.
    DirectCall d;
    d.outcome.audit_persisted = false;
    const auto reply2 = d.run(batch_args(1), std::chrono::seconds{60});
    CHECK(reply2["result"]["audit_persisted"] == false);

    DirectCall e;
    const auto reply3 = e.run(batch_args(1), std::chrono::seconds{60});
    CHECK_FALSE(reply3["result"].contains("audit_persisted"));
}

TEST_CASE("outbound batch tool: arguments the shape refuses run nothing",
          "[mcp][outbound_request][outbound_batch]") {
    auto too_many = batch_args(26);
    auto no_key = batch_args(2);
    no_key["items"][1].erase("caller_key");
    auto twice = batch_args(2);
    twice["items"][1]["caller_key"] = twice["items"][0]["caller_key"];
    auto item_ttl = batch_args(2);
    item_ttl["items"][0]["ttl_seconds"] = 60;
    for (const auto& args :
         {json::object(), json{{"items", json::array()}}, too_many, no_key, twice, item_ttl}) {
        INFO(args.dump().substr(0, 80));
        DirectCall c;
        const auto reply = c.run(args, std::chrono::seconds{60});
        CHECK(reply["error"]["code"] == kInvalidParams);
        CHECK(c.batch_calls == 0);
        REQUIRE(c.audits.size() == 1);
        CHECK(c.audits[0].starts_with("denied|invalid arguments: "));
        for (const char* needle : {"VARIABLE-MARKER", "CALLER-KEY-MARKER"})
            CHECK(c.audits[0].find(needle) == std::string::npos);
    }
}

TEST_CASE("outbound batch tool: the handler's own checks refuse before anything runs",
          "[mcp][outbound_request][outbound_batch]") {
    SECTION("a tier that may not execute") {
        DirectCall c;
        c.tier = "operator";
        const auto reply = c.run(batch_args(), std::chrono::seconds{60});
        CHECK(reply["error"]["code"] == kTierDenied);
        CHECK(c.batch_calls == 0);
    }
    SECTION("the permission is gone") {
        DirectCall c;
        c.perm_result = false;
        (void)c.run(batch_args(), std::chrono::seconds{60});
        CHECK(c.batch_calls == 0);
        CHECK(c.perm_calls.back() == "OutboundRequest:Execute");
    }
    SECTION("a federated principal") {
        for (const char* who : {"oidc:https://idp.example/u1", "saml:alice", "engine:worker"}) {
            INFO(who);
            DirectCall c;
            c.username = who;
            const auto reply = c.run(batch_args(), std::chrono::seconds{60});
            CHECK(reply["error"]["code"] == kPermissionDenied);
            CHECK(c.last_retry_hint == -1);
            CHECK(c.batch_calls == 0);
            CHECK(c.audits == std::vector<std::string>{std::string{"denied|reason="} +
                                                       std::string{ob::kFederatedReason}});
        }
    }
    SECTION("a session that cannot be read") {
        DirectCall c;
        c.wire_session = false;
        const auto reply = c.run(batch_args(), std::chrono::seconds{60});
        CHECK(reply["error"]["code"] == kInternalError);
        CHECK(c.last_retry_hint > 0);
        CHECK(c.batch_calls == 0);
    }
    SECTION("an unwired runner answers an internal error with no hint and runs nothing") {
        DirectCall c;
        c.wire_batch = false;
        const auto reply = c.run(batch_args(), std::chrono::seconds{60});
        CHECK(reply["error"]["code"] == kInternalError);
        CHECK(c.last_retry_hint == -1);
        CHECK(c.batch_calls == 0);
    }
}

// ---- the approval ticket of a batch, against a real approval store ------------------------------

namespace {

/// A supervised fixture for the batch tool: the single tool's fixture, over the same fakes, with
/// the digest depending on the item.
struct SupervisedBatch {
    yuzu::test::ApprovalManagerPg appr;
    Harness h;
    SupervisedBatch() {
        appr->create_tables();
        h.approvals = appr.get();
        h.content_digest = true;
    }

    std::string mint(const json& args) {
        const auto first = h.call("submit_outbound_request_batch", args);
        if (!first.contains("error") || !first["error"].contains("code") ||
            first["error"]["code"] != kApprovalRequired)
            return {};
        if (!first["error"].contains("data") || !first["error"]["data"].contains("approval_id"))
            return {};
        return first["error"]["data"]["approval_id"].get<std::string>();
    }

    [[nodiscard]] std::size_t pending() const {
        const auto count = appr->pending_count_checked();
        REQUIRE(count.has_value());
        return static_cast<std::size_t>(*count);
    }

    void age(const std::string& id, std::int64_t seconds) {
        auto lease = appr.pool().acquire();
        REQUIRE(lease);
        const auto res = yuzu::server::pg::exec_params(
            lease.get(),
            "UPDATE approval_manager.approvals SET submitted_at = submitted_at - $1::bigint "
            "WHERE id = $2",
            std::vector<std::string>{std::to_string(seconds), id});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    [[nodiscard]] std::optional<Approval> ticket(const std::string& id) const {
        const auto r = appr->get_checked(id);
        REQUIRE(r.has_value());
        return *r;
    }

    /// An approved ticket for `args`, then the call that uses it.
    json approved_call(const json& args) {
        const auto id = mint(args);
        REQUIRE_FALSE(id.empty());
        REQUIRE(appr->approve(id, "reviewer-bob", "ok"));
        auto with_ticket = args;
        with_ticket["approval_id"] = id;
        return h.call("submit_outbound_request_batch", with_ticket);
    }
};

} // namespace

TEST_CASE(
    "outbound batch ticket[pg]: the ticket's subject names lengths only, and the mint says who "
    "approves",
    "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    auto args = batch_args(3);
    args["items"][1]["ordering_key"] = "ORDERING-KEY-MARKER";
    const auto first = s.h.call("submit_outbound_request_batch", args);
    REQUIRE(first.contains("error"));
    CHECK(first["error"]["code"] == kApprovalRequired);
    REQUIRE(first["error"]["data"].contains("approval_id"));
    const std::string id = first["error"]["data"]["approval_id"].get<std::string>();
    const std::string remediation = first["error"]["data"]["remediation"].get<std::string>();
    CHECK(remediation.find("second administrator") != std::string::npos);
    CHECK(remediation.find("MFA") != std::string::npos);
    CHECK(remediation.find("OutboundRequest:Execute") != std::string::npos);
    // Every item was read before the ticket, and nothing was queued.
    CHECK(s.h.dry_run_calls == 3);
    CHECK(s.h.room_calls == 1);
    CHECK(s.h.batch_calls == 0);

    const auto stored = s.ticket(id);
    REQUIRE(stored.has_value());
    CHECK(stored->definition_id == "mcp.submit_outbound_request_batch");
    CHECK(stored->submitted_by == "alice");
    CHECK(ob::is_batch_subject(stored->scope_expression));
    CHECK_FALSE(ob::is_submit_subject(stored->scope_expression));
    CHECK(stored->scope_expression.find("items: 3") != std::string::npos);
    CHECK(stored->scope_expression.find("summary: 17 bytes") != std::string::npos);
    CHECK(stored->scope_expression.find("ordering_key: present") != std::string::npos);
    for (const auto* needle : {"VARIABLE-MARKER", "CALLER-KEY-MARKER", "ORDERING-KEY-MARKER"})
        CHECK(stored->scope_expression.find(needle) == std::string::npos);

    // A second call with the same arguments is handed the same ticket, not a new one.
    CHECK(s.mint(args) == id);
    CHECK(s.pending() == 1);
}

TEST_CASE("outbound batch ticket[pg]: the approved ticket runs the batch with what is left of the "
          "lifetime, in the order sent",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    const auto id = s.mint(batch_args(3));
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    // The approval was created an hour ago: 23 hours are left of the 24 asked for.
    s.age(id, 3600);
    auto args = batch_args(3);
    args["approval_id"] = id;
    const auto reply = s.h.call("submit_outbound_request_batch", args);
    const auto out = structured_of(reply);
    CHECK(out["queued"] == 3);
    CHECK(out["items"].size() == 3);
    CHECK(yuzu::test::schema_violation(
              s.h.served_tool("submit_outbound_request_batch")["outputSchema"], out) == "");

    REQUIRE(s.h.batch_calls == 1);
    constexpr auto kTtlTolerance = std::chrono::seconds{30};
    CHECK(s.h.last_batch_ttl <= std::chrono::hours{23} + kTtlTolerance);
    CHECK(s.h.last_batch_ttl >= std::chrono::hours{23} - kTtlTolerance);
    REQUIRE(s.h.last_batch.items.size() == 3);
    for (std::size_t i = 0; i < 3; ++i)
        CHECK(s.h.last_batch.items[i].caller_key == "CALLER-KEY-MARKER-" + std::to_string(i + 1));
    CHECK(s.h.last_batch.approval_id == id);
    CHECK(s.h.last_batch_caller.principal == "alice");
    CHECK(s.h.last_batch_caller.surface == ob::SubmitSurface::Mcp);
    CHECK(s.h.last_batch_caller.token_id == "tok-1");

    // The ticket was spent: the same call again is refused and runs nothing.
    const auto again = s.h.call("submit_outbound_request_batch", args);
    REQUIRE(again.contains("error"));
    CHECK(again["error"]["code"] == kPermissionDenied);
    CHECK(again["error"]["message"] == "approval already used (one-time ticket)");
    CHECK(again["error"]["data"]["remediation"].get<std::string>().find(
              "without approval_id to obtain a fresh approval ticket") != std::string::npos);
    CHECK(s.h.batch_calls == 1);
}

TEST_CASE("outbound batch ticket[pg]: an approval is spent even when the batch stops part way",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    ob::BatchEntry done;
    done.result = ob::BatchResult::Queued;
    done.request_id = "req-1";
    ob::BatchEntry stopped;
    stopped.result = ob::BatchResult::NotAttempted;
    stopped.reason = "queue_full";
    stopped.retry_after_ms = 30000;
    s.h.batch_outcome.entries = {done, stopped, stopped};
    const auto id = s.mint(batch_args(3));
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    auto args = batch_args(3);
    args["approval_id"] = id;
    const auto out = structured_of(s.h.call("submit_outbound_request_batch", args));
    CHECK(out["queued"] == 1);
    CHECK(out["not_attempted"] == 2);
    CHECK(s.h.batch_calls == 1);
    // A repeat needs a new approval: the ticket of the first call is spent.
    CHECK(s.ticket(id)->consumed_at != 0);
    const auto repeat = s.h.call("submit_outbound_request_batch", args);
    REQUIRE(repeat.contains("error"));
    CHECK(repeat["error"]["code"] == kPermissionDenied);
    CHECK(repeat["error"]["message"] == "approval already used (one-time ticket)");
    CHECK(s.h.batch_calls == 1);
}

TEST_CASE("outbound batch ticket[pg]: a call error after the approval is answered as a single "
          "submit's is",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    s.h.batch_outcome.call_error = ob::RequestError::QueueFull;
    const auto e = error_of(s.approved_call(batch_args(2)));
    CHECK(e["code"] == kInternalError);
    CHECK(e["data"]["retry_after_ms"] == 30000);
    CHECK(s.h.batch_calls == 1);

    SupervisedBatch t;
    t.h.batch_outcome.call_error = ob::RequestError::OutcomeUnknown;
    const auto lost = error_of(t.approved_call(batch_args(2)));
    CHECK(lost["code"] == kInternalError);
    CHECK(lost["data"]["retry_after_ms"].is_null());
}

TEST_CASE("outbound batch ticket[pg]: a call error after the approval says when an audit row was "
          "lost",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch lost;
    lost.h.batch_outcome.call_error = ob::RequestError::QueueFull;
    lost.h.batch_outcome.audit_persisted = false;
    const auto e = error_of(lost.approved_call(batch_args(2)));
    CHECK(e["code"] == kInternalError);
    REQUIRE(e["data"].contains("audit_persisted"));
    CHECK(e["data"]["audit_persisted"] == false);

    SupervisedBatch whole;
    whole.h.batch_outcome.call_error = ob::RequestError::QueueFull;
    const auto ok = error_of(whole.approved_call(batch_args(2)));
    CHECK(ok["code"] == kInternalError);
    CHECK_FALSE(ok["data"].contains("audit_persisted"));
}

TEST_CASE("outbound batch ticket[pg]: a stopping server mints no ticket and spends none, and the "
          "same call goes through once it runs",
          "[pg][mcp][outbound_request][outbound_batch][outbound_stopping]") {
    SupervisedBatch s;
    // No ticket yet: the call is refused before one is made.
    s.h.stop_now = true;
    const auto first = error_of(s.h.call("submit_outbound_request_batch", batch_args(3)));
    CHECK(first["code"] == kInternalError);
    CHECK(first["data"]["reason"] == "server_stopping");
    CHECK(first["data"]["retry_after_ms"] == 5000);
    CHECK(first["message"] == "the server is stopping");
    CHECK(s.pending() == 0);
    CHECK(s.h.batch_calls == 0);

    // A ticket made before the server began to stop.
    s.h.stop_now = false;
    const auto id = s.mint(batch_args(3));
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    auto args = batch_args(3);
    args["approval_id"] = id;

    s.h.stop_now = true;
    const auto refused = error_of(s.h.call("submit_outbound_request_batch", args));
    CHECK(refused["code"] == kInternalError);
    CHECK(refused["data"]["reason"] == "server_stopping");
    CHECK(refused["data"]["retry_after_ms"] == 5000);
    CHECK(s.h.batch_calls == 0);
    REQUIRE(s.ticket(id).has_value());
    CHECK(s.ticket(id)->consumed_at == 0);

    // The server runs again: the same call, with the same approval, goes through.
    s.h.stop_now = false;
    const auto out = structured_of(s.h.call("submit_outbound_request_batch", args));
    CHECK(out["queued"] == 3);
    CHECK(s.h.batch_calls == 1);
    CHECK(s.ticket(id)->consumed_at != 0);
}

TEST_CASE("outbound batch tool: a server that did not wire its stop signal refuses the batch "
          "call",
          "[pg][mcp][outbound_request][outbound_batch][outbound_stopping]") {
    SupervisedBatch s;
    s.h.wire_stopping = false;
    const auto e = error_of(s.h.call("submit_outbound_request_batch", batch_args(2)));
    CHECK(e["code"] == kInternalError);
    CHECK(e["data"]["reason"] == "not_wired");
    CHECK(s.pending() == 0);
    CHECK(s.h.batch_calls == 0);
}

TEST_CASE("outbound batch ticket[pg]: a change to any item, key, order or lifetime does not match "
          "and spends nothing",
          "[pg][mcp][outbound_request][outbound_batch][security]") {
    SupervisedBatch s;
    const auto base = batch_args(3);
    const auto id = s.mint(base);
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));

    const auto change = [&](const std::string& what) {
        auto args = base;
        if (what == "caller key")
            args["items"][1]["caller_key"] = "ANOTHER-KEY";
        else if (what == "variable length")
            args["items"][0]["variables"]["summary"] = "a different length";
        else if (what == "variable value, same length")
            args["items"][2]["variables"]["summary"] = "VARIABLE-MARKER-9";
        else if (what == "variable name")
            args["items"][0]["variables"] = {{"other", "VARIABLE-MARKER-1"}, {"priority", "2"}};
        else if (what == "connection")
            args["items"][1]["connection_id"] = 4;
        else if (what == "definition")
            args["items"][1]["definition_id"] = "update_ticket";
        else if (what == "pack")
            args["items"][2]["pack"] = "other";
        else if (what == "order")
            std::swap(args["items"][0], args["items"][2]);
        else if (what == "ordering key added")
            args["items"][1]["ordering_key"] = "record-a";
        else if (what == "an item added")
            args["items"].push_back(batch_item(4));
        else if (what == "an item removed")
            args["items"].erase(args["items"].size() - 1);
        else if (what == "lifetime")
            args["ttl_seconds"] = 60;
        args["approval_id"] = id;
        return args;
    };
    for (const std::string what :
         {"caller key", "variable length", "variable value, same length", "variable name",
          "connection", "definition", "pack", "order", "ordering key added", "an item added",
          "an item removed", "lifetime"}) {
        INFO(what);
        const auto e = error_of(s.h.call("submit_outbound_request_batch", change(what)));
        CHECK(e["code"] == kPermissionDenied);
        CHECK(e["data"]["reason"] == "request_changed");
        CHECK(e["message"] == std::string{ob::kDigestMismatchMessage});
        CHECK(s.h.batch_calls == 0);
        const auto t = s.ticket(id);
        REQUIRE(t.has_value());
        CHECK(t->consumed_at == 0);
    }

    // A single submit's ticket is not a batch's, nor the reverse: the same items sent through the
    // other tool do not use it.
    auto single = submit_args();
    single["approval_id"] = id;
    const auto probe = error_of(s.h.call(kSubmit, single));
    CHECK(probe["code"] == kPermissionDenied);
    // The ordinary mismatch answer: another tool's ticket names no `request_changed` reason, and
    // so tells the caller nothing of the ticket it is not the owner of.
    CHECK(probe["message"] == "approval_id does not match this tool and arguments");
    CHECK_FALSE(names_reason(probe));
    CHECK(s.h.submit_calls == 0);

    // The ticket still works for the call it was approved for.
    auto same = base;
    same["approval_id"] = id;
    CHECK(structured_of(s.h.call("submit_outbound_request_batch", same))["queued"] == 3);
    CHECK(s.h.batch_calls == 1);
}

TEST_CASE("outbound batch ticket[pg]: a single submit's approval cannot be used for a batch",
          "[pg][mcp][outbound_request][outbound_batch][security]") {
    SupervisedBatch s;
    const auto single_id = [&] {
        const auto first = s.h.call(kSubmit, submit_args());
        REQUIRE(first.contains("error"));
        return first["error"]["data"]["approval_id"].get<std::string>();
    }();
    REQUIRE(s.appr->approve(single_id, "reviewer-bob", "ok"));
    auto args = batch_args(1);
    args["approval_id"] = single_id;
    const auto e = error_of(s.h.call("submit_outbound_request_batch", args));
    CHECK(e["code"] == kPermissionDenied);
    CHECK(e["message"] == "approval_id does not match this tool and arguments");
    CHECK_FALSE(names_reason(e));
    CHECK(s.h.batch_calls == 0);
    const auto t = s.ticket(single_id);
    REQUIRE(t.has_value());
    CHECK(t->consumed_at == 0);
}

TEST_CASE("outbound batch ticket[pg]: a bad item mints no ticket and spends none",
          "[pg][mcp][outbound_request][outbound_batch]") {
    using E = ob::RequestError;
    for (const auto error :
         {E::UnknownDefinition, E::BadVariables, E::ConnectionPaused, E::DefinitionNotAllowed,
          E::KeyConflict, E::QueueFull, E::AuditUnavailable, E::Unavailable}) {
        INFO(ob::request_error_name(error));
        for (const int bad : {1, 2, 3}) {
            INFO("item " << bad);
            SupervisedBatch s;
            s.h.dry_fail_key = "CALLER-KEY-MARKER-" + std::to_string(bad);
            s.h.dry_fail_error = error;
            const auto e = error_of(s.h.call("submit_outbound_request_batch", batch_args(3)));
            CHECK(e["data"]["reason"] == std::string{ob::request_error_name(error)});
            CHECK(
                e["message"].get<std::string>().starts_with("item " + std::to_string(bad) + ": "));
            CHECK(s.pending() == 0);
            CHECK(s.h.batch_calls == 0);
            CHECK(s.h.room_calls == 0);
            // The refusal writes no ticket, and its text holds no value or key.
            for (const char* needle : {"VARIABLE-MARKER", "CALLER-KEY-MARKER"})
                CHECK(e.dump().find(needle) == std::string::npos);
        }
    }
}

TEST_CASE("outbound batch ticket[pg]: an item refused at the recall does not spend the approval",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    const auto id = s.mint(batch_args(3));
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    auto args = batch_args(3);
    args["approval_id"] = id;

    // The connection of the last item is paused between the approval and the call.
    s.h.dry_fail_key = "CALLER-KEY-MARKER-3";
    s.h.dry_fail_error = ob::RequestError::ConnectionPaused;
    const auto refused = error_of(s.h.call("submit_outbound_request_batch", args));
    CHECK(refused["code"] == kInvalidParams);
    CHECK(refused["data"]["reason"] == "connection_paused");
    CHECK(s.h.batch_calls == 0);
    CHECK(s.ticket(id)->consumed_at == 0);

    // The connection runs again: the same approval is used.
    s.h.dry_fail_key.reset();
    CHECK(structured_of(s.h.call("submit_outbound_request_batch", args))["queued"] == 3);
    CHECK(s.h.batch_calls == 1);
}

TEST_CASE("outbound batch ticket[pg]: a queue with no room for all the new items mints no ticket",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    s.h.room_error = ob::RequestError::QueueFull;
    const auto e = error_of(s.h.call("submit_outbound_request_batch", batch_args(3)));
    CHECK(e["code"] == kInternalError);
    CHECK(e["data"]["reason"] == "queue_full");
    CHECK(e["data"]["retry_after_ms"] == 30000);
    CHECK(s.pending() == 0);
    CHECK(s.h.batch_calls == 0);
}

TEST_CASE("outbound batch ticket[pg]: room is asked for the new items only, with their bytes",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    s.h.dry_body_bytes = 40;
    s.h.existing_key = "CALLER-KEY-MARKER-2";
    CHECK_FALSE(s.mint(batch_args(4)).empty());
    CHECK(s.h.room_calls == 1);
    CHECK(s.h.last_room_submitter == "alice");
    CHECK(s.h.last_room_requests == 3);
    CHECK(s.h.last_room_bytes == 120);
}

TEST_CASE("outbound batch ticket[pg]: a batch whose approval text is over 16 KiB is refused before "
          "a ticket",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    json call = batch_args(25);
    for (auto& item : call["items"]) {
        json vars = json::object();
        for (int v = 0; v < 32; ++v)
            vars["variable_" + std::to_string(v)] = "x";
        item["variables"] = vars;
    }
    const auto e = error_of(s.h.call("submit_outbound_request_batch", call));
    CHECK(e["code"] == kInvalidParams);
    CHECK(e["data"]["reason"] == std::string{ob::kBatchSubjectTooLongReason});
    CHECK(e["data"]["retry_after_ms"].is_null());
    CHECK(s.pending() == 0);
    CHECK(s.h.batch_calls == 0);

    // A batch that fits is minted.
    CHECK_FALSE(s.mint(batch_args(25)).empty());
}

TEST_CASE("outbound batch ticket[pg]: a shape fault mints no ticket and reads nothing",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    auto no_key = batch_args(2);
    no_key["items"][0].erase("caller_key");
    auto twice = batch_args(2);
    twice["items"][1]["caller_key"] = twice["items"][0]["caller_key"];
    for (const auto& args : {json{{"items", json::array()}}, batch_args(26), no_key, twice}) {
        INFO(args.dump().substr(0, 60));
        const auto e = error_of(s.h.call("submit_outbound_request_batch", args));
        CHECK(e["code"] == kInvalidParams);
        CHECK(s.pending() == 0);
        CHECK(s.h.dry_run_calls == 0);
        CHECK(s.h.batch_calls == 0);
    }
}

TEST_CASE("outbound batch ticket[pg]: a batch of stored requests is the answer, with no ticket",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    s.h.existing = ob::KeyMatch{kRequestId, ob::RequestState::RetryWait};
    const auto reply = s.h.call("submit_outbound_request_batch", batch_args(3));
    const auto out = structured_of(reply);
    CHECK(out["existing"] == 3);
    CHECK(out["queued"] == 0);
    REQUIRE(out["items"].size() == 3);
    for (const auto& item : out["items"]) {
        CHECK(item["result"] == "existing");
        CHECK(item["request_id"] == kRequestId);
        CHECK(item["state"] == "retry_wait");
    }
    CHECK(yuzu::test::schema_violation(
              s.h.served_tool("submit_outbound_request_batch")["outputSchema"], out) == "");
    CHECK(s.pending() == 0);
    CHECK(s.h.batch_calls == 0);
    CHECK(s.h.room_calls == 0);
    CHECK(s.h.audit_rows_of("submit_outbound_request_batch") ==
          std::vector<std::string>{"success"});

    // One new item among stored ones needs the ticket.
    SupervisedBatch t;
    t.h.existing_key = "CALLER-KEY-MARKER-1";
    CHECK_FALSE(t.mint(batch_args(3)).empty());
}

TEST_CASE("outbound batch ticket[pg]: a federated principal is refused before any ticket",
          "[pg][mcp][outbound_request][outbound_batch]") {
    for (const char* who : {"oidc:https://idp.example/u1", "saml:alice", "engine:worker"}) {
        INFO(who);
        SupervisedBatch s;
        s.h.username = who;
        const auto e = error_of(s.h.call("submit_outbound_request_batch", batch_args()));
        CHECK(e["code"] == kPermissionDenied);
        CHECK(e["data"]["reason"] == "federated_principal");
        CHECK(s.pending() == 0);
        CHECK(s.h.dry_run_calls == 0);
        CHECK(s.h.batch_calls == 0);
    }
}

TEST_CASE("outbound batch ticket[pg]: the permission is checked before the stores are read",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    s.h.perm_result = false;
    const auto res = s.h.rpc(
        {{"jsonrpc", "2.0"},
         {"id", 1},
         {"method", "tools/call"},
         {"params", {{"name", "submit_outbound_request_batch"}, {"arguments", batch_args()}}}});
    CHECK(res->status == 403);
    CHECK(s.h.dry_run_calls == 0);
    CHECK(s.pending() == 0);
    CHECK(s.h.perm_calls.front() == "OutboundRequest:Execute");
}

TEST_CASE("outbound batch ticket[pg]: an approval that outlived the lifetime asked for is refused "
          "before it is consumed",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    auto args = batch_args(2);
    args["ttl_seconds"] = 60;
    const auto id = s.mint(args);
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    s.age(id, 120);
    args["approval_id"] = id;
    const auto e = error_of(s.h.call("submit_outbound_request_batch", args));
    CHECK(e["code"] == kInvalidParams);
    CHECK(e["data"]["reason"] == "ticket_ttl_elapsed");
    CHECK(s.h.batch_calls == 0);
    CHECK(s.ticket(id)->consumed_at == 0);
    CHECK(s.h.audit_rows_of("submit_outbound_request_batch").back() == "denied");
}

TEST_CASE("outbound batch ticket[pg]: a lifetime over 24 hours mints no ticket",
          "[pg][mcp][outbound_request][outbound_batch]") {
    SupervisedBatch s;
    auto args = batch_args(2);
    args["ttl_seconds"] = 86401;
    const auto e = error_of(s.h.call("submit_outbound_request_batch", args));
    CHECK(e["code"] == kInvalidParams);
    CHECK(s.pending() == 0);
    CHECK(s.h.dry_run_calls == 0);
}

} // namespace outbound_request_tools

namespace outbound_resolution_tools {

using namespace yuzu::server;
using namespace yuzu::server::mcp;
namespace ob = yuzu::server::outbound;
using json = nlohmann::json;

namespace {

constexpr const char* kCancel = "cancel_outbound_request";
constexpr const char* kResolve = "resolve_outbound_request";
constexpr const char* kReplay = "replay_outbound_request";
constexpr const char* kPreview = "preview_outbound_request";
constexpr const char* kPreviewToken = "0123456789abcdef0123456789abcdef";
constexpr const char* kCredentialMarker = "CREDENTIAL-MARKER-s3cr3t";
constexpr const char* kRequestId = "0b0c4f60-1111-4222-8333-000000000001";
constexpr const char* kNoteMarker = "NOTE-MARKER-person-and-ticket";
constexpr const char* kRefMarker = "REF-MARKER-INC0012345";

/// Declaration order: the approvals pointer is set before start().
struct Harness {
    McpServer mcp;
    McpServer::HandlerFn handler;
    ApprovalManager* approvals{nullptr};

    std::string tier{"supervised"};
    std::string username{"alice"};
    std::string token_id{"tok-1"};
    bool engine{false};
    bool perm_result{true};
    std::vector<std::string> perm_calls;
    std::vector<std::string> audit_log; // "action|result|detail"
    bool audit_succeeds{true};

    // The fake ResolutionService.
    int cancel_calls{0};
    int resolve_calls{0};
    ob::Actor last_actor;
    std::string last_cancel_id;
    std::optional<std::string> last_cancel_note;
    ob::ResolveCommand last_command;
    std::optional<ob::ResolutionFailure> failure;
    ob::ResolutionResult result;
    bool wire_closures{true};

    // The fake replay and preview of ResolutionService.
    int replay_calls{0};
    int preview_calls{0};
    ob::ReplayCommand last_replay;
    std::string last_preview_id;
    ob::ReplayPreview preview_result;

    // The read scope of the preview: `scope_closure` wires `outbound_request_ports.read_scope`.
    enum class ScopeMode { Own, All, Unavailable };
    bool scope_closure{true};
    ScopeMode scope_mode{ScopeMode::Own};
    std::string scope_name;                      ///< the closure answers own(this); "": the user
    std::vector<std::string> scope_usernames;    ///< the username each scope call was given
    std::vector<std::string> scope_events;       ///< "scope" and "preview", in call order
    std::vector<ob::RequestReadScope> preview_scopes; ///< the scope of each preview call
    /// Ids that belong to another submitter (NotFound under an own scope) and ids no request has
    /// (NotFound under every scope).
    std::vector<std::string> foreign_ids;
    std::vector<std::string> unknown_ids;

    Harness() {
        result.request_id = kRequestId;
        result.state = ob::RequestState::Cancelled;
        result.generation = 1;
        preview_result.request_id = kRequestId;
        preview_result.state = ob::RequestState::Dead;
        preview_result.next_generation = 2;
        preview_result.guarantee = ob::GuaranteeClass::ReceiverDedup;
        preview_result.method = "POST";
        preview_result.url = "https://vendor.example.com/api/tickets";
        preview_result.headers = {{"Accept", "application/json", false},
                                  {"X-Api-Key", "[credential]", true}};
        preview_result.content_type = "application/json";
        preview_result.body = R"({"summary":"[personal]"})";
        preview_result.masked = {"caller"};
        preview_result.preview_token = kPreviewToken;
    }

    void start() {
        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            return session();
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            perm_calls.push_back(type + ":" + op);
            if (!perm_result) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"gate says no"}})",
                                "application/json");
            }
            return perm_result;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result_text, const std::string&,
                               const std::string&, const std::string& detail) -> bool {
            audit_log.push_back(action + "|" + result_text + "|" + detail);
            return audit_succeeds;
        };
        auto agents_fn = []() -> json {
            return json::array();
        };

        ToolDeps deps;
        deps.session_fn = [this](const httplib::Request&) -> std::optional<auth::Session> {
            return session();
        };
        if (wire_closures) {
            deps.outbound_request_ports.attribution = [](const httplib::Request&) {
                return ob::SubmitAttribution{"agent", "203.0.113.9", "mcp-client", "", "admin"};
            };
            deps.outbound_cancel_fn =
                [this](const ob::Actor& actor, std::string_view id,
                       const std::optional<std::string>& note)
                -> ob::ResolutionService::Result<ob::ResolutionResult> {
                ++cancel_calls;
                last_actor = actor;
                last_cancel_id = std::string{id};
                last_cancel_note = note;
                if (failure)
                    return std::unexpected(*failure);
                return result;
            };
            deps.outbound_resolve_fn =
                [this](const ob::Actor& actor, const ob::ResolveCommand& command)
                -> ob::ResolutionService::Result<ob::ResolutionResult> {
                ++resolve_calls;
                last_actor = actor;
                last_command = command;
                if (failure)
                    return std::unexpected(*failure);
                return result;
            };
            deps.outbound_replay_fn = [this](const ob::Actor& actor,
                                             const ob::ReplayCommand& command)
                -> ob::ResolutionService::Result<ob::ResolutionResult> {
                ++replay_calls;
                last_actor = actor;
                last_replay = command;
                if (failure)
                    return std::unexpected(*failure);
                return result;
            };
            deps.outbound_preview_fn =
                [this](const ob::Actor& actor, std::string_view id,
                       const ob::RequestReadScope& scope)
                -> ob::ResolutionService::Result<ob::ReplayPreview> {
                ++preview_calls;
                last_actor = actor;
                last_preview_id = std::string{id};
                preview_scopes.push_back(scope);
                scope_events.push_back("preview");
                const auto listed = [&](const std::vector<std::string>& ids) {
                    return std::find(ids.begin(), ids.end(), id) != ids.end();
                };
                if (listed(unknown_ids) || (listed(foreign_ids) && scope.submitter()))
                    return std::unexpected(ob::ResolutionFailure{ob::ResolutionError::NotFound,
                                                                 std::nullopt});
                if (failure)
                    return std::unexpected(*failure);
                return preview_result;
            };
        }
        if (scope_closure)
            deps.outbound_request_ports.read_scope =
                [this](const httplib::Request&, const std::string& user)
                -> std::expected<ob::RequestReadScope, ob::RequestError> {
                scope_usernames.push_back(user);
                scope_events.push_back("scope");
                switch (scope_mode) {
                case ScopeMode::All:
                    return ob::RequestReadScope::all();
                case ScopeMode::Unavailable:
                    return std::unexpected(ob::RequestError::Unavailable);
                case ScopeMode::Own:
                    break;
                }
                return ob::RequestReadScope::own(scope_name.empty() ? user : scope_name);
            };
        mcp.set_tool_deps(std::move(deps));

        handler = mcp.build_handler(
            std::move(auth_fn), std::move(perm_fn), std::move(audit_fn), std::move(agents_fn),
            /*rbac_store=*/nullptr, /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
            /*response_store=*/nullptr, /*audit_store=*/nullptr, /*tag_store=*/nullptr,
            /*inventory_store=*/nullptr, /*policy_store=*/nullptr, /*mgmt_store=*/nullptr,
            approvals, /*schedule_engine=*/nullptr, /*read_only_mode=*/false_,
            /*mcp_disabled=*/false_, /*dispatch_fn=*/nullptr);
    }

    auth::Session session() const {
        auth::Session s;
        s.username = username;
        s.role = auth::Role::admin;
        s.mcp_tier = tier;
        s.api_token_id = token_id;
        if (engine)
            s.principal_kind = "engine";
        return s;
    }

    std::unique_ptr<httplib::Response> rpc(const json& req) {
        if (!handler)
            start();
        httplib::Request r;
        r.method = "POST";
        r.path = "/mcp/v1/";
        r.body = req.dump();
        r.set_header("Content-Type", "application/json");
        auto res = std::make_unique<httplib::Response>();
        res->status = 200;
        handler(r, *res);
        return res;
    }

    json call(const char* tool, const json& args) {
        const auto res = rpc({{"jsonrpc", "2.0"},
                              {"id", 1},
                              {"method", "tools/call"},
                              {"params", {{"name", tool}, {"arguments", args}}}});
        return json::parse(res->body);
    }

    json served_tool(const char* name) {
        const auto res = rpc({{"jsonrpc", "2.0"}, {"id", 2}, {"method", "tools/list"}});
        for (const auto& t : json::parse(res->body)["result"]["tools"])
            if (t["name"] == name)
                return t;
        return json{};
    }

    [[nodiscard]] std::vector<std::string> audit_rows_of(const char* tool) const {
        std::vector<std::string> out;
        const std::string prefix = std::string{"mcp."} + tool + "|";
        for (const auto& a : audit_log)
            if (a.rfind(prefix, 0) == 0)
                out.push_back(a.substr(prefix.size()));
        return out;
    }

private:
    bool false_{false};
};

json structured_of(const json& body) {
    INFO(body.dump());
    REQUIRE(body.contains("result"));
    return body["result"]["structuredContent"];
}

json error_of(const json& body) {
    INFO(body.dump());
    REQUIRE(body.contains("error"));
    return body["error"];
}

json cancel_args() {
    return {{"id", kRequestId}, {"note", kNoteMarker}};
}

json replay_args() {
    return {{"id", kRequestId},
            {"expected_attempt_no", 2},
            {"preview_token", kPreviewToken},
            {"note", kNoteMarker}};
}

json resolve_args(const char* action) {
    json args{{"id", kRequestId}, {"action", action}, {"expected_attempt_no", 2}};
    if (std::string{action} == "send_again")
        args["confirm_duplicate_risk"] = true;
    return args;
}

/// A supervised fixture with the approval manager wired (its own template database).
struct Supervised {
    yuzu::test::ApprovalManagerPg appr;
    Harness h;
    Supervised() {
        appr->create_tables();
        h.approvals = appr.get();
    }

    /// The first call of a ticketed action: its approval id, or "" when no ticket was minted.
    std::string mint(const char* tool, const json& args) {
        const auto first = h.call(tool, args);
        if (!first.contains("error") || first["error"]["code"] != kApprovalRequired)
            return {};
        return first["error"]["data"]["approval_id"].get<std::string>();
    }

    /// Mint, approve by another administrator, and call again with the approval id.
    json approved_call(const char* tool, json args) {
        const std::string id = mint(tool, args);
        REQUIRE_FALSE(id.empty());
        REQUIRE(appr->approve(id, "reviewer-bob", "ok"));
        args["approval_id"] = id;
        return h.call(tool, args);
    }

    [[nodiscard]] std::size_t pending() const {
        const auto count = appr->pending_count_checked();
        REQUIRE(count.has_value());
        return static_cast<std::size_t>(*count);
    }
};

} // namespace

// ---- classification, policy and served metadata (no database) ---------------------------------

TEST_CASE("outbound resolution tools: classification, annotations and the write set",
          "[mcp][outbound_resolution]") {
    const auto rows = tool_security_rows_for_test();
    const auto writes = write_tool_names_for_test();
    for (const char* tool : {kCancel, kResolve}) {
        INFO(tool);
        const auto it = std::find_if(rows.begin(), rows.end(),
                                     [&](const ToolSecurityRow& r) { return r.name == tool; });
        REQUIRE(it != rows.end());
        CHECK(it->securable == "OutboundRequest");
        CHECK(it->operation == "Write");
        CHECK(it->service_scope == ServiceScopeClassForTest::kDenied);
        CHECK(std::find(writes.begin(), writes.end(), tool) != writes.end());
    }
    Harness h;
    for (const char* tool : {kCancel, kResolve}) {
        INFO(tool);
        const auto t = h.served_tool(tool);
        REQUIRE_FALSE(t.empty());
        CHECK(t["annotations"]["readOnlyHint"] == false);
        // Cancel and every resolve action end a request for good, or may allow a second send.
        CHECK(t["annotations"]["destructiveHint"] == true);
        // A repeat of an action already applied answers success and changes nothing.
        CHECK(t["annotations"]["idempotentHint"] == true);
    }
}

TEST_CASE("outbound resolution tools: the policy table gates the supervised tier and no other",
          "[mcp][outbound_resolution]") {
    CHECK(requires_approval("supervised", "OutboundRequest", "Write"));
    CHECK_FALSE(requires_approval("operator", "OutboundRequest", "Write"));
    CHECK_FALSE(requires_approval("readonly", "OutboundRequest", "Write"));
    CHECK(tier_allows("supervised", "OutboundRequest", "Write"));
    CHECK_FALSE(tier_allows("operator", "OutboundRequest", "Write"));
    CHECK_FALSE(tier_allows("readonly", "OutboundRequest", "Write"));
    // The reads stay open to every tier and need no ticket.
    CHECK_FALSE(requires_approval("supervised", "OutboundRequest", "Read"));
    CHECK(tier_allows("operator", "OutboundRequest", "Read"));
    for (const char* tool : {kCancel, kResolve}) {
        CHECK_FALSE(tool_exempt_from_approval(tool));
        CHECK(requires_approval_for_tool("supervised", tool, "OutboundRequest", "Write"));
        CHECK_FALSE(requires_approval_for_tool("operator", tool, "OutboundRequest", "Write"));
    }
}

TEST_CASE("outbound resolution tools: operator and readonly tokens are refused and nothing runs",
          "[mcp][outbound_resolution]") {
    for (const std::string tier : {"readonly", "operator"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        CHECK(error_of(h.call(kCancel, cancel_args()))["code"] == kTierDenied);
        CHECK(error_of(h.call(kResolve, resolve_args("abandon")))["code"] == kTierDenied);
        CHECK(h.cancel_calls == 0);
        CHECK(h.resolve_calls == 0);
    }
}

TEST_CASE("outbound resolution tools: a supervised call with no approval manager runs nothing",
          "[mcp][outbound_resolution]") {
    Harness h;
    CHECK(error_of(h.call(kCancel, cancel_args()))["code"] == kTierDenied);
    CHECK(error_of(h.call(kResolve, resolve_args("abandon")))["code"] == kTierDenied);
    CHECK(h.cancel_calls == 0);
    CHECK(h.resolve_calls == 0);
}

TEST_CASE("outbound resolution tools: the descriptions and schemas answer the agentic questions",
          "[mcp][outbound_resolution]") {
    Harness h;
    const auto resolve = h.served_tool(kResolve);
    const std::string description = resolve["description"].get<std::string>();
    // The duplicate risk is the first thing the description says.
    CHECK(description.rfind("DUPLICATE RISK", 0) == 0);
    for (const char* needle :
         {"send_again", "confirm_duplicate_risk", "needs_resolution", "expected_attempt_no",
          "attempt_mismatch", "abandon", "approval_id", "retry_after_ms", "repeat true",
          "caller_key", "cannot verify", "OutboundRequest:Write", "outcome_unknown",
          "preview_stale", "not_replayable"})
        CHECK(description.find(needle) != std::string::npos);
    // A vendor that is running a job for the request is waited for: sending again can start a
    // second job.
    CHECK(description.find("running a job for the request, wait: send_again can start a second "
                           "job") != std::string::npos);
    const auto& schema = resolve["inputSchema"];
    CHECK(schema["additionalProperties"] == false);
    CHECK(schema["properties"]["action"]["enum"] ==
          json::array({"delivered", "send_again", "abandon"}));
    CHECK(schema["properties"]["expected_attempt_no"]["minimum"] == 1);
    CHECK(schema["properties"]["approval_id"]["type"] == "string");
    CHECK(schema["properties"]["external_ref"]["maxLength"] == 256);
    CHECK(schema["properties"]["note"]["maxLength"] == 256);
    const auto& required = schema["required"];
    for (const char* key : {"id", "action", "expected_attempt_no"})
        CHECK(std::find(required.begin(), required.end(), key) != required.end());
    CHECK(std::find(required.begin(), required.end(), "external_ref") == required.end());
    CHECK(std::find(required.begin(), required.end(), "confirm_duplicate_risk") ==
          required.end());

    const auto cancel = h.served_tool(kCancel);
    const std::string cancel_text = cancel["description"].get<std::string>();
    for (const char* needle :
         {"pending or retry_wait", "in_flight", "caller_key", "approval_id", "retry_after_ms",
          "repeat true", "OutboundRequest:Write", "outcome_unknown"})
        CHECK(cancel_text.find(needle) != std::string::npos);
    // A dead request with an ordering key can be cancelled, and doing so lets the key's later
    // requests be sent; one without a key cannot be cancelled.
    for (const char* needle : {"dead with an ordering key", "later requests of that key can be sent",
                               "dead request without an ordering key cannot be cancelled"})
        CHECK(cancel_text.find(needle) != std::string::npos);
    const auto& cancel_schema = cancel["inputSchema"];
    CHECK(cancel_schema["additionalProperties"] == false);
    CHECK(cancel_schema["required"] == json::array({"id"}));
    CHECK(cancel_schema["properties"]["approval_id"]["type"] == "string");
    for (const char* tool : {kCancel, kResolve}) {
        const auto out = h.served_tool(tool)["outputSchema"];
        for (const char* key : {"request_id", "state", "generation", "repeat"})
            CHECK(std::find(out["required"].begin(), out["required"].end(), key) !=
                  out["required"].end());
    }
}

TEST_CASE("outbound resolution tools: the attempt number comes from a read that shows another "
          "submitter's request only with OutboundRequestAll:Read",
          "[mcp][outbound_resolution][outbound_read_scope]") {
    Harness h;
    for (const char* tool : {kResolve, kReplay}) {
        INFO(tool);
        const auto description = h.served_tool(tool)["description"].get<std::string>();
        CHECK(description.find("pass the attempt_no that get_outbound_request showed (it shows "
                               "another submitter's request only to a caller who holds "
                               "OutboundRequestAll:Read)") != std::string::npos);
    }
}

TEST_CASE("outbound resolution tools: the step-up rows are data only and name the REST twins",
          "[mcp][outbound_resolution][stepup]") {
    for (const char* tool : {kCancel, kResolve}) {
        INFO(tool);
        const auto* row = mcp_step_up_policy_for(tool);
        REQUIRE(row != nullptr);
        CHECK(row->cls == StepUpClass::kPendingRuling);
        CHECK(mcp_pending_because_rest_twin_required(tool));
        CHECK(row->rest_method == "POST");
    }
}

// ---- the handlers, behind a real approval ticket ----------------------------------------------

TEST_CASE("outbound resolution[pg]: a cancel mints a ticket first and runs nothing until approved",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    const auto first = s.h.call(kCancel, cancel_args());
    REQUIRE(first.contains("error"));
    CHECK(first["error"]["code"] == kApprovalRequired);
    CHECK(s.h.cancel_calls == 0);
    const std::string remediation = first["error"]["data"]["remediation"].get<std::string>();
    CHECK(remediation.find("second administrator") != std::string::npos);
    CHECK(remediation.find("MFA") != std::string::npos);
    CHECK(remediation.find("SAME arguments") != std::string::npos);
    // The permission was asked for before the ticket was minted.
    REQUIRE_FALSE(s.h.perm_calls.empty());
    CHECK(s.h.perm_calls.front() == "OutboundRequest:Write");
    CHECK(s.pending() == 1);
}

TEST_CASE("outbound resolution[pg]: a token without the permission mints no ticket",
          "[pg][mcp][outbound_resolution]") {
    for (const char* tool : {kCancel, kResolve}) {
        INFO(tool);
        Supervised s;
        s.h.perm_result = false;
        const auto reply = s.h.call(
            tool, std::string{tool} == kCancel ? cancel_args() : resolve_args("abandon"));
        CHECK(reply.contains("error"));
        CHECK(s.pending() == 0);
        CHECK(s.h.cancel_calls == 0);
        CHECK(s.h.resolve_calls == 0);
    }
}

TEST_CASE("outbound resolution[pg]: an approved cancel_outbound_request reaches the service as the MCP actor",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    const auto reply = s.approved_call(kCancel, cancel_args());
    const auto out = structured_of(reply);
    CHECK(out["request_id"] == kRequestId);
    CHECK(out["state"] == "cancelled");
    CHECK(out["generation"] == 1);
    CHECK(out["repeat"] == false);
    CHECK_FALSE(out.contains("audit_persisted"));
    CHECK(yuzu::test::schema_violation(s.h.served_tool("cancel_outbound_request")["outputSchema"],
                                       out) == "");

    REQUIRE(s.h.cancel_calls == 1);
    CHECK(s.h.last_cancel_id == kRequestId);
    REQUIRE(s.h.last_cancel_note.has_value());
    CHECK(*s.h.last_cancel_note == kNoteMarker);
    CHECK(s.h.last_actor.principal == "alice");
    CHECK(s.h.last_actor.surface == ob::SubmitSurface::Mcp);
    CHECK(s.h.last_actor.token_id == "tok-1");
    CHECK(s.h.last_actor.approval_id.has_value());
    CHECK(s.h.last_actor.attribution.principal_class == "agent");
    CHECK(s.h.last_actor.attribution.source_ip == "203.0.113.9");
    CHECK(s.h.last_actor.attribution.principal_role == "admin");

    // The generic row names the request and the action, never the note.
    const auto rows = s.h.audit_rows_of("cancel_outbound_request");
    REQUIRE_FALSE(s.h.audit_rows_of(kCancel).empty());
    bool named = false;
    for (const auto& row : rows) {
        CHECK(row.find(kNoteMarker) == std::string::npos);
        named = named || (row.find(std::string{"request_id="} + kRequestId) != std::string::npos &&
                          row.find("action=cancel") != std::string::npos);
    }
    CHECK(named);

    // The ticket was spent: the same call again is refused and the service is not asked again.
    auto args = cancel_args();
    args["approval_id"] = s.h.last_actor.approval_id.value();
    CHECK(s.h.call(kCancel, args).contains("error"));
    CHECK(s.h.cancel_calls == 1);
}

TEST_CASE("outbound resolution[pg]: a cancel without a note passes none",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    (void)structured_of(s.approved_call(kCancel, {{"id", kRequestId}}));
    REQUIRE(s.h.cancel_calls == 1);
    CHECK_FALSE(s.h.last_cancel_note.has_value());
}

TEST_CASE("outbound resolution[pg]: each resolve_outbound_request action reaches the service with its own arguments",
          "[pg][mcp][outbound_resolution]") {
    SECTION("delivered with a reference and a note") {
        Supervised s;
        s.h.result.state = ob::RequestState::Delivered;
        auto args = resolve_args("delivered");
        args["external_ref"] = kRefMarker;
        args["note"] = kNoteMarker;
        const auto out = structured_of(s.approved_call(kResolve, args));
        CHECK(out["state"] == "delivered");
        CHECK(yuzu::test::schema_violation(s.h.served_tool("resolve_outbound_request")["outputSchema"],
                                           out) == "");
        REQUIRE(s.h.resolve_calls == 1);
        const auto& c = s.h.last_command;
        CHECK(c.id == kRequestId);
        CHECK(c.action == ob::ResolveAction::Delivered);
        CHECK(c.expected_attempt_no == 2);
        CHECK(c.external_ref == std::string{kRefMarker});
        CHECK(c.note == std::string{kNoteMarker});
        CHECK_FALSE(c.confirm_duplicate_risk);
        CHECK(s.h.last_actor.surface == ob::SubmitSurface::Mcp);
        CHECK(s.h.last_actor.attribution.principal_class == "agent");
        CHECK(s.h.last_actor.attribution.source_ip == "203.0.113.9");
        CHECK(s.h.last_actor.attribution.principal_role == "admin");
        // Neither the reference nor the note is in the generic audit row.
        REQUIRE_FALSE(s.h.audit_rows_of("resolve_outbound_request").empty());
        for (const auto& row : s.h.audit_rows_of(kResolve)) {
            CHECK(row.find(kRefMarker) == std::string::npos);
            CHECK(row.find(kNoteMarker) == std::string::npos);
        }
    }
    SECTION("send_again with the duplicate risk confirmed") {
        Supervised s;
        s.h.result.state = ob::RequestState::Pending;
        s.h.result.generation = 2;
        const auto out = structured_of(s.approved_call(kResolve, resolve_args("send_again")));
        CHECK(out["state"] == "pending");
        CHECK(out["generation"] == 2);
        REQUIRE(s.h.resolve_calls == 1);
        CHECK(s.h.last_command.action == ob::ResolveAction::SendAgain);
        CHECK(s.h.last_command.confirm_duplicate_risk);
    }
    SECTION("abandon") {
        Supervised s;
        s.h.result.state = ob::RequestState::Abandoned;
        const auto out = structured_of(s.approved_call(kResolve, resolve_args("abandon")));
        CHECK(out["state"] == "abandoned");
        CHECK(yuzu::test::schema_violation(s.h.served_tool(kResolve)["outputSchema"], out) == "");
        REQUIRE(s.h.resolve_calls == 1);
        CHECK(s.h.last_command.action == ob::ResolveAction::Abandon);
        CHECK_FALSE(s.h.last_command.external_ref.has_value());
        CHECK_FALSE(s.h.last_command.note.has_value());
    }
}

TEST_CASE("outbound resolution[pg]: a repeat is success and a lost outcome row is reported",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    s.h.result.state = ob::RequestState::Abandoned;
    s.h.result.repeat = true;
    s.h.result.audit_persisted = false;
    const auto out = structured_of(s.approved_call(kResolve, resolve_args("abandon")));
    CHECK(out["repeat"] == true);
    CHECK(out["audit_persisted"] == false);
    CHECK(yuzu::test::schema_violation(s.h.served_tool(kResolve)["outputSchema"], out) == "");
}

TEST_CASE("outbound resolution[pg]: arguments the service's parsers refuse run nothing",
          "[pg][mcp][outbound_resolution]") {
    struct Case {
        const char* what;
        json args;
    };
    json ref_with_abandon = resolve_args("abandon");
    ref_with_abandon["external_ref"] = kRefMarker;
    json confirm_with_delivered = resolve_args("delivered");
    confirm_with_delivered["confirm_duplicate_risk"] = true;
    json note_with_control = resolve_args("abandon");
    note_with_control["note"] = std::string{"a\x01"} + "b";
    for (const auto& c : {Case{"external_ref with abandon", ref_with_abandon},
                          Case{"confirm_duplicate_risk with delivered", confirm_with_delivered},
                          Case{"a control byte in the note", note_with_control}}) {
        INFO(c.what);
        Supervised s;
        const auto reply = s.approved_call(kResolve, c.args);
        CHECK(error_of(reply)["code"] == kInvalidParams);
        CHECK(s.h.resolve_calls == 0);
    }
}

TEST_CASE("outbound resolution[pg]: schema violations mint no ticket",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    const std::vector<json> bad{
        json{{"id", kRequestId}, {"action", "abandon"}}, // no attempt number
        json{{"id", kRequestId}, {"action", "replay"}, {"expected_attempt_no", 2}},
        json{{"id", kRequestId}, {"action", "abandon"}, {"expected_attempt_no", 0}},
        json{{"id", kRequestId}, {"action", "abandon"}, {"expected_attempt_no", 2}, {"extra", 1}},
        json{{"action", "abandon"}, {"expected_attempt_no", 2}}}; // no id
    for (const auto& args : bad) {
        INFO(args.dump());
        CHECK(error_of(s.h.call(kResolve, args))["code"] == kInvalidParams);
    }
    CHECK(error_of(s.h.call(kCancel, json{{"id", kRequestId}, {"extra", 1}}))["code"] ==
          kInvalidParams);
    CHECK(error_of(s.h.call(kCancel, json::object()))["code"] == kInvalidParams);
    CHECK(s.pending() == 0);
    CHECK(s.h.cancel_calls == 0);
    CHECK(s.h.resolve_calls == 0);
}

TEST_CASE("outbound resolution[pg]: every refusal of the service maps to a fixed answer",
          "[pg][mcp][outbound_resolution]") {
    struct Case {
        ob::ResolutionError error;
        std::optional<ob::RequestState> current;
        int code;
        bool hint;
    };
    for (const auto& c :
         {Case{ob::ResolutionError::BadRequest, std::nullopt, kInvalidParams, false},
          Case{ob::ResolutionError::NotFound, std::nullopt, kInvalidParams, false},
          Case{ob::ResolutionError::WrongState, ob::RequestState::Delivered, kInvalidParams, false},
          Case{ob::ResolutionError::AttemptMismatch, ob::RequestState::NeedsResolution,
               kInvalidParams, false},
          Case{ob::ResolutionError::InFlight, ob::RequestState::Sending, kInvalidParams, false},
          Case{ob::ResolutionError::DuplicateRiskUnconfirmed, std::nullopt, kInvalidParams, false},
          Case{ob::ResolutionError::CheckOpen, ob::RequestState::NeedsResolution, kInvalidParams,
               false},
          Case{ob::ResolutionError::DuplicateFound, ob::RequestState::NeedsResolution,
               kInvalidParams, false},
          Case{ob::ResolutionError::Unavailable, std::nullopt, kInternalError, true}}) {
        INFO(std::string{ob::resolution_error_name(c.error)});
        Supervised s;
        s.h.failure = ob::ResolutionFailure{c.error, c.current};
        const auto e = error_of(s.approved_call(kResolve, resolve_args("abandon")));
        CHECK(e["code"] == c.code);
        CHECK(e["message"] == std::string{ob::resolution_error_message(c.error)});
        const auto& data = e["data"];
        if (c.hint) {
            // Nothing was changed and the same call may be repeated after the fixed wait.
            REQUIRE(data.contains("retry_after_ms"));
            CHECK(data["retry_after_ms"] == 5000);
        } else {
            CHECK((!data.contains("retry_after_ms") || data["retry_after_ms"].is_null() ||
                   data["retry_after_ms"] == -1));
        }
        if (c.current) {
            const std::string remediation = data["remediation"].get<std::string>();
            CHECK(remediation.find(std::string{ob::state_name(*c.current)}) != std::string::npos);
        }
        // No request value, note or reference in any refusal.
        CHECK(e.dump().find(kNoteMarker) == std::string::npos);
        CHECK(e.dump().find(kRefMarker) == std::string::npos);
    }
}

TEST_CASE("outbound resolution[pg]: a cancel refusal is mapped the same way and audited",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    s.h.failure = ob::ResolutionFailure{ob::ResolutionError::InFlight, ob::RequestState::Sending};
    const auto e = error_of(s.approved_call(kCancel, cancel_args()));
    CHECK(e["code"] == kInvalidParams);
    bool refused = false;
    for (const auto& row : s.h.audit_rows_of(kCancel))
        refused = refused || row.find("reason=in_flight") != std::string::npos;
    CHECK(refused);
}

TEST_CASE("outbound resolution[pg]: an engine principal is refused after the ticket",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    s.h.engine = true;
    const auto e = error_of(s.approved_call(kCancel, cancel_args()));
    CHECK(e["code"] == kPermissionDenied);
    CHECK(s.h.cancel_calls == 0);
}

TEST_CASE("outbound resolution[pg]: unwired closures answer an internal error and change nothing",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    s.h.wire_closures = false;
    const auto e = error_of(s.approved_call(kResolve, resolve_args("abandon")));
    CHECK(e["code"] == kInternalError);
    CHECK(s.h.resolve_calls == 0);
}

TEST_CASE("outbound resolution[pg]: the permission is checked again by the handler",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    const std::string id = s.mint(kCancel, cancel_args());
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    // The grant is gone between the approval and the call.
    s.h.perm_result = false;
    auto args = cancel_args();
    args["approval_id"] = id;
    CHECK(s.h.call(kCancel, args).contains("error"));
    CHECK(s.h.cancel_calls == 0);
}

TEST_CASE("outbound resolution[pg]: the stored ticket subject holds neither the note nor the reference",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    const std::string cancel_id = s.mint(kCancel, cancel_args());
    REQUIRE_FALSE(cancel_id.empty());
    auto resolve = resolve_args("delivered");
    resolve["external_ref"] = kRefMarker;
    resolve["note"] = kNoteMarker;
    const std::string resolve_id = s.mint(kResolve, resolve);
    REQUIRE_FALSE(resolve_id.empty());
    for (const auto& id : {cancel_id, resolve_id}) {
        const auto stored = s.appr->get(id);
        REQUIRE(stored.has_value());
        CHECK(stored->scope_expression.rfind("outbound_operator v1", 0) == 0);
        CHECK(stored->scope_expression.find(kRequestId) != std::string::npos);
        CHECK(stored->scope_expression.find("note: present, ") != std::string::npos);
        CHECK(stored->scope_expression.find(kNoteMarker) == std::string::npos);
        CHECK(stored->scope_expression.find(kRefMarker) == std::string::npos);
    }
    CHECK(s.appr->get(resolve_id)->scope_expression.find("external_ref: present, ") !=
          std::string::npos);
}

TEST_CASE("outbound resolution[pg]: a changed note, reference or attempt number does not use the approval",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    auto first = resolve_args("delivered");
    first["external_ref"] = kRefMarker;
    first["note"] = kNoteMarker;
    const std::string id = s.mint(kResolve, first);
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    for (const auto& [key, value] : {std::pair<const char*, json>{"note", "other note"},
                                     {"external_ref", "OTHER-REF"},
                                     {"expected_attempt_no", 3}}) {
        INFO(key);
        auto changed = first;
        changed[key] = value;
        changed["approval_id"] = id;
        CHECK(s.h.call(kResolve, changed).contains("error"));
        CHECK(s.h.resolve_calls == 0);
    }
    auto dropped = first;
    dropped.erase("note");
    dropped["approval_id"] = id;
    CHECK(s.h.call(kResolve, dropped).contains("error"));
    CHECK(s.h.resolve_calls == 0);

    // The cancel's note is bound the same way.
    const std::string cancel_id = s.mint(kCancel, cancel_args());
    REQUIRE_FALSE(cancel_id.empty());
    REQUIRE(s.appr->approve(cancel_id, "reviewer-bob", "ok"));
    auto cancel = cancel_args();
    cancel["note"] = "another note";
    cancel["approval_id"] = cancel_id;
    CHECK(s.h.call(kCancel, cancel).contains("error"));
    CHECK(s.h.cancel_calls == 0);
}

TEST_CASE("outbound resolution[pg]: changed arguments do not use the approval",
          "[pg][mcp][outbound_resolution]") {
    Supervised s;
    const std::string id = s.mint(kResolve, resolve_args("abandon"));
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    // The same approval, another action: refused, and the service is not asked.
    auto other = resolve_args("delivered");
    other["approval_id"] = id;
    CHECK(s.h.call(kResolve, other).contains("error"));
    CHECK(s.h.resolve_calls == 0);
    // Another request id, too.
    auto moved = resolve_args("abandon");
    moved["id"] = "0b0c4f60-1111-4222-8333-000000000002";
    moved["approval_id"] = id;
    CHECK(s.h.call(kResolve, moved).contains("error"));
    CHECK(s.h.resolve_calls == 0);
}

// ---- PR 2.4: replay_outbound_request and preview_outbound_request -----------------------------

TEST_CASE("outbound replay tools: classification, annotations and the write set",
          "[mcp][outbound_replay]") {
    const auto rows = tool_security_rows_for_test();
    const auto writes = write_tool_names_for_test();
    for (const char* tool : {kReplay, kPreview}) {
        INFO(tool);
        const auto it = std::find_if(rows.begin(), rows.end(),
                                     [&](const ToolSecurityRow& r) { return r.name == tool; });
        REQUIRE(it != rows.end());
        CHECK(it->securable == "OutboundRequest");
        CHECK(it->operation == "Write");
        CHECK(it->service_scope == ServiceScopeClassForTest::kDenied);
        CHECK(std::find(writes.begin(), writes.end(), tool) != writes.end());
    }
    Harness h;
    const auto replay = h.served_tool(kReplay);
    REQUIRE_FALSE(replay.empty());
    // A replay queues a second send, and repeating one already applied changes nothing.
    CHECK(replay["annotations"]["readOnlyHint"] == false);
    CHECK(replay["annotations"]["destructiveHint"] == true);
    CHECK(replay["annotations"]["idempotentHint"] == true);
    const auto preview = h.served_tool(kPreview);
    REQUIRE_FALSE(preview.empty());
    // The preview changes nothing; the registry marks it a write only because it holds Write.
    CHECK(preview["annotations"]["destructiveHint"] == false);
    CHECK(preview["annotations"]["idempotentHint"] == true);
}

TEST_CASE("outbound preview: the served guarantee schema lists every guarantee class",
          "[mcp][outbound_replay][preview]") {
    Harness h;
    const auto schema = h.served_tool(kPreview)["outputSchema"]["properties"]["guarantee"];
    REQUIRE(schema.contains("enum"));
    // The served list is the registry's list, in registry order: a class added to the registry
    // without this schema fails here.
    json expected = json::array();
    for (std::size_t i = 0; i < static_cast<std::size_t>(ob::GuaranteeClass::kCount); ++i)
        expected.push_back(std::string{ob::name(static_cast<ob::GuaranteeClass>(i))});
    CHECK(schema["enum"] == expected);
    CHECK(schema["enum"] == json::array({"receiver_dedup", "none", "probe_reconcile"}));
    CHECK(yuzu::test::schema_violation(schema, "probe_reconcile") == "");
    CHECK_FALSE(yuzu::test::schema_violation(schema, "probe-reconcile").empty());
    CHECK_FALSE(yuzu::test::schema_violation(schema, "hold").empty());
}

TEST_CASE("outbound preview: the OpenAPI guarantee schema lists the same classes as the MCP tool",
          "[rest][outbound_replay][preview]") {
    const auto spec = json::parse(yuzu::server::openapi_spec_json());
    const auto& guarantee = spec["components"]["schemas"]["OutboundRequestPreview"]["properties"]
                                ["data"]["properties"]["guarantee"];
    REQUIRE(guarantee.contains("enum"));
    json expected = json::array();
    for (std::size_t i = 0; i < static_cast<std::size_t>(ob::GuaranteeClass::kCount); ++i)
        expected.push_back(std::string{ob::name(static_cast<ob::GuaranteeClass>(i))});
    CHECK(guarantee["enum"] == expected);
    Harness h;
    CHECK(guarantee["enum"] ==
          h.served_tool(kPreview)["outputSchema"]["properties"]["guarantee"]["enum"]);
}

TEST_CASE("outbound replay tools: the replay and the preview both need a ticket at the supervised "
          "tier",
          "[mcp][outbound_replay]") {
    for (const char* tool : {kReplay, kPreview}) {
        INFO(tool);
        CHECK_FALSE(tool_exempt_from_approval(tool));
        CHECK(requires_approval_for_tool("supervised", tool, "OutboundRequest", "Write"));
        CHECK_FALSE(requires_approval_for_tool("operator", tool, "OutboundRequest", "Write"));
    }
    CHECK(requires_approval("supervised", "OutboundRequest", "Write"));
    CHECK(requires_approval_for_tool("supervised", kCancel, "OutboundRequest", "Write"));
    const auto gated = approval_gated_tool_names();
    CHECK(std::find(gated.begin(), gated.end(), kReplay) != gated.end());
    CHECK(std::find(gated.begin(), gated.end(), kPreview) != gated.end());
    // Both are Write: the operator and readonly tiers never reach either.
    for (const char* tier : {"operator", "readonly"})
        CHECK_FALSE(tier_allows(tier, "OutboundRequest", "Write"));
}

TEST_CASE("outbound replay tools: operator and readonly tokens are refused and nothing runs",
          "[mcp][outbound_replay]") {
    for (const std::string tier : {"readonly", "operator"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        CHECK(error_of(h.call(kReplay, replay_args()))["code"] == kTierDenied);
        CHECK(error_of(h.call(kPreview, {{"id", kRequestId}}))["code"] == kTierDenied);
        CHECK(h.replay_calls == 0);
        CHECK(h.preview_calls == 0);
    }
}

TEST_CASE("outbound replay tools: a supervised replay with no approval manager runs nothing",
          "[mcp][outbound_replay]") {
    Harness h;
    CHECK(error_of(h.call(kReplay, replay_args()))["code"] == kTierDenied);
    CHECK(h.replay_calls == 0);
}

namespace {

bool has_text(const std::string& text, std::string_view needle) {
    return text.find(needle) != std::string::npos;
}

// What a new submit of the same work needs, in every text that advises one: a search of the vendor
// that depends on fields a cancel keeps. `outcome_reason` is not one of them.
void check_search_before_new_submit(const std::string& text) {
    INFO(text);
    CHECK(has_text(text, "search the vendor for the record unless the request shows that nothing "
                         "was sent"));
    CHECK(has_text(text, "attempt_no is 0 or 1"));
    CHECK(has_text(text, "generation is 1"));
    CHECK(has_text(text, "outcome is absent or not_sent"));
    // All four: a claim lost after the send started, then resolved as delivered, writes no outcome.
    CHECK(has_text(text, "state is not sending, needs_resolution, delivered or abandoned"));
    CHECK(has_text(text, "state is delivered or the record is there"));
    CHECK((has_text(text, "do not submit") || has_text(text, "nor submit the work again")));
    CHECK(has_text(text, "finds nothing is not proof"));
}

void check_cancel_text(const std::string& text) {
    check_search_before_new_submit(text);
    const auto replaced = text.find("replaces outcome_reason with " +
                                    std::string{ob::reason::kOperatorCancelled} +
                                    " and keeps outcome, attempt_no and generation");
    const auto after = text.find("After the cancel and before that new");
    const auto search = text.find("search the vendor for the record");
    REQUIRE(replaced != std::string::npos);
    REQUIRE(after != std::string::npos);
    REQUIRE(search != std::string::npos);
    // The search comes after the cancel: Yuzu may still retry a request that is not cancelled yet.
    CHECK(replaced < after);
    CHECK(after < search);
    // The condition is not the reason, which the cancel has replaced.
    CHECK_FALSE(has_text(text, ob::reason::kRejectedByVendor));
    CHECK_FALSE(has_text(text, ob::reason::kThrottleBeyondHorizon));
    CHECK(has_text(text, "If you cannot read the request, search"));
}

void check_replay_text(const std::string& text) {
    check_search_before_new_submit(text);
    CHECK(has_text(text, "Yuzu treats a dead request as having had no effect in its current "
                         "generation"));
    CHECK_FALSE(has_text(text, "ended without an effect"));
    // An earlier attempt counts too: the last outcome alone does not show it.
    CHECK(has_text(text, "this or an earlier attempt"));
    CHECK(has_text(text, "outcome shows only the last settled attempt"));
    CHECK(has_text(text, "does not check that the vendor created nothing before it answered"));
    CHECK(has_text(text, "neither replay the request nor submit the work again"));
}

} // namespace

TEST_CASE("outbound resolution tools: the replay, preview and cancel descriptions ask for the "
          "vendor search before a dead request is sent or submitted again",
          "[mcp][outbound_replay][outbound_resolution]") {
    Harness h;
    const auto description_of = [&h](const char* tool) {
        return h.served_tool(tool)["description"].get<std::string>();
    };
    check_replay_text(description_of(kReplay));
    check_search_before_new_submit(description_of(kPreview));
    check_cancel_text(description_of(kCancel));
}

TEST_CASE("outbound resolution routes: the OpenAPI replay and cancel descriptions ask for the "
          "vendor search before a dead request is sent or submitted again",
          "[rest][outbound_replay][outbound_resolution]") {
    const auto spec = json::parse(yuzu::server::openapi_spec_json());
    const auto description_of = [&spec](const char* path) {
        return spec.at("paths").at(path).at("post").at("description").get<std::string>();
    };
    check_replay_text(description_of("/outbound/requests/{id}/replay"));
    check_cancel_text(description_of("/outbound/requests/{id}/cancel"));
}

TEST_CASE("outbound resolution routes: the OpenAPI resolve description says to wait for a job",
          "[rest][outbound_resolution]") {
    const auto spec = json::parse(yuzu::server::openapi_spec_json());
    const auto text = spec.at("paths")
                          .at("/outbound/requests/{id}/resolve")
                          .at("post")
                          .at("description")
                          .get<std::string>();
    CHECK(text.find("running a job for the request, wait: send_again can start a second job") !=
          std::string::npos);
}

TEST_CASE("outbound replay tools: the schemas and descriptions answer the agentic questions",
          "[mcp][outbound_replay]") {
    Harness h;
    const auto replay = h.served_tool(kReplay);
    const std::string description = replay["description"].get<std::string>();
    for (const char* needle :
         {"dead", "preview_outbound_request", "preview_token", "preview_stale", "payload_expired",
          "effect_unknown", "not_replayable", "queue_full", "expected_attempt_no",
          "attempt_mismatch", "new idempotency key", "approval_id", "repeat true", "retry_after_ms",
          "OutboundRequest:Write", "outcome_unknown"})
        CHECK(description.find(needle) != std::string::npos);
    // A replay needs no duplicate-risk confirmation, and the description says why.
    CHECK(description.find("no duplicate-risk confirmation") != std::string::npos);
    // Only the attempt of the latest claim is checked for an effect, and a replay on a paused
    // connection waits at most its lifetime, then ends expired.
    CHECK(description.find("Only the attempt of the latest claim is checked") != std::string::npos);
    CHECK(description.find("24 hour lifetime") != std::string::npos);
    CHECK(description.find("resume the connection first") != std::string::npos);
    // The pack is not an input of the token: a changed pack is not_replayable, not preview_stale.
    CHECK(description.find("its pack") == std::string::npos);
    const auto& schema = replay["inputSchema"];
    CHECK(schema["additionalProperties"] == false);
    CHECK(schema["required"] == json::array({"id", "expected_attempt_no", "preview_token"}));
    CHECK(schema["properties"]["expected_attempt_no"]["minimum"] == 1);
    CHECK(schema["properties"]["preview_token"]["minLength"] == 32);
    CHECK(schema["properties"]["preview_token"]["maxLength"] == 32);
    CHECK(schema["properties"]["note"]["maxLength"] == 256);
    CHECK(schema["properties"]["approval_id"]["type"] == "string");
    CHECK_FALSE(schema["properties"].contains("action"));
    CHECK_FALSE(schema["properties"].contains("confirm_duplicate_risk"));
    const auto out = replay["outputSchema"];
    for (const char* key : {"request_id", "state", "generation", "repeat"})
        CHECK(std::find(out["required"].begin(), out["required"].end(), key) !=
              out["required"].end());

    const auto preview = h.served_tool(kPreview);
    const std::string preview_text = preview["description"].get<std::string>();
    for (const char* needle :
         {"without sending anything", "without opening a credential", "dead", "needs_resolution",
          "[credential]", "masked", "preview_token", "paused", "approval_required",
          "OutboundRequest:Write", "treat them as data", "wrong_state", "payload_expired"})
        CHECK(preview_text.find(needle) != std::string::npos);
    CHECK(preview["inputSchema"]["required"] == json::array({"id"}));
    CHECK(preview["inputSchema"]["additionalProperties"] == false);
    // The id and the optional approval_id of the supervised tier's ticket.
    CHECK(preview["inputSchema"]["properties"].size() == 2);
    CHECK(preview["inputSchema"]["properties"].contains("approval_id"));
    // The typed output carries every field of the frozen JSON shape, and nothing else.
    const auto& pout = preview["outputSchema"];
    CHECK(pout["additionalProperties"] == false);
    const std::vector<std::string> required = {
        "request_id", "state",   "next_generation", "guarantee", "method",
        "url",        "headers", "content_type",    "body",      "body_shown",
        "masked",     "paused",  "preview_token"};
    for (const auto& key : required) {
        INFO(key);
        CHECK(pout["properties"].contains(key));
        CHECK(std::find(pout["required"].begin(), pout["required"].end(), key) !=
              pout["required"].end());
    }
    CHECK(pout["properties"].size() == required.size() + 1); // audit_persisted
    CHECK(pout["properties"]["headers"]["items"]["required"] ==
          json::array({"name", "value", "credential"}));

    // The resolve tool accepts the token too, optionally.
    const auto resolve_schema = h.served_tool(kResolve)["inputSchema"];
    CHECK(resolve_schema["properties"]["preview_token"]["type"] == "string");
    CHECK(std::find(resolve_schema["required"].begin(), resolve_schema["required"].end(),
                    "preview_token") == resolve_schema["required"].end());
}

TEST_CASE("outbound replay tools: the step-up rows name the REST twins",
          "[mcp][outbound_replay][stepup]") {
    const auto* replay = mcp_step_up_policy_for(kReplay);
    REQUIRE(replay != nullptr);
    CHECK(replay->cls == StepUpClass::kPendingRuling);
    CHECK(mcp_pending_because_rest_twin_required(kReplay));
    CHECK(replay->rest_method == "POST");
    const auto* twin = step_up_policy_for(replay->rest_method, replay->rest_pattern);
    REQUIRE(twin != nullptr);
    CHECK(twin->cls == StepUpClass::kRequired);
    CHECK(twin->action_label == "POST /api/v1/outbound/requests/{id}/replay");

    // The preview is a read, so its row is an exemption, and it has no REST step-up twin.
    const auto* preview = mcp_step_up_policy_for(kPreview);
    REQUIRE(preview != nullptr);
    CHECK(preview->cls == StepUpClass::kExempt);
    CHECK_FALSE(mcp_pending_because_rest_twin_required(kPreview));
}

TEST_CASE("outbound replay[pg]: a replay mints a ticket first and runs nothing until approved",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    const auto first = s.h.call(kReplay, replay_args());
    REQUIRE(first.contains("error"));
    CHECK(first["error"]["code"] == kApprovalRequired);
    CHECK(s.h.replay_calls == 0);
    const std::string remediation = first["error"]["data"]["remediation"].get<std::string>();
    CHECK(remediation.find("second administrator") != std::string::npos);
    CHECK(remediation.find("SAME arguments") != std::string::npos);
    REQUIRE_FALSE(s.h.perm_calls.empty());
    CHECK(s.h.perm_calls.front() == "OutboundRequest:Write");
    CHECK(s.pending() == 1);
}

TEST_CASE("outbound replay[pg]: a token without the permission mints no ticket",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    s.h.perm_result = false;
    CHECK(s.h.call(kReplay, replay_args()).contains("error"));
    CHECK(s.pending() == 0);
    CHECK(s.h.replay_calls == 0);
}

TEST_CASE(
    "outbound replay[pg]: an approved replay_outbound_request reaches the service as the MCP actor",
    "[pg][mcp][outbound_replay]") {
    Supervised s;
    s.h.result.state = ob::RequestState::Pending;
    s.h.result.generation = 3;
    const auto out = structured_of(s.approved_call(kReplay, replay_args()));
    CHECK(out["request_id"] == kRequestId);
    CHECK(out["state"] == "pending");
    CHECK(out["generation"] == 3);
    CHECK(out["repeat"] == false);
    CHECK_FALSE(out.contains("audit_persisted"));
    CHECK(yuzu::test::schema_violation(s.h.served_tool("replay_outbound_request")["outputSchema"],
                                       out) == "");

    REQUIRE(s.h.replay_calls == 1);
    CHECK(s.h.last_replay.id == kRequestId);
    CHECK(s.h.last_replay.expected_attempt_no == 2);
    CHECK(s.h.last_replay.preview_token == kPreviewToken);
    CHECK(s.h.last_replay.note == std::string{kNoteMarker});
    CHECK(s.h.last_actor.principal == "alice");
    CHECK(s.h.last_actor.surface == ob::SubmitSurface::Mcp);
    CHECK(s.h.last_actor.token_id == "tok-1");
    CHECK(s.h.last_actor.approval_id.has_value());
    CHECK(s.h.last_actor.attribution.principal_class == "agent");
    CHECK(s.h.last_actor.attribution.source_ip == "203.0.113.9");

    // The generic audit row names the request and the action, never the note or the token.
    bool named = false;
    const auto rows = s.h.audit_rows_of("replay_outbound_request");
    REQUIRE_FALSE(s.h.audit_rows_of("replay_outbound_request").empty());
    for (const auto& row : rows) {
        CHECK(row.find(kNoteMarker) == std::string::npos);
        CHECK(row.find(kPreviewToken) == std::string::npos);
        named = named || (row.find(std::string{"request_id="} + kRequestId) != std::string::npos &&
                          row.find("action=replay") != std::string::npos);
    }
    CHECK(named);

    // The ticket was spent: the same call again is refused and the service is not asked again.
    auto args = replay_args();
    args["approval_id"] = s.h.last_actor.approval_id.value();
    CHECK(s.h.call(kReplay, args).contains("error"));
    CHECK(s.h.replay_calls == 1);
}

TEST_CASE("outbound replay[pg]: a repeat is success and a lost outcome row is reported",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    s.h.result.state = ob::RequestState::Pending;
    s.h.result.generation = 2;
    s.h.result.repeat = true;
    s.h.result.audit_persisted = false;
    const auto out = structured_of(s.approved_call(kReplay, replay_args()));
    CHECK(out["repeat"] == true);
    CHECK(out["audit_persisted"] == false);
    CHECK(yuzu::test::schema_violation(s.h.served_tool(kReplay)["outputSchema"], out) == "");
}

TEST_CASE("outbound replay[pg]: the stored ticket subject holds neither the note nor the token",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    const std::string id = s.mint(kReplay, replay_args());
    REQUIRE_FALSE(id.empty());
    const auto stored = s.appr->get(id);
    REQUIRE(stored.has_value());
    CHECK(stored->scope_expression.rfind("outbound_operator v1", 0) == 0);
    CHECK(stored->scope_expression.find(kRequestId) != std::string::npos);
    CHECK(stored->scope_expression.find("action: replay") != std::string::npos);
    CHECK(stored->scope_expression.find("preview_token: present") != std::string::npos);
    CHECK(stored->scope_expression.find(kPreviewToken) == std::string::npos);
    CHECK(stored->scope_expression.find(kNoteMarker) == std::string::npos);
}

TEST_CASE("outbound replay[pg]: a changed preview token, note or attempt number does not use the "
          "approval",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    const std::string id = s.mint(kReplay, replay_args());
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    for (const auto& [key, value] :
         {std::pair<const char*, json>{"preview_token", "ffffffffffffffffffffffffffffffff"},
          {"note", "other note"},
          {"expected_attempt_no", 3},
          {"id", "0b0c4f60-1111-4222-8333-000000000002"}}) {
        INFO(key);
        auto changed = replay_args();
        changed[key] = value;
        changed["approval_id"] = id;
        CHECK(s.h.call(kReplay, changed).contains("error"));
        CHECK(s.h.replay_calls == 0);
    }
    // A resolve call is another tool: the replay's approval does not cover it.
    json as_resolve = resolve_args("abandon");
    as_resolve["approval_id"] = id;
    CHECK(s.h.call(kResolve, as_resolve).contains("error"));
    CHECK(s.h.resolve_calls == 0);
}

TEST_CASE("outbound replay[pg]: schema violations mint no ticket", "[pg][mcp][outbound_replay]") {
    Supervised s;
    const auto without = [](const char* key) {
        auto args = replay_args();
        args.erase(key);
        return args;
    };
    const auto with = [](const char* key, json value) {
        auto args = replay_args();
        args[key] = std::move(value);
        return args;
    };
    const std::vector<json> bad{without("preview_token"),
                                without("expected_attempt_no"),
                                without("id"),
                                with("preview_token", "not-hex"),
                                with("preview_token", ""),
                                with("preview_token", std::string(65, 'a')),
                                with("expected_attempt_no", 0),
                                with("extra", 1),
                                with("action", "send_again"),
                                with("confirm_duplicate_risk", true)};
    for (const auto& args : bad) {
        INFO(args.dump());
        CHECK(error_of(s.h.call(kReplay, args))["code"] == kInvalidParams);
    }
    CHECK(s.pending() == 0);
    CHECK(s.h.replay_calls == 0);
}

TEST_CASE("outbound replay[pg]: every refusal of the service maps to a fixed answer",
          "[pg][mcp][outbound_replay]") {
    struct Case {
        ob::ResolutionError error;
        std::optional<ob::RequestState> current;
        std::optional<ob::PreviewRefusal> refusal;
        int code;
        int hint_ms; // 0: none
    };
    for (const auto& c :
         {Case{ob::ResolutionError::NotFound, std::nullopt, std::nullopt, kInvalidParams, 0},
          Case{ob::ResolutionError::WrongState, ob::RequestState::Delivered, std::nullopt,
               kInvalidParams, 0},
          Case{ob::ResolutionError::AttemptMismatch, ob::RequestState::Dead, std::nullopt,
               kInvalidParams, 0},
          Case{ob::ResolutionError::PreviewStale, ob::RequestState::Dead, std::nullopt,
               kInvalidParams, 0},
          Case{ob::ResolutionError::PayloadExpired, ob::RequestState::Dead, std::nullopt,
               kInvalidParams, 0},
          Case{ob::ResolutionError::EffectUnknown, ob::RequestState::Dead, std::nullopt,
               kInvalidParams, 0},
          Case{ob::ResolutionError::NotReplayable, ob::RequestState::Dead,
               ob::PreviewRefusal::PackChanged, kInvalidParams, 0},
          Case{ob::ResolutionError::QueueFull, std::nullopt, std::nullopt, kInternalError, 30000},
          Case{ob::ResolutionError::CheckOpen, ob::RequestState::NeedsResolution, std::nullopt,
               kInvalidParams, 0},
          Case{ob::ResolutionError::DuplicateFound, ob::RequestState::NeedsResolution, std::nullopt,
               kInvalidParams, 0},
          Case{ob::ResolutionError::Unavailable, std::nullopt, std::nullopt, kInternalError,
               5000}}) {
        INFO(std::string{ob::resolution_error_name(c.error)});
        Supervised s;
        ob::ResolutionFailure failure{c.error, c.current};
        failure.refusal = c.refusal;
        s.h.failure = failure;
        const auto e = error_of(s.approved_call(kReplay, replay_args()));
        CHECK(e["code"] == c.code);
        CHECK(e["message"] == std::string{ob::resolution_error_message(c.error)});
        const auto& data = e["data"];
        if (c.hint_ms > 0) {
            REQUIRE(data.contains("retry_after_ms"));
            CHECK(data["retry_after_ms"] == c.hint_ms);
        } else {
            CHECK((!data.contains("retry_after_ms") || data["retry_after_ms"].is_null() ||
                   data["retry_after_ms"] == -1));
        }
        // A refusal with no fixed remediation (a request that was not found) answers null.
        if (c.current || c.refusal) {
            const std::string remediation = data["remediation"].get<std::string>();
            if (c.current)
                CHECK(remediation.find(std::string{ob::state_name(*c.current)}) !=
                      std::string::npos);
            if (c.refusal)
                CHECK(remediation.find(std::string{ob::preview_refusal_name(*c.refusal)}) !=
                      std::string::npos);
        }
        CHECK(e.dump().find(kNoteMarker) == std::string::npos);
        CHECK(e.dump().find(kPreviewToken) == std::string::npos);
    }
}

TEST_CASE("outbound replay[pg]: an unknown outcome is an internal error with no retry hint on "
          "replay, cancel and resolve",
          "[pg][mcp][outbound_replay][outcome_unknown]") {
    // The commit of a matched change is not confirmed: waiting does not help, so no retry_after_ms
    // (null, not 0), and the text says to read the request. Not the plain unavailable answer,
    // which promises that nothing was changed.
    const auto check = [](const json& e) {
        CHECK(e["code"] == kInternalError);
        CHECK(e["message"] == "it is not known whether the change was made");
        const auto& data = e["data"];
        CHECK((!data.contains("retry_after_ms") || data["retry_after_ms"].is_null()));
        CHECK(data["remediation"] ==
              "read the request: its state, reason and generation show whether the change was "
              "made; the same call can then be made again (a supervised MCP token needs a new "
              "approval for it, because the first call used its ticket), and answers a repeat when "
              "the change was made and the request has not moved on");
        CHECK(e.dump().find("nothing was changed") == std::string::npos);
        CHECK(e.dump().find(kNoteMarker) == std::string::npos);
    };
    const ob::ResolutionFailure unknown{ob::ResolutionError::OutcomeUnknown, std::nullopt};
    {
        Supervised s;
        s.h.failure = unknown;
        check(error_of(s.approved_call(kReplay, replay_args())));
        bool failure_row = false;
        for (const auto& row : s.h.audit_rows_of(kReplay))
            failure_row = failure_row || row.find("reason=outcome_unknown") != std::string::npos;
        CHECK(failure_row);
    }
    {
        Supervised s;
        s.h.failure = unknown;
        check(error_of(s.approved_call(kCancel, cancel_args())));
    }
    {
        Supervised s;
        s.h.failure = unknown;
        check(error_of(s.approved_call(kResolve, resolve_args("abandon"))));
    }
}

TEST_CASE("outbound replay[pg]: an engine principal is refused after the ticket",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    s.h.engine = true;
    CHECK(error_of(s.approved_call(kReplay, replay_args()))["code"] == kPermissionDenied);
    CHECK(s.h.replay_calls == 0);
}

TEST_CASE("outbound replay[pg]: unwired closures answer an internal error and change nothing",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    s.h.wire_closures = false;
    CHECK(error_of(s.approved_call(kReplay, replay_args()))["code"] == kInternalError);
    CHECK(s.h.replay_calls == 0);
}

TEST_CASE("outbound replay[pg]: the permission is checked again by the handler",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    const std::string id = s.mint(kReplay, replay_args());
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    s.h.perm_result = false; // the grant is gone between the approval and the call
    auto args = replay_args();
    args["approval_id"] = id;
    CHECK(s.h.call(kReplay, args).contains("error"));
    CHECK(s.h.replay_calls == 0);
}

TEST_CASE("outbound replay[pg]: a resolve send_again with a preview token binds it in its ticket",
          "[pg][mcp][outbound_replay]") {
    Supervised s;
    auto args = resolve_args("send_again");
    args["preview_token"] = kPreviewToken;
    const std::string id = s.mint(kResolve, args);
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    auto other = args;
    other["preview_token"] = "ffffffffffffffffffffffffffffffff";
    other["approval_id"] = id;
    CHECK(s.h.call(kResolve, other).contains("error"));
    CHECK(s.h.resolve_calls == 0);
    args["approval_id"] = id;
    s.h.result.state = ob::RequestState::Pending;
    (void)structured_of(s.h.call(kResolve, args));
    REQUIRE(s.h.resolve_calls == 1);
    CHECK(s.h.last_command.preview_token == std::string{kPreviewToken});
    CHECK(s.h.last_command.confirm_duplicate_risk);
}

// ---- the preview: a read that still needs a ticket at the supervised tier -------------------

TEST_CASE(
    "outbound preview[pg]: the first call mints a ticket and shows nothing, the approved call "
    "shows the preview",
    "[pg][mcp][outbound_replay][preview]") {
    Supervised s;
    const json args{{"id", kRequestId}};
    const std::string id = s.mint(kPreview, args);
    REQUIRE_FALSE(id.empty());
    // The mint asked the service for nothing and rendered nothing.
    CHECK(s.h.preview_calls == 0);
    CHECK(s.pending() == 1);
    // The ticket's subject names the request and the action, never a rendered value.
    const auto ticket = s.appr->get_checked(id);
    REQUIRE(ticket.has_value());
    REQUIRE(ticket->has_value());
    CHECK((*ticket)->definition_id == "mcp.preview_outbound_request");
    CHECK((*ticket)->scope_expression.find("action: preview") != std::string::npos);
    CHECK((*ticket)->scope_expression.find(kRequestId) != std::string::npos);
    // The permission was checked before the ticket was minted.
    REQUIRE_FALSE(s.h.perm_calls.empty());
    CHECK(s.h.perm_calls.front() == "OutboundRequest:Write");
    // The same arguments, not approved yet: refused, still nothing rendered.
    auto pending_args = args;
    pending_args["approval_id"] = id;
    CHECK(s.h.call(kPreview, pending_args).contains("error"));
    CHECK(s.h.preview_calls == 0);
    // Approved by a second administrator: the call runs once.
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    const auto reply = s.h.call(kPreview, pending_args);
    const auto out = structured_of(reply);
    REQUIRE(s.h.preview_calls == 1);
    CHECK(s.h.last_preview_id == kRequestId);
    CHECK(s.h.last_actor.principal == "alice");
    CHECK(s.h.last_actor.surface == ob::SubmitSurface::Mcp);
    CHECK(s.h.last_actor.token_id == "tok-1");
    CHECK(s.h.last_actor.approval_id == id);
    CHECK(s.h.perm_calls.back() == "OutboundRequest:Write");
    CHECK(s.h.replay_calls == 0);
    CHECK(s.h.resolve_calls == 0);

    CHECK(yuzu::test::schema_violation(s.h.served_tool("preview_outbound_request")["outputSchema"],
                                       out) == "");
    // The generic MCP audit row of the read is stored (a lost one is reported in the body).
    REQUIRE_FALSE(s.h.audit_rows_of("preview_outbound_request").empty());
    CHECK_FALSE(out.contains("audit_persisted"));
    CHECK(out["request_id"] == kRequestId);
    CHECK(out["state"] == "dead");
    CHECK(out["next_generation"] == 2);
    CHECK(out["guarantee"] == "receiver_dedup");
    CHECK(out["method"] == "POST");
    CHECK(out["url"] == "https://vendor.example.com/api/tickets");
    CHECK(out["content_type"] == "application/json");
    CHECK(out["body"] == R"({"summary":"[personal]"})");
    CHECK(out["body_shown"] == true);
    CHECK(out["masked"] == json::array({"caller"}));
    CHECK(out["paused"] == false);
    CHECK(out["preview_token"] == kPreviewToken);
    REQUIRE(out["headers"].size() == 2);
    CHECK(out["headers"][1] ==
          json{{"name", "X-Api-Key"}, {"value", "[credential]"}, {"credential", true}});
}

TEST_CASE("outbound preview[pg]: an approval covers one request only",
          "[pg][mcp][outbound_replay][preview]") {
    Supervised s;
    const std::string id = s.mint(kPreview, {{"id", kRequestId}});
    REQUIRE_FALSE(id.empty());
    REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
    CHECK(s.h.call(kPreview, {{"id", "0b0c4f60-1111-4222-8333-000000000002"}, {"approval_id", id}})
              .contains("error"));
    CHECK(s.h.preview_calls == 0);
}

TEST_CASE("outbound preview[pg]: the credential header never shows a value and the audit row names "
          "the request only",
          "[pg][mcp][outbound_replay][preview][negative]") {
    Supervised s;
    s.h.preview_result.headers = {{"Authorization", kCredentialMarker, true}};
    s.h.preview_result.body = "BODY-CONTENT-MARKER";
    const auto out = structured_of(s.approved_call(kPreview, {{"id", kRequestId}}));
    CHECK(out["headers"][0]["value"] == "[credential]");
    CHECK(out.dump().find(kCredentialMarker) == std::string::npos);
    const auto rows = s.h.audit_rows_of(kPreview);
    REQUIRE_FALSE(rows.empty());
    bool named = false;
    for (const auto& row : rows) {
        CHECK(row.find("BODY-CONTENT-MARKER") == std::string::npos);
        CHECK(row.find(kCredentialMarker) == std::string::npos);
        CHECK(row.find(kPreviewToken) == std::string::npos);
        named = named || row.find(std::string{"request_id="} + kRequestId) != std::string::npos;
    }
    CHECK(named);
}

TEST_CASE("outbound preview[pg]: bad arguments are invalid params, mint no ticket and the "
          "service is not asked",
          "[pg][mcp][outbound_replay][preview]") {
    // Arguments are checked before the approval gate mints a ticket, as for cancel and resolve;
    // with no approval manager a supervised call would be refused first.
    Supervised s;
    const std::vector<json> bad{json::object(),
                                json{{"id", 5}},
                                json{{"id", ""}},
                                json{{"id", "abc;def"}},
                                json{{"id", std::string(65, 'a')}},
                                json{{"id", kRequestId}, {"extra", 1}},
                                json{{"id", kRequestId}, {"approval_id", ""}},
                                json{{"id", kRequestId}, {"approval_id", 7}}};
    for (const auto& args : bad) {
        INFO(args.dump());
        CHECK(error_of(s.h.call(kPreview, args))["code"] == kInvalidParams);
    }
    CHECK(s.pending() == 0);
    CHECK(s.h.preview_calls == 0);
}

TEST_CASE("outbound preview[pg]: every refusal of the service maps to a fixed answer",
          "[pg][mcp][outbound_replay][preview]") {
    for (const auto error :
         {ob::ResolutionError::NotFound, ob::ResolutionError::WrongState,
          ob::ResolutionError::PayloadExpired, ob::ResolutionError::NotReplayable,
          ob::ResolutionError::Unavailable}) {
        INFO(std::string{ob::resolution_error_name(error)});
        Supervised s;
        ob::ResolutionFailure failure{error, ob::RequestState::Delivered};
        if (error == ob::ResolutionError::NotReplayable)
            failure.refusal = ob::PreviewRefusal::ConnectionRemoved;
        s.h.failure = failure;
        const auto e = error_of(s.approved_call(kPreview, {{"id", kRequestId}}));
        CHECK(e["code"] ==
              (error == ob::ResolutionError::Unavailable ? kInternalError : kInvalidParams));
        CHECK(e["message"] == std::string{ob::resolution_error_message(error)});
        if (error == ob::ResolutionError::NotReplayable)
            CHECK(e["data"]["remediation"].get<std::string>().find("connection_removed") !=
                  std::string::npos);
        if (error == ob::ResolutionError::Unavailable)
            CHECK(e["data"]["retry_after_ms"] == 5000);
    }
}

TEST_CASE("outbound preview[pg]: an engine principal, a missing grant and unwired closures change "
          "nothing",
          "[pg][mcp][outbound_replay][preview]") {
    {
        Supervised s;
        s.h.engine = true;
        CHECK(error_of(s.approved_call(kPreview, {{"id", kRequestId}}))["code"] ==
              kPermissionDenied);
        CHECK(s.h.preview_calls == 0);
    }
    {
        // No grant: refused at the gate, before any ticket is minted.
        Supervised s;
        s.h.perm_result = false;
        CHECK(s.h.call(kPreview, {{"id", kRequestId}}).contains("error"));
        CHECK(s.pending() == 0);
        CHECK(s.h.preview_calls == 0);
    }
    {
        // The grant is gone between the approval and the call: the handler checks again.
        Supervised s;
        const std::string id = s.mint(kPreview, {{"id", kRequestId}});
        REQUIRE_FALSE(id.empty());
        REQUIRE(s.appr->approve(id, "reviewer-bob", "ok"));
        s.h.perm_result = false;
        CHECK(s.h.call(kPreview, {{"id", kRequestId}, {"approval_id", id}}).contains("error"));
        CHECK(s.h.preview_calls == 0);
    }
    {
        Supervised s;
        s.h.wire_closures = false;
        CHECK(error_of(s.approved_call(kPreview, {{"id", kRequestId}}))["code"] == kInternalError);
    }
}

// ---- the preview reads under the caller's read scope ---------------------------------------

TEST_CASE("outbound preview[pg]: the scope the service is given is the resolver's, decided for "
          "the session",
          "[pg][mcp][outbound_replay][preview][outbound_read_scope]") {
    {
        Supervised s;
        s.h.scope_name = "resolved-name"; // not the session's: the tool must not build a scope
        (void)structured_of(s.approved_call(kPreview, {{"id", kRequestId}}));
        CHECK(s.h.scope_usernames == std::vector<std::string>{"alice"});
        REQUIRE(s.h.preview_calls == 1);
        REQUIRE(s.h.preview_scopes.size() == 1);
        REQUIRE(s.h.preview_scopes[0].submitter().has_value());
        CHECK(*s.h.preview_scopes[0].submitter() == "resolved-name");
        CHECK(s.h.scope_events == std::vector<std::string>{"scope", "preview"});
    }
    {
        Supervised s;
        s.h.scope_mode = Harness::ScopeMode::All;
        (void)structured_of(s.approved_call(kPreview, {{"id", kRequestId}}));
        REQUIRE(s.h.preview_scopes.size() == 1);
        CHECK_FALSE(s.h.preview_scopes[0].submitter().has_value());
    }
}

TEST_CASE("outbound preview[pg]: a scope that cannot be decided is refused with a retry hint and "
          "the service is not asked",
          "[pg][mcp][outbound_replay][preview][outbound_read_scope]") {
    Supervised s;
    s.h.scope_mode = Harness::ScopeMode::Unavailable;
    const auto e = error_of(s.approved_call(kPreview, {{"id", kRequestId}}));
    CHECK(e["code"] == kInternalError);
    const auto refusal = ob::resolution_refusal_of(ob::ResolutionError::Unavailable);
    CHECK(e["message"] == std::string{refusal.message});
    CHECK(e["data"]["remediation"] == std::string{refusal.remediation});
    CHECK(e["data"]["retry_after_ms"] == 5000);
    CHECK(s.h.scope_usernames.size() == 1);
    CHECK(s.h.preview_calls == 0);

    // Control: with a decided scope the same call reaches the service.
    Supervised decided;
    (void)structured_of(decided.approved_call(kPreview, {{"id", kRequestId}}));
    CHECK(decided.h.preview_calls == 1);
}

TEST_CASE("outbound preview[pg]: an unwired scope closure is an unwired tool and the service is "
          "not asked",
          "[pg][mcp][outbound_replay][preview][outbound_read_scope]") {
    Supervised s;
    s.h.scope_closure = false;
    CHECK(error_of(s.approved_call(kPreview, {{"id", kRequestId}}))["code"] == kInternalError);
    CHECK(s.h.preview_calls == 0);
}

TEST_CASE("outbound preview[pg]: another submitter's id is refused as an unknown id is, apart "
          "from the correlation id",
          "[pg][mcp][outbound_replay][preview][outbound_read_scope]") {
    const std::string unknown_id = "0b0c4f60-1111-4222-8333-000000000002";
    Supervised s;
    s.h.foreign_ids = {kRequestId};
    s.h.unknown_ids = {unknown_id};

    const auto reasons = [&](const json& id_args) {
        s.h.audit_log.clear();
        const auto e = error_of(s.approved_call(kPreview, id_args));
        std::vector<std::string> rows;
        for (const auto& row : s.h.audit_rows_of(kPreview))
            if (row.find("reason=") != std::string::npos)
                rows.push_back(row);
        return std::make_pair(e, rows);
    };
    const auto foreign = reasons({{"id", kRequestId}});
    const auto unknown = reasons({{"id", unknown_id}});
    CHECK(foreign.first["code"] == kInvalidParams);
    CHECK(foreign.first["message"] == unknown.first["message"]);
    CHECK(foreign.first["code"] == unknown.first["code"]);
    CHECK(foreign.first["data"]["remediation"] == unknown.first["data"]["remediation"]);
    CHECK(foreign.first["data"]["retry_after_ms"] == unknown.first["data"]["retry_after_ms"]);
    // Each answer has its own correlation id, so the comparison above is not vacuous.
    CHECK(foreign.first["data"]["correlation_id"] != unknown.first["data"]["correlation_id"]);
    // The refusal row of each names the same reason and nothing of the id.
    REQUIRE_FALSE(foreign.second.empty());
    CHECK(foreign.second == unknown.second);
    for (const auto& row : foreign.second)
        CHECK(row.find(kRequestId) == std::string::npos);

    // Controls: the holder of the wider read previews the same id, and the own id is shown.
    Supervised all;
    all.h.foreign_ids = {kRequestId};
    all.h.scope_mode = Harness::ScopeMode::All;
    CHECK(structured_of(all.approved_call(kPreview, {{"id", kRequestId}}))["request_id"] ==
          kRequestId);
    Supervised own;
    own.h.foreign_ids = {unknown_id};
    CHECK(structured_of(own.approved_call(kPreview, {{"id", kRequestId}}))["request_id"] ==
          kRequestId);
}

} // namespace outbound_resolution_tools

TEST_CASE("outbound tools: a client certificate is a flag and an end time, never its text or key name",
          "[mcp][outbound_connection][outbound_tls][outbound_client_cert]") {
    const auto material = yuzu::test::make_client_material();
    const auto chain = ob::canonical_client_chain(material.cert_pem);
    REQUIRE(chain.has_value());
    const auto info = ob::describe_client_certificate(*chain);
    REQUIRE(info.has_value());
    Harness h;
    h.connections.push_back(make_connection(3, "mtls"));
    ob::TlsSettings tls;
    tls.client_cert_pem = *chain;
    tls.client_key = "key-name-marker";
    h.connections.back().spec.tls = tls;

    const auto got = structured_of(*h.call(kGet, {{"id", 3}}));
    json expected = json::object();
    expected["custom_ca"] = false;
    expected["spki_pins"] = 0;
    expected["min_version"] = "1.2";
    expected["client_certificate"] = true;
    expected["client_certificate_not_after"] = info->not_after;
    CHECK(got.at("tls") == expected);
    CHECK(got == ob::connection_projection(h.connections[2]));

    const auto listed = structured_of(*h.call(kList, json::object()));
    CHECK(listed.at("connections").at(2).at("tls") == expected);
    CHECK(yuzu::test::schema_violation(h.served_tool(kList)["outputSchema"], listed) == "");
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], got) == "");
    const auto text = listed.dump() + got.dump();
    for (const std::string& needle :
         {std::string{"BEGIN"}, std::string{"key-name-marker"}, info->sha256})
        CHECK(text.find(needle) == std::string::npos);
    for (const auto& row : h.audit_log)
        CHECK(row.find("key-name-marker") == std::string::npos);
}
