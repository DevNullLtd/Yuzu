/**
 * test_mcp_tools_outbound.cpp -- PR 1.4: the registry tools `list_outbound_connections` and
 * `get_outbound_connection`, the only MCP surface of an outbound connection. Dispatches JSON-RPC
 * through McpServer::build_handler() with fake ToolDeps closures; the leak case reads a real
 * Postgres store.
 */
#include "mcp_server.hpp"
#include "mcp_server_testonly.hpp"
#include "mcp_tool_deps.hpp"
#include "outbound_connection_admin.hpp"

#include "outbound_connection_pg_support.hpp"
#include "test_json_schema_subset.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <httplib.h>

#include <algorithm>
#include <cstdint>
#include <expected>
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

ob::Connection make_connection(std::int64_t id, const std::string& slug) {
    ob::Connection c;
    c.id = id;
    c.spec = yuzu::test::spec_for(ob::AuthScheme::ApiKeyHeader, slug);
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
    std::vector<std::string> perm_calls;

    std::vector<ob::Connection> connections{make_connection(1, "first"),
                                            make_connection(2, "second")};
    std::optional<ob::ConnectionError> store_error;
    ob::OutboundConnectionStore* store{nullptr}; // when set, the closures read it
    bool wire_list{true};
    bool wire_get{true};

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

} // namespace

TEST_CASE("outbound tools: two reads and no tool that changes a connection",
          "[mcp][outbound_connection]") {
    const auto rows = tool_security_rows_for_test();
    const auto writes = write_tool_names_for_test();
    for (const char* tool : {kList, kGet}) {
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
        CHECK((n == kList || n == kGet));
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
        CHECK(listed["total"] == 2);
        CHECK(listed["connections"][0] == ob::connection_projection(h.connections[0]));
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

TEST_CASE("outbound tools[pg]: T-LEAK the projection holds no credential, path or header name",
          "[pg][mcp][outbound_connection][security]") {
    yuzu::test::AdminStoreFixture pg;
    const std::string user = "leak-user-name";
    const std::string secret = "Leak+S3cret/value==&?";
    std::vector<std::int64_t> ids;
    for (const auto scheme :
         {ob::AuthScheme::Basic, ob::AuthScheme::BearerStatic, ob::AuthScheme::ApiKeyHeader}) {
        auto spec =
            yuzu::test::spec_for(scheme, "leak_" + std::to_string(static_cast<int>(scheme)));
        spec.path_prefix = "/prefix-marker";
        const std::string u = scheme == ob::AuthScheme::Basic ? user : std::string{};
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
    for (const std::string needle : {user, secret, std::string{"prefix-marker"},
                                     std::string{"X-Service-Key"}, std::string{"has_credential"}}) {
        INFO(needle);
        CHECK(replies.find(needle) == std::string::npos);
    }
}
