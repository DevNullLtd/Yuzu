/**
 * test_mcp_tools_outbound.cpp -- PR 1.4: the registry tools `list_outbound_connections` and
 * `get_outbound_connection`, the only MCP surface of an outbound connection. Dispatches JSON-RPC
 * through McpServer::build_handler() with fake ToolDeps closures; the leak case reads a real
 * Postgres store.
 *
 * It also holds the PR 1.8 cases for the registry tools `submit_outbound_request`,
 * `list_outbound_requests` and `get_outbound_request` and the approval ticket of the submit (in
 * `namespace outbound_request_tools`, below): fake ToolDeps closures for the enqueue service and
 * the request store; the cases that mint and consume a real approval ticket run against Postgres.
 */
#include "mcp_server.hpp"
#include "mcp_server_testonly.hpp"
#include "mcp_tool_deps.hpp"
#include "outbound_connection_admin.hpp"

#include "outbound_connection_pg_support.hpp"
#include "approval_manager.hpp"
#include "mcp_jsonrpc.hpp"
#include "mcp_policy.hpp"
#include "outbound_submit_ticket.hpp"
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
    ob::SubmitRequest last_submit;
    std::vector<ob::RequestRecord> records;
    std::optional<ob::RequestError> read_error;
    ob::ListFilter last_filter;
    std::optional<ob::ListCursor> last_after;
    std::size_t last_limit{0};
    bool wire_ports{true};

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
                (void)r;
                if (dry_error)
                    return std::unexpected(*dry_error);
                ob::DryRunResult out;
                out.payload_digest[0] = 0x77;
                out.existing = existing;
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
                if (submit_error)
                    return std::unexpected(*submit_error);
                ob::Accepted a;
                a.request_id = kRequestId;
                a.state = ob::RequestState::Pending;
                return a;
            };
            p.list = [this](const ob::ListFilter& f, const std::optional<ob::ListCursor>& after,
                            std::size_t limit) -> std::expected<ob::ListPage, ob::RequestError> {
                last_filter = f;
                last_after = after;
                last_limit = limit;
                if (read_error)
                    return std::unexpected(*read_error);
                ob::ListPage page;
                page.rows = records;
                if (!records.empty() && records.size() >= 2)
                    page.next = ob::ListCursor{1000, kRequestId};
                return page;
            };
            p.get =
                [this](std::string_view id) -> std::expected<ob::RequestRecord, ob::RequestError> {
                if (read_error)
                    return std::unexpected(*read_error);
                for (const auto& r : records)
                    if (r.id == id)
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
    CHECK(description.find("after the request was deleted (30 days after it ended) still returns "
                           "the original request id and final state for another 30 days; a read "
                           "by that id answers not found") != std::string::npos);
    const std::string read_description = h.served_tool(kGet)["description"].get<std::string>();
    CHECK(read_description.find("a read by that id answers not found") != std::string::npos);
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
    CHECK_FALSE(requires_approval("supervised", "OutboundRequest", "Write"));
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
    for (const auto error :
         {ob::RequestError::DbError, ob::RequestError::Unavailable, ob::RequestError::Busy}) {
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

} // namespace outbound_request_tools
