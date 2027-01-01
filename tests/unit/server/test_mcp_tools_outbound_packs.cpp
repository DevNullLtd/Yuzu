/**
 * test_mcp_tools_outbound_packs.cpp -- the registry tools `list_outbound_packs` and
 * `get_outbound_pack`, the read-only MCP twins of GET /api/v1/outbound/packs and GET
 * /api/v1/outbound/packs/{id}. Dispatches JSON-RPC through McpServer::build_handler() with fake
 * ToolDeps closures: no Postgres, no store. One case reads the same fake packs through the REST
 * routes and compares the two answers field by field.
 */
#include "mcp_jsonrpc.hpp"
#include "mcp_server.hpp"
#include "mcp_server_testonly.hpp"
#include "mcp_tool_deps.hpp"
#include "outbound_pack_admin.hpp"
#include "outbound_pack_routes.hpp"
#include "outbound_registry.hpp"
#include "test_json_schema_subset.hpp"
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <httplib.h>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::mcp;
namespace ob = yuzu::server::outbound;
using json = nlohmann::json;

namespace {

constexpr const char* kList = "list_outbound_packs";
constexpr const char* kGet = "get_outbound_pack";

// Text a person outside this server may have written. None of it may reach an MCP answer or an
// audit row; the REST view carries all three.
constexpr const char* kSentinelPath = "sentinel-path-zz";
constexpr const char* kSentinelSourceRef = "sentinel-source-ref-zz";
constexpr const char* kSentinelRecordedBy = "sentinel-recorded-by-zz";

/// A pack of one read definition whose path holds the sentinel.
std::string pack_text(const std::string& segment = kSentinelPath) {
    return std::string{R"json({"pack_format":1,"registry_version":)json"} +
           std::to_string(ob::kOutboundRegistryVersion) +
           R"json(,"name":"sample_api","version":3,"definitions":[)json"
           R"json({"id":"ping","effect":"read","method":"get","path_segments":[")json" +
           segment +
           R"json(",{"$var":"item"}],"variables":[{"name":"item","type":"string",)json"
           R"json("data_class":"operational","max_len":32}]}]})json";
}

ob::StoredPack stored_pack(std::int64_t id, std::string content = pack_text()) {
    ob::StoredPack pack{};
    pack.summary = {id,
                    "shipped",
                    "sample_api",
                    3,
                    1,
                    static_cast<std::int64_t>(ob::kOutboundRegistryVersion),
                    std::string(64, 'a'),
                    static_cast<std::int64_t>(content.size()),
                    1,
                    kSentinelSourceRef,
                    kSentinelRecordedBy,
                    "build-1.2.3",
                    "2026-12-30T21:04:05Z"};
    pack.definitions = {{"ping", "read", ""}};
    pack.content = std::move(content);
    return pack;
}

ob::StoredPackList list_of(const std::vector<ob::StoredPack>& packs) {
    ob::StoredPackList list{};
    for (const auto& pack : packs)
        list.packs.push_back(pack.summary);
    list.total = static_cast<std::int64_t>(packs.size());
    return list;
}

struct Harness {
    McpServer mcp;
    McpServer::HandlerFn handler;

    std::string tier{"readonly"};
    std::string scope_service;
    std::vector<std::string> audit_log; // "action|result"
    std::string audit_text;             // every audit field of every row, for the text scans
    bool audit_succeeds{true};
    bool perm_result{true};
    std::vector<std::string> perm_calls;

    std::vector<ob::StoredPack> packs{stored_pack(1), stored_pack(2)};
    std::optional<ob::PackReadError> list_error;
    std::optional<ob::PackReadError> get_error;
    bool wire_list{true};
    bool wire_get{true};
    int list_calls{0};
    int get_calls{0};

    ob::PackReads reads() {
        ob::PackReads r;
        if (wire_list)
            r.list = [this]() -> std::expected<ob::StoredPackList, ob::PackReadError> {
                ++list_calls;
                if (list_error)
                    return std::unexpected(*list_error);
                return list_of(packs);
            };
        if (wire_get)
            r.get = [this](std::int64_t id) -> std::expected<ob::StoredPack, ob::PackReadError> {
                ++get_calls;
                if (get_error)
                    return std::unexpected(*get_error);
                for (const auto& pack : packs)
                    if (pack.summary.id == id)
                        return pack;
                return std::unexpected(ob::PackReadError::NotFound);
            };
        return r;
    }

    void start() {
        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "alice";
            s.role = auth::Role::admin;
            s.mcp_tier = tier;
            s.token_scope_service = scope_service;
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
                               const std::string& result, const std::string& type,
                               const std::string& id, const std::string& detail) -> bool {
            audit_log.push_back(action + "|" + result);
            audit_text += action + "|" + result + "|" + type + "|" + id + "|" + detail + "\n";
            return audit_succeeds;
        };
        auto agents_fn = []() -> json {
            return json::array();
        };

        ToolDeps deps;
        deps.outbound_pack_reads = reads();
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

std::set<std::string> keys_of(const json& object) {
    std::set<std::string> keys;
    for (const auto& [key, value] : object.items())
        keys.insert(key);
    return keys;
}

bool holds_any_sentinel(const std::string& text) {
    return text.find(kSentinelPath) != std::string::npos ||
           text.find(kSentinelSourceRef) != std::string::npos ||
           text.find(kSentinelRecordedBy) != std::string::npos;
}

} // namespace

TEST_CASE("outbound pack tools: two read-only tools on OutboundPack:Read, refused to a "
          "service-scoped token by their class",
          "[mcp][outbound_pack]") {
    const auto rows = tool_security_rows_for_test();
    const auto writes = write_tool_names_for_test();
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto it = std::find_if(rows.begin(), rows.end(),
                                     [&](const ToolSecurityRow& r) { return r.name == tool; });
        REQUIRE(it != rows.end());
        CHECK(it->securable == "OutboundPack");
        CHECK(it->operation == "Read");
        CHECK(it->service_scope == ServiceScopeClassForTest::kDenied);
        CHECK(std::find(writes.begin(), writes.end(), tool) == writes.end());
    }
    // The exact bytes have no MCP twin, and neither has the import: nothing else is named for a
    // pack.
    for (const auto& name : tool_names_for_test()) {
        if (name.find("outbound_pack") != std::string::npos ||
            (name.find("import") != std::string::npos && name.find("pack") != std::string::npos)) {
            INFO(name);
            CHECK((name == kList || name == kGet));
        }
    }
}

TEST_CASE("outbound pack tools: an imported version is shown with its note and no free text",
          "[mcp][outbound_pack]") {
    // Catches: a served schema that does not admit source_note or an imported source, a note that
    // differs between the two transports' words, and the importer or the origin in an answer.
    Harness h;
    h.packs = {stored_pack(1), stored_pack(2)};
    h.packs[1].summary.source = "imported";
    h.packs[1].summary.name = "sample_api";
    const auto listed = structured_of(*h.call(kList, json::object()));
    CHECK(yuzu::test::schema_violation(h.served_tool(kList)["outputSchema"], listed) == "");
    CHECK(listed.at("packs")[0].at("source_note") == "shipped with this server's packs");
    CHECK(listed.at("packs")[1].at("source") == "imported");
    CHECK(listed.at("packs")[1].at("source_note") == "imported, not checked by Yuzu");
    const auto got = structured_of(*h.call(kGet, {{"id", 2}}));
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], got) == "");
    CHECK(got.at("source_note") == "imported, not checked by Yuzu");
    CHECK_FALSE(holds_any_sentinel(listed.dump()));
    CHECK_FALSE(holds_any_sentinel(got.dump()));
    // A note the views do not make does not pass the schema.
    auto other = got;
    other["source_note"] = "verified by Yuzu";
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], other) != "");
    auto missing = got;
    missing.erase("source_note");
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], missing) != "");
}

TEST_CASE("outbound pack tools: every tier reads the same view, matching the served schema",
          "[mcp][outbound_pack]") {
    for (const std::string tier : {"readonly", "operator", "supervised"}) {
        INFO("tier: " << tier);
        Harness h;
        h.tier = tier;
        const auto listed = structured_of(*h.call("list_outbound_packs", json::object()));
        CHECK(listed == ob::pack_list_view(list_of(h.packs), ob::PackAudience::Mcp));
        CHECK(listed.at("total") == 2);
        CHECK(listed.at("truncated") == false);
        CHECK(yuzu::test::schema_violation(h.served_tool("list_outbound_packs")["outputSchema"],
                                           listed) == "");
        CHECK(h.audit_rows_of("list_outbound_packs") == std::vector<std::string>{"success"});

        const auto got = structured_of(*h.call("get_outbound_pack", {{"id", 2}}));
        const auto expected = ob::pack_view(h.packs[1], ob::PackAudience::Mcp);
        REQUIRE(expected.has_value());
        CHECK(got == *expected);
        CHECK(got.at("readable") == true);
        CHECK(got.at("fault").is_null());
        CHECK(yuzu::test::schema_violation(h.served_tool("get_outbound_pack")["outputSchema"],
                                           got) == "");
        CHECK(h.audit_rows_of("get_outbound_pack") == std::vector<std::string>{"success"});
        CHECK_FALSE(got.contains("audit_persisted"));
        CHECK(h.perm_calls == std::vector<std::string>{"OutboundPack:Read", "OutboundPack:Read"});
    }
}

TEST_CASE("outbound pack tools: text written outside this server is in no answer and no audit row, "
          "and the answer says what it left out",
          "[mcp][outbound_pack][security]") {
    Harness h;
    // The scan below can fail: the REST view of the same packs holds all three markers.
    const auto rest = ob::pack_view(h.packs[0], ob::PackAudience::Rest);
    REQUIRE(rest.has_value());
    CHECK(rest->dump().find(kSentinelPath) != std::string::npos);
    CHECK(rest->dump().find(kSentinelSourceRef) != std::string::npos);
    CHECK(rest->dump().find(kSentinelRecordedBy) != std::string::npos);

    const auto listed = structured_of(*h.call(kList, json::object()));
    const auto got = structured_of(*h.call(kGet, {{"id", 1}}));
    CHECK_FALSE(holds_any_sentinel(listed.dump()));
    CHECK_FALSE(holds_any_sentinel(got.dump()));
    CHECK_FALSE(holds_any_sentinel(h.audit_text));
    CHECK(h.audit_text.find("mcp.get_outbound_pack|success") != std::string::npos);

    CHECK(listed.at("omitted_fields") == json::array({"recorded_by", "source_ref"}));
    CHECK(got.at("omitted_fields") ==
          json::array({"definitions.path", "recorded_by", "source_ref"}));
    for (const auto& pack : listed.at("packs")) {
        CHECK_FALSE(pack.contains("recorded_by"));
        CHECK_FALSE(pack.contains("source_ref"));
    }
    CHECK_FALSE(got.contains("recorded_by"));
    CHECK_FALSE(got.contains("source_ref"));
    REQUIRE(got.at("definitions").size() == 1);
    CHECK_FALSE(got.at("definitions").at(0).contains("path"));

    // The schema is closed, so a leaked field would not pass it.
    auto leaked = got;
    leaked["source_ref"] = kSentinelSourceRef;
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], leaked) != "");
    auto leaked_path = got;
    leaked_path["definitions"][0]["path"] = "/x";
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], leaked_path) != "");
}

TEST_CASE("outbound pack tools: a version whose bytes do not parse is a 200 with the rows alone",
          "[mcp][outbound_pack]") {
    Harness h;
    h.packs.push_back(stored_pack(3, std::string{"not a pack \0 \xff", 14}));
    const auto got = structured_of(*h.call(kGet, {{"id", 3}}));
    CHECK(got.at("readable") == false);
    REQUIRE(got.at("fault").is_object());
    CHECK_FALSE(got.at("fault").at("code").get<std::string>().empty());
    REQUIRE(got.at("definitions").size() == 1);
    CHECK(got.at("definitions").at(0).at("id") == "ping");
    CHECK(got.at("definitions").at(0).at("method").is_null());
    CHECK(got.at("definitions").at(0).at("variables").is_null());
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], got) == "");
    CHECK(h.audit_rows_of(kGet) == std::vector<std::string>{"success"});
}

TEST_CASE("outbound pack tools: every read error is its code, its retry hint and its audit row",
          "[mcp][outbound_pack]") {
    struct Row {
        ob::PackReadError error;
        int code;
        const char* result;
        bool hint;
    };
    for (const Row& row :
         {Row{ob::PackReadError::NotFound, kInvalidParams, "denied", false},
          Row{ob::PackReadError::Damaged, kInternalError, "failure", false},
          Row{ob::PackReadError::StoreUnavailable, kInternalError, "failure", true}}) {
        INFO(ob::pack_read_error_name(row.error));
        for (const char* tool : {kList, kGet}) {
            INFO(tool);
            Harness h;
            h.list_error = row.error;
            h.get_error = row.error;
            const auto e = error_of(*h.call(tool, tool == kGet ? json{{"id", 1}} : json::object()));
            CHECK(e["code"] == row.code);
            if (row.hint)
                CHECK(e["data"]["retry_after_ms"] == 5000);
            else
                CHECK(e["data"]["retry_after_ms"].is_null());
            CHECK(h.audit_rows_of(tool) == std::vector<std::string>{row.result});
            CHECK(h.audit_text.find(ob::pack_read_error_name(row.error)) != std::string::npos);
        }
    }
    // A version that parses but whose definition rows differ is damaged, with no bytes shown.
    Harness h;
    h.packs[0].definitions = {{"ping", "mutation", "receiver_dedup"}};
    const auto e = error_of(*h.call(kGet, {{"id", 1}}));
    CHECK(e["code"] == kInternalError);
    CHECK(e["data"]["retry_after_ms"].is_null());
    CHECK(h.audit_rows_of(kGet) == std::vector<std::string>{"failure"});
    CHECK_FALSE(holds_any_sentinel(h.audit_text));
}

TEST_CASE("outbound pack tools: arguments are strict, and a bad one reads nothing",
          "[mcp][outbound_pack]") {
    Harness h;
    CHECK(error_of(*h.call(kList, {{"limit", 1}}))["code"] == kInvalidParams);
    CHECK(h.list_calls == 0);
    CHECK(h.audit_rows_of(kList) == std::vector<std::string>{"denied"});
    for (const json& args :
         {json::object(), json{{"id", "1"}}, json{{"id", 0}}, json{{"id", -1}}, json{{"id", 1.5}},
          json{{"id", 1}, {"extra", 1}}, json{{"id", nullptr}}, json{{"id", true}},
          json{{"id", 9223372036854775808ULL}}, json{{"id", 18446744073709551615ULL}}}) {
        INFO(args.dump());
        CHECK(error_of(*h.call(kGet, args))["code"] == kInvalidParams);
    }
    CHECK(h.get_calls == 0);
    // The largest id the store can hold reaches the reader.
    CHECK(error_of(*h.call(kGet, {{"id", 9223372036854775807LL}}))["code"] == kInvalidParams);
    CHECK(h.get_calls == 1);
}

TEST_CASE("outbound pack tools: the permission gate decides before any read",
          "[mcp][outbound_pack]") {
    Harness h;
    h.perm_result = false;
    for (const char* tool : {kList, kGet}) {
        const auto res = h.call(tool, tool == kGet ? json{{"id", 1}} : json::object());
        CHECK(res->status == 403);
        CHECK(res->body.find("gate says no") != std::string::npos);
        CHECK(res->body.find("sample_api") == std::string::npos);
    }
    CHECK(h.list_calls == 0);
    CHECK(h.get_calls == 0);
    CHECK(h.perm_calls == std::vector<std::string>{"OutboundPack:Read", "OutboundPack:Read"});
}

TEST_CASE("outbound pack tools: a service-scoped session is refused before the handler",
          "[mcp][outbound_pack][security]") {
    Harness h;
    h.scope_service = "printers";
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto e = error_of(*h.call(tool, tool == kGet ? json{{"id", 1}} : json::object()));
        CHECK(e["code"] == kPermissionDenied);
    }
    CHECK(h.list_calls == 0);
    CHECK(h.get_calls == 0);
    CHECK_FALSE(holds_any_sentinel(h.audit_text));
}

TEST_CASE("outbound pack tools: a lost audit row is reported in the answer",
          "[mcp][outbound_pack]") {
    Harness h;
    h.audit_succeeds = false;
    const auto listed = structured_of(*h.call(kList, json::object()));
    CHECK(listed["audit_persisted"] == false);
    CHECK(yuzu::test::schema_violation(h.served_tool(kList)["outputSchema"], listed) == "");
    const auto got = structured_of(*h.call(kGet, {{"id", 1}}));
    CHECK(got["audit_persisted"] == false);
    CHECK(yuzu::test::schema_violation(h.served_tool(kGet)["outputSchema"], got) == "");
}

TEST_CASE("outbound pack tools: an unwired closure answers an internal error with no data",
          "[mcp][outbound_pack]") {
    Harness h;
    h.wire_list = false;
    h.wire_get = false;
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto res = h.call(tool, tool == kGet ? json{{"id", 1}} : json::object());
        CHECK(error_of(*res)["code"] == kInternalError);
        CHECK(res->body.find("sample_api") == std::string::npos);
        CHECK(h.audit_rows_of(tool) == std::vector<std::string>{"failure"});
    }
}

TEST_CASE("outbound pack tools: the served metadata is bounded, typed and honest",
          "[mcp][outbound_pack]") {
    Harness h;
    for (const char* tool : {kList, kGet}) {
        INFO(tool);
        const auto served = h.served_tool(tool);
        REQUIRE(served.contains("name"));
        CHECK(served["annotations"]["readOnlyHint"] == true);
        CHECK(served["annotations"]["idempotentHint"] == true);
        CHECK(served["inputSchema"]["additionalProperties"] == false);
        CHECK(served["outputSchema"]["additionalProperties"] == false);
        const auto required = served["outputSchema"]["required"].get<std::vector<std::string>>();
        CHECK(std::find(required.begin(), required.end(), "omitted_fields") != required.end());
        const std::string description = served["description"].get<std::string>();
        // What an agent has only from tools/list: what it is for, the next tool, that the answer
        // is a snapshot, what the recorded fields mean and what the answer leaves out.
        std::vector<const char*> needles{"Read-only",
                                         "recorded_by",
                                         "source_ref",
                                         "own copy",
                                         "no request uses an imported pack",
                                         "imported, not checked by Yuzu",
                                         "OutboundPack:Read",
                                         "allowed list",
                                         "An imported pack cannot be used",
                                         "accepts its definition ids",
                                         "snapshot read at call time",
                                         "first recorded the version",
                                         "not proof that"};
        if (std::string{tool} == kList)
            for (const char* needle :
                 {"then call get_outbound_pack", "an empty list means that this read found no",
                  "does not compare it with the bytes"})
                needles.push_back(needle);
        else
            for (const char* needle : {"list_outbound_connections", "checked against the stored",
                                       "each definition's path", "the stored bytes"})
                needles.push_back(needle);
        for (const char* needle : needles)
            CHECK(description.find(needle) != std::string::npos);
        CHECK(description.find("a person outside this server") == std::string::npos);
        // A description does not say that only shipped packs are stored.
        CHECK(description.find("records only the packs it ships") == std::string::npos);
        for (const char* word : {"verified", "trusted", "signed", "safe"}) {
            INFO(word);
            CHECK(description.find(word) == std::string::npos);
        }
    }
    const auto list_input = h.served_tool(kList)["inputSchema"];
    CHECK(list_input["properties"].empty());
    const auto get_input = h.served_tool(kGet)["inputSchema"];
    CHECK(keys_of(get_input["properties"]) == std::set<std::string>{"id"});
    CHECK(get_input["properties"]["id"]["type"] == "integer");
    CHECK(get_input["properties"]["id"]["minimum"] == 1);
    CHECK(get_input["required"] == json::array({"id"}));
}

TEST_CASE("outbound pack tools and routes: REST and MCP agree on every shared field of the same "
          "packs",
          "[mcp][outbound_pack]") {
    Harness h;
    h.packs.push_back(stored_pack(3, std::string{"not a pack \0 \xff", 14}));
    OutboundPackRoutes routes;
    yuzu::server::test::TestRouteSink sink; // after the route owner
    OutboundPackRoutes::Deps deps;
    deps.auth_fn = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "alice";
        s.role = auth::Role::admin;
        return s;
    };
    deps.perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                      const std::string&) {
        return true;
    };
    deps.reads = h.reads();
    routes.register_routes(sink, std::move(deps));

    // What REST shows and MCP leaves out, as the names MCP gives in omitted_fields.
    const auto rest_only = [](const json& rest, const json& mcp, const std::string& prefix) {
        std::set<std::string> out;
        for (const auto& [key, value] : rest.items())
            if (!mcp.contains(key))
                out.insert(prefix + key);
        return out;
    };
    const auto named = [](const json& mcp) {
        std::set<std::string> out;
        for (const auto& name : mcp.at("omitted_fields"))
            out.insert(name.get<std::string>());
        return out;
    };
    const auto shared_equal = [](const json& rest, const json& mcp) {
        for (const auto& [key, value] : mcp.items()) {
            INFO(key);
            // The entries of these two arrays are compared one by one below.
            if (key == "omitted_fields" || key == "packs" || key == "definitions")
                continue;
            REQUIRE(rest.contains(key));
            CHECK(rest.at(key) == value);
        }
    };

    const auto rest_list_res = sink.dispatch("GET", "/api/v1/outbound/packs");
    REQUIRE(rest_list_res);
    REQUIRE(rest_list_res->status == 200);
    const auto rest_list = json::parse(rest_list_res->body).at("data");
    const auto mcp_list = structured_of(*h.call(kList, json::object()));
    shared_equal(rest_list, mcp_list);
    REQUIRE(rest_list.at("packs").size() == 3);
    REQUIRE(mcp_list.at("packs").size() == 3);
    std::set<std::string> list_extra;
    for (std::size_t i = 0; i < 3; ++i) {
        shared_equal(rest_list.at("packs").at(i), mcp_list.at("packs").at(i));
        const auto extra = rest_only(rest_list.at("packs").at(i), mcp_list.at("packs").at(i), "");
        CHECK(extra == std::set<std::string>{"recorded_by", "source_ref"});
        list_extra.insert(extra.begin(), extra.end());
    }
    CHECK(list_extra == named(mcp_list));

    for (const std::int64_t id : {1, 2, 3}) {
        INFO("id " << id);
        const auto rest_res = sink.dispatch("GET", "/api/v1/outbound/packs/" + std::to_string(id));
        REQUIRE(rest_res);
        REQUIRE(rest_res->status == 200);
        const auto rest = json::parse(rest_res->body).at("data");
        const auto mcp = structured_of(*h.call(kGet, {{"id", id}}));
        shared_equal(rest, mcp);
        auto expected_omitted = rest_only(rest, mcp, "");
        REQUIRE(rest.at("definitions").size() == mcp.at("definitions").size());
        for (std::size_t i = 0; i < mcp.at("definitions").size(); ++i) {
            const auto& r = rest.at("definitions").at(i);
            const auto& m = mcp.at("definitions").at(i);
            for (const auto& [key, value] : m.items()) {
                REQUIRE(r.contains(key));
                CHECK(r.at(key) == value);
            }
            const auto extra = rest_only(r, m, "definitions.");
            CHECK(extra == std::set<std::string>{"definitions.path"});
            expected_omitted.insert(extra.begin(), extra.end());
        }
        CHECK(expected_omitted == named(mcp));
        CHECK(mcp.at("readable") == (id != 3));
    }
    // The readable one carries the path on REST only.
    const auto rest_one = json::parse(sink.dispatch("GET", "/api/v1/outbound/packs/1")->body);
    CHECK(rest_one.at("data").at("definitions").at(0).at("path") ==
          std::string{"/"} + kSentinelPath + "/{item}");
}
