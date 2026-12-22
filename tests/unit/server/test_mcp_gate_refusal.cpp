/**
 * test_mcp_gate_refusal.cpp - the pure rewrite of a REST gate refusal into the JSON-RPC
 * error a /mcp/v1/ request is answered with (#10831).
 *
 * The unit under test is mcp_gate_refusal.hpp: gate_refusal_as_jsonrpc takes the request
 * body, the status the gate set and the REST A4 body it wrote, and returns the JSON-RPC
 * body, or nullopt when the response is not a gate refusal. No httplib, no route, no store.
 */

#include "mcp_gate_refusal.hpp"
#include "rest_a4_envelope.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <string>

namespace {

using nlohmann::json;
using yuzu::server::detail::A4ErrorOpts;
using yuzu::server::detail::error_json_a4;
using yuzu::server::mcp::gate_refusal_as_jsonrpc;

std::string request_with_id(const std::string& id_json) {
    return R"({"jsonrpc":"2.0","method":"tools/call","id":)" + id_json + "}";
}

/// The JSON-RPC answer to `request_body` for a gate that refused with `status` and wrote
/// the REST envelope `error_json_a4(status, "denied", "cid-1")`.
json answer(const std::string& request_body, int status = 403, const std::string& rest_body = {}) {
    const auto rest = rest_body.empty() ? error_json_a4(status, "denied", "cid-1") : rest_body;
    const auto out = gate_refusal_as_jsonrpc(request_body, status, rest, "");
    REQUIRE(out.has_value());
    return json::parse(*out);
}

} // namespace

TEST_CASE("mcp gate refusal: integer, string and fractional request ids are echoed verbatim",
          "[mcp][gate][10831]") {
    CHECK(answer(request_with_id("7"))["id"] == json(7));
    CHECK(answer(request_with_id(R"("req-9")"))["id"] == json("req-9"));
    const auto fractional = answer(request_with_id("1.5"));
    REQUIRE(fractional["id"].is_number_float());
    CHECK(fractional["id"].get<double>() == 1.5);
}

TEST_CASE("mcp gate refusal: an absent, unparseable, over-deep or empty request gives a null id",
          "[mcp][gate][10831]") {
    CHECK(answer(R"({"jsonrpc":"2.0","method":"tools/call"})")["id"].is_null());
    CHECK(answer("not json")["id"].is_null());
    CHECK(answer("")["id"].is_null()); // what the handler hands over on GET and DELETE
    const std::string deep = std::string(64, '[') + std::string(64, ']');
    CHECK(answer(request_with_id(deep))["id"].is_null());
}

TEST_CASE("mcp gate refusal: the status picks the code", "[mcp][gate][10831]") {
    using namespace yuzu::server::mcp;
    static_assert(gate_refusal_code(401) == kPermissionDenied);
    static_assert(gate_refusal_code(403) == kPermissionDenied);
    static_assert(gate_refusal_code(429) == kMcpRateLimited);
    static_assert(gate_refusal_code(500) == kInternalError);
    static_assert(gate_refusal_code(503) == kInternalError);
    static_assert(kMcpRateLimited != kMcpShuttingDown);

    CHECK(answer(request_with_id("1"), 401)["error"]["code"] == kPermissionDenied);
    CHECK(answer(request_with_id("1"), 429)["error"]["code"] == kMcpRateLimited);
    CHECK(answer(request_with_id("1"), 500)["error"]["code"] == kInternalError);
}

TEST_CASE("mcp gate refusal: a 503 carries the gate's retry_after_ms and a 500 carries null",
          "[mcp][gate][10831]") {
    const auto hinted =
        answer(request_with_id("1"), 503,
               error_json_a4(503, "unreadable", "cid-1", A4ErrorOpts{.retry_after_ms = 5000}));
    const auto unhinted = answer(request_with_id("1"), 500, error_json_a4(500, "broken", "cid-1"));
    CHECK(hinted["error"]["data"]["retry_after_ms"] == 5000);
    CHECK(unhinted["error"]["data"]["retry_after_ms"].is_null());
    CHECK(hinted["error"]["code"] == unhinted["error"]["code"]);
}

TEST_CASE("mcp gate refusal: a response that is not a REST refusal is left alone",
          "[mcp][gate][10831]") {
    const auto request = request_with_id("1");
    const auto rest = error_json_a4(403, "denied", "cid-1");
    CHECK_FALSE(gate_refusal_as_jsonrpc(request, 200, rest, "").has_value());
    CHECK_FALSE(gate_refusal_as_jsonrpc(request, 399, rest, "").has_value());
    // already JSON-RPC (a handler's own answer, the credential-tier refusal)
    const auto rpc = R"({"jsonrpc":"2.0","error":{"code":-32008,"message":"origin"},"id":null})";
    CHECK_FALSE(gate_refusal_as_jsonrpc(request, 403, rpc, "").has_value());
    // empty, plain text, a non-object and an object without an error member
    CHECK_FALSE(gate_refusal_as_jsonrpc(request, 403, "", "").has_value());
    CHECK_FALSE(gate_refusal_as_jsonrpc(request, 403, "forbidden", "").has_value());
    CHECK_FALSE(gate_refusal_as_jsonrpc(request, 403, "[1]", "").has_value());
    CHECK_FALSE(gate_refusal_as_jsonrpc(request, 403, R"({"data":1})", "").has_value());
}

TEST_CASE("mcp gate refusal: a string-valued error member becomes the message",
          "[mcp][gate][10831]") {
    const auto out = answer(request_with_id("3"), 401, R"({"error":"session expired"})");
    CHECK(out["error"]["message"] == "session expired");
    CHECK(out["error"]["code"] == yuzu::server::mcp::kPermissionDenied);
    CHECK(out["id"] == 3);
}
