#pragma once

/// @file mcp_gate_refusal.hpp
///
/// The one place a REST-shaped gate refusal becomes a JSON-RPC error on `/mcp/v1/`.
/// Every gate (authentication, permission, list read, fleet read, service scope) writes
/// REST's A4 envelope into the response and returns; the MCP handlers answer that response
/// as JSON-RPC instead. `gate_refusal_as_jsonrpc` is the pure rewrite.

#include "mcp_jsonrpc.hpp"
#include "rest_a4_envelope.hpp" // detail::make_correlation_id

#include <nlohmann/json.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace yuzu::server::mcp {

/// The JSON-RPC code for the status a gate refused with: a refusal of the caller is
/// kPermissionDenied, a rate limit is kMcpRateLimited, and anything else (the gate could not
/// decide) is kInternalError.
constexpr int gate_refusal_code(int http_status) noexcept {
    switch (http_status) {
    case 401:
    case 403:
        return kPermissionDenied;
    case 429:
        return kMcpRateLimited;
    default:
        return kInternalError;
    }
}

/// A refusal a gate wrote as REST's A4 envelope, as the JSON-RPC error of the MCP request it
/// answers: the request's own id, `error.data` carrying the correlation id, the gate's own
/// nullable `retry_after_ms` and any remediation, permission or reason it named. The HTTP status
/// the gate set is the caller's to keep. Returns nullopt for a response that is not a REST gate
/// refusal and so stays as written: a status below 400, a body that is not a JSON object with an
/// `error` member (empty, streamed, plain text), and a body that is already JSON-RPC.
inline std::optional<std::string> gate_refusal_as_jsonrpc(std::string_view request_body,
                                                          int http_status,
                                                          std::string_view rest_body,
                                                          std::string_view header_cid) {
    if (http_status < 400)
        return std::nullopt;
    const auto rest = nlohmann::json::parse(rest_body, nullptr, /*allow_exceptions=*/false);
    if (!rest.is_object() || !rest.contains("error") || rest.contains("jsonrpc"))
        return std::nullopt;

    // The id comes from the same depth-guarded parse every MCP request goes through, so it is
    // echoed verbatim (integer, string or fractional); a body that does not parse, or has no
    // id, answers null.
    nlohmann::json id = nullptr;
    if (const auto request = parse_request(request_body); request && request->id)
        id = *request->id;
    const nlohmann::json empty = nlohmann::json::object();
    const auto& err = rest["error"].is_object() ? rest["error"] : empty;
    const auto text = [&](const char* key) -> std::string {
        const auto it = err.find(key);
        return it != err.end() && it->is_string() ? it->get<std::string>() : std::string();
    };
    std::string cid = text("correlation_id");
    if (cid.empty())
        cid = std::string(header_cid);
    if (cid.empty())
        cid = yuzu::server::detail::make_correlation_id();
    nlohmann::json data = {{"correlation_id", cid}, {"retry_after_ms", nullptr}};
    if (const auto it = err.find("retry_after_ms"); it != err.end() && it->is_number_integer())
        data["retry_after_ms"] = *it;
    for (const char* key : {"remediation", "permission", "reason"})
        if (const auto value = text(key); !value.empty())
            data[key] = value;
    std::string message =
        rest["error"].is_string() ? rest["error"].get<std::string>() : text("message");
    if (message.empty())
        message = http_status == 401 ? "unauthorized"
                  : http_status == 403 ? "permission denied"
                                       : "authorization unavailable";
    return error_response(id, gate_refusal_code(http_status), message, data.dump());
}

} // namespace yuzu::server::mcp
