// Registry-resident outbound connection tools (see mcp_tool_registry.hpp): the two reads, twins of
// GET /api/v1/outbound/connections[/{id}] (outbound_connection_routes.cpp). MCP has no tool that
// creates, changes, pauses or deletes a connection, and none takes or returns a credential. The
// reply is connection_projection (outbound_connection_admin.hpp): no path prefix, header name or
// has_credential. The reads come through ToolDeps closures; this file holds no store.

#include "mcp_tool_registry.hpp"

#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "mcp_jsonrpc.hpp"      // kInvalidParams, kInternalError, kTierDenied, success_response
#include "mcp_policy.hpp"       // tier_allows
#include "mcp_retry.hpp"        // kMcpStoreFaultRetryMs
#include "mcp_tool_deps.hpp"    // ToolDeps (provider closures)
#include "mcp_tool_helpers.hpp" // answer, answer_unwired, dump_replace
#include "outbound_connection_admin.hpp" // connection_projection, refusal_of

namespace yuzu::server::mcp {
namespace {

constexpr const char* kSecurable = "OutboundConnection";

constexpr const char* kListInputSchema =
    R"j({"type":"object","properties":{},"additionalProperties":false})j";
constexpr const char* kGetInputSchema =
    R"j({"type":"object","properties":{"id":{"type":"integer","minimum":1,"description":"The connection id, from list_outbound_connections"}},"required":["id"],"additionalProperties":false})j";

constexpr const char* kListOutputSchema =
    R"j({"type":"object","properties":{"connections":{"type":"array","items":{"type":"object","properties":{"id":{"type":"integer"},"slug":{"type":"string"},"paused":{"type":"boolean"},"auth_scheme":{"type":"string","enum":["none","basic","bearer_static","api_key_header"]},"origin":{"type":"string","description":"https, host and port; no path or query"},"allowed_definitions":{"type":"array","items":{"type":"object","properties":{"pack":{"type":"string"},"definition_id":{"type":"string"}},"required":["pack","definition_id"],"additionalProperties":false}}},"required":["id","slug","paused","auth_scheme","origin","allowed_definitions"],"additionalProperties":false}},"total":{"type":"integer"},"audit_persisted":{"type":"boolean","description":"Present (false) only when the audit row for this read failed to persist"}},"required":["connections","total"],"additionalProperties":false})j";
constexpr const char* kGetOutputSchema =
    R"j({"type":"object","properties":{"id":{"type":"integer"},"slug":{"type":"string"},"paused":{"type":"boolean"},"auth_scheme":{"type":"string","enum":["none","basic","bearer_static","api_key_header"]},"origin":{"type":"string","description":"https, host and port; no path or query"},"allowed_definitions":{"type":"array","items":{"type":"object","properties":{"pack":{"type":"string"},"definition_id":{"type":"string"}},"required":["pack","definition_id"],"additionalProperties":false}},"audit_persisted":{"type":"boolean","description":"Present (false) only when the audit row for this read failed to persist"}},"required":["id","slug","paused","auth_scheme","origin","allowed_definitions"],"additionalProperties":false})j";

/// The handler's own tier and RBAC checks. False = the call is answered.
bool admitted(const ToolCallContext& ctx) {
    if (!tier_allows(ctx.tier, kSecurable, "Read")) {
        (void)ctx.audit("denied", "tier does not allow this operation");
        answer(ctx,
               ctx.a4_error(kTierDenied, "MCP tier does not allow this operation", kTierRemediation,
                            -1, {}, true)); // retry-hint-exempt: the token's tier never changes
        return false;
    }
    return ctx.perm_fn(ctx.req, ctx.res, kSecurable, "Read");
}

/// A bad argument: a caller fault, with no retry hint.
void refuse_arguments(const ToolCallContext& ctx, const char* message) {
    const bool audit_ok = ctx.audit("denied", std::string{"invalid arguments: "} + message);
    answer(ctx, ctx.a4_error(kInvalidParams, message, {}, -1, {},
                             audit_ok)); // retry-hint-exempt: caller-input rejection
}

/// A store error: a missing connection is the caller's fault, everything else is transient.
void refuse_read(const ToolCallContext& ctx, outbound::ConnectionError error) {
    const auto refusal = outbound::refusal_of(error);
    const std::string reason{outbound::connection_error_name(error)};
    if (refusal.caller_fault) {
        const bool audit_ok = ctx.audit("denied", reason);
        answer(ctx, ctx.a4_error(kInvalidParams, refusal.message, {}, -1, {},
                                 audit_ok)); // retry-hint-exempt: no such connection
        return;
    }
    const bool audit_ok = ctx.audit("failure", reason);
    answer(ctx, ctx.a4_error(kInternalError, refusal.message, "retry the request",
                             /*retry_after_ms=*/kMcpStoreFaultRetryMs, {}, audit_ok));
}

/// The success row, then the result. A lost row is reported in the body.
void succeed(const ToolCallContext& ctx, nlohmann::json body, const char* schema,
             const std::string& detail) {
    if (!ctx.audit("success", detail))
        body["audit_persisted"] = false;
    answer(ctx, success_response(ctx.id, ctx.tool_result(dump_replace(body), schema)));
}

void handle_list_outbound_connections(const ToolCallContext& ctx) {
    const ToolDeps* deps = ctx.deps;
    if (deps == nullptr || !deps->outbound_list_fn) {
        answer_unwired(ctx, "service unavailable", "dependency unwired; failing closed", {},
                       "list_outbound_connections: ToolDeps or its closure unwired - "
                       "misconfigured call site; failing closed");
        return;
    }
    if (!admitted(ctx))
        return;
    if (!ctx.args.empty()) {
        refuse_arguments(ctx, "list_outbound_connections takes no arguments");
        return;
    }
    const auto list = deps->outbound_list_fn();
    if (!list) {
        refuse_read(ctx, list.error());
        return;
    }
    nlohmann::json connections = nlohmann::json::array();
    for (const auto& c : *list)
        connections.push_back(outbound::connection_projection(c));
    succeed(ctx, {{"connections", std::move(connections)}, {"total", list->size()}},
            kListOutputSchema, "returned=" + std::to_string(list->size()));
}

/// The `id` argument: the only key, a positive integer that fits int64.
std::optional<std::int64_t> id_argument(const nlohmann::json& args) {
    const auto it = args.find("id");
    if (args.size() != 1 || it == args.end() || !it->is_number_integer())
        return std::nullopt;
    if (it->is_number_unsigned()) {
        const auto v = it->get<std::uint64_t>();
        if (v < 1 || v > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
            return std::nullopt;
        return static_cast<std::int64_t>(v);
    }
    const auto v = it->get<std::int64_t>();
    if (v < 1)
        return std::nullopt;
    return v;
}

void handle_get_outbound_connection(const ToolCallContext& ctx) {
    const ToolDeps* deps = ctx.deps;
    if (deps == nullptr || !deps->outbound_get_fn) {
        answer_unwired(ctx, "service unavailable", "dependency unwired; failing closed", {},
                       "get_outbound_connection: ToolDeps or its closure unwired - misconfigured "
                       "call site; failing closed");
        return;
    }
    if (!admitted(ctx))
        return;
    const auto id = id_argument(ctx.args);
    if (!id) {
        refuse_arguments(ctx, "id must be a positive integer, and the only argument");
        return;
    }
    const auto found = deps->outbound_get_fn(*id);
    if (!found) {
        refuse_read(ctx, found.error());
        return;
    }
    succeed(ctx, outbound::connection_projection(*found), kGetOutputSchema,
            "id=" + std::to_string(*id));
}

// Positional initialisation only (no designated initialisers): the lexical CI gates
// (check-api-parity.py, check-mcp-retry-hints.py) read this slice.
constexpr ToolRecord kToolRecords[] = {
    {"list_outbound_connections",
     "List the outbound connections: each one's id, slug, paused flag, authentication scheme, "
     "origin (https, host and port) and the request definitions it allows. Read-only. No "
     "credential, path prefix or header name is returned. Connections are created and changed "
     "over REST only. Requires OutboundConnection:Read.",
     kListInputSchema, kListOutputSchema, "OutboundConnection", "Read", ServiceScopeClass::denied,
     ToolEffect::ReadOnly, true, "List outbound connections", &handle_list_outbound_connections},
    {"get_outbound_connection",
     "One outbound connection by its id (from list_outbound_connections): slug, paused flag, "
     "authentication scheme, origin (https, host and port) and the request definitions it allows. "
     "Read-only. No credential, path prefix or header name is returned, and no MCP tool creates "
     "or changes a connection. An unknown id is refused as invalid params. Nothing sends a "
     "request yet. Requires OutboundConnection:Read.",
     kGetInputSchema, kGetOutputSchema, "OutboundConnection", "Read", ServiceScopeClass::denied,
     ToolEffect::ReadOnly, true, "Get outbound connection", &handle_get_outbound_connection},
};

static_assert(records_well_formed(kToolRecords),
              "mcp_tools_outbound.cpp: a record is malformed (null field or handler, bad name, "
              "effect/operation mismatch) or two records share a name; see record_defect()");

} // namespace

std::span<const ToolRecord> outbound_tool_records() {
    return kToolRecords;
}

} // namespace yuzu::server::mcp
