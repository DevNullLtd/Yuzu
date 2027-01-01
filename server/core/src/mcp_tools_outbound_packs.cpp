// Registry-resident outbound pack tools (see mcp_tool_registry.hpp).
//
// list_outbound_packs and get_outbound_pack, the twins of GET /api/v1/outbound/packs and GET
// /api/v1/outbound/packs/{id} (outbound_pack_routes.cpp). Both are OutboundPack:Read and read-only.
// They answer pack_list_view and pack_view with PackAudience::Mcp (outbound_pack_admin.hpp), the
// same fields as REST except `recorded_by`, `source_ref` and the path of each definition, which
// the answer names in `omitted_fields`. The exact bytes of a version have no MCP twin: the REST
// content route gives them. Importing a pack has no MCP tool: the REST import refuses an MCP token
// and takes an administrator's own REST session or plain API token. A stored version is a record,
// shipped or imported; requests are sent from the server's own copy of a shipped pack, and no
// request uses an imported one. No connection accepts the definition ids of an imported pack.
// The tools come through the ToolDeps closure `outbound_pack_reads`; this file holds no store.

#include "mcp_tool_registry.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <nlohmann/json.hpp>

#include "mcp_jsonrpc.hpp"      // kInvalidParams, kInternalError, kTierDenied, success_response
#include "mcp_policy.hpp"       // tier_allows
#include "mcp_retry.hpp"        // kMcpStoreFaultRetryMs
#include "mcp_tool_deps.hpp"    // ToolDeps (provider closures)
#include "mcp_tool_helpers.hpp" // answer, answer_unwired, dump_replace
#include "outbound_pack_admin.hpp"

namespace yuzu::server::mcp {
namespace {

constexpr const char* kListInputSchema =
    R"j({"type":"object","properties":{},"additionalProperties":false})j";
constexpr const char* kGetInputSchema =
    R"j({"type":"object","properties":{"id":{"type":"integer","minimum":1,"maximum":9223372036854775807,"description":"The stored version's id, from list_outbound_packs"}},"required":["id"],"additionalProperties":false})j";

constexpr const char* kListOutputSchema =
    R"j({"type":"object","properties":{"packs":{"type":"array","items":{"type":"object","properties":{"id":{"type":"integer","minimum":1},"source":{"type":"string","enum":["shipped","imported"],"description":"Where the version came from: shipped with this server, or imported as a file by an administrator"},"source_note":{"type":"string","enum":["shipped with this server's packs","imported, not checked by Yuzu"],"description":"The same, in words. An imported version is the file as given, whose pack parser accepted its shape; Yuzu has not checked that its contents are true, and no request uses it"},"name":{"type":"string"},"version":{"type":"integer"},"pack_format":{"type":"integer"},"registry_version":{"type":"integer"},"digest":{"type":"string","description":"The digest as stored, in hex. The list does not compare it with the bytes; get_outbound_pack does"},"size_bytes":{"type":"integer"},"definition_count":{"type":"integer"},"recorded_build":{"type":"string","description":"The server build that first recorded the version in this database"},"recorded_at":{"type":"string","description":"When this database first recorded the version, in UTC, as 2026-12-30T21:04:05Z"}},"required":["id","source","source_note","name","version","pack_format","registry_version","digest","size_bytes","definition_count","recorded_build","recorded_at"],"additionalProperties":false}},"total":{"type":"integer","description":"Every stored version"},"truncated":{"type":"boolean","description":"True when more versions are stored than packs holds (at most 1000, newest first)"},"omitted_fields":{"type":"array","items":{"type":"string"},"description":"The fields this answer leaves out; the REST route shows them"},"audit_persisted":{"type":"boolean","description":"Present (false) only when the audit row for this read failed to persist"}},"required":["packs","total","truncated","omitted_fields"],"additionalProperties":false})j";
constexpr const char* kGetOutputSchema =
    R"j({"type":"object","properties":{"id":{"type":"integer","minimum":1},"source":{"type":"string","enum":["shipped","imported"],"description":"Where the version came from: shipped with this server, or imported as a file by an administrator"},"source_note":{"type":"string","enum":["shipped with this server's packs","imported, not checked by Yuzu"],"description":"The same, in words. An imported version is the file as given, whose pack parser accepted its shape; Yuzu has not checked that its contents are true, and no request uses it"},"name":{"type":"string"},"version":{"type":"integer"},"pack_format":{"type":"integer"},"registry_version":{"type":"integer"},"digest":{"type":"string","description":"SHA-256 of the stored bytes, in hex; checked against the bytes before the answer"},"size_bytes":{"type":"integer"},"definition_count":{"type":"integer"},"recorded_build":{"type":"string","description":"The server build that first recorded the version in this database"},"recorded_at":{"type":"string","description":"When this database first recorded the version, in UTC, as 2026-12-30T21:04:05Z"},"readable":{"type":"boolean","description":"False when the stored bytes do not parse as a pack; the definitions then come from the stored rows alone"},"fault":{"type":["object","null"],"description":"Null when readable; otherwise why the bytes do not parse","properties":{"code":{"type":"string"},"where":{"type":"string"}},"required":["code","where"],"additionalProperties":false},"definitions":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"effect":{"type":"string","enum":["read","mutation"]},"guarantee_class":{"type":"string","enum":["","receiver_dedup","none","probe_reconcile"],"description":"Empty when the definition declares none"},"method":{"type":["string","null"],"description":"Null when the bytes do not parse"},"variables":{"type":["array","null"],"description":"Null when the bytes do not parse","items":{"type":"object","properties":{"name":{"type":"string"},"type":{"type":"string"},"data_class":{"type":"string"}},"required":["name","type","data_class"],"additionalProperties":false}}},"required":["id","effect","guarantee_class","method","variables"],"additionalProperties":false}},"omitted_fields":{"type":"array","items":{"type":"string"},"description":"The fields this answer leaves out; the REST route shows them"},"audit_persisted":{"type":"boolean","description":"Present (false) only when the audit row for this read failed to persist"}},"required":["id","source","source_note","name","version","pack_format","registry_version","digest","size_bytes","definition_count","recorded_build","recorded_at","readable","fault","definitions","omitted_fields"],"additionalProperties":false})j";

/// The handler's own tier and RBAC checks. False = the call is answered.
bool admitted(const ToolCallContext& ctx) {
    if (!tier_allows(ctx.tier, "OutboundPack", "Read")) {
        const bool audit_ok = ctx.audit("denied", "tier does not allow this operation");
        answer(ctx, ctx.a4_error(kTierDenied, "MCP tier does not allow this operation",
                                 kTierRemediation, -1, {},
                                 audit_ok)); // retry-hint-exempt: the token's tier never changes
        return false;
    }
    return ctx.perm_fn(ctx.req, ctx.res, "OutboundPack", "Read");
}

/// A bad argument: a caller fault, with no retry hint.
void refuse_arguments(const ToolCallContext& ctx, std::string_view message) {
    const bool audit_ok = ctx.audit("denied", "invalid arguments: " + std::string{message});
    answer(ctx, ctx.a4_error(kInvalidParams, message, {}, -1, {},
                             audit_ok)); // retry-hint-exempt: caller-input rejection
}

/// A refused read: an unknown id is the caller's fault; a damaged version cannot be cured by
/// waiting; a store fault carries the retry time.
void refuse_read(const ToolCallContext& ctx, outbound::PackReadError error) {
    const auto refusal = outbound::pack_read_refusal_of(error);
    const bool audit_ok = ctx.audit(refusal.caller_fault ? "denied" : "failure",
                                    "reason=" + std::string{outbound::pack_read_error_name(error)});
    if (refusal.caller_fault) {
        answer(ctx, ctx.a4_error(kInvalidParams, refusal.message, {}, -1, {},
                                 audit_ok)); // retry-hint-exempt: no such version
        return;
    }
    answer(ctx, ctx.a4_error(kInternalError, refusal.message,
                             refusal.retryable ? "retry the request" : "",
                             refusal.retryable ? kMcpStoreFaultRetryMs : -1, {}, audit_ok));
}

/// The success row, then the result. A lost row is reported in the body.
void succeed(const ToolCallContext& ctx, nlohmann::json body, const char* schema,
             const std::string& detail) {
    if (!ctx.audit("success", detail))
        body["audit_persisted"] = false;
    answer(ctx, success_response(ctx.id, ctx.tool_result(dump_replace(body), schema)));
}

/// The `id` argument: the only key, a positive integer. A value above the largest int64 reads as
/// a negative one here, so it is refused with every other value below 1.
std::optional<std::int64_t> id_argument(const nlohmann::json& args) {
    const auto it = args.find("id");
    if (args.size() != 1 || it == args.end() || !it->is_number_integer())
        return std::nullopt;
    const auto id = it->get<std::int64_t>();
    return id >= 1 ? std::optional{id} : std::nullopt;
}

void handle_list_outbound_packs(const ToolCallContext& ctx) {
    const ToolDeps* deps = ctx.deps;
    if (deps == nullptr || !deps->outbound_pack_reads.list) {
        answer_unwired(ctx, "service unavailable", "dependency unwired; failing closed", {},
                       "list_outbound_packs: ToolDeps or its closure unwired - misconfigured "
                       "call site; failing closed");
        return;
    }
    if (!admitted(ctx))
        return;
    if (!ctx.args.empty()) {
        refuse_arguments(ctx, "list_outbound_packs takes no arguments");
        return;
    }
    const auto list = deps->outbound_pack_reads.list();
    if (!list) {
        refuse_read(ctx, list.error());
        return;
    }
    succeed(ctx, outbound::pack_list_view(*list, outbound::PackAudience::Mcp), kListOutputSchema,
            "returned=" + std::to_string(list->packs.size()) +
                " total=" + std::to_string(list->total));
}

void handle_get_outbound_pack(const ToolCallContext& ctx) {
    const ToolDeps* deps = ctx.deps;
    if (deps == nullptr || !deps->outbound_pack_reads.get) {
        answer_unwired(ctx, "service unavailable", "dependency unwired; failing closed", {},
                       "get_outbound_pack: ToolDeps or its closure unwired - misconfigured call "
                       "site; failing closed");
        return;
    }
    if (!admitted(ctx))
        return;
    const auto id = id_argument(ctx.args);
    if (!id) {
        refuse_arguments(ctx, "id must be a positive integer, and the only argument");
        return;
    }
    const auto found = deps->outbound_pack_reads.get(*id);
    if (!found) {
        refuse_read(ctx, found.error());
        return;
    }
    auto view = outbound::pack_view(*found, outbound::PackAudience::Mcp);
    if (!view) {
        refuse_read(ctx, view.error());
        return;
    }
    succeed(ctx, std::move(*view), kGetOutputSchema, "id=" + std::to_string(*id));
}

constexpr ToolRecord kToolRecords[] = {
    {"list_outbound_packs",
     "List the stored versions of outbound request packs, newest first, at most 1000, as a "
     "snapshot read at call time. Use it to find the name of a shipped pack and the definition ids "
     "that a connection's allowed list takes, then call get_outbound_pack with the id for the "
     "definitions. Each version has id, source (shipped with this server, or imported as a file "
     "by an administrator), source_note (the same in words: an imported version is \"imported, not "
     "checked by Yuzu\"), name, "
     "version, pack_format, registry_version, digest, size_bytes, definition_count, recorded_build "
     "and recorded_at. The digest is as stored: this list does not compare it with the bytes, "
     "get_outbound_pack does. recorded_build and recorded_at are the build and the time at which "
     "this database first recorded the version. An answer that is not an error is not proof that a "
     "row is unaltered. total is every stored version, truncated is true when more are stored "
     "than listed, and an empty list means that this read found no stored version: a server that "
     "started has recorded its shipped packs, so an empty list is itself a sign to check the "
     "database. Requests are sent from the server's own copy of a shipped pack, not the stored "
     "one, and no request uses an imported pack. An imported pack cannot be used: no connection's "
     "allowed list accepts its definition ids. "
     "Read-only. Left out: recorded_by and source_ref "
     "(omitted_fields names them; the REST route GET /api/v1/outbound/packs shows both). Takes no "
     "arguments. A store fault is an internal error that carries retry_after_ms; a stored row that "
     "is not what the store writes is an internal error with no retry hint. Requires "
     "OutboundPack:Read.",
     kListInputSchema, kListOutputSchema, "OutboundPack", "Read", ServiceScopeClass::denied,
     ToolEffect::ReadOnly, true, "List outbound packs", &handle_list_outbound_packs},
    {"get_outbound_pack",
     "One stored version of an outbound request pack by its id (from list_outbound_packs), as a "
     "snapshot read at call time: the fields of the list, readable (whether the stored bytes parse "
     "as a pack), fault (a code and a place, when they do not) and the definitions, each with id, "
     "effect, guarantee_class, method and variables (name, type, data_class). For a shipped pack, "
     "the pack name and the definition ids are what a connection's allowed list takes; "
     "list_outbound_connections shows what each connection allows. An imported pack cannot be "
     "used: no connection's allowed list accepts its definition ids. The digest is checked against "
     "the stored bytes before the "
     "answer. When the bytes do not parse, the definitions come from the stored rows alone and "
     "method and variables are null. recorded_build and recorded_at are the build and the time at "
     "which this database first recorded the version. An answer that is not an error is not proof "
     "that the row is unaltered. Read-only. Requests are sent from the server's own copy of a "
     "shipped pack, not the stored one, and no request uses an imported pack; an imported "
     "version is \"imported, not checked by Yuzu\", and its free text is not in this answer. "
     "Left out: recorded_by, "
     "source_ref and each definition's path (omitted_fields names them) and the stored bytes; the "
     "REST routes GET /api/v1/outbound/packs/{id} and GET /api/v1/outbound/packs/{id}/content "
     "give them. An unknown id is refused as invalid params with no retry hint. A damaged version "
     "(its bytes, its stored columns or its definition rows do not match what was recorded) is an "
     "internal error with no retry hint; a store fault carries retry_after_ms 5000. Requires "
     "OutboundPack:Read.",
     kGetInputSchema, kGetOutputSchema, "OutboundPack", "Read", ServiceScopeClass::denied,
     ToolEffect::ReadOnly, true, "Get outbound pack", &handle_get_outbound_pack},
};

static_assert(records_well_formed(kToolRecords),
              "mcp_tools_outbound_packs.cpp: a record is malformed (null field or handler, bad "
              "name, effect/operation mismatch) or two records share a name; see record_defect()");

} // namespace

std::span<const ToolRecord> outbound_packs_tool_records() {
    return kToolRecords;
}

} // namespace yuzu::server::mcp
