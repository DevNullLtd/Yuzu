#include "mcp_instruction_execute.hpp"

#include "command_capability.hpp" // parameter_key_well_formed (sg10, UP-1)

#include "dispatch_denial_text.hpp"
#include "dispatch_target_shape.hpp"
#include "mcp_jsonrpc.hpp" // kInvalidParams / kInternalError / kPermissionDenied / kTierDenied

#include <format>
#include <optional>
#include <string>

namespace yuzu::server::mcp::instruction_definition {

using instruction_execute::Dispatched;
using instruction_execute::Outcome;
using instruction_execute::PendingApproval;
using instruction_execute::Refusal;
using instruction_execute::RefusalKind;
using instruction_execute::ZeroReach;

std::optional<BoundViolation> check_args(const nlohmann::json& args) {
    // definition_id: required, a non-empty bounded string. Absent, non-string and empty are all
    // `ident_empty` (the schema marks it required, but its served literal puts no floor on it).
    if (!args.contains("definition_id") || !args["definition_id"].is_string() ||
        args["definition_id"].get_ref<const std::string&>().empty())
        return BoundViolation{"ident_empty",
                              "definition_id is required and must be a non-empty string"};
    if (args["definition_id"].get_ref<const std::string&>().size() > kDefinitionIdMaxLen)
        return BoundViolation{"ident_len", std::format("definition_id must be at most {} bytes",
                                                       kDefinitionIdMaxLen)};

    if (args.contains("params") && args["params"].is_object()) {
        const auto& p = args["params"];
        if (p.size() > kExecInstrParamCountMax)
            return BoundViolation{"param_count", std::format("params must have at most {} keys",
                                                             kExecInstrParamCountMax)};
        if (auto bad = yuzu::server::check_params_key_shape(p))
            return bad;
        for (const auto& [k, v] : p.items()) {
            if (k.size() > kExecInstrParamKeyMaxLen)
                return BoundViolation{"param_key_len", std::format("a params key exceeds {} bytes",
                                                                   kExecInstrParamKeyMaxLen)};
            // What the dispatch will actually carry: a non-string value is dumped to text.
            const std::size_t vlen =
                v.is_string() ? v.get_ref<const std::string&>().size() : v.dump().size();
            if (vlen > kExecInstrParamValueMaxLen)
                return BoundViolation{"param_value_len",
                                      std::format("a params value exceeds {} bytes",
                                                  kExecInstrParamValueMaxLen)};
        }
    }
    if (args.contains("scope") && args["scope"].is_string() &&
        args["scope"].get_ref<const std::string&>().size() > kExecInstrScopeMaxLen)
        return BoundViolation{"scope_len", std::format("scope must be at most {} bytes",
                                                       kExecInstrScopeMaxLen)};
    if (args.contains("agent_ids") && args["agent_ids"].is_array()) {
        const auto& a = args["agent_ids"];
        if (a.size() > kExecInstrAgentIdsMaxItems)
            return BoundViolation{"agent_ids_count",
                                  std::format("agent_ids must have at most {} entries",
                                              kExecInstrAgentIdsMaxItems)};
        for (const auto& v : a) {
            if (v.is_string() && v.get_ref<const std::string&>().size() > kExecInstrIdentMaxLen)
                return BoundViolation{"agent_id_len",
                                      std::format("an agent_ids entry exceeds {} bytes",
                                                  kExecInstrIdentMaxLen)};
        }
    }
    // Targeting type / supplied-but-empty / agent_ids+scope conflict: the one shared function.
    return yuzu::server::check_targeting_shape(args);
}

nlohmann::json core_body(const nlohmann::json& args) {
    nlohmann::json body = nlohmann::json::object();
    for (const char* key : {"agent_ids", "scope", "params"}) {
        if (args.contains(key))
            body[key] = args[key];
    }
    return body;
}

namespace {

std::string error_data(const std::string& cid, const std::optional<int>& retry,
                       const std::string& reason, const std::string& remediation, bool audit_dropped,
                       const Refusal* refusal = nullptr) {
    nlohmann::json d{{"correlation_id", cid},
                     {"retry_after_ms", retry ? nlohmann::json(*retry) : nlohmann::json(nullptr)},
                     {"remediation", remediation.empty() ? nlohmann::json(nullptr)
                                                         : nlohmann::json(remediation)}};
    if (!reason.empty())
        d["reason"] = reason;
    // A dispatch that threw: the row it left running and the accepted send count, as typed
    // fields (the REST twin and POST /api/v1/commands carry the same two).
    if (refusal != nullptr && refusal->kind == RefusalKind::kDispatchFailed) {
        d["execution_id"] = refusal->execution_id;
        if (refusal->agents_sent > 0)
            d["agents_sent"] = refusal->agents_sent;
    }
    if (audit_dropped)
        d["audit_persisted"] = false;
    return d.dump();
}

} // namespace

Rendered render_refusal(const Refusal& r, bool audit_dropped, const std::string& cid) {
    Rendered out;
    out.is_error = true;
    std::string message = r.message;
    std::string remediation = r.remediation;
    switch (r.kind) {
    case RefusalKind::kNotFound:
    case RefusalKind::kBadRequest:
    case RefusalKind::kNoVisibleTarget:
        out.code = kInvalidParams;
        break;
    case RefusalKind::kApprovalCapReached:
        out.code = kTierDenied;
        break;
    case RefusalKind::kPermissionRevoked: // no denial to describe: never dereference r.denial
        out.code = kPermissionDenied;
        break;
    case RefusalKind::kDispatchDenied: {
        const auto& d = *r.denial;
        const auto text = describe_dispatch_denial(d.reason, r.plugin, r.action, d, DenialSurface::kMcp);
        message = text.message;
        remediation = text.remediation;
        if (d.reason == yuzu::server::detail::DispatchDenialReason::ApprovalRequired) {
            // The shared wording advises a supervised token's ticket flow, which is FALSE here:
            // this tool never stamps Ticket provenance (sec-F1), so no ticket can lift the
            // pair's gate. Permanent: retry_after_ms stays null.
            message = "approval required for " + r.plugin + "." + r.action +
                      ": this definition's action is gated (admin or approval) and "
                      "execute_instruction_definition does not accept an approval ticket for a "
                      "gated action";
            remediation = "this call cannot succeed for this caller and retrying will not help; "
                          "dispatch as an administrator, or ask an administrator to run it or to "
                          "change the definition to a non-gated action";
        }
        switch (text.cls) {
        case DispatchDenialClass::kInvalidParams:
            out.code = kInvalidParams;
            break;
        case DispatchDenialClass::kPermissionDenied:
            out.code = kPermissionDenied;
            break;
        case DispatchDenialClass::kInternal:
            out.code = kInternalError;
            break;
        }
        break;
    }
    case RefusalKind::kStoreUnavailable:
    case RefusalKind::kSchemaInvalid:
    case RefusalKind::kApprovalUnavailable:
    case RefusalKind::kApprovalQueueFull:
    case RefusalKind::kApprovalSubmitFailed:
    case RefusalKind::kClassifierUnavailable:
    case RefusalKind::kMisconfigured:
    case RefusalKind::kAuditUnavailable:
    case RefusalKind::kDispatchFailed:
        out.code = kInternalError;
        break;
    }
    out.message = message;
    out.data_json = error_data(cid, r.retry_after_ms, r.reason, remediation, audit_dropped, &r);
    return out;
}

Rendered render_pending(const PendingApproval& p, bool audit_dropped) {
    Rendered out;
    nlohmann::json j{{"status", "pending_approval"},
                     {"approval_id", p.approval_id},
                     {"approval_mode", p.approval_mode},
                     {"definition_id", p.definition_id}};
    if (audit_dropped)
        j["audit_persisted"] = false;
    out.payload_json = j.dump();
    return out;
}

Rendered render_outcome(const Outcome& o, const std::string& cid) {
    if (const auto* r = std::get_if<Refusal>(&o.result))
        return render_refusal(*r, o.audit_dropped, cid);
    if (const auto* p = std::get_if<PendingApproval>(&o.result))
        return render_pending(*p, o.audit_dropped);
    Rendered out;
    if (const auto* z = std::get_if<ZeroReach>(&o.result)) {
        // The status stays `dispatch_denied` for every denial; a refusal that is not a permission
        // verdict (ADR-3011: an unknown secret reference, a failed secret read) also names its own
        // `reason`, takes the shared remediation in its message, and a failed read is retryable.
        bool retry = zero_reach_retryable(z->cause);
        std::string message = z->message;
        std::optional<std::string> reason;
        if (z->cause == ZeroReachCause::Denied && z->denial) {
            const auto d = zero_reach_denial(z->denial->reason);
            retry = d.retryable;
            if (!is_grant_verdict(z->denial->reason)) {
                reason = std::string(d.token);
                if (!z->remediation.empty())
                    message += ". " + z->remediation;
            }
        }
        nlohmann::json j{{"status", std::string(zero_reach_token(z->cause))},
                         {"command_id", z->command_id},
                         {"execution_id", z->execution_id},
                         {"agents_reached", 0},
                         {"definition_id", z->definition_id},
                         {"plugin", z->plugin},
                         {"action", z->action},
                         {"message", message},
                         {"retry_after_ms", retry ? nlohmann::json(kRetryableDenialRetryAfterMs)
                                : nlohmann::json(nullptr)},
                         {"agents_quarantined", z->agents_quarantined},
                         {"agents_unknown_plugin", z->agents_unknown_plugin},
                         {"agents_kill_switched_os", z->agents_kill_switched_os}};
        if (reason)
            j["reason"] = *reason;
        if (o.audit_dropped)
            j["audit_persisted"] = false;
        out.payload_json = j.dump();
        return out;
    }
    const auto& d = std::get<Dispatched>(o.result);
    nlohmann::json j{{"command_id", d.command_id},
                     {"execution_id", d.execution_id},
                     {"agents_reached", d.agents_reached},
                     {"definition_id", d.definition_id},
                     {"plugin", d.plugin},
                     {"action", d.action}};
    if (o.audit_dropped)
        j["audit_persisted"] = false;
    out.payload_json = j.dump();
    return out;
}

std::optional<Rendered> render_unless_plan(const instruction_execute::PrepareOutcome& p,
                                           const std::string& cid) {
    if (const auto* r = std::get_if<Refusal>(&p.result))
        return render_refusal(*r, p.audit_dropped, cid);
    if (const auto* pa = std::get_if<PendingApproval>(&p.result))
        return render_pending(*pa, p.audit_dropped);
    return std::nullopt;
}

} // namespace yuzu::server::mcp::instruction_definition
