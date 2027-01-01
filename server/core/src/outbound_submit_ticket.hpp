#pragma once

/// @file outbound_submit_ticket.hpp
/// The MCP side of an outbound submit that is not a tool handler: the argument parser, the
/// approval ticket's subject, and the checks the approval gate makes before it mints or consumes
/// a ticket (mcp_server.cpp calls `evaluate_submit_gate` for `submit_outbound_request`).
/// No store, no clock, no httplib: the stores and the enqueue service are reached through the
/// closures of `OutboundRequestPorts`, which server.cpp wires.
///
/// WHAT A TICKET APPROVES. It approves one submit, not the send: the request is queued after the
/// approval, and the sender sends it later, if its own checks pass. The subject an approver reads
/// names the connection id, the pack, the definition id, the lifetime, whether a caller key was
/// given, and for every variable its name and its length in bytes. It never holds a variable
/// value or the caller key. The approver sees a digest of the whole request, and the ticket binds
/// the payload digest of the enqueue service (which covers the pack version and digest, the
/// definition, the connection and the canonical variable bytes) together with the caller key and
/// the lifetime: a call whose arguments differ in any of them does not match the ticket.
///
/// CHECKS BEFORE A TICKET IS MINTED OR CONSUMED. The gate runs them on the first call and on
/// the re-call, so a refusal that is already certain does not spend an approval: the principal is
/// local, the arguments parse, the enqueue service's dry run accepts them (unknown definition,
/// bad variables, paused or unknown connection, definition not allowed, key conflict, queue full,
/// audit store not ready), and a request already stored under the caller key and the same payload
/// is answered as existing, with no ticket. The answer is advisory: the state can change before
/// the submit, which decides again. A refusal the gate makes spends no approval; one the submit
/// itself makes after the ticket is consumed does (a queue that filled meanwhile, a caller key
/// taken by a concurrent request, a connection paused meanwhile, an audit store that failed), and
/// the caller then retries with the same caller_key, which answers the stored request if one was
/// made.
///
/// LIFETIME. The lifetime of an MCP submit is counted from the creation of the approval and is
/// at most 24 hours; a larger value is refused, never reduced. The approval gate works out the
/// lifetime that remains (`remaining_ttl`) before it consumes the ticket, refuses an approval older
/// than the lifetime asked for without consuming it, and passes the remainder to the handler, which
/// queues the request with it.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include <nlohmann/json.hpp>

#include "outbound_enqueue_service.hpp"
#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_visibility.hpp" // ReadScopeFn

namespace httplib {
struct Request;
}

namespace yuzu::server::outbound {

struct BatchArguments; // outbound_submit_batch.hpp
struct BatchCaller;
struct BatchOutcome;

/// The longest lifetime an MCP submit may ask for, counted from the creation of its approval.
inline constexpr std::chrono::seconds kMcpMaxTtl{24 * 60 * 60};
static_assert(kMcpMaxTtl <= kMaxTtl, "the MCP lifetime cap must not exceed the service maximum");

/// Most variables an MCP submit may carry; the pack validator allows no more per definition.
inline constexpr std::size_t kMcpMaxVariables = 32;
/// Longest variable value an MCP submit may carry, in bytes (the pack's own bound is tighter or
/// equal per variable; this is the input-schema bound).
inline constexpr std::size_t kMcpMaxVariableValueBytes = 4096;
/// Longest pack name, definition id and variable name the input schema admits.
inline constexpr std::size_t kMcpMaxIdBytes = 128;
/// Longest variable name the ticket subject shows; a longer one is cut and marked.
inline constexpr std::size_t kSubjectNameClip = 48;

// --- the arguments --------------------------------------------------------------------------

/// The parsed arguments of `submit_outbound_request`. The caller key is mandatory on this surface;
/// the ordering key is optional and, when given, is part of what an approval covers.
struct SubmitArguments {
    std::int64_t connection_id = 0;
    std::string pack;
    std::string definition_id;
    VariableValues variables;
    std::string caller_key;
    std::optional<std::string> ordering_key;
    std::optional<std::chrono::seconds> ttl; ///< nullopt = kMcpMaxTtl
    std::optional<std::string> approval_id;  ///< control-plane: not part of the request
};

/// Why the arguments were refused. Fixed text; it never holds an argument value.
struct ArgumentFault {
    std::string_view reason;  ///< a closed token
    std::string_view message; ///< fixed text
};

/// The arguments of a tools/call, or why not. Beyond the input schema (which the approval gate
/// has already enforced for a supervised caller), this refuses an unknown key, a non-string
/// variable value, more than kMcpMaxVariables variables, a lifetime over kMcpMaxTtl, and a caller
/// key or an ordering key the request store would refuse. Never throws.
[[nodiscard]] std::expected<SubmitArguments, ArgumentFault>
parse_submit_arguments(const nlohmann::json& arguments);

/// The lifetime a submit asks for: `ttl` or kMcpMaxTtl.
[[nodiscard]] std::chrono::seconds requested_ttl(const SubmitArguments& args) noexcept;

/// What is left of the lifetime when the approval is consumed. `ticket_age` is the time since the
/// approval was created. nullopt when nothing is left (the approval outlived the lifetime).
[[nodiscard]] std::optional<std::chrono::seconds>
remaining_ttl(std::chrono::seconds requested, std::chrono::seconds ticket_age) noexcept;

/// The service request for `args`. `principal` is the submitter and the audit principal; the
/// correlation id, the token id and the approval id are shown in the audit rows only.
[[nodiscard]] SubmitRequest make_submit_request(const SubmitArguments& args,
                                                std::string_view principal,
                                                std::string_view correlation_id,
                                                std::string_view token_id,
                                                std::chrono::seconds ttl);

// --- the ticket subject ---------------------------------------------------------------------

/// First line of every subject this file builds. A stored ticket whose subject starts with it
/// belongs to this tool.
inline constexpr std::string_view kSubjectHeader = "outbound_submit v1";

[[nodiscard]] constexpr bool is_submit_subject(std::string_view stored_subject) noexcept {
    return stored_subject.starts_with(kSubjectHeader);
}

/// The subject text for `args` with the payload digest the dry run returned. One value per line;
/// control and non-ASCII bytes in any shown name are folded to '_', a name over kSubjectNameClip
/// bytes is cut and ends in "..."; no value of a variable, no caller key and no ordering key
/// appears (an ordering key shows only as `ordering_key: present`, and is bound twice: through the
/// payload digest and in the binding line). A subject without an ordering key is the same text as
/// before ordering keys existed. Deterministic:
/// the same arguments and digest give the same text, which is what the re-call is matched against.
/// nullopt when the binding digest cannot be computed (the digest provider failed).
[[nodiscard]] std::optional<std::string> build_ticket_subject(const SubmitArguments& args,
                                                              const Sha256Digest& payload_digest);

// --- the operator tools' ticket subject ------------------------------------------------------

/// First line of the subject of `cancel_outbound_request`, `resolve_outbound_request`,
/// `replay_outbound_request` and `preview_outbound_request`.
inline constexpr std::string_view kOperatorSubjectHeader = "outbound_operator v1";

/// True for the four tools whose ticket carries an operator subject.
[[nodiscard]] constexpr bool is_operator_tool(std::string_view tool_name) noexcept {
    return tool_name == "cancel_outbound_request" || tool_name == "resolve_outbound_request" ||
           tool_name == "replay_outbound_request" || tool_name == "preview_outbound_request";
}

/// The subject text of an operator tool's ticket (what an approver reads and what the ticket is
/// matched with). It shows the request id, the action (`replay` and `preview` for those tools), the
/// expected attempt number and the duplicate confirmation. `note` and `external_ref` appear only as
/// present or absent and a length in bytes; `preview_token` appears as present or absent. The
/// ticket binds the exact bytes of all three through one SHA-256 digest line, so a call that
/// changes any of them does not match (a call with another preview token is another approval). A
/// call with no preview token adds no token field to the binding and no `preview_token` line to
/// the subject.
/// `approval_id` is control-plane and is not part of the subject. Deterministic: the same arguments
/// give the same text. nullopt when `arguments` is not an object or the digest provider fails.
[[nodiscard]] std::optional<std::string>
build_operator_ticket_subject(std::string_view tool_name, const nlohmann::json& arguments);

/// `s` for display in a subject: control bytes and bytes outside ASCII become '_'; cut at `clip`
/// bytes with "..." appended.
[[nodiscard]] std::string fold_for_subject(std::string_view s, std::size_t clip);

// --- the gate -------------------------------------------------------------------------------

enum class GateCode : std::uint8_t {
    InvalidParams,    ///< a caller fault: the arguments, or the request they describe, are refused
    PermissionDenied, ///< a refusal no retry changes (a federated principal)
    Internal,         ///< a store or service fault: transient when `retry_after_ms` is set
};

/// A refusal before a ticket is minted or consumed. `message` and `remediation` are fixed text.
struct GateRefusal {
    GateCode code = GateCode::Internal;
    std::string reason;
    std::string message;
    std::string remediation;
    std::int64_t retry_after_ms = -1; ///< < 0: none
    bool caller_fault = true;         ///< audit result "denied" (true) or "failure" (false)
};

/// The gate's answer to a refused request and to refused arguments. Shared with the batch gate.
[[nodiscard]] GateRefusal refusal_for(RequestError error);
[[nodiscard]] GateRefusal refusal_for(const ArgumentFault& fault);

/// The call may go on to the ticket. `subject` is the text the ticket is minted and matched with.
struct GateProceed {
    std::string subject;
};

/// The caller key was used before for this payload: the call is answered with the stored request
/// and no ticket is minted or consumed.
struct GateExisting {
    std::string request_id;
    RequestState state = RequestState::Pending;
};

using GateResult = std::variant<GateProceed, GateExisting, GateRefusal>;

/// The service and store seams of the MCP tools, wired in server.cpp (unset members mean "not
/// wired"; every user answers an internal error and never an empty result).
struct OutboundRequestPorts {
    /// OutboundEnqueueService::dry_run for `request`.
    using DryRunFn = std::function<std::expected<DryRunResult, RequestError>(const SubmitRequest&)>;
    /// OutboundEnqueueService::submit.
    using SubmitFn = std::function<std::expected<Accepted, RequestError>(const SubmitRequest&)>;
    /// OutboundRequestStore::list, limited to `scope`. The page it returns holds no variables.
    using ListFn = std::function<std::expected<ListPage, RequestError>(
        const RequestReadScope&, const ListFilter&, const std::optional<ListCursor>&,
        std::size_t limit)>;
    /// OutboundRequestStore::get without variables, limited to `scope`.
    using GetFn = std::function<std::expected<RequestRecord, RequestError>(
        std::string_view id, const RequestReadScope&)>;
    /// The slug of a connection, for a read; nullopt when it cannot be found.
    using ConnectionSlugFn = std::function<std::optional<std::string>(std::int64_t connection_id)>;

    /// The attribution of the MCP request, for the submit audit rows. Unset = none recorded.
    using AttributionFn = std::function<SubmitAttribution(const httplib::Request&)>;

    /// OutboundEnqueueService::room_for.
    using BatchRoomFn = std::function<std::expected<bool, RequestError>(
        std::string_view submitter, std::int64_t body_bytes, std::int64_t requests)>;
    /// run_batch over the enqueue service (outbound_submit_batch.hpp). The REST route has the same.
    using BatchFn = std::function<BatchOutcome(const BatchArguments&, std::chrono::seconds ttl,
                                               const BatchCaller&)>;

    DryRunFn dry_run;
    SubmitFn submit;
    BatchRoomFn batch_room;
    BatchFn submit_batch;
    std::function<bool()> stopping; ///< true once the server is stopping; read by the batch gate
    AttributionFn attribution;
    ListFn list;
    GetFn get;
    /// The scope of a read (outbound_request_visibility.hpp): the one resolver the REST reads use.
    /// `list` and `get` are called only with a scope it gave.
    ReadScopeFn read_scope;
    ConnectionSlugFn connection_slug;
};

/// The checks the approval gate makes for `submit_outbound_request` before it mints or consumes
/// a ticket (see the file comment). `principal` is the session's stable principal id. Pure apart
/// from the dry run the port performs; never throws.
[[nodiscard]] GateResult evaluate_submit_gate(const nlohmann::json& arguments,
                                              std::string_view principal,
                                              const OutboundRequestPorts& ports) noexcept;

/// The typed output schema of `submit_outbound_request`. Declared here because two places answer
/// with it: the tool handler (mcp_tools_outbound.cpp) and the approval gate (mcp_server.cpp), which
/// answers a call whose caller key is already stored without minting a ticket.
inline constexpr const char* kMcpSubmitOutputSchema =
    R"j({"type":"object","properties":{"request_id":{"type":"string","description":"The id of the queued request, for get_outbound_request"},"state":{"type":"string","enum":["pending","sending","retry_wait","needs_resolution","delivered","dead","cancelled","expired","abandoned"],"description":"The state when the call was answered; pending for a new request"},"existing":{"type":"boolean","description":"True when the same caller_key and payload had been queued before: nothing new was queued"},"audit_persisted":{"type":"boolean","description":"Present (false) only when an audit row for this call failed to persist"}},"required":["request_id","state","existing"],"additionalProperties":false})j";

/// The answer to a re-call whose ticket belongs to this tool and this principal but whose subject
/// differs from the one the arguments give now: the arguments changed after the approval was
/// requested. The ticket is not consumed.
inline constexpr std::string_view kDigestMismatchReason = "request_changed";
inline constexpr std::string_view kDigestMismatchMessage =
    "the request differs from the one that was approved";
inline constexpr std::string_view kDigestMismatchRemediation =
    "the approval was not consumed but does not match these arguments; call again with exactly "
    "the arguments of the first call, or call without approval_id to request a new approval";

// --- who may approve ------------------------------------------------------------------------

/// An approval ticket of `definition_id` may be decided only by a caller who also holds
/// `securable:operation`. One row per definition; approval_routes.cpp (the decision) and the
/// approvals page (the `data-can-decide` hint of each row) both read this table, so they cannot
/// disagree. The ticket of an MCP tool has the definition id `mcp.<tool>`.
struct ApproverPermission {
    std::string_view definition_id;
    std::string_view securable;
    std::string_view operation;
};

inline constexpr ApproverPermission kApproverPermissions[] = {
    {"mcp.submit_outbound_request", "OutboundRequest", "Execute"},
    {"mcp.submit_outbound_request_batch", "OutboundRequest", "Execute"},
    {"mcp.cancel_outbound_request", "OutboundRequest", "Write"},
    {"mcp.resolve_outbound_request", "OutboundRequest", "Write"},
    {"mcp.replay_outbound_request", "OutboundRequest", "Write"},
    {"mcp.preview_outbound_request", "OutboundRequest", "Write"},
    // The Guardian Baseline lifecycle tools: the approver of a fleet-wide deploy or delete holds
    // the permission the call itself needs, so a ticket cannot be decided by someone who could
    // not have made the call.
    {"mcp.deploy_guardian_baseline", "GuaranteedState", "Push"},
    {"mcp.delete_guardian_baseline", "GuaranteedState", "Delete"},
};

/// The row of `definition_id`, or nullptr when a ticket of it needs no permission beyond
/// Approval:Approve.
[[nodiscard]] constexpr const ApproverPermission*
approver_permission_for(std::string_view definition_id) noexcept {
    for (const auto& row : kApproverPermissions)
        if (row.definition_id == definition_id)
            return &row;
    return nullptr;
}

/// The remediation of the approval-required answer of `deploy_guardian_baseline` and
/// `delete_guardian_baseline`: who may approve and what the approval covers.
inline constexpr std::string_view kBaselineDeployApproverRemediation =
    "a second administrator must approve this approval_id (see status_url), with MFA; the approver "
    "needs GuaranteedState:Push, and the person who made the call cannot approve it. The approval "
    "covers deploying this Baseline with exactly the member Guards, enforcement modes and Guard "
    "definitions shown in the request (member_state_sha256, the enforcing, observing and "
    "dropped_enforcing counts, and for a redeploy the members it drops); if a member, a mode or a "
    "member Guard's definition changes before the call is repeated, a new approval is needed. Then call again with the SAME arguments "
    "plus approval_id. A call without approval_id returns the pending approval for the same "
    "arguments, or mints a new one";
inline constexpr std::string_view kBaselineDeleteApproverRemediation =
    "a second administrator must approve this approval_id (see status_url), with MFA; the approver "
    "needs GuaranteedState:Delete, and the person who made the call cannot approve it. The approval "
    "covers deleting this one Baseline as the request shows it (its lifecycle, draft or deployed, "
    "and its version) with these arguments; if the Baseline is deployed or edited before the call "
    "is repeated, a new approval is needed. Then call again with the SAME "
    "arguments plus approval_id. A call without approval_id returns the pending approval for the "
    "same arguments, or mints a new one";

/// The remediation of the approval-required answer of this tool: it says who may approve.
inline constexpr std::string_view kApproverRemediation =
    "a second administrator must approve this approval_id (see status_url), with MFA; the approver "
    "needs "
    "OutboundRequest:Execute, and the person who made the call cannot approve it. The approval "
    "approves the submit, not the send. A call without approval_id returns the pending approval "
    "for the same arguments, or mints a new one";

} // namespace yuzu::server::outbound
