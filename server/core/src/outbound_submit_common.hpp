#pragma once

/// @file outbound_submit_common.hpp
/// What the submit and read surfaces of outbound requests share between their transports
/// (outbound_request_routes.hpp for REST, mcp_tools_outbound.cpp and outbound_submit_ticket.hpp for
/// MCP): the one federated-principal rule, the fixed retry hints, the reason tokens a surface adds
/// to the ones the enqueue service refuses with, and the answer each refusal gives. Pure: no I/O,
/// no store, no clock, and no httplib or JSON header, so any transport may include it.
///
/// FEDERATED PRINCIPALS. A principal whose id contains a colon (`oidc:...`, `saml:...`, `ad:...`)
/// has no local account row, so "is this account still active" cannot be answered for it. Outbound
/// requests are therefore for local administrator accounts only: a submit from a federated
/// principal is refused on both transports (an API token owned by one is refused too, because the
/// root principal of a token is its owner), and the sender ends a queued request of one as denied.
/// `is_federated_principal` is the one predicate; do not copy it.
///
/// RETRY HINTS. Two fixed waits (outbound_request.hpp): a full queue drains at the sender's pace
/// and the server has no better estimate than 30 seconds; a store, audit or lock fault is expected
/// to pass within 5 seconds. They are not computed. `retry_after_seconds` returns them; the
/// static_asserts below pin that. A refusal that waiting does not help carries none (a caller
/// fault, a conflict, a paused connection, a lost commit).

#include <cstdint>
#include <string_view>

#include "outbound_request.hpp"

namespace yuzu::server::outbound {

/// The audit target type of every request row.
inline constexpr std::string_view kRequestTargetType = "OutboundRequest";

/// True for a principal id that names a federated identity (it contains a colon).
[[nodiscard]] constexpr bool is_federated_principal(std::string_view principal) noexcept {
    return principal.find(':') != std::string_view::npos;
}

// kQueueFullRetrySeconds (30) and kStoreUnavailableRetrySeconds (5) are named in
// outbound_request.hpp, next to retry_after_seconds; the static_asserts here pin what each refusal
// below answers to them.
static_assert(retry_after_seconds(RequestError::QueueFull) == kQueueFullRetrySeconds);
static_assert(retry_after_seconds(RequestError::Busy) == kStoreUnavailableRetrySeconds &&
                  retry_after_seconds(RequestError::AuditUnavailable) ==
                      kStoreUnavailableRetrySeconds &&
                  retry_after_seconds(RequestError::Unavailable) == kStoreUnavailableRetrySeconds,
              "a store, audit or lock fault answers the fixed store wait");
static_assert(retry_after_seconds(RequestError::OutcomeUnknown) == 0,
              "a lost commit carries no hint: the caller must first find out whether it exists");

/// The hint of an MCP error body, in milliseconds.
[[nodiscard]] constexpr std::int64_t retry_after_ms_of(std::uint32_t seconds) noexcept {
    return static_cast<std::int64_t>(seconds) * 1000;
}

// --- reason tokens a surface adds -------------------------------------------------------------
// The enqueue service counts and audits a refusal under request_error_name(). A surface that
// refuses before the service runs counts its refusal under one of these three labels of
// `yuzu_server_outbound_submit_refused_total`; they are pre-seeded at zero.
inline constexpr std::string_view kRefusedForbidden = "forbidden";
inline constexpr std::string_view kRefusedBadRequest = "bad_request";
inline constexpr std::string_view kRefusedUnavailable = "unavailable";
/// The counter's name, written once so the service, the routes and the docs name the same one.
inline constexpr std::string_view kSubmitRefusedMetric =
    "yuzu_server_outbound_submit_refused_total";

/// The reason token of a refused federated principal.
inline constexpr std::string_view kFederatedReason = "federated_principal";
inline constexpr std::string_view kFederatedMessage =
    "outbound requests can be submitted by local administrator accounts only";
inline constexpr std::string_view kFederatedRemediation =
    "use a local administrator account; accounts from single sign-on, SAML, directory sync and "
    "engine principals cannot submit outbound requests";

/// The one reason a read shows for a request that ended on a credential fault (unavailable,
/// mismatch or missing), so a read never tells what is wrong with a sealed credential.
inline constexpr std::string_view kNeutralCredentialReason = "credential_problem";

/// The same for a check. The sender's check stores the refusal's name behind `probe_`
/// (`probe_credential_unavailable`, `probe_credential_mismatch`, `probe_credential_missing`); a
/// read shows them as this one reason, which still starts `probe_`, so `check_reason_text` answers
/// it.
inline constexpr std::string_view kNeutralProbeCredentialReason = "probe_credential_problem";

/// `reason` as a read may show it: the three credential reasons become one neutral reason, and
/// the three of a check become one neutral reason of a check. Every other reason is shown as
/// stored.
[[nodiscard]] constexpr std::string_view neutral_outcome_reason(std::string_view reason) noexcept {
    if (reason == "credential_unavailable" || reason == "credential_mismatch" ||
        reason == "credential_missing")
        return kNeutralCredentialReason;
    if (reason == "probe_credential_unavailable" || reason == "probe_credential_mismatch" ||
        reason == "probe_credential_missing")
        return kNeutralProbeCredentialReason;
    return reason;
}

/// The sentence an operator reads beside a request's reason when the reason is one of the sender's
/// check (a reason starting `probe_`), or empty for any other reason. The wording never says the
/// vendor has no such record: a check that finds nothing only found nothing this account can see.
[[nodiscard]] constexpr std::string_view
check_reason_text(std::string_view outcome_reason) noexcept {
    if (outcome_reason == reason::kProbeFound)
        return "the check found the record";
    if (outcome_reason == reason::kProbeFoundReferenceUnknown)
        return "the check found the record, but its reference could not be read";
    if (outcome_reason == reason::kProbeFoundNone)
        return "the check did not find a record this account can see";
    if (outcome_reason == reason::kProbeFoundMany)
        return "the check found more than one row";
    if (outcome_reason == reason::kProbeRetry)
        return "the check is asking again";
    if (outcome_reason == reason::kProbeTimedOut)
        return "the check ended at its time limit without an answer: the attempts may hold a late "
               "result, and it can also mean that no check was sent";
    if (outcome_reason == reason::kProbeLost)
        return "a check was lost before it ended";
    if (outcome_reason.starts_with(reason::kProbePrefix))
        return "the check ended before it was sent";
    return {};
}

/// The wording of `audit_pending` (the sender's `audit_owed` flag). A read carries the flag only;
/// this text is given in the REST OpenAPI description and the MCP output schema and tool
/// description, and is not added to a view.
inline constexpr std::string_view kAuditPendingNote =
    "the audit row for the latest finished attempt is not yet confirmed; rows for earlier "
    "attempts may be missing";

// --- the answer of each refusal ----------------------------------------------------------------

/// What a refused submit answers, on either transport. `retry_after_seconds` is 0 when waiting does
/// not help. `status` is the REST status; MCP maps `caller_fault` to invalid params and everything
/// else to an internal error carrying the hint.
struct SubmitRefusal {
    int status;
    std::string_view reason;      ///< fixed token, the name of the RequestError
    std::string_view message;     ///< fixed text, naming no request value
    std::string_view remediation; ///< may be empty
    std::uint32_t retry_after_seconds;
    bool caller_fault; ///< audit result "denied", otherwise "failure"
};

/// The answer of `error`. Every message is fixed text; none holds a variable, a key or a vendor
/// byte. A refusal with a hint is one that waiting can cure; a lost commit has none and tells the
/// caller to read the request or repeat the submit with the same caller key.
[[nodiscard]] constexpr SubmitRefusal submit_refusal_of(RequestError error) noexcept {
    const auto fault = [error](int status, std::string_view remediation = {}) {
        return SubmitRefusal{
            status, request_error_name(error), request_error_message(error), remediation, 0, true};
    };
    const auto transient = [error](int status, std::uint32_t seconds,
                                   std::string_view remediation) {
        return SubmitRefusal{
            status, request_error_name(error), request_error_message(error), remediation, seconds,
            false};
    };
    switch (error) {
    case RequestError::BadSubmitter:
    case RequestError::BadCallerKey:
    case RequestError::BadOrderingKey:
    case RequestError::BadTtl:
    case RequestError::BadId:
    case RequestError::UnknownDefinition:
    case RequestError::UnknownConnection:
    case RequestError::BadVariables:
    case RequestError::BodyTooLarge:
        return fault(400);
    case RequestError::ConnectionPaused:
        return fault(409, "resume the connection, then submit again");
    case RequestError::DefinitionNotAllowed:
        // Also the answer for a check request (a read with `matches`) and for a job poll (a read
        // that holds a job reference), which no connection setting makes submittable.
        return fault(409, "a check request (a read with `matches`) or a job poll (a read that "
                          "holds a job reference) cannot be submitted; otherwise add the "
                          "definition to the connection's allowed definitions, then submit "
                          "again");
    case RequestError::KeyConflict:
        return fault(409, "read the stored request first: it can be this one, stored under another "
                          "version of its pack. A new caller key is for a different request, or for "
                          "this one after it ended without being delivered");
    case RequestError::NotFound:
        return fault(404);
    case RequestError::OutcomeUnknown:
        return SubmitRefusal{503,
                             request_error_name(error),
                             request_error_message(error),
                             "read the request by its caller key, or submit again with the same "
                             "caller key; never with a new one",
                             0,
                             false};
    case RequestError::QueueFull:
        return transient(429, kQueueFullRetrySeconds,
                         "retry after the wait given; a queue held full by requests that need an "
                         "operator does not clear by waiting");
    case RequestError::Busy:
    case RequestError::AuditUnavailable:
    case RequestError::Unavailable:
    case RequestError::DbError:
    case RequestError::UnreadableRow:
        return transient(503, kStoreUnavailableRetrySeconds,
                         "retry after the wait given; send the same caller key if you used one");
    case RequestError::kCount:
        break;
    }
    return transient(503, kStoreUnavailableRetrySeconds, {});
}

} // namespace yuzu::server::outbound
