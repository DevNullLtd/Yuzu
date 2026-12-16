#pragma once

// dispatch_denial.hpp -- the typed refusal of ServerImpl::build_classified_command.
//
// Lives in its own header (moved verbatim from agent_registry.hpp) so the
// dispatch layer (`dispatch_confined_arms.hpp`, which agent_registry.hpp's
// consumers include) can carry a `DispatchDenial` on `ConfinedDispatchOutcome`
// without including the registry. agent_registry.hpp includes this header, so
// every existing consumer of the names below compiles unchanged.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "authz_model.hpp"
#include "workflow_types.hpp"

namespace yuzu::server::detail {

/// Why `ServerImpl::build_classified_command` refused a dispatch. Every
/// value is counted separately by the caller (ADR-0033 §2: "never a
/// permissive default") — `Unclassified`/`Ambiguous` mirror
/// `ClassificationError` 1:1; `AnonymousOperator`/`Forbidden` are this
/// package's own authorization arm.
enum class DispatchDenialReason : uint8_t {
    Unclassified,      ///< No `CommandCapability` row matches `plugin.action`
                       ///< (also raised for a row whose `execute_gate` parsed
                       ///< as `ExecuteGate::Unspecified` — #1398 defense in
                       ///< depth; see `command_capability.hpp`. That should be
                       ///< IMPOSSIBLE by construction — every fragment's own
                       ///< compile-time sweep makes an omitted `.execute_gate`
                       ///< a build failure — so reaching this arm at runtime
                       ///< means that sweep itself is broken, not that this
                       ///< row is merely unclassified in the ordinary sense).
    Ambiguous,         ///< Two+ fragments independently declared the same row.
    AnonymousOperator, ///< `caller.system == false` with an empty `principal`.
    Forbidden,         ///< Classified, but `caller` may not issue it — either an
                       ///< operator lacking the resolved securable/operation, or
                       ///< ANY operator attempting a `system_reserved` row.
    ApprovalRequired,  ///< #1398: classified and RBAC-authorized, but `cap
                       ///< .execute_gate` requires proof of an approval
                       ///< decision (`DispatchCaller::approval_provenance`)
                       ///< the caller does not carry — `AdminOrApproval`
                       ///< additionally admits an effective-admin caller with
                       ///< no provenance at all; `AlwaysApproval` never does.
                       ///< Deliberately AFTER `Forbidden` in evaluation order:
                       ///< approval is never a substitute for a missing RBAC
                       ///< grant, only for the ADDITIONAL gate on top of one.
    KillSwitched,      ///< Classified and authorized, but the per-action kill
                       ///< switch is OFF for this `plugin.action` (or the config
                       ///< store is degraded, which `action_allowed` reports as
                       ///< disabled — never as enabled; never a protective
                       ///< action — `yuzu::protective`). Deliberately DISTINCT
                       ///< from `Forbidden`: this is an operator-thrown
                       ///< emergency stop, not an authorization verdict, and an
                       ///< incident review needs to tell the two apart.
    SecretNotConfigured, ///< ADR-3011: the row takes a delivered secret and the
                         ///< dispatch named a reference that is not a valid key,
                         ///< or that no secret is configured under (a value
                         ///< holding a NUL byte counts: it is not deliverable).
                         ///< A caller mistake, not an authorization verdict.
    SecretUnavailable,   ///< ADR-3011: the secret could not be READ (store closed,
                         ///< lease timeout, statement or decrypt failure, an
                         ///< empty sealed value, an unwired opener, a malformed
                         ///< row, or the evidence row could not be stored). A
                         ///< failed read is never reported as "not configured".
    SecretNotUtf8,       ///< ADR-3011: the stored secret was read but is not valid
                         ///< UTF-8, so it cannot be delivered as text: the keystore
                         ///< code would try it as a different password. Its own
                         ///< reason, so an operator is told to set the secret
                         ///< again as text rather than to retry.
    SecondPersonRequired, ///< Four-eyes P1: four-eyes is enforcing and the row changes a device
                          ///< (`requires_second_person`, command_capability.hpp), and the caller
                          ///< carries no provenance in the closed admit set
                          ///< (`four_eyes_gate.hpp`). No role, elevation, ticket, pipeline or
                          ///< system caller admits it. Checked AFTER RBAC for an operator caller
                          ///< and BEFORE the system early return for a system caller.
    FourEyesStateUnknown, ///< Four-eyes P1: the same refusal, made because this server could not
                          ///< read the durable four-eyes state for longer than the stale limit
                          ///< (`four_eyes_state.hpp`) while its own flag is off, so it enforces
                          ///< (fail closed). A server-side fault, retryable once a read succeeds.
};

/// A refused dispatch. `securable`/`operation` are populated only once
/// classification itself succeeded — `Unclassified`/`Ambiguous` carry no
/// resolved securable, there is nothing to name yet (a caller
/// logging/auditing a denial must branch on `reason` before trusting
/// `securable`). `AnonymousOperator` and `Forbidden` are raised AFTER
/// classification resolved, so both DO name the securable the caller failed
/// to satisfy — that is what makes the audit line actionable.
///
/// `securable` owns its characters rather than viewing `CommandCapability`'s
/// static storage: a denial is the exceptional path, and the consumers
/// concatenate it into operator-facing messages.
struct DispatchDenial {
    DispatchDenialReason reason;
    std::string securable;
    authz::Operation operation{authz::Operation::Read};
};

/// The ONE string form of a `DispatchDenialReason` — snake_case, matching
/// the existing `yuzu_server_dispatch_denied_total{reason=...}` metric label
/// values (unchanged by #1398; this function only deduplicates the mapping,
/// it does not relabel anything already in production dashboards/alerts).
/// Used for BOTH the metric label and the route-local audit detail
/// (`server.cpp`'s `/api/command` handler) — an incident review needs the
/// SAME string in both places to correlate a metric spike with the audit
/// rows that produced it, and a single source avoids the two silently
/// drifting apart the way a hand-duplicated switch invites. No `default:`
/// case (see `authz::to_string` in `authz_model.hpp` for the same pattern)
/// so `-Werror=switch` catches a future `DispatchDenialReason` enumerator
/// added here without a matching label.
[[nodiscard]] constexpr std::string_view to_string(DispatchDenialReason reason) {
    switch (reason) {
        case DispatchDenialReason::Unclassified: return "unclassified";
        case DispatchDenialReason::Ambiguous: return "ambiguous";
        case DispatchDenialReason::AnonymousOperator: return "anonymous_operator";
        case DispatchDenialReason::Forbidden: return "forbidden";
        case DispatchDenialReason::ApprovalRequired: return "approval_required";
        case DispatchDenialReason::KillSwitched: return "kill_switched";
        case DispatchDenialReason::SecretNotConfigured: return "secret_not_configured";
        case DispatchDenialReason::SecretUnavailable: return "secret_unavailable";
        case DispatchDenialReason::SecretNotUtf8: return "secret_not_utf8";
        case DispatchDenialReason::SecondPersonRequired: return "second_person_required";
        case DispatchDenialReason::FourEyesStateUnknown: return "four_eyes_state_unknown";
    }
    return "";
}

/// Every `DispatchDenialReason`, in declaration order, so a caller that pre-seeds one metric series
/// per reason cannot miss a reason added later. The two assertions below fail the build when an
/// enumerator is added without a row here (its `to_string` is then not empty past the list), or when
/// the list is reordered or holds a duplicate.
inline constexpr std::array<DispatchDenialReason, 11> kAllDispatchDenialReasons{
    DispatchDenialReason::Unclassified,       DispatchDenialReason::Ambiguous,
    DispatchDenialReason::AnonymousOperator,  DispatchDenialReason::Forbidden,
    DispatchDenialReason::ApprovalRequired,   DispatchDenialReason::KillSwitched,
    DispatchDenialReason::SecretNotConfigured, DispatchDenialReason::SecretUnavailable,
    DispatchDenialReason::SecretNotUtf8,      DispatchDenialReason::SecondPersonRequired,
    DispatchDenialReason::FourEyesStateUnknown,
};
static_assert(
    [] {
        for (std::size_t i = 0; i < kAllDispatchDenialReasons.size(); ++i) {
            if (static_cast<std::size_t>(kAllDispatchDenialReasons[i]) != i)
                return false;
        }
        return true;
    }(),
    "kAllDispatchDenialReasons must list the DispatchDenialReason enumerators in declaration order");
static_assert(
    to_string(static_cast<DispatchDenialReason>(kAllDispatchDenialReasons.size())).empty(),
    "kAllDispatchDenialReasons is missing a DispatchDenialReason enumerator");

} // namespace yuzu::server::detail

namespace yuzu::server {

/// The surface-NEUTRAL class of a refusal: a surface maps it to its own codes (MCP: invalid-params,
/// permission-denied and internal JSON-RPC errors; REST: `denial_http_status`). Defined here, with
/// the reasons it classifies, so the pure zero-reach classifier (`dispatch_zero_reach.hpp`) and
/// the wording helper (`dispatch_denial_text.hpp`) read ONE mapping and neither pulls in the
/// registry.
enum class DispatchDenialClass { kInvalidParams, kPermissionDenied, kInternal };

/// The ONE class of each `DispatchDenialReason`. A caller mistake is `kInvalidParams`, an
/// authorization verdict `kPermissionDenied`, a server-side fault `kInternal`. No `default:` arm,
/// so a reason added without a class is a `-Werror=switch` build failure.
[[nodiscard]] constexpr DispatchDenialClass
dispatch_denial_class(detail::DispatchDenialReason reason) noexcept {
    using Reason = detail::DispatchDenialReason;
    switch (reason) {
    case Reason::Unclassified:
    case Reason::Ambiguous:
    case Reason::SecretNotConfigured:
    case Reason::SecretNotUtf8:
        return DispatchDenialClass::kInvalidParams;
    case Reason::AnonymousOperator:
    case Reason::Forbidden:
    case Reason::ApprovalRequired:
    case Reason::KillSwitched:
    case Reason::SecondPersonRequired:
        return DispatchDenialClass::kPermissionDenied;
    case Reason::SecretUnavailable:
    case Reason::FourEyesStateUnknown:
        return DispatchDenialClass::kInternal;
    }
    return DispatchDenialClass::kInternal;
}

/// True for the two four-eyes refusals (`second_person_required`, `four_eyes_state_unknown`). The one
/// test a workflow surface uses to tell a four-eyes refusal from every other chokepoint denial, so
/// those two are audited and (with `StepDispatchError::stops_run`) stop a run, and no other reason does.
[[nodiscard]] constexpr bool is_four_eyes_refusal(detail::DispatchDenialReason reason) noexcept {
    return reason == detail::DispatchDenialReason::SecondPersonRequired ||
           reason == detail::DispatchDenialReason::FourEyesStateUnknown;
}

/// The run-stopping `StepDispatchError` for a four-eyes refusal, or nullopt for any other reason.
/// The ONE place `StepDispatchError::stops_run` is set, and it is set under the same test
/// (`is_four_eyes_refusal`) the workflow surfaces audit by, so the predicate and the stop flag
/// cannot drift apart. Both step dispatchers (the dashboard route and the shared REST v1 / MCP
/// sequence) build their refusal through it. `message` is the stored step text; `token` is the
/// refusal's token (`zero_reach_denial(reason).token`), recorded as the skip reason of the later
/// steps; `permanent` is false for `four_eyes_state_unknown`, so the step's own retries try again.
[[nodiscard]] inline std::optional<StepDispatchError>
four_eyes_stop_error(detail::DispatchDenialReason reason, std::string message, bool permanent,
                     std::string token) {
    if (!is_four_eyes_refusal(reason))
        return std::nullopt;
    StepDispatchError refused{std::move(message), permanent};
    refused.stops_run = true;
    refused.stop_reason = std::move(token);
    return refused;
}

/// The HTTP status a REST surface answers a refusal of this class with (400, 403, 500).
[[nodiscard]] constexpr int denial_http_status(DispatchDenialClass cls) noexcept {
    switch (cls) {
    case DispatchDenialClass::kInvalidParams:
        return 400;
    case DispatchDenialClass::kPermissionDenied:
        return 403;
    case DispatchDenialClass::kInternal:
        return 500;
    }
    return 500;
}

} // namespace yuzu::server
