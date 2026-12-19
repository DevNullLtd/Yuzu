#pragma once

#include <string>

#include "agent_registry.hpp" // DispatchDenial / DispatchDenialReason, authz::to_string

/// @file dispatch_denial_text.hpp
/// The ONE helper that turns a `DispatchDenial` from the shared dispatch
/// chokepoint (`classify_and_authorize_dispatch`, via
/// `AuthorizeDispatchFn`) into an operator-readable message and remediation.
///
/// One helper, four intended callers: MCP's pre-dispatch dry run
/// (`mcp_server.cpp`), `POST` and `DELETE /api/v1/quarantine` (#6065 PR-Q), and -- in a
/// later change, not here -- the two REST copies in `command_routes.cpp` and
/// `server.cpp` that still spell these strings themselves. Those two are
/// folded in by #6065 PR-C, not by PR-Q. Until then REST serves the MCP-worded
/// remediation for `ApprovalRequired` (`DenialSurface::kRest` is accepted but
/// not yet consulted); PR-C owns the REST wording.
///
/// The returned class is surface-NEUTRAL (`DispatchDenialClass`, `dispatch_denial.hpp`, where the
/// ONE class of each reason is `dispatch_denial_class`): MCP maps it
/// to its JSON-RPC constants (`kInvalidParams` / `kPermissionDenied` /
/// `kInternalError`, `mcp_server.cpp` locals), REST maps it to 400 / 403 /
/// 500.
///
/// `DenialSurface` has NO default value, by design (the `RbacAdminSurface`
/// pattern): a new caller must say which surface it is, so wording that
/// later diverges per surface cannot silently inherit the wrong one. It is
/// accepted and unused today; PR-C differentiates the wording.

namespace yuzu::server {

enum class DenialSurface { kRest, kMcp };

/// #3687: the (class, message, remediation) a dispatch authorization dry run
/// answers with for each `detail::DispatchDenialReason` the shared chokepoint
/// can produce. `kApprovalRequired` (-32006) is deliberately NOT used for
/// `ApprovalRequired` on MCP -- that code's established contract (the
/// `approval_required_error` closure in `mcp_server.cpp`) MUST carry
/// `approval_id`/`status_url` for a caller to poll, and this dry run mints no
/// ticket (Decision 7: "no new ticket-mint surface"); `kPermissionDenied`
/// plus the machine-readable `reason` (added by the caller) carries the
/// discrimination instead. Every interpolated value below is either a server
/// literal, an already-classified `securable`/`operation` (bounded, closed
/// vocabularies, never caller text), or the caller's OWN `plugin`/`action`
/// arguments already bounds-checked above the call site.
struct DispatchDenialText {
    DispatchDenialClass cls;
    std::string message;
    std::string remediation;
};

[[nodiscard]] inline DispatchDenialText
describe_dispatch_denial(yuzu::server::detail::DispatchDenialReason reason,
                         const std::string& plugin, const std::string& action,
                         const yuzu::server::detail::DispatchDenial& denial,
                         DenialSurface /*surface*/) {
    using Reason = yuzu::server::detail::DispatchDenialReason;
    // The class comes from the ONE mapping, never from the arm below: the zero-reach classifier and
    // every surface that words a denial read the same one.
    const DispatchDenialClass cls = dispatch_denial_class(reason);
    switch (reason) {
    case Reason::Unclassified:
    case Reason::Ambiguous:
        // Byte-identical message to the C8 pre-mint site's own ClassifyMiss
        // arm and to REST's `/api/command` classification-error arm
        // (server.cpp) -- one literal, three call sites.
        return {cls, "unknown or ambiguous plugin.action",
                "confirm the plugin/action name via discover_plugins or "
                "discover_instructions and re-call"};
    case Reason::AnonymousOperator:
        // `denial.securable`/`.operation` ARE populated for this reason
        // (DispatchDenial's own doc comment, agent_registry.hpp) but an
        // empty principal reaching here means caller_fn/derive_dispatch_caller
        // failed to resolve an identity for an authenticated session --
        // a wiring fault, not a caller mistake, so the remediation says so.
        return {cls,
                "dispatch denied: the caller has no resolved identity for " +
                    denial.securable + ":" +
                    std::string(yuzu::server::authz::to_string(denial.operation)),
                "this indicates a server-side identity-derivation fault, not a caller "
                "mistake; contact an administrator"};
    case Reason::Forbidden:
        // Same "permission denied: securable:operation" wording REST's
        // generic bucket already uses for this reason (server.cpp) -- kept
        // identical so an operator who has seen the REST message recognizes
        // this one.
        return {cls,
                "permission denied: " + denial.securable + ":" +
                    std::string(yuzu::server::authz::to_string(denial.operation)),
                "the dispatching caller lacks this grant; request it, or dispatch as "
                "a caller who holds it"};
    case Reason::ApprovalRequired:
        return {cls,
                "approval required for " + plugin + "." + action +
                    " — this action requires either an admin caller or a redeemed "
                    "approval ticket that this dispatch does not carry",
                "re-call using a supervised-tier MCP token, which mints and polls an "
                "approval ticket for this class of call, or dispatch as an admin caller"};
    case Reason::KillSwitched:
        return {cls,
                "dispatch denied: the per-action kill switch is OFF for " + plugin + "." +
                    action,
                "an operator has thrown an emergency stop for this plugin.action "
                "(set_plugin_kill_switch / PUT .../kill-switch); it must be re-enabled "
                "before this call can dispatch"};
    case Reason::SecretNotConfigured:
        // ADR-3011: a caller mistake, so the invalid-parameters class (REST 400). The reference
        // the caller named is NOT echoed back; the message names only the plugin.action. This
        // reason also answers a stored secret that holds a NUL byte (it exists but is not
        // deliverable as a string), so the wording says "deliverable" and the remediation names
        // that case: "no secret is configured" would be false for it.
        return {cls,
                "dispatch refused: no deliverable secret is configured for the reference named in "
                "this dispatch of " + plugin + "." + action,
                "the secret reference parameter takes the NAME of a secret configured for this "
                "plugin (PUT /api/v1/plugin-config/<plugin>/<key>/secret), never the secret "
                "itself: name one, then re-call; a stored "
                "secret whose value holds a NUL byte cannot be delivered as a string and must be "
                "set again as text"};
    case Reason::SecretNotUtf8:
        // ADR-3011: the secret was read but is not text (its bytes are not valid UTF-8), so the
        // plugin would try it as a different password. The invalid-parameters class, like a value
        // holding NUL: retrying cannot help, and the reference is not echoed.
        return {cls,
                "dispatch refused: the secret for " + plugin + "." + action +
                    " is not valid UTF-8 and cannot be delivered as text",
                "set the secret again as UTF-8 text (PUT /api/v1/plugin-config/<plugin>/<key>/"
                "secret), then re-call"};
    case Reason::SecondPersonRequired:
        // Four-eyes P1: not a grant verdict. The caller may hold every grant; the server needs a
        // second person's approval of this exact action and has no way to record one yet (the
        // request route arrives in a later change), so no remediation route is named.
        return {cls,
                "second person required for " + plugin + "." + action +
                    ": four-eyes is enforcing on this server and this action changes a device",
                "a second person must approve this exact action before it can be sent; this "
                "server version has no way to request that approval, so the action cannot be sent "
                "while four-eyes is enforcing"};
    case Reason::FourEyesStateUnknown:
        // Four-eyes P1: fail closed. The server could not read the durable four-eyes state for
        // longer than the stale limit, so it enforces until a read succeeds.
        return {cls,
                "dispatch refused for " + plugin + "." + action +
                    ": the server could not read its four-eyes state, so it enforces four-eyes",
                "retry shortly; if it persists, an administrator should check the server's "
                "database connection (see the YuzuFourEyesStateUnknown alert)"};
    case Reason::SecretUnavailable:
        // ADR-3011: a failed READ, never worded as absent (#2394 class). Server-side fault. It also
        // answers a delivery whose evidence row could not be stored (nothing is sent without it),
        // so the audit store is named beside the secret store.
        return {cls,
                "dispatch refused: the secret for " + plugin + "." + action +
                    " could not be read, or its delivery could not be recorded",
                "retry shortly; if it persists, an administrator should check the server's "
                "secret store and audit store (see the yuzu_server_dispatch_denied_total{reason="
                "\"secret_unavailable\"} alert)"};
    }
    // No default: arm -- so a future reason is a -Werror=switch build
    // failure here, not a silent generic fallback.
    return {cls, "dispatch denied", {}};
}

} // namespace yuzu::server
