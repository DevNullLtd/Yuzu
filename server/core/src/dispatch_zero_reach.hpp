#pragma once

// dispatch_zero_reach.hpp -- classify WHY a dispatch reached nobody.
//
// NEW v1 routes and MCP tools call `classify_zero_reach` when a confined
// dispatch returns `sent == 0`. It is the single copy for new callers; extend
// `ZeroReachCause` and the cascade HERE, never fork a sixth hand-written copy.
//
// The five LEGACY sites keep their own hand-written copies ON PURPOSE and are
// deliberately not refactored onto this header (routed concern "Dispatch
// zero-reach cause discrimination"): mcp_server.cpp (`execute_instruction`),
// command_routes.cpp (`/api/command`), server.cpp (legacy forward),
// workflow_routes.cpp and dashboard_routes.cpp. Each keeps its own cascade; the ADR-3011
// secret denial is read in four of them (see "denied" below) and worded by the one shared
// `describe_dispatch_denial`, and `zero_reach_denial` is the one class-to-answer mapping for
// the denied arm on every surface.
//
// Pure: no I/O, no logging, no store access. Reads only a
// `ConfinedDispatchOutcome` and one bool.
//
// FIXED priority order (first match wins). Entries 1-8 are copied from the MCP
// `execute_instruction` cascade (mcp_server.cpp, the zero-reach block that
// tests `dispatch_outcome.scope_parse_error` first; find it by that symbol, not
// by line number); entry 0 (`dispatch_denied`, #7114) is this classifier's own
// and that cascade does not have it:
//
//   0. dispatch_denied          outcome.denied set (#7114)        by class: see zero_reach_denial
//   1. invalid_scope            outcome.scope_parse_error set     permanent
//   1b. target_resolution_failed outcome.resolution_failed        retryable
//   2. containment_unreadable   outcome.containment_unreadable    retryable
//   3. route_unreadable         outcome.route_unreadable          retryable
//   4. os_gate_unreadable       outcome.os_gate_unreadable        retryable
//   5. quarantined              denied_quarantined_count > 0      permanent
//   6. plugin_not_found         unknown_plugin_count > 0          permanent
//   7. kill_switched_os         kill_switched_os_count > 0        permanent
//   7b. no_targets              intended_count == 0 (#2673)       permanent
//   8. no_agents_reached        catch-all                         retryable
//
// `target_resolution_failed` and `no_targets` (#2673) separate "the target list could not be
// read" from "the list was read and is empty" (an empty group, a scope or broadcast matching no
// CONNECTED agent, or only ids outside the caller's visible set, which for a confined caller
// reads the same as ids that do not exist; an unconfined caller naming a nonexistent id gets
// `no_agents_reached`). An unset `intended_count` is never "zero targets".
//
// `dispatch_denied` ranks first: the chokepoint refused before targeting, so no
// other outcome signal is set alongside it.
//
// A denial is NOT always permanent and NOT always an authorization verdict. The dry run
// every pre-send surface runs passes no parameters, so the refusals that depend on one
// (ADR-3011: a secret reference that is not configured, a secret that could not be read)
// arrive ONLY here. `zero_reach_denial(reason)` maps the refusal's ONE class
// (`dispatch_denial_class`) to the answer: a permission-class refusal is 403 with the token
// `dispatch_denied` (four-eyes `second_person_required` keeps its own token) and is permanent; a caller-mistake refusal is 400 with the denial's own
// reason token and is permanent; a server-fault refusal is 500 with its own token and is
// retryable. Every `Denied` arm reads it, and for the two non-permission classes takes its
// message and remediation from `describe_dispatch_denial` (`dispatch_denial_text.hpp`).
//
// `> 0`, not "== every target": a mixed failure (some quarantined, some
// offline) is still not "just offline", and understating a permanent cause as
// retryable is the worse mistake.
//
// PROTECTIVE ACTIONS (common/include/yuzu/protective_actions.hpp,
// `is_protective_action`): a protective action never yields os_gate_unreadable,
// plugin_not_found or kill_switched_os. The legacy cascades do not consult a
// protective flag; there the exemption is applied upstream of the cascade (for
// instance `AgentRegistry::ids_missing_plugin` returns an empty set for a
// protective action). `protective_action` here is defence in depth: if one of
// those three signals still arrived on a protective dispatch, it is ignored
// rather than reported as a cause that must never apply to it. It does NOT
// suppress invalid_scope, containment_unreadable, route_unreadable or
// quarantined.
//
// Where the five legacy sites DISAGREE with this order or membership (read from
// the code, not reconciled; this header implements the MCP order):
//   - invalid_scope: present at mcp_server.cpp, workflow_routes.cpp and
//     dashboard_routes.cpp (first in each). Absent from the post-dispatch
//     cascade of command_routes.cpp (it answers a bad scope earlier from
//     `ladder.parse_error`, which also yields a body without `reason`) and of
//     the server.cpp legacy-forward cascade (Broadcast-only, no scope).
//   - os_gate_unreadable: a fourth-position branch in the post-dispatch cascade
//     at mcp_server.cpp, workflow_routes.cpp and dashboard_routes.cpp, but in
//     command_routes.cpp and server.cpp (legacy forward) it is a refusal made
//     BEFORE targeting, ahead of the cascade, and is skipped when the
//     containment gate is fail-closed so containment wins. The relative order
//     of the remaining causes is the same at all five.
//   - containment_unreadable: command_routes.cpp and server.cpp test
//     `containment_gate.fail_closed`; the other three test
//     `outcome.containment_unreadable`.
//   - catch-all: only mcp_server.cpp gives it a token (`no_agents_reached`) and
//     a retry hint (5000 ms). command_routes.cpp, server.cpp and
//     workflow_routes.cpp answer with no `reason`; command_routes.cpp and
//     server.cpp also carry no `retry_after_ms`; dashboard_routes.cpp keeps a
//     plain message. The retryable flag below follows the MCP site. (The one cause
//     workflow_routes.cpp's workflow execute route does name is a four-eyes refusal; see
//     `denied` below.)
//   - denied (#7114): the classifier reads it first. Of the five legacy cascades,
//     dashboard_routes.cpp checks `outcome.denied` (the exec console, the Echo re-enable and
//     purge arms, and the echo-execute and echo.status scan arms) because it runs no pre-send
//     dry run. mcp_server.cpp (`execute_instruction`) and workflow_routes.cpp's instruction
//     execute route read it too, for the refusals the dry run cannot see (ADR-3011); the first
//     runs a dry run, so any other reason there is only a race. workflow_routes.cpp's workflow
//     execute route (`POST /api/workflows/{id}/execute`) reads it for the two four-eyes reasons
//     ONLY: such a step is audited `denied` and answered with its reason, and the secret
//     refusals fold into "no agents reached" there. command_routes.cpp (`/api/command`) and
//     server.cpp's legacy forward read none: `/api/command` builds the command itself and answers
//     its denial from that build step, through the same wording. See
//     `ConfinedDispatchOutcome::denied`.
//   - four-eyes refusal then a stop (#6498): only the retryable refusal
//     (`four_eyes_state_unknown`) meets this, and the answer depends on where the stop lands.
//     workflow_routes.cpp's workflow execute route answers the refusal in every case, with a
//     `(run stopped: ...)` note on its `denied` row. The shared REST v1 / MCP sequence
//     (`workflow_execute.cpp`) judges by the last attempt the engine announced:
//       * The deadline always lands, and a shutdown can land, as the next attempt starts. The
//         engine announces that attempt, then refuses it (`stop_before_attempt`), so the refusal
//         is no longer the last attempt: the answer is the stop, `deadline_exceeded` or
//         `server_shutdown` (`interrupted`).
//       * A shutdown can also land DURING the retry wait. The engine records it
//         (`end_retry`) and announces nothing more, so the refusal is still the last attempt and
//         the run is `aborted`. With something sent the answer is `aborted` with reason
//         `server_shutdown` (the shutdown outranks the refusal's token); with nothing sent it is
//         `no_agents_reached` with the refusal's token as its reason.
//     REST v1 and MCP write the step's `denied (late)` row, once, in every case; the legacy
//     route writes one end-of-run `denied` row for the refusal that stands, with the stop note.
//     The legacy tracker forgets a refusal only when a later attempt reaches the dispatch
//     callback, so it answers the refusal in both timings.

#include "dispatch_confined_arms.hpp"
#include "dispatch_denial.hpp" // DispatchDenialClass, dispatch_denial_class, denial_http_status

#include <string_view>

namespace yuzu::server {

/// The `no_targets` and `target_resolution_failed` wording, used by the surfaces that share this
/// classifier (the older routes word their own) so the connected-agents limit is stated the same way everywhere (#2673).
inline constexpr std::string_view kNoTargetsMessage =
    "No targets: nothing you can dispatch to matched this request. Scope and broadcast targeting "
    "consider only connected agents.";
inline constexpr std::string_view kTargetResolutionFailedMessage =
    "No agents reached: the target list could not be read, so nobody was resolved. This is a "
    "server-side read failure, not an empty target.";

/// Closed set of reasons a dispatch can reach zero agents. `Generic` is the
/// catch-all (unreachable targets, or a residual race); every other value is a
/// specific, named cause.
enum class ZeroReachCause {
    Denied,
    InvalidScope,
    TargetResolutionFailed,
    ContainmentUnreadable,
    RouteUnreadable,
    OsGateUnreadable,
    Quarantined,
    PluginNotFound,
    KillSwitchedOs,
    NoTargets,
    Generic,
};

/// Classify a zero-reach outcome. Call only when nothing was sent; the function
/// does not read `outcome.sent` and does not decide whether the dispatch was a
/// zero-reach one. `protective_action` is `is_protective_action(plugin, action)`
/// for the dispatched pair (see the banner for what it suppresses).
[[nodiscard]] inline ZeroReachCause classify_zero_reach(const ConfinedDispatchOutcome& outcome,
                                                        bool protective_action) noexcept {
    if (outcome.denied)
        return ZeroReachCause::Denied;
    if (outcome.scope_parse_error)
        return ZeroReachCause::InvalidScope;
    if (outcome.resolution_failed)
        return ZeroReachCause::TargetResolutionFailed;
    if (outcome.containment_unreadable)
        return ZeroReachCause::ContainmentUnreadable;
    if (outcome.route_unreadable)
        return ZeroReachCause::RouteUnreadable;
    if (!protective_action && outcome.os_gate_unreadable)
        return ZeroReachCause::OsGateUnreadable;
    if (outcome.denied_quarantined_count > 0)
        return ZeroReachCause::Quarantined;
    if (!protective_action && outcome.unknown_plugin_count > 0)
        return ZeroReachCause::PluginNotFound;
    if (!protective_action && outcome.kill_switched_os_count > 0)
        return ZeroReachCause::KillSwitchedOs;
    if (outcome.intended_count && *outcome.intended_count == 0)
        return ZeroReachCause::NoTargets;
    return ZeroReachCause::Generic;
}

/// Stable wire token for a cause: the `status` string of MCP
/// `execute_instruction` and the `reason` string of the REST 503 bodies.
[[nodiscard]] constexpr std::string_view zero_reach_token(ZeroReachCause cause) noexcept {
    switch (cause) {
    case ZeroReachCause::Denied:
        return "dispatch_denied";
    case ZeroReachCause::InvalidScope:
        return "invalid_scope";
    case ZeroReachCause::TargetResolutionFailed:
        return "target_resolution_failed";
    case ZeroReachCause::ContainmentUnreadable:
        return "containment_unreadable";
    case ZeroReachCause::RouteUnreadable:
        return "route_unreadable";
    case ZeroReachCause::OsGateUnreadable:
        return "os_gate_unreadable";
    case ZeroReachCause::Quarantined:
        return "quarantined";
    case ZeroReachCause::PluginNotFound:
        return "plugin_not_found";
    case ZeroReachCause::KillSwitchedOs:
        return "kill_switched_os";
    case ZeroReachCause::NoTargets:
        return "no_targets";
    case ZeroReachCause::Generic:
        return "no_agents_reached";
    }
    return "no_agents_reached";
}

/// True when retrying the same request can succeed (the MCP site pairs these
/// with `retry_after_ms` 5000); false when the cause is a caller error or a
/// permanent policy withhold (the MCP site pairs these with `retry_after_ms`
/// null). Generic is retryable, matching MCP: it mixes an offline device
/// (retryable) with a residual approval-denial race (permanent). `Denied` is
/// false here, which is the permission-class answer only: a surface that reads a
/// denial takes its retry flag from `zero_reach_denial(reason).retryable`, because
/// a failed secret read is a retryable denial.
[[nodiscard]] constexpr bool zero_reach_retryable(ZeroReachCause cause) noexcept {
    switch (cause) {
    case ZeroReachCause::TargetResolutionFailed:
    case ZeroReachCause::ContainmentUnreadable:
    case ZeroReachCause::RouteUnreadable:
    case ZeroReachCause::OsGateUnreadable:
    case ZeroReachCause::Generic:
        return true;
    case ZeroReachCause::Denied:
    case ZeroReachCause::InvalidScope:
    case ZeroReachCause::Quarantined:
    case ZeroReachCause::PluginNotFound:
    case ZeroReachCause::KillSwitchedOs:
    case ZeroReachCause::NoTargets:
        return false;
    }
    return false;
}

/// The retry hint (ms) a retryable chokepoint denial carries on every REST, MCP and workflow
/// surface: the surface pairs it with `zero_reach_denial(reason).retryable`, so a failed read (a
/// secret, the four-eyes state) says when to try again and a refusal no retry can lift says
/// nothing. The same 5 s as every other retryable zero-reach cause above.
inline constexpr std::int64_t kRetryableDenialRetryAfterMs = 5000;

/// How a `ZeroReachCause::Denied` answers, decided by the refusal's ONE class
/// (`dispatch_denial_class`), except that `second_person_required` keeps its own token. Pure and total: a new `DispatchDenialReason` is a build failure in
/// that function, never a silent 403 here.
struct ZeroReachDenial {
    DispatchDenialClass cls;
    int status;               ///< 403 permission, 400 invalid params, 500 internal
    bool retryable;           ///< true only for the internal class (a failed read can succeed later)
    std::string_view token;   ///< `dispatch_denied` for the permission class (except `second_person_required`), else the denial's own token
};

[[nodiscard]] constexpr ZeroReachDenial
zero_reach_denial(detail::DispatchDenialReason reason) noexcept {
    const DispatchDenialClass cls = dispatch_denial_class(reason);
    // Four-eyes P1: `second_person_required` is in the permission class (403, permanent) but is
    // not a grant verdict, so it keeps its own token: a caller told `dispatch_denied` would look
    // for a missing grant.
    return {cls, denial_http_status(cls), cls == DispatchDenialClass::kInternal,
            cls == DispatchDenialClass::kPermissionDenied &&
                    reason != detail::DispatchDenialReason::SecondPersonRequired
                ? zero_reach_token(ZeroReachCause::Denied)
                : detail::to_string(reason)};
}

/// True when a chokepoint denial is a GRANT verdict: worded as "refused for you, check your
/// permission" under the `dispatch_denied` token. Every other denial (a caller mistake, a failed
/// read, and `second_person_required`, which no grant lifts) takes the shared wording and its own
/// token. The one test of "is this a permission verdict" for every surface that words a denial:
/// testing the class alone would word `second_person_required` as a missing grant.
[[nodiscard]] constexpr bool is_grant_verdict(detail::DispatchDenialReason reason) noexcept {
    return zero_reach_denial(reason).token == zero_reach_token(ZeroReachCause::Denied);
}

} // namespace yuzu::server
