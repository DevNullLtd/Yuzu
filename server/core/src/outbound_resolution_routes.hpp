#pragma once

/// @file outbound_resolution_routes.hpp
/// `POST /api/v1/outbound/requests/{id}/cancel`, `.../{id}/resolve` and `.../{id}/replay`, and
/// `GET .../{id}/preview`: an operator ends a request that is not being sent (or releases a `dead`
/// one that holds an ordering key), settles one the engine could not (`needs_resolution`) as
/// delivered, send again or abandoned, sends a `dead` request again, or reads what the next send
/// of a request would be. The routes are thin adapters over ResolutionService
/// (outbound_resolution_service.hpp): they authorise the caller, read the body strictly and map
/// the service's answer. They write no SQL and no audit row of an action; the service writes the
/// `attempted` and outcome rows. The one audit row a route writes itself is a refusal it makes
/// before the service runs (an engine principal; a body that does not parse), result `denied`.
///
/// GATE, in order: `auth_fn`; an engine principal is refused; `perm_fn` for
/// `OutboundRequest:Write` (it also refuses a service-scoped token, an operator-tier or read-only
/// MCP-tier token, and, for a supervised MCP-tier token, answers the tier policy's 403 that points
/// at the MCP tool and its approval ticket); for the POSTs, the same-site check of a cookie
/// session; for the POSTs, MFA step-up (`step_up_fn`; the three rows are kRequired in
/// step_up_policy.hpp); the service is open (503 when not); the body is read (413 over
/// kResolutionBodyMaxBytes, 400 when it is not the shape below). The preview is a read: it has
/// no same-site check and no step-up, but it holds the same permission, because it shows rendered
/// values that the read views never show. After the gate and the store check, the preview decides
/// the caller's read scope (`read_scope_fn`, outbound_request_visibility.hpp): without
/// `OutboundRequestAll:Read` the caller previews the requests they submitted, and another
/// submitter's id answers exactly as an unknown id does (404 `not_found`). A scope that cannot be
/// decided answers the 503 `unavailable` of a store that is down, and the service is not asked.
/// An unwired `auth_fn`, `perm_fn`, `preview_fn` or `read_scope_fn` answers 503.
///
/// WHAT THE OTHER THREE SHOW. Cancel, resolve and replay work on any submitter's request for a
/// holder of `OutboundRequest:Write`: the caller can learn from the answer whether an id exists,
/// its state, its attempt number, its generation and why an action was refused, and no variable,
/// URL, header or body. A replay needs a preview token, and the preview gives one only for a
/// request the caller can preview.
///
/// CANCEL OF A KEYED HEAD. Cancel also accepts a `dead` request that has an ordering key: it ends
/// as `cancelled`, its first outcome stays on the record, and the later requests of its ordering
/// key (same connection and submitter) can then be sent. A `dead` request with no ordering key is
/// refused as `wrong_state`: it holds nothing back. A `dead` request may have been received by the
/// vendor; cancelling it only ends it here. The cancel applies to the state and attempt the
/// service read, so it never ends a request that was replayed in the meantime. A `pending` or
/// `retry_wait` request may have been attempted already.
///
/// REPLAY AND PREVIEW. Yuzu treats a `dead` request as having had no effect in its current
/// generation, so a replay needs no duplicate-risk confirmation. The vendor may have answered this
/// or an earlier attempt, and Yuzu does not check that it created nothing before it answered.
/// `outcome` shows only the last settled attempt (a throttle can be followed by a send that did not
/// go out), so the texts tell the operator to search the vendor for the record before a replay or a
/// new request unless `attempt_no` is 0 or 1, `generation` is 1, `outcome` is absent or `not_sent`
/// and the state is not `sending`, `needs_resolution`, `delivered` or `abandoned`. A claim lost
/// after the send intent writes no outcome: a `send_again` then raises only `generation`, and a
/// resolve as delivered leaves all three fields as they were. A replay needs the token of a
/// preview the operator read (the service recomputes it and refuses a stale one) and the attempt
/// number the operator saw. A replay sends with a new idempotency key. The preview shows the
/// request as the next send would render it, with personal values masked, the credential
/// header named without a value, and a `preview_token`. Neither route opens a
/// credential or sends anything.
///
/// BODIES. Cancel: empty, or one JSON object `{note?}`. Resolve: one JSON object
/// `{action, expected_attempt_no, external_ref?, confirm_duplicate_risk?, preview_token?, note?}`;
/// `action` is `delivered`, `send_again` or `abandon`; `external_ref` goes with `delivered` only;
/// `preview_token` goes with `send_again` only. Replay: one JSON object
/// `{expected_attempt_no, preview_token, note?}`. No unknown key, no duplicate key, no wrong type.
///
/// ANSWERS. 200 `{request_id, state, generation, repeat, audit_persisted?}`. `repeat: true` means
/// the same action had already been applied and nothing changed, so a retried call is safe;
/// `audit_persisted: false` (and `Sec-Audit-Failed: true`) means the change committed and its
/// outcome audit row could not be stored. Refusals, fixed text: 400 `bad_body` or `bad_request`,
/// 403, 404 `not_found`, 409 `wrong_state` / `attempt_mismatch` / `in_flight` / `preview_stale` /
/// `payload_expired` / `effect_unknown` / `check_open` / `duplicate_found` (`check_open` only
/// for `send_again` and its preview, `duplicate_found` for `send_again`, `replay` and the preview;
/// the request's current state is named in the remediation), 413, 422
/// `duplicate_risk_unconfirmed` / `not_replayable` (the remediation names the refusal a send would
/// meet), 429 `queue_full` with `Retry-After` and `retry_after_ms` (30 seconds), 503 `unavailable`
/// with `Retry-After` and `retry_after_ms` (5 seconds; nothing was changed), 503 `outcome_unknown`
/// with no `Retry-After` and a null `retry_after_ms` (the change matched but its commit is not
/// confirmed: it is not known whether it was made, so the caller reads the request). The preview
/// answers 200 `{request_id, state, next_generation, guarantee, method, url, headers, content_type,
/// body, body_shown, masked, paused, preview_token}` or the same refusals.
///
/// A `note` and an `external_ref` are never logged, counted or echoed in an error. Every response
/// is `Cache-Control: no-store, private`. Errors are the A4 envelope.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <yuzu/server/auth_types.hpp>

#include "audited_write.hpp" // WriteGate
#include "http_route_sink.hpp"
#include "outbound_replay_preview.hpp" // ReplayPreview, PreviewRefusal
#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_visibility.hpp" // ReadScopeFn
#include "outbound_resolution_service.hpp"

namespace yuzu::server {

namespace outbound {

/// The largest body of a cancel, a resolve or a replay. A legal body is under 1 KiB; the cap
/// leaves room for a note and a reference of their longest with every byte escaped as `\u00XX`
/// (six bytes).
inline constexpr std::size_t kResolutionBodyMaxBytes = 4096;
static_assert(kResolutionBodyMaxBytes >= 6 * (kMaxNoteBytes + kMaxExternalRefBytes) + 512,
              "the body cap must admit a note and a reference of their longest, every byte escaped");

/// A resolve body read and judged for shape and for the note and reference rules.
struct ResolveBody {
    ResolveAction action = ResolveAction::Abandon;
    std::int32_t expected_attempt_no = 0;
    std::optional<std::string> external_ref;
    bool confirm_duplicate_risk = false;
    std::optional<std::string> preview_token; ///< `send_again` only
    std::optional<std::string> note;
};

/// A replay body read and judged for shape and for the token and note rules.
struct ReplayBody {
    std::int32_t expected_attempt_no = 0;
    std::string preview_token;
    std::optional<std::string> note;
};

/// A refused body. `message` is fixed text naming at most a field, never a value.
struct ResolutionBodyFault {
    std::string_view message;
};

/// Read a resolve body strictly: one JSON object, no duplicate key at any depth, no unknown key,
/// no wrong type, at most kResolutionBodyMaxBytes. `expected_attempt_no` is an integer from 1 to
/// 2^31-1. `external_ref` is allowed only with `delivered` and must pass valid_external_ref; `note`
/// must pass valid_note; `confirm_duplicate_risk: true` and `preview_token` are allowed only with
/// `send_again`; a `preview_token` must pass valid_preview_token.
[[nodiscard]] std::expected<ResolveBody, ResolutionBodyFault>
parse_resolve_body(std::string_view body);

/// Read a replay body strictly, as parse_resolve_body does: `expected_attempt_no` (1 to 2^31-1) and
/// `preview_token` are required, `note` is optional; nothing else is accepted.
[[nodiscard]] std::expected<ReplayBody, ResolutionBodyFault>
parse_replay_body(std::string_view body);

/// Read a cancel body: empty (no note), or one JSON object whose only key is an optional `note`.
[[nodiscard]] std::expected<std::optional<std::string>, ResolutionBodyFault>
parse_cancel_body(std::string_view body);

/// What a refused operator action answers, on either transport. `retry_after_seconds` is 0 when
/// waiting does not help. `status` is the REST status; the MCP twin may reuse the table.
struct ResolutionRefusal {
    int status;
    std::string_view reason;      ///< fixed token, the name of the ResolutionError
    std::string_view message;     ///< fixed text, naming no request value
    std::string_view remediation; ///< fixed text; empty when there is none
    std::uint32_t retry_after_seconds;
    bool caller_fault; ///< audit result "denied" rather than "failure"
};

/// The answer of `error`. CheckOpen and DuplicateFound are a 409 with no retry hint.
/// `current_state` (when the service gave one) is NOT in this table: the route appends
/// `state_remediation(failure)` for the states it names.
[[nodiscard]] constexpr ResolutionRefusal resolution_refusal_of(ResolutionError error) noexcept {
    const auto fault = [error](int status, std::string_view remediation = {}) {
        return ResolutionRefusal{status,
                                 resolution_error_name(error),
                                 resolution_error_message(error),
                                 remediation,
                                 0,
                                 true};
    };
    switch (error) {
    case ResolutionError::BadRequest:
        return fault(400);
    case ResolutionError::NotFound:
        return fault(404);
    case ResolutionError::WrongState:
        return fault(409, "read the request to see its state; only a request that is pending or "
                          "retry_wait, or dead with an ordering key, can be cancelled, only one in "
                          "needs_resolution can be resolved, only one that is dead can be "
                          "replayed, and a preview can be read of one that is dead or in "
                          "needs_resolution");
    case ResolutionError::AttemptMismatch:
        return fault(409, "read the request again, check what happened to it (its attempts for a "
                          "request in needs_resolution, its audit rows for a dead one), and "
                          "decide again with the attempt number it now has");
    case ResolutionError::InFlight:
        return fault(409, "wait for the attempt to end, then read the request again");
    case ResolutionError::DuplicateRiskUnconfirmed:
        return fault(422, "send again only when the vendor has not applied the request; set "
                          "confirm_duplicate_risk to true to accept the risk of a duplicate");
    case ResolutionError::PayloadExpired:
        return fault(409, "the request's data was removed when its retention period ended, so it "
                          "cannot be sent again. Submit a new request, but first search the vendor "
                          "for the record unless this one shows that nothing was sent: attempt_no "
                          "is 0 or 1, generation is 1, outcome is absent or not_sent, and state is "
                          "not sending, needs_resolution, delivered or abandoned. If you cannot "
                          "read it, search. Do not submit if state is delivered or the record is "
                          "there; a search that finds nothing is not proof that it is not");
    case ResolutionError::PreviewStale:
        return fault(409, "the request or its connection's settings (revision) changed after the "
                          "preview was made; read the preview again and repeat the call with the "
                          "new preview_token");
    case ResolutionError::NotReplayable:
        return fault(422, "read the preview of the request: it names the refusal. A connection "
                          "setting can be corrected; then read the preview again. A removed "
                          "connection, a changed pack and stored data that does not render cannot "
                          "be corrected: submit a new request, after cancelling this one if it is "
                          "dead with an ordering key, which releases its key. Before the new "
                          "request, search the vendor for the record unless this one shows "
                          "that nothing was sent: attempt_no is 0 or 1, generation is 1, outcome "
                          "is absent or not_sent (a cancel keeps all three and replaces the "
                          "reason), and state is not sending, needs_resolution, delivered or "
                          "abandoned. If you cannot read it, search. Do not submit if state is "
                          "delivered or the record is there; a search that finds nothing is not "
                          "proof that it is not");
    case ResolutionError::EffectUnknown:
        return fault(409, "the attempt of the request's latest claim may have reached the vendor, "
                          "so it is not replayed; check the vendor, and submit a new request if "
                          "it is needed");
    case ResolutionError::QueueFull:
        // The submit route's answer for a full queue: 429, the same wait, a transient refusal.
        return ResolutionRefusal{429,
                                 resolution_error_name(error),
                                 resolution_error_message(error),
                                 "retry after the wait given; a queue held full by requests that "
                                 "need an operator does not clear by waiting",
                                 kQueueFullRetrySeconds,
                                 false};
    case ResolutionError::OutcomeUnknown:
        // No wait is given: the caller must first find out whether the change was made.
        return ResolutionRefusal{503,
                                 resolution_error_name(error),
                                 resolution_error_message(error),
                                 "read the request: its state, reason and generation show whether "
                                 "the change was made; the same call can then be made again (a "
                                 "supervised MCP token needs a new approval for it, because the "
                                 "first call used its ticket), and answers a repeat when the "
                                 "change was made and the request has not moved on",
                                 0,
                                 false};
    case ResolutionError::CheckOpen:
        // The sender's check is still asking the vendor; it ends by itself at its time limit.
        return fault(409,
                     "wait for the check to end, then read the request again; it can be marked "
                     "delivered or abandoned meanwhile, but not sent again");
    case ResolutionError::DuplicateFound:
        // For good: no send_again or replay is accepted, whether the request waits in
        // needs_resolution or is dead. One text serves both states: the request names the actions
        // it accepts.
        return fault(409,
                     "the request cannot be sent again; read the vendor's records, and take only "
                     "an action the request lists in accepted_actions");
    case ResolutionError::Unavailable:
        return ResolutionRefusal{503,
                                 resolution_error_name(error),
                                 resolution_error_message(error),
                                 "retry after the wait given; nothing was changed",
                                 retry_after_seconds(error),
                                 false};
    case ResolutionError::kCount:
        break;
    }
    return ResolutionRefusal{503, "unavailable", resolution_error_message(ResolutionError::Unavailable),
                             {}, kStoreUnavailableRetrySeconds, false};
}

/// The audit-safe sentence naming the state a refusal found the request in, and for NotReplayable
/// the refusal a send would meet (the fixed token of PreviewRefusal), or empty when the service
/// gave neither. Fixed text built from the state's and the refusal's own tokens.
[[nodiscard]] std::string state_remediation(const ResolutionFailure& failure);

/// The JSON of a preview, for the route and the MCP tool: `request_id`, `state`,
/// `next_generation`, `guarantee`, `method`, `url`, `headers` (each `name`, `value`, `credential`),
/// `content_type`, `body`, `body_shown`, `masked` (the names of the personal variables shown as a
/// stand-in), `paused` and `preview_token`. A header marked `credential` always shows the fixed
/// text "[credential]", whatever the preview held. Never a variable's real personal value, a
/// credential or a vendor byte.
[[nodiscard]] nlohmann::json preview_view(const ReplayPreview& preview);

} // namespace outbound

class OutboundResolutionRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    /// The auditing permission gate (`require_permission`): writes 401/403/503 and returns false.
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    /// The MFA step-up gate: writes 401 and returns false when an enrolled caller's proof is
    /// stale. Empty = pass-through (a test seam; server.cpp always wires the shared closure).
    using StepUpFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                        const auth::Session&, const std::string& action_label)>;

    using AttributionFn = std::function<outbound::SubmitAttribution(const httplib::Request&)>;

    /// The seams of the service, so the routes run without a database.
    using CancelFn = std::function<outbound::ResolutionService::Result<outbound::ResolutionResult>(
        const outbound::Actor&, std::string_view id, const std::optional<std::string>& note)>;
    using ResolveFn = std::function<outbound::ResolutionService::Result<outbound::ResolutionResult>(
        const outbound::Actor&, const outbound::ResolveCommand&)>;
    using ReplayFn = std::function<outbound::ResolutionService::Result<outbound::ResolutionResult>(
        const outbound::Actor&, const outbound::ReplayCommand&)>;
    using PreviewFn = std::function<outbound::ResolutionService::Result<outbound::ReplayPreview>(
        const outbound::Actor&, std::string_view id, const outbound::RequestReadScope&)>;

    struct Deps {
        AuthFn auth_fn;
        AuditFn audit_fn;
        PermFn perm_fn;
        /// Same-site gate of the writes.
        WriteGate write_gate;
        StepUpFn step_up_fn;
        /// The attribution of a request, copied into the audit rows of the action. Empty = none
        /// recorded (a test seam; server.cpp wires it).
        AttributionFn attribution_fn;
        CancelFn cancel_fn;
        ResolveFn resolve_fn;
        ReplayFn replay_fn;
        PreviewFn preview_fn;
        /// Whose requests the caller may preview (outbound_request_visibility.hpp); the username
        /// is the session's. Empty, like an empty `preview_fn`, answers the preview 503.
        outbound::ReadScopeFn read_scope_fn;
        /// Answers whether the service and the request store are open. Empty = not ready (503).
        std::function<bool()> ready_fn;
    };

    /// Production overload - wraps `httplib::Server&` in an HttplibRouteSink.
    void register_routes(httplib::Server& svr, Deps deps);

    /// Sink-based overload - used by tests (tests/unit/server/test_route_sink.hpp).
    void register_routes(HttpRouteSink& sink, Deps deps);

private:
    Deps deps_;
};

} // namespace yuzu::server
