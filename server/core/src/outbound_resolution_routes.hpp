#pragma once

/// @file outbound_resolution_routes.hpp
/// `POST /api/v1/outbound/requests/{id}/cancel` and `.../{id}/resolve` (PR 1.9): an operator ends
/// a request that is not being sent (or releases a `dead` one that holds an ordering key), or
/// settles one the engine could not (`needs_resolution`) as delivered, send again or abandoned.
/// The routes are thin adapters over ResolutionService (outbound_resolution_service.hpp): they
/// authorise the caller, read the body strictly and map
/// the service's answer. They write no SQL and no audit row of an action; the service writes the
/// `attempted` and outcome rows. The one audit row a route writes itself is a refusal it makes
/// before the service runs (an engine principal; a body that does not parse), result `denied`.
///
/// GATE, in order: `auth_fn`; an engine principal is refused; `perm_fn` for
/// `OutboundRequest:Write` (it also refuses a service-scoped token, an operator-tier or read-only
/// MCP-tier token, and, for a supervised MCP-tier token, answers the tier policy's 403 that points
/// at the MCP tool and its approval ticket); the same-site check of a cookie session; MFA step-up
/// (`step_up_fn`; both rows are kRequired in step_up_policy.hpp); the service is open (503 when
/// not); the body is read (413 over kResolutionBodyMaxBytes, 400 when it is not the shape below).
/// An unwired `auth_fn` or `perm_fn` answers 503.
///
/// CANCEL OF A KEYED HEAD. Cancel also accepts a `dead` request that has an ordering key: it ends
/// as `cancelled`, its first outcome stays on the record, and the later requests of its ordering
/// key (same connection and submitter) can then be sent. A `dead` request with no ordering key is
/// refused as `wrong_state`: it holds nothing back.
///
/// BODIES. Cancel: empty, or one JSON object `{note?}`. Resolve: one JSON object
/// `{action, expected_attempt_no, external_ref?, confirm_duplicate_risk?, note?}`; `action` is
/// `delivered`, `send_again` or `abandon`; `external_ref` goes with `delivered` only. No unknown
/// key, no duplicate key, no wrong type.
///
/// ANSWERS. 200 `{request_id, state, generation, repeat, audit_persisted?}`. `repeat: true` means
/// the same action had already been applied and nothing changed, so a retried call is safe;
/// `audit_persisted: false` (and `Sec-Audit-Failed: true`) means the change committed and its
/// outcome audit row could not be stored. Refusals, fixed text: 400 `bad_body` or `bad_request`,
/// 403, 404 `not_found`, 409 `wrong_state` / `attempt_mismatch` / `in_flight` (the request's
/// current state is named in the remediation), 413, 422 `duplicate_risk_unconfirmed`, 503
/// `unavailable` with `Retry-After` and `retry_after_ms` (5 seconds).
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
#include <yuzu/server/auth.hpp>

#include "audited_write.hpp" // WriteGate
#include "http_route_sink.hpp"
#include "outbound_request.hpp"
#include "outbound_resolution_service.hpp"

namespace yuzu::server {

namespace outbound {

/// The largest body of a cancel or a resolve. A legal body is under 1 KiB; the cap leaves room for
/// a note and a reference of their longest with every byte escaped as `\u00XX` (six bytes).
inline constexpr std::size_t kResolutionBodyMaxBytes = 4096;
static_assert(kResolutionBodyMaxBytes >= 6 * (kMaxNoteBytes + kMaxExternalRefBytes) + 512,
              "the body cap must admit a note and a reference of their longest, every byte escaped");

/// A resolve body read and judged for shape and for the note and reference rules.
struct ResolveBody {
    ResolveAction action = ResolveAction::Abandon;
    std::int32_t expected_attempt_no = 0;
    std::optional<std::string> external_ref;
    bool confirm_duplicate_risk = false;
    std::optional<std::string> note;
};

/// A refused body. `message` is fixed text naming at most a field, never a value.
struct ResolutionBodyFault {
    std::string_view message;
};

/// Read a resolve body strictly: one JSON object, no duplicate key at any depth, no unknown key,
/// no wrong type, at most kResolutionBodyMaxBytes. `expected_attempt_no` is an integer from 1 to
/// 2^31-1. `external_ref` is allowed only with `delivered` and must pass valid_external_ref; `note`
/// must pass valid_note; `confirm_duplicate_risk: true` is allowed only with `send_again`.
[[nodiscard]] std::expected<ResolveBody, ResolutionBodyFault>
parse_resolve_body(std::string_view body);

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

/// The answer of `error`. `current_state` (when the service gave one) is NOT in this table: the
/// route appends `state_remediation(failure)` for the states it names.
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
                          "retry_wait, or dead with an ordering key, can be cancelled, and only "
                          "one in needs_resolution can be resolved");
    case ResolutionError::AttemptMismatch:
        return fault(409, "read the request again, check its attempts, and decide again with the "
                          "attempt number it now has");
    case ResolutionError::InFlight:
        return fault(409, "wait for the attempt to end, then read the request again");
    case ResolutionError::DuplicateRiskUnconfirmed:
        return fault(422, "send again only when the vendor has not applied the request; set "
                          "confirm_duplicate_risk to true to accept the risk of a duplicate");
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

/// The audit-safe sentence naming the state a refusal found the request in, or empty when the
/// service gave none. Fixed text built from the state's own token.
[[nodiscard]] std::string state_remediation(const ResolutionFailure& failure);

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
