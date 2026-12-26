#pragma once

/// @file outbound_resolution_service.hpp
/// The one door an operator uses to end or resolve an outbound request (PR 1.9): cancel a request
/// that is not being sent, or release a dead one that holds an ordering key, or resolve one the
/// engine could not settle (`needs_resolution`) as delivered, send again or abandoned. The REST
/// routes and the MCP tools are thin adapters over this service; neither writes SQL or an audit
/// row.
///
/// ORDER. Validate, read the request, answer an idempotent repeat, write the `attempted` audit row,
/// write the sender's owed outcome row when the request owes one (see OWED ROW), make the one
/// guarded store change, write the outcome audit row. The `attempted` row comes first and fails
/// closed: when it cannot be stored nothing changes (Unavailable). When the outcome row cannot be
/// stored after the change committed, the change stands, the result says `audit_persisted = false`
/// and `yuzu_server_outbound_audit_failures_total` counts it; the `attempted` row is the durable
/// record, and nothing retries the outcome row.
///
/// OWED ROW. A request that reached `needs_resolution` by a lost claim, or sits in `retry_wait` or
/// `dead` after an attempt whose audit write failed, still has `audit_owed` set: the sender's
/// outcome row for that attempt is not stored yet, and the reconciler would build it from the
/// columns the request has when it runs. An operator action changes those columns (state, reason,
/// attempt guard), so the store's guarded change of each of the four actions (cancel, delivered,
/// send again, abandon) does not match a request that owes its row. For every action the service
/// writes that owed row itself, from the columns the request has now and with the reconciler's own
/// row builder (build_outcome_row), and clears the flag of that attempt; only then does the change
/// match. When the owed row or the flag clear fails, nothing is changed (Unavailable). The trail
/// therefore shows the sender's row for the earlier attempt first, then the operator's rows.
///
/// RETRY. The sender can settle or reclaim the request after the service's first read, so the first
/// change can match nothing for a request that is owed after all. One loop, the same for all four
/// actions, makes at most two changes. After a change that matched nothing the service reads the
/// request again. A repeat is answered as one. After the first change only (a second miss is
/// always refused): a request that is being sent is refused (a cancel is InFlight, a resolve
/// WrongState) and no owed row is built for it; a request whose fresh read shows `audit_owed` gets
/// its owed row written and the change made once more; a request that is not owed but still reads
/// as one the action takes (for a resolve, in `needs_resolution` with the attempt number the
/// caller saw) gets the change made once more, because the sender set and cleared the flag in
/// between. Anything else is refused from the fresh read (WrongState, InFlight or
/// AttemptMismatch). The loop does not address a request that owes its row and that the sender
/// claims again before the row is stored.
///
/// REPEAT. A repeat of an action already applied (same action on a request already in that end
/// state, with the same attempt number) answers success with `repeat = true`, changes nothing and
/// writes no audit row, so a retried HTTP call or tool call is safe. A different action on a
/// finished request is WrongState.
///
/// KEYED HEAD. Cancel also releases a `dead` request that has an ordering key: it becomes
/// `cancelled` (its first outcome stays) and the later requests of its key, connection and
/// submitter can be sent. The state rule is the store's guarded change, so this service adds no
/// state check of its own; a `dead` request with no ordering key changes nothing and is
/// WrongState.
///
/// DUPLICATE RISK. `send_again` is the one place the engine knowingly allows a second effect: the
/// vendor may already have acted on the earlier send. It is refused unless the caller sets
/// `confirm_duplicate_risk`. Yuzu cannot verify an operator's "delivered" or "not delivered"; the
/// request is marked as resolved by an operator and nothing more is claimed.
///
/// The service opens no credential, resolves no name and sends nothing. The caller authorises the
/// operator; the service records who it was told. A re-sent request keeps its original submitter:
/// the sender rechecks that submitter's authority at send time as for any request.
///
/// A `note` and an `external_ref` never reach a log line, a metric label or the request row's
/// reason. The note is shown in the audit rows (one audit token, cut at kMaxNoteBytes); the
/// reference is not: a row says only whether one was given and how long it was.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_enqueue_service.hpp"
#include "outbound_request.hpp"
#include "outbound_request_types.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

class OutboundRequestStore;

/// The audit actions, one per route.
inline constexpr std::string_view kCancelAuditAction = "outbound.request.cancel";
inline constexpr std::string_view kResolveAuditAction = "outbound.request.resolve";
/// Longest `note`, in bytes.
inline constexpr std::size_t kMaxNoteBytes = 256;

/// Counter of operator actions by `action` (cancel, delivered, send_again, abandon) and `result`
/// (applied, repeat, refused, failed). Both labels are closed sets, pre-seeded at zero.
inline constexpr std::string_view kOperatorActionsMetric = "yuzu_server_outbound_operator_actions_total";
/// Counter of audit rows an operator action could not store after the change committed, by
/// `action` (the audit action).
inline constexpr std::string_view kResolutionAuditFailuresMetric =
    "yuzu_server_outbound_audit_failures_total";
/// Gauges set by OutboundRequestStore::refresh_resolution_gauges.
inline constexpr std::string_view kNeedsResolutionMetric = "yuzu_server_outbound_needs_resolution";
inline constexpr std::string_view kNeedsResolutionOldestAgeMetric =
    "yuzu_server_outbound_needs_resolution_oldest_age_seconds";

enum class ResolveAction : std::uint8_t { Delivered, SendAgain, Abandon, kCount };

/// `delivered`, `send_again` or `abandon`: the spelling of the REST body, the MCP argument, the
/// audit rows and the metric label.
[[nodiscard]] constexpr std::string_view resolve_action_name(ResolveAction action) noexcept {
    switch (action) {
    case ResolveAction::Delivered:
        return "delivered";
    case ResolveAction::SendAgain:
        return "send_again";
    case ResolveAction::Abandon:
        return "abandon";
    case ResolveAction::kCount:
        break;
    }
    return "unknown";
}

[[nodiscard]] constexpr std::optional<ResolveAction>
resolve_action_from_name(std::string_view text) noexcept {
    for (std::size_t i = 0; i < static_cast<std::size_t>(ResolveAction::kCount); ++i) {
        if (resolve_action_name(static_cast<ResolveAction>(i)) == text)
            return static_cast<ResolveAction>(i);
    }
    return std::nullopt;
}

/// Why an operator action was refused. `kCount` is the number of codes, not a code. Every refusal
/// has a fixed name and a fixed message; neither holds a request value.
enum class ResolutionError : std::uint8_t {
    BadRequest,                ///< an id, attempt number, reference or note the service refuses
    NotFound,                  ///< no request has that id
    WrongState,                ///< the request is not in a state the action works on
    AttemptMismatch,           ///< the request has another attempt number than the caller saw
    InFlight,                  ///< cancel of a request that is being sent
    DuplicateRiskUnconfirmed,  ///< send_again without `confirm_duplicate_risk`
    Unavailable,               ///< the store or the audit store could not take the action
    kCount,
};

[[nodiscard]] constexpr std::string_view resolution_error_name(ResolutionError error) noexcept {
    switch (error) {
    case ResolutionError::BadRequest:
        return "bad_request";
    case ResolutionError::NotFound:
        return "not_found";
    case ResolutionError::WrongState:
        return "wrong_state";
    case ResolutionError::AttemptMismatch:
        return "attempt_mismatch";
    case ResolutionError::InFlight:
        return "in_flight";
    case ResolutionError::DuplicateRiskUnconfirmed:
        return "duplicate_risk_unconfirmed";
    case ResolutionError::Unavailable:
        return "unavailable";
    case ResolutionError::kCount:
        break;
    }
    return "unknown";
}

[[nodiscard]] constexpr std::string_view resolution_error_message(ResolutionError error) noexcept {
    switch (error) {
    case ResolutionError::BadRequest:
        return "the request id, attempt number, reference or note is not accepted";
    case ResolutionError::NotFound:
        return "no request has that id";
    case ResolutionError::WrongState:
        return "the request is not in a state this action works on";
    case ResolutionError::AttemptMismatch:
        return "the request has moved on: read it again and decide again";
    case ResolutionError::InFlight:
        return "the request is being sent; it can be cancelled only after the attempt ends";
    case ResolutionError::DuplicateRiskUnconfirmed:
        return "sending again may repeat an effect the vendor already applied: confirm the "
               "duplicate risk to go on";
    case ResolutionError::Unavailable:
        return "the request queue or the audit record is unavailable, so nothing was changed";
    case ResolutionError::kCount:
        break;
    }
    return "unknown";
}

/// Seconds a caller should wait before it retries; 0 when waiting does not help. Only Unavailable
/// has a hint, the fixed store wait of outbound_request.hpp (the same as a submit's).
[[nodiscard]] constexpr std::uint32_t retry_after_seconds(ResolutionError error) noexcept {
    return error == ResolutionError::Unavailable ? kStoreUnavailableRetrySeconds : 0;
}

/// A refused operator action. `current_state` is set for WrongState, AttemptMismatch and InFlight
/// (the state the request is in now), so a surface can show it.
struct ResolutionFailure {
    ResolutionError error = ResolutionError::Unavailable;
    std::optional<RequestState> current_state;
};

/// Who acts and through which surface. The caller has authorised `principal`.
struct Actor {
    std::string principal;      ///< who the audit rows show; never empty
    std::string correlation_id; ///< shown in the audit rows through `audit_token`
    SubmitSurface surface = SubmitSurface::Rest;
    std::optional<std::string> token_id;    ///< the API token the call came in with, shown in rows
    std::optional<std::string> approval_id; ///< the approval id of an MCP call, shown in rows
    /// Request attribution (class, address, agent, session, role) copied onto every audit row of
    /// the operator action (attempted, outcome); empty when the surface has none. The sender's
    /// owed outcome row is a system row and does not carry it.
    SubmitAttribution attribution;
};

struct ResolveCommand {
    std::string id; ///< request uuid
    ResolveAction action = ResolveAction::Abandon;
    /// The attempt number the caller saw. Required for every action: a stale screen cannot
    /// resolve a request that moved on.
    std::int32_t expected_attempt_no = 0;
    /// `delivered` only: the vendor's reference to its record, when the operator knows it.
    std::optional<std::string> external_ref;
    bool confirm_duplicate_risk = false; ///< `send_again` only
    std::optional<std::string> note;
};

struct ResolutionResult {
    std::string request_id;
    RequestState state = RequestState::Pending; ///< the state the request is in now
    std::int32_t generation = 1;
    bool repeat = false;          ///< the action had been applied already; nothing was changed
    bool audit_persisted = true;  ///< false when the outcome audit row could not be stored
};

/// True for text a `note` may hold: at most kMaxNoteBytes, no control byte, well-formed UTF-8.
[[nodiscard]] bool valid_note(std::string_view note) noexcept;
/// True for a reference an operator may record: 1 to kMaxExternalRefBytes bytes, no control byte,
/// well-formed UTF-8 (the same rule an extracted reference passes).
[[nodiscard]] bool valid_external_ref(std::string_view ref) noexcept;

/// The store seam, so the service can be tested without a database. The real implementation
/// forwards to OutboundRequestStore.
class ResolutionBackend {
public:
    template <class T> using Result = std::expected<T, RequestError>;
    virtual ~ResolutionBackend() = default;
    [[nodiscard]] virtual bool open() const = 0;
    [[nodiscard]] virtual Result<RequestHead> head_of(std::string_view id) const = 0;
    /// The whole stored request (no variables): the columns of the sender's owed outcome row.
    [[nodiscard]] virtual Result<RequestRecord> record_of(std::string_view id) const = 0;
    /// Clears `audit_owed` of attempt `attempt_no` (false: already clear or another attempt's).
    [[nodiscard]] virtual Result<bool> mark_audit_written(std::string_view id,
                                                          std::int32_t attempt_no) = 0;
    [[nodiscard]] virtual Result<TransitionOutcome> cancel(std::string_view id) = 0;
    [[nodiscard]] virtual Result<TransitionOutcome>
    resolve_delivered(std::string_view id, std::int32_t attempt_no, std::string_view ref) = 0;
    [[nodiscard]] virtual Result<TransitionOutcome>
    resolve_send_again(std::string_view id, std::int32_t attempt_no, std::chrono::seconds ttl) = 0;
    [[nodiscard]] virtual Result<TransitionOutcome> resolve_abandon(std::string_view id,
                                                                    std::int32_t attempt_no) = 0;
};

class StoreResolutionBackend final : public ResolutionBackend {
public:
    explicit StoreResolutionBackend(OutboundRequestStore& requests) : requests_(requests) {}
    [[nodiscard]] bool open() const override;
    [[nodiscard]] Result<RequestHead> head_of(std::string_view id) const override;
    [[nodiscard]] Result<RequestRecord> record_of(std::string_view id) const override;
    [[nodiscard]] Result<bool> mark_audit_written(std::string_view id,
                                                  std::int32_t attempt_no) override;
    [[nodiscard]] Result<TransitionOutcome> cancel(std::string_view id) override;
    [[nodiscard]] Result<TransitionOutcome>
    resolve_delivered(std::string_view id, std::int32_t attempt_no, std::string_view ref) override;
    [[nodiscard]] Result<TransitionOutcome>
    resolve_send_again(std::string_view id, std::int32_t attempt_no,
                       std::chrono::seconds ttl) override;
    [[nodiscard]] Result<TransitionOutcome> resolve_abandon(std::string_view id,
                                                            std::int32_t attempt_no) override;

private:
    OutboundRequestStore& requests_;
};

class ResolutionService {
public:
    template <class T> using Result = std::expected<T, ResolutionFailure>;

    /// `backend` must outlive the service. `audit` may be empty only in a test: an empty sink
    /// counts as an audit store that cannot store, so nothing is changed.
    ResolutionService(ResolutionBackend& backend, SubmitAuditSink audit);

    ResolutionService(const ResolutionService&) = delete;
    ResolutionService& operator=(const ResolutionService&) = delete;
    ResolutionService(ResolutionService&&) = delete;
    ResolutionService& operator=(ResolutionService&&) = delete;
    ~ResolutionService() = default;

    /// Describes and pre-seeds the counters. Call before the first action.
    void set_metrics(yuzu::MetricsRegistry* metrics);

    /// Cancel a request in `pending` or `retry_wait`, or a `dead` request that has an ordering key
    /// (cancelling it lets the later requests of its key be sent; the store makes the change and
    /// refuses a `dead` request with no key, and any request that still owes its sender row: the
    /// service writes that row first, see OWED ROW and RETRY above). A request being sent is
    /// InFlight; any other state is WrongState (a `cancelled` request answers success, repeat).
    [[nodiscard]] Result<ResolutionResult> cancel(const Actor& actor, std::string_view id,
                                                  const std::optional<std::string>& note);

    /// Resolve a request in `needs_resolution`; see ResolveCommand. `send_again` without
    /// `confirm_duplicate_risk` is DuplicateRiskUnconfirmed and nothing is written. `send_again`
    /// gives the request a full default lifetime (kDefaultTtl) from now: the lifetime it was
    /// submitted with is not kept.
    [[nodiscard]] Result<ResolutionResult> resolve(const Actor& actor, const ResolveCommand& command);

private:
    struct Plan;
    [[nodiscard]] Result<ResolutionResult> run(const Actor& actor, const Plan& plan);
    void count(std::string_view action, std::string_view result) const;

    ResolutionBackend& backend_;
    SubmitAuditSink audit_;
    yuzu::MetricsRegistry* metrics_{nullptr};
};

} // namespace yuzu::server::outbound
