#pragma once

/// @file outbound_resolution_service.hpp
/// The one door an operator uses to end, resolve or replay an outbound request: cancel a request
/// that is not being sent (`pending` or `retry_wait`), or release a `dead` one that holds an
/// ordering key, resolve one the engine could not settle (`needs_resolution`) as delivered, send
/// again or abandoned, replay one that ended `dead`, and preview what the next send of a request
/// would be. The REST routes and the MCP tools are thin adapters over this service; neither writes
/// SQL or an audit row.
///
/// ORDER. Validate, read the request, answer an idempotent repeat, write the `attempted` audit row,
/// check a replay (see REPLAY), write the sender's owed outcome row when the request owes one (see
/// OWED ROW), make the one guarded store change (see RETRY), write the outcome audit row. The
/// `attempted` row comes first and fails closed: when it cannot be stored nothing changes
/// (Unavailable). When the outcome row cannot be stored after the change committed, the change
/// stands, the result says `audit_persisted = false` and
/// `yuzu_server_outbound_audit_failures_total` counts it; the `attempted` row is the durable
/// record, and nothing retries the outcome row.
///
/// OWED ROW. A request that reached `needs_resolution` by a lost claim, or sits in `retry_wait` or
/// `dead` after an attempt whose audit write failed, still has `audit_owed` set: the sender's
/// outcome row for that attempt is not stored yet, and the reconciler would build it from the
/// columns the request has when it runs. An operator action changes those columns (state, reason,
/// attempt guard), so the store's guarded change of each of the five actions (cancel, delivered,
/// send again, abandon, replay) does not match a request that owes its row. For every action the
/// service writes that owed row itself, from the columns the request has now and with the
/// reconciler's own row builder (build_outcome_row), and clears the flag of that attempt; only then
/// does the change match. When the owed row or the flag clear fails, nothing is changed
/// (Unavailable). The trail therefore shows the sender's row for the earlier attempt first, then
/// the operator's rows.
///
/// RETRY. The sender can settle or reclaim the request after the service's first read, so the first
/// change can match nothing for a request that is owed after all. One loop, the same for all five
/// actions, makes at most two changes. After a change that matched nothing the service reads the
/// request again. A repeat is answered as one. After the first change only (a second miss is
/// always refused), and only when the fresh read shows the generation the first read showed (only
/// an operator's replay or send again raises it, so another generation is another request than
/// the one this operator read: a second cancel would end what another operator just replayed, and
/// the token of a replay or send again names the earlier generation): a request that is being sent
/// is refused (a cancel is InFlight, the others WrongState) and no owed row is built for it; a
/// request whose fresh read shows `audit_owed` gets its owed row written and the change made once
/// more; a request that is not owed but still reads as one the action takes (a cancel: `pending`,
/// `retry_wait` or `dead`; a replay: `dead` with the attempt number the caller saw; a resolve:
/// `needs_resolution` with that attempt number) gets the change made once more, because the sender
/// set and cleared the flag in between. Anything else is refused from the fresh read (WrongState,
/// InFlight, AttemptMismatch, or for a replay PayloadExpired when the payload was dropped). The
/// sender does not claim a `retry_wait` request while it owes its row, so no claim moves such a
/// request before its row is stored; a `pending` request that carries the flag would be claimed,
/// but no statement of the store leaves one (the resolve changes and replay_dead do not match a
/// request that owes its row), so the loop does not address it. When the second change is made from
/// a read that shows another state or attempt number than the first, the rows written after it
/// carry `changed_from` and `changed_attempt_no`, the state and attempt that read showed (`from`
/// and `attempt_no` stay what the first read saw).
///
/// UNKNOWN OUTCOME. When the change matched but its commit then failed (the connection can drop
/// after the server committed and before the answer), the store answers OutcomeUnknown and the
/// service answers `ResolutionError::OutcomeUnknown`, for each of the five actions. The service
/// neither makes the change again nor reads the request again: the `attempted` row is followed by
/// a `failure` row with `reason=outcome_unknown`, and the caller reads the request to see whether
/// the change was made. Unavailable, in contrast, is answered only when nothing was changed.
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
/// CANCEL OF WHAT WAS READ. The store's cancel names the state and the attempt number of the
/// request as this service read it, and does not match a request that still owes its sender row
/// (`audit_owed`). So a cancel never ends a request that moved on since: a `dead` head that another
/// operator replayed is `pending` again and its cancel is WrongState (naming `pending`), not a
/// cancel of the replay. The one more try of a cancel that matched nothing is the RETRY loop above;
/// a `dead` request with no ordering key misses, and because the read does not show the key the
/// change is made a second time from the same state and attempt, misses again and is WrongState.
///
/// REPLAY. A `dead` request is replayed only with the preview token the operator was shown. It is
/// audit-first like every other action: after the repeat check the `attempted` row is written
/// (fail closed), then the request is checked in this order, and a refusal writes its `denied` row
/// (a failed read, its `failure` row) and changes nothing: the request is `dead`, the attempt
/// number is the one the caller saw, the payload is still held, the attempt of its latest claim
/// left no unknown effect, the request passes the preview's checks (the connection-and-pack checks
/// of outbound_replay_preview.hpp, not all of the sender's; a paused connection is not a refusal,
/// the request waits), and the token matches the request as it is now. Then the owed row, one
/// guarded store change (a new generation, so a new wire key) and the outcome row. A replay that
/// the store refuses as `queue_full` writes its `attempted` row and then a `failure` row. A replay
/// does not ask for a duplicate-risk confirmation: Yuzu treats a `dead` request as having had no
/// effect in its current generation. When the vendor's answer ended the request
/// (`rejected_by_vendor` or `throttle_beyond_horizon`), Yuzu does not check that the vendor created
/// nothing before it answered, so the operator searches the vendor first. `send_again` accepts the
/// same token and checks it the same way when it is given. The service writes no audit row for a
/// preview; the REST route writes only the denied `outbound.request.preview` row of an engine
/// principal's refused call.
///
/// DUPLICATE RISK. `send_again` is the one place the engine knowingly allows a second effect: the
/// vendor may already have acted on the earlier send. It is refused unless the caller sets
/// `confirm_duplicate_risk`. Yuzu cannot verify an operator's "delivered" or "not delivered"; the
/// request is marked as resolved by an operator and nothing more is claimed.
///
/// OPEN CHECK. A request whose class C mutation left an unclear send waits in `needs_resolution`
/// while the sender's check is open. `send_again`, and the preview of it, are refused while
/// the check is open (CheckOpen) and, for good, after it found more than one row (DuplicateFound).
/// A `replay` of a `dead` request, and the preview of it, are refused DuplicateFound too when a
/// check found more than one row: a late answer can set that on a request an operator already sent
/// again. The preview reads that head with its caller's scope, so a request the scope does not
/// admit is NotFound and no check state of it is told. The service reads both from the request's
/// head before it writes anything, and the
/// store's guard is the authority, so a request whose check opened or whose duplicate was found
/// after the first read is refused with the same answer from a fresh read. `delivered` and
/// `abandon` are allowed while the check waits (the request is in `needs_resolution`); while a
/// check is being sent the state is `sending`, a cancel is refused as InFlight and every other
/// action as WrongState.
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

#include "outbound_connection.hpp"
#include "outbound_enqueue_service.hpp"
#include "outbound_replay_preview.hpp"
#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_types.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

class DefinitionCatalogue;
class OutboundConnectionStore;
class OutboundRequestStore;

/// The audit actions, one per route.
inline constexpr std::string_view kCancelAuditAction = "outbound.request.cancel";
inline constexpr std::string_view kResolveAuditAction = "outbound.request.resolve";
inline constexpr std::string_view kReplayAuditAction = "outbound.request.replay";
/// Longest `note`, in bytes.
inline constexpr std::size_t kMaxNoteBytes = 256;

/// Counter of operator actions by `action` (cancel, delivered, send_again, abandon, replay,
/// preview) and `result` (applied, repeat, refused, failed). Both labels are closed sets,
/// pre-seeded at zero.
inline constexpr std::string_view kOperatorActionsMetric =
    "yuzu_server_outbound_operator_actions_total";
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
    BadRequest,               ///< an id, attempt number, reference or note the service refuses
    NotFound,                 ///< no request has that id
    WrongState,               ///< the request is not in a state the action works on
    AttemptMismatch,          ///< the request has another attempt number than the caller saw
    InFlight,                 ///< cancel of a request that is being sent
    DuplicateRiskUnconfirmed, ///< send_again without `confirm_duplicate_risk`
    Unavailable,              ///< the store or the audit store could not take the action
    PayloadExpired,           ///< replay: the request's payload is no longer held
    PreviewStale,             ///< the preview token does not match the request as it is now
    NotReplayable,            ///< the request could not be sent as it stands (`refusal` says why)
    QueueFull,                ///< replay: the queue is at one of its caps
    EffectUnknown,            ///< replay: the attempt of the latest claim may have had an effect
    OutcomeUnknown,           ///< the change matched but its commit is not confirmed
    CheckOpen,                ///< send_again: the request's check is still open
    DuplicateFound,           ///< send_again or replay: the check found more than one row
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
    case ResolutionError::PayloadExpired:
        return "payload_expired";
    case ResolutionError::PreviewStale:
        return "preview_stale";
    case ResolutionError::NotReplayable:
        return "not_replayable";
    case ResolutionError::QueueFull:
        return "queue_full";
    case ResolutionError::EffectUnknown:
        return "effect_unknown";
    case ResolutionError::OutcomeUnknown:
        return "outcome_unknown";
    case ResolutionError::CheckOpen:
        return "check_open";
    case ResolutionError::DuplicateFound:
        return "duplicate_found";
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
    case ResolutionError::PayloadExpired:
        return "the request's payload is no longer held, so it cannot be sent again: submit a "
               "new request, after a search of the vendor for the record if the reason is "
               "rejected_by_vendor or throttle_beyond_horizon, or the generation is above 1";
    case ResolutionError::PreviewStale:
        return "the request or its connection's settings (revision) has changed since the "
               "preview: preview it again";
    case ResolutionError::NotReplayable:
        return "the request could not be sent as it stands: see the refusal";
    case ResolutionError::QueueFull:
        return "the request queue is full: try again later";
    case ResolutionError::EffectUnknown:
        return "the request's last attempt has an unknown outcome, so it cannot be replayed "
               "safely; read the request and its attempts again";
    case ResolutionError::OutcomeUnknown:
        return "it is not known whether the change was made";
    case ResolutionError::CheckOpen:
        return "the request's check is still open, so it cannot be sent again until the check ends";
    case ResolutionError::DuplicateFound:
        return "the check found more than one row, so the request cannot be sent again";
    case ResolutionError::kCount:
        break;
    }
    return "unknown";
}

/// Seconds a caller should wait before it retries; 0 when waiting does not help. Unavailable and
/// QueueFull have a hint, the fixed waits of outbound_request.hpp (the same as a submit's).
[[nodiscard]] constexpr std::uint32_t retry_after_seconds(ResolutionError error) noexcept {
    switch (error) {
    case ResolutionError::Unavailable:
        return kStoreUnavailableRetrySeconds;
    case ResolutionError::QueueFull:
        return kQueueFullRetrySeconds;
    default:
        return 0;
    }
}

/// A refused operator action. `current_state` is the state the request was found in, set when the
/// refusal came from a read of the request: WrongState, AttemptMismatch, InFlight, PayloadExpired,
/// EffectUnknown, NotReplayable, PreviewStale, CheckOpen and DuplicateFound carry it, so a surface
/// can show it; the others
/// (BadRequest, NotFound, Unavailable, QueueFull, OutcomeUnknown, DuplicateRiskUnconfirmed) carry
/// none. `refusal` is set for NotReplayable: the fixed token of the preview check that failed
/// (preview_refusal_name).
struct ResolutionFailure {
    ResolutionError error = ResolutionError::Unavailable;
    std::optional<RequestState> current_state;
    std::optional<PreviewRefusal> refusal = std::nullopt;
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
    /// `send_again` only: the preview token the operator was shown (32 lower-case hex). When given
    /// it is checked against the request as it is now; when absent nothing is checked. Any other
    /// action refuses a token as BadRequest.
    std::optional<std::string> preview_token;
    std::optional<std::string> note;
};

/// Replay of a `dead` request.
struct ReplayCommand {
    std::string id; ///< request uuid
    /// The attempt number the caller saw. A stale screen cannot replay a request that moved on.
    std::int32_t expected_attempt_no = 0;
    std::string preview_token; ///< required: 32 lower-case hex, from the preview of this request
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
    /// The head of the request, when `scope` admits it; a request it does not admit is NotFound,
    /// as an unknown id is. The scope has no default: the preview passes its caller's, and the
    /// cancel, resolve and replay paths (gated by OutboundRequest:Write alone) pass
    /// `RequestReadScope::all()` by name.
    [[nodiscard]] virtual Result<RequestHead> head_of(std::string_view id,
                                                      const RequestReadScope& scope) const = 0;
    /// The whole stored request (no variables): the columns of the sender's owed outcome row.
    [[nodiscard]] virtual Result<RequestRecord> record_of(std::string_view id) const = 0;
    /// Clears `audit_owed` of attempt `attempt_no` while the request still holds `outcome_reason`,
    /// the reason the row was built from (false: already clear, another attempt's, or the reason
    /// has changed since).
    [[nodiscard]] virtual Result<bool> mark_audit_written(std::string_view id,
                                                          std::int32_t attempt_no,
                                                          std::string_view outcome_reason) = 0;
    /// Cancels the request only if it is still in `from` with attempt number `attempt_no`, the
    /// state and attempt the caller read (see OutboundRequestStore::cancel).
    [[nodiscard]] virtual Result<TransitionOutcome> cancel(std::string_view id, RequestState from,
                                                           std::int32_t attempt_no) = 0;
    [[nodiscard]] virtual Result<TransitionOutcome>
    resolve_delivered(std::string_view id, std::int32_t attempt_no, std::string_view ref) = 0;
    [[nodiscard]] virtual Result<TransitionOutcome>
    resolve_send_again(std::string_view id, std::int32_t attempt_no, std::chrono::seconds ttl) = 0;
    [[nodiscard]] virtual Result<TransitionOutcome> resolve_abandon(std::string_view id,
                                                                    std::int32_t attempt_no) = 0;
    /// The whole stored request WITH its variables (what a preview renders), when `scope` admits
    /// it; a request it does not admit is NotFound, as an unknown id is.
    [[nodiscard]] virtual Result<RequestRecord>
    record_with_variables_of(std::string_view id, const RequestReadScope& scope) const = 0;
    /// `dead` -> `pending` as a new generation; QueueFull when a queue cap would be passed.
    [[nodiscard]] virtual Result<TransitionOutcome>
    replay_dead(std::string_view id, std::int32_t attempt_no, std::chrono::seconds ttl) = 0;
    /// True when the request's payload was dropped.
    [[nodiscard]] virtual Result<bool> payload_dropped(std::string_view id) const = 0;
    [[nodiscard]] virtual Result<std::vector<AttemptEvidence>>
    attempts_for(std::string_view id) const = 0;
    /// The connection, or ConnectionError::NotFound when it was removed.
    using ConnectionResult = std::expected<Connection, ConnectionError>;
    [[nodiscard]] virtual ConnectionResult connection_of(std::int64_t id) const = 0;
    /// The loaded definitions the preview checks the request against.
    [[nodiscard]] virtual const DefinitionCatalogue& catalogue() const = 0;
};

class StoreResolutionBackend final : public ResolutionBackend {
public:
    /// `connections` and `catalogue` serve the preview and the replay's preview check; both are
    /// borrowed and must outlive the backend. Without them (a test of the other actions) the
    /// backend answers connection_of with ConnectionError::StoreUnavailable and catalogue() with an
    /// empty catalogue, so a replay or a preview then fails closed as Unavailable.
    explicit StoreResolutionBackend(OutboundRequestStore& requests,
                                    const OutboundConnectionStore* connections = nullptr,
                                    const DefinitionCatalogue* catalogue = nullptr)
        : requests_(requests), connections_(connections), catalogue_(catalogue) {}
    [[nodiscard]] bool open() const override;
    [[nodiscard]] Result<RequestHead> head_of(std::string_view id,
                                              const RequestReadScope& scope) const override;
    [[nodiscard]] Result<RequestRecord> record_of(std::string_view id) const override;
    [[nodiscard]] Result<bool> mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                                  std::string_view outcome_reason) override;
    [[nodiscard]] Result<TransitionOutcome> cancel(std::string_view id, RequestState from,
                                                   std::int32_t attempt_no) override;
    [[nodiscard]] Result<TransitionOutcome>
    resolve_delivered(std::string_view id, std::int32_t attempt_no, std::string_view ref) override;
    [[nodiscard]] Result<TransitionOutcome>
    resolve_send_again(std::string_view id, std::int32_t attempt_no,
                       std::chrono::seconds ttl) override;
    [[nodiscard]] Result<TransitionOutcome> resolve_abandon(std::string_view id,
                                                            std::int32_t attempt_no) override;
    [[nodiscard]] Result<RequestRecord>
    record_with_variables_of(std::string_view id, const RequestReadScope& scope) const override;
    [[nodiscard]] Result<TransitionOutcome>
    replay_dead(std::string_view id, std::int32_t attempt_no, std::chrono::seconds ttl) override;
    [[nodiscard]] Result<bool> payload_dropped(std::string_view id) const override;
    [[nodiscard]] Result<std::vector<AttemptEvidence>>
    attempts_for(std::string_view id) const override;
    [[nodiscard]] ConnectionResult connection_of(std::int64_t id) const override;
    [[nodiscard]] const DefinitionCatalogue& catalogue() const override;

private:
    OutboundRequestStore& requests_;
    const OutboundConnectionStore* connections_;
    const DefinitionCatalogue* catalogue_;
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
    /// service writes that row first, see OWED ROW and RETRY above). The change applies only to
    /// the state and attempt the service read (see CANCEL OF WHAT WAS READ). A request being sent
    /// is InFlight; any other state is WrongState (a `cancelled` request answers success, repeat).
    [[nodiscard]] Result<ResolutionResult> cancel(const Actor& actor, std::string_view id,
                                                  const std::optional<std::string>& note);

    /// Resolve a request in `needs_resolution`; see ResolveCommand. `send_again` without
    /// `confirm_duplicate_risk` is DuplicateRiskUnconfirmed and nothing is written; `send_again`
    /// of a request whose check is open is CheckOpen, and of one whose check found more than one
    /// row DuplicateFound, also with nothing written (see OPEN CHECK). `send_again`
    /// gives the request a full default lifetime (kDefaultTtl) from now: the lifetime it was
    /// submitted with is not kept.
    [[nodiscard]] Result<ResolutionResult> resolve(const Actor& actor, const ResolveCommand& command);

    /// Replay a `dead` request as a new generation; see REPLAY above and ReplayCommand. The
    /// request gets a full default lifetime (kDefaultTtl) from now and keeps its submitter, its
    /// ordering key and its place in the key's order. A request on which a check found more than
    /// one row is DuplicateFound, with nothing written (see OPEN CHECK). Refusals, in order:
    /// BadRequest (no row), then
    /// after the `attempted` row: WrongState, AttemptMismatch, PayloadExpired, EffectUnknown,
    /// NotReplayable, PreviewStale, then QueueFull, and WrongState, AttemptMismatch or
    /// PayloadExpired again when the request moved between the checks and the change. NotFound and
    /// Unavailable answer a failed read or write, and Unavailable also an audit store that is down.
    /// OutcomeUnknown answers a change whose commit is not confirmed (see UNKNOWN OUTCOME).
    [[nodiscard]] Result<ResolutionResult> replay(const Actor& actor, const ReplayCommand& command);

    /// What the next send of request `id` would be, with personal values masked, and the token a
    /// replay or `send_again` must carry. Works on a `dead` or `needs_resolution` request (any
    /// other state is WrongState); a `needs_resolution` request whose check is open is CheckOpen,
    /// and a `needs_resolution` or `dead` request whose check found more than one row
    /// DuplicateFound. A request that could not be sent as it stands is NotReplayable
    /// (PayloadExpired when its payload is gone); a paused connection is not a refusal. `scope` is
    /// whose requests the caller may preview: a request it does not admit answers NotFound before
    /// any state is read, as an unknown id does, with the same count. The service writes no audit
    /// row and counts the action `preview`.
    [[nodiscard]] Result<ReplayPreview> preview(const Actor& actor, std::string_view id,
                                                const RequestReadScope& scope);

private:
    struct Plan;
    [[nodiscard]] Result<ResolutionResult> run(const Actor& actor, const Plan& plan);
    /// The checks a replay (and a `send_again` that carries a token) make after the `attempted`
    /// row and before any change; the failure to answer with, or nothing when they all pass.
    [[nodiscard]] std::optional<ResolutionFailure> precheck(const Plan& plan,
                                                            const RequestHead& head) const;
    void count(std::string_view action, std::string_view result) const;

    ResolutionBackend& backend_;
    SubmitAuditSink audit_;
    yuzu::MetricsRegistry* metrics_{nullptr};
};

} // namespace yuzu::server::outbound
