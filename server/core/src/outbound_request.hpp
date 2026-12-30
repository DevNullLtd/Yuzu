#pragma once

/// @file outbound_request.hpp
/// An outbound request as the queue holds it (PR 1.5): its state and the table of moves between
/// states, the refusals of a submit, the value types of the request store, and the two digests that
/// bind a request to its sender and its payload. Pure: no I/O, no store, no clock.
///
/// The state table is the gold plan's section 4.8 as data. 1.5 itself makes only two moves, new ->
/// pending (enqueue) and pending or retry_wait -> expired (expire_due); the rest are owned by later
/// PRs and are listed so the table is whole and a later PR changes a row, not the shape.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_sha256.hpp"

namespace yuzu::server::outbound {

/// Request bounds: limits of what a submitter may ask for.
inline constexpr std::chrono::seconds kDefaultTtl{24 * 60 * 60};
inline constexpr std::chrono::seconds kMaxTtl{7 * 24 * 60 * 60};
inline constexpr std::size_t kMaxSubmitterBytes = 256;
inline constexpr std::size_t kMaxCallerKeyBytes = 128;
/// Longest ordering key (same charset and bound as a caller key; the column CHECK says the same).
inline constexpr std::size_t kMaxOrderingKeyBytes = 128;
/// Longest canonical variable bytes a request may hold (the column CHECK says the same).
inline constexpr std::size_t kMaxVariablesBytes = 262144;
/// The global queue cap: requests in a queued state, and the rendered body bytes they hold.
inline constexpr std::int64_t kMaxQueuedRequests = 10000;
inline constexpr std::int64_t kMaxQueuedBytes = 64 * 1024 * 1024;
/// The most queued requests one submitter may hold, so one submitter cannot fill the global cap.
inline constexpr std::int64_t kMaxQueuedPerSubmitter = 2500;
/// Longest token id a request row records (the id of the API token a submit came in with).
inline constexpr std::size_t kMaxTokenIdBytes = 128;
/// Fixed retry hints (seconds) of a refused submit; see retry_after_seconds.
inline constexpr std::uint32_t kQueueFullRetrySeconds = 30;
inline constexpr std::uint32_t kStoreUnavailableRetrySeconds = 5;

// Sender timing (PR 1.6). Named so they can be tuned later; the static_assert ties them.
/// Longest one send may run: the transport's total deadline.
inline constexpr std::chrono::seconds kSendDeadline{30};
/// The transport may return up to this long after its deadline (the close guard's drain wait).
inline constexpr std::chrono::milliseconds kTransportDrainAllowance{500};
/// How long a claim lasts before reclaim may take the request back.
inline constexpr std::chrono::seconds kClaimTtl{120};
/// Slack kept between the end of a send and the end of its claim.
inline constexpr std::chrono::seconds kClaimMargin{5};
/// How long a request waits after a send-time check held it (paused connection, store down).
inline constexpr std::chrono::seconds kHeldCheckDelay{60};
/// Most requests one sender tick claims, so the stop flag and the leader check run between batches.
inline constexpr std::size_t kMaxClaimsPerTick = 20;
static_assert(kClaimTtl > kSendDeadline + kTransportDrainAllowance + kClaimMargin,
              "a claim must outlast a send, its drain wait and the margin");
/// How long a check for an unclear send of a probe-and-reconcile definition stays open after its
/// settle delay. The store fixes the deadline once, when the unclear send is recorded, and never
/// extends it.
inline constexpr std::chrono::seconds kProbeLimit{3600};
/// The longest settle delay a check may be given: `record_send_intent` and `settle` refuse a longer
/// one. A check given back (`release_unsent`) is due after its own delay, capped by the deadline.
inline constexpr std::chrono::seconds kMaxProbeDelay{24 * 60 * 60};

/// The duplicate look: one later read of a delivered class C request whose mutation was sent more
/// than once, to see whether the vendor holds more than one record for it. It is due this long
/// after the request became `delivered`.
inline constexpr std::chrono::seconds kDuplicateLookDelay{60 * 60};
/// A look with no usable answer ends as `not_checked` this long after the delivery.
inline constexpr std::chrono::seconds kDuplicateLookLimit{7 * 24 * 60 * 60};
/// The shortest wait before a look that decided nothing is tried again. The store waits longer as
/// the request ages: a quarter of the time since the delivery, never past the limit.
inline constexpr std::chrono::seconds kDuplicateLookRetry{15 * 60};
/// The least time between two vendor reads made by looks, for one sender. Only the leader's sender
/// looks; a new leader starts its own interval.
inline constexpr std::chrono::seconds kDuplicateLookInterval{10};
/// The most due looks one pass examines; it stops after the first vendor read.
inline constexpr std::size_t kMaxLooksPerPass = 20;

enum class RequestState : std::uint8_t {
    Pending,
    Sending,
    RetryWait,
    NeedsResolution,
    Delivered,
    Dead,
    Cancelled,
    Expired,
    Abandoned,
    kCount,
};

inline constexpr std::size_t kRequestStateCount = static_cast<std::size_t>(RequestState::kCount);

[[nodiscard]] constexpr std::string_view state_name(RequestState state) noexcept {
    switch (state) {
    case RequestState::Pending:
        return "pending";
    case RequestState::Sending:
        return "sending";
    case RequestState::RetryWait:
        return "retry_wait";
    case RequestState::NeedsResolution:
        return "needs_resolution";
    case RequestState::Delivered:
        return "delivered";
    case RequestState::Dead:
        return "dead";
    case RequestState::Cancelled:
        return "cancelled";
    case RequestState::Expired:
        return "expired";
    case RequestState::Abandoned:
        return "abandoned";
    case RequestState::kCount:
        break;
    }
    return "unknown";
}

[[nodiscard]] constexpr std::optional<RequestState>
state_from_name(std::string_view text) noexcept {
    for (std::size_t i = 0; i < kRequestStateCount; ++i) {
        if (state_name(static_cast<RequestState>(i)) == text)
            return static_cast<RequestState>(i);
    }
    return std::nullopt;
}

/// A state that ends a request. The table has two moves out of them, both from dead: dead ->
/// pending (the operator replay, PR 2.4) and dead -> cancelled (the operator release of a keyed
/// head).
[[nodiscard]] constexpr bool is_terminal(RequestState state) noexcept {
    switch (state) {
    case RequestState::Delivered:
    case RequestState::Dead:
    case RequestState::Cancelled:
    case RequestState::Expired:
    case RequestState::Abandoned:
        return true;
    default:
        return false;
    }
}

/// A state whose request counts against the global queue cap.
[[nodiscard]] constexpr bool counts_toward_queue(RequestState state) noexcept {
    switch (state) {
    case RequestState::Pending:
    case RequestState::Sending:
    case RequestState::RetryWait:
    case RequestState::NeedsResolution:
        return true;
    default:
        return false;
    }
}

struct TransitionRow {
    RequestState from;
    std::uint16_t to_mask; ///< bit n set: a move to the state with value n is allowed
};

namespace detail {
constexpr std::uint16_t bit(RequestState s) noexcept {
    return static_cast<std::uint16_t>(1U << static_cast<unsigned>(s));
}
} // namespace detail

/// One row per state, in enumerator order. Who makes each move: pending -> sending,
/// retry_wait -> sending, sending -> delivered/retry_wait/needs_resolution/dead (PR 1.6, 1.7);
/// pending/retry_wait -> expired (this PR, expire_due); pending/retry_wait -> dead (1.6);
/// pending/retry_wait -> cancelled (1.9); needs_resolution -> delivered/pending/abandoned (1.9);
/// needs_resolution -> sending, the claim of a check of an unclear send (a request whose check is
/// open; no other needs_resolution request is claimed);
/// dead -> pending (the operator replay, PR 2.4); dead -> cancelled is the operator release of a
/// keyed head (2.3; the store allows it only for a request that carries an ordering key). A claimed
/// request never expires: it finishes its attempt first (sending -> expired is absent on purpose).
inline constexpr TransitionRow kTransitions[] = {
    {RequestState::Pending,
     detail::bit(RequestState::Sending) | detail::bit(RequestState::Expired) |
         detail::bit(RequestState::Dead) | detail::bit(RequestState::Cancelled)},
    {RequestState::Sending,
     detail::bit(RequestState::Delivered) | detail::bit(RequestState::RetryWait) |
         detail::bit(RequestState::NeedsResolution) | detail::bit(RequestState::Dead)},
    {RequestState::RetryWait,
     detail::bit(RequestState::Sending) | detail::bit(RequestState::Expired) |
         detail::bit(RequestState::Dead) | detail::bit(RequestState::Cancelled)},
    {RequestState::NeedsResolution,
     detail::bit(RequestState::Delivered) | detail::bit(RequestState::Pending) |
         detail::bit(RequestState::Abandoned) | detail::bit(RequestState::Sending)},
    {RequestState::Delivered, 0},
    {RequestState::Dead, detail::bit(RequestState::Pending) | detail::bit(RequestState::Cancelled)},
    {RequestState::Cancelled, 0},
    {RequestState::Expired, 0},
    {RequestState::Abandoned, 0},
};

namespace detail {
constexpr bool transitions_complete() noexcept {
    if (std::size(kTransitions) != kRequestStateCount)
        return false;
    for (std::size_t i = 0; i < kRequestStateCount; ++i) {
        if (static_cast<std::size_t>(kTransitions[i].from) != i)
            return false;
    }
    return true;
}
} // namespace detail
// Adding a state without its row, or putting a row out of order, does not compile.
static_assert(detail::transitions_complete());

[[nodiscard]] constexpr bool transition_allowed(RequestState from, RequestState to) noexcept {
    if (from >= RequestState::kCount || to >= RequestState::kCount)
        return false;
    return (kTransitions[static_cast<std::size_t>(from)].to_mask & detail::bit(to)) != 0;
}

/// Why a submit or a store call was refused. `kCount` is the number of codes, not a code. Every
/// refusal has a fixed name and a fixed message; neither holds a request value.
enum class RequestError : std::uint8_t {
    BadSubmitter,
    BadCallerKey,
    BadOrderingKey,
    BadTtl,
    BadId,
    UnknownDefinition,
    UnknownConnection,
    ConnectionPaused,
    DefinitionNotAllowed,
    BadVariables,
    BodyTooLarge,
    KeyConflict,
    QueueFull,
    Busy,
    AuditUnavailable,
    Unavailable,
    NotFound,
    DbError,
    /// The enqueue transaction was sent but whether it committed is not known. The request may
    /// exist: the caller reads it by its caller key, never resubmits without the same key. An
    /// operator change (cancel, delivered, send again, abandon, replay) answers it too, when its
    /// statement matched and the commit then failed: the caller reads the request to see whether
    /// the change was made.
    OutcomeUnknown,
    /// `get` fetched the row and it fails the checked parse (the record or its `blocked_by`). The
    /// query worked and the stored row cannot be shown, so a caller that can read the row's
    /// columns another way may say so; a failed query is `DbError`. Returned only by
    /// `OutboundRequestStore::get`. Named and retried as `DbError` is: the wire form is
    /// the same, and the enqueue service never returns it.
    UnreadableRow,
    kCount,
};

[[nodiscard]] constexpr std::string_view request_error_name(RequestError error) noexcept {
    switch (error) {
    case RequestError::BadSubmitter:
        return "bad_submitter";
    case RequestError::BadCallerKey:
        return "bad_caller_key";
    case RequestError::BadOrderingKey:
        return "bad_ordering_key";
    case RequestError::BadTtl:
        return "bad_ttl";
    case RequestError::BadId:
        return "bad_id";
    case RequestError::UnknownDefinition:
        return "unknown_definition";
    case RequestError::UnknownConnection:
        return "unknown_connection";
    case RequestError::ConnectionPaused:
        return "connection_paused";
    case RequestError::DefinitionNotAllowed:
        return "definition_not_allowed";
    case RequestError::BadVariables:
        return "bad_variables";
    case RequestError::BodyTooLarge:
        return "body_too_large";
    case RequestError::KeyConflict:
        return "key_conflict";
    case RequestError::QueueFull:
        return "queue_full";
    case RequestError::Busy:
        return "busy";
    case RequestError::AuditUnavailable:
        return "audit_unavailable";
    case RequestError::Unavailable:
        return "unavailable";
    case RequestError::NotFound:
        return "not_found";
    case RequestError::DbError:
    case RequestError::UnreadableRow:
        return "db_error";
    case RequestError::OutcomeUnknown:
        return "outcome_unknown";
    case RequestError::kCount:
        break;
    }
    return "unknown";
}

[[nodiscard]] constexpr std::string_view request_error_message(RequestError error) noexcept {
    switch (error) {
    case RequestError::BadSubmitter:
        return "the submitter is empty or too long";
    case RequestError::BadCallerKey:
        return "the caller key is not 1 to 128 characters of letters, digits and . _ : -";
    case RequestError::BadOrderingKey:
        return "the ordering key is not 1 to 128 characters of letters, digits and . _ : -";
    case RequestError::BadTtl:
        return "the lifetime is not between one second and the maximum";
    case RequestError::BadId:
        return "the request id is not an id";
    case RequestError::UnknownDefinition:
        return "no loaded pack has that request definition";
    case RequestError::UnknownConnection:
        return "no connection has that id";
    case RequestError::ConnectionPaused:
        return "the connection is paused";
    case RequestError::DefinitionNotAllowed:
        return "that request definition cannot be submitted on this connection";
    case RequestError::BadVariables:
        return "the variables are not accepted by the request definition";
    case RequestError::BodyTooLarge:
        return "the rendered request is over the size limit";
    case RequestError::KeyConflict:
        return "the caller key was used for a different request";
    case RequestError::QueueFull:
        return "the request queue is full";
    case RequestError::Busy:
        return "the request queue is busy, try again";
    case RequestError::AuditUnavailable:
        return "the audit record could not be stored, so nothing was queued";
    case RequestError::Unavailable:
        return "the request queue is unavailable";
    case RequestError::NotFound:
        return "no request has that id";
    case RequestError::DbError:
    case RequestError::UnreadableRow:
        return "the request store failed";
    case RequestError::OutcomeUnknown:
        return "it is not known whether the request was queued; retry only with the same caller "
               "key";
    case RequestError::kCount:
        break;
    }
    return "unknown";
}

/// Seconds a caller should wait before it retries after `error`; 0 when waiting does not help.
/// Fixed values, not estimates: a full queue drains at the sender's pace (and a queue held by
/// stuck requests needs an operator, not a retry); a store or audit fault is short-lived or it is
/// not. OutcomeUnknown has no hint on purpose: the caller must first find out whether the request
/// exists.
[[nodiscard]] constexpr std::uint32_t retry_after_seconds(RequestError error) noexcept {
    switch (error) {
    case RequestError::QueueFull:
        return kQueueFullRetrySeconds;
    case RequestError::Busy:
    case RequestError::AuditUnavailable:
    case RequestError::Unavailable:
    case RequestError::DbError:
    case RequestError::UnreadableRow:
        return kStoreUnavailableRetrySeconds;
    default:
        return 0;
    }
}

/// `[A-Za-z0-9._:-]{1,128}`.
[[nodiscard]] constexpr bool valid_caller_key(std::string_view key) noexcept {
    if (key.empty() || key.size() > kMaxCallerKeyBytes)
        return false;
    for (const char c : key) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

/// `[A-Za-z0-9._:-]{1,128}`, the same rule as a caller key.
[[nodiscard]] constexpr bool valid_ordering_key(std::string_view key) noexcept {
    if (key.empty() || key.size() > kMaxOrderingKeyBytes)
        return false;
    for (const char c : key) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

/// SHA-256 over the length-prefixed (u32 big-endian) fields of `fields`. nullopt when a field is
/// over 4 GiB or the digest provider fails.
[[nodiscard]] std::optional<Sha256Digest>
digest_fields(const std::vector<std::string_view>& fields);

/// The dedup namespace of a caller key: submitter, connection id (decimal) and definition id.
/// Another submitter, connection or definition has another namespace, so keys never collide across
/// them and one submitter cannot learn that another used a key.
[[nodiscard]] std::optional<Sha256Digest> namespace_key(std::string_view submitter,
                                                        std::int64_t connection_id,
                                                        std::string_view definition_id);

/// What a caller key is bound to: pack name, pack version, pack digest, definition id, connection
/// id, the registry version the pack states and the canonical variable bytes
/// (canonical_variable_bytes). The same key with another payload digest is a conflict. A request
/// with an ordering key also binds it: two more fields, the literal `ordering_key` and the key,
/// follow the variables. Without a key nothing is appended, so an unkeyed digest is the same value
/// as before ordering keys existed.
[[nodiscard]] std::optional<Sha256Digest>
payload_digest(std::string_view pack, std::uint32_t pack_version, const Sha256Digest& pack_digest,
               std::string_view definition_id, std::int64_t connection_id,
               std::uint32_t registry_version, std::string_view canonical_variables,
               std::optional<std::string_view> ordering_key = std::nullopt);

/// Lower-case hex of `bytes`.
[[nodiscard]] std::string to_hex(const Sha256Digest& digest);

/// What the store needs to enqueue one request. The service builds it after every check.
struct NewRequest {
    std::int64_t connection_id = 0;
    std::string pack;
    std::uint32_t pack_version = 0;
    Sha256Digest pack_digest{};
    std::string definition_id;
    std::string submitter;
    Sha256Digest namespace_key{};
    std::optional<std::string> caller_key;
    /// Yuzu does not start sending this request until every earlier request of the same connection,
    /// submitter and ordering key has ended; the store gives each keyed request its position when
    /// it enqueues it.
    std::optional<std::string> ordering_key;
    Sha256Digest payload_digest{};
    std::string variables; ///< canonical variable bytes, the bytes payload_digest covers
    std::int32_t body_bytes = 0;
    std::chrono::seconds ttl = kDefaultTtl;
    /// The id of the API token the submit came in with, when there was one (at most
    /// kMaxTokenIdBytes). Recorded only; nothing enforces it in the sender.
    std::optional<std::string> token_id;
};

struct EnqueueOutcome {
    std::string id; ///< uuid text
    RequestState state = RequestState::Pending;
    bool existing = false; ///< the same caller key and payload had been enqueued before
};

/// A stored request. Times are milliseconds since the epoch, authored by the database.
struct RequestRecord {
    std::string id;
    std::int64_t connection_id = 0;
    std::string pack;
    std::uint32_t pack_version = 0;
    std::string pack_digest_hex;
    std::string definition_id;
    std::string submitter;
    std::string namespace_key_hex;
    std::optional<std::string> caller_key;
    std::optional<std::string> ordering_key;
    /// Position among the requests that carry an ordering key; set exactly when ordering_key is.
    std::optional<std::int64_t> ordering_seq;
    /// Id of the earliest earlier request of this request's ordering scope that still holds the key
    /// (uuid text). Filled by the store's get only, never by list, list_by_state or the claim.
    std::optional<std::string> blocked_by;
    std::string payload_digest_hex;
    std::optional<std::string> variables; ///< only when the read asked for them
    std::int32_t body_bytes = 0;
    RequestState state = RequestState::Pending;
    std::int32_t generation = 1;
    std::int32_t attempt_no = 0;
    std::optional<std::string> attempt_token;
    std::optional<std::int64_t> claim_expires_at_ms;
    std::int64_t next_attempt_at_ms = 0;
    std::int64_t expires_at_ms = 0;
    std::int64_t created_at_ms = 0;
    std::int64_t updated_at_ms = 0;
    std::optional<std::string> outcome;
    std::optional<std::string> outcome_reason;
    std::optional<std::string> external_ref;
    bool audit_owed = false;
    bool submit_audit_owed = false; ///< the submit success row was lost; independent of audit_owed
    std::optional<std::string> token_id; ///< see NewRequest::token_id; NULL for rows before v2
    /// The claim is the check of an unclear send, not a send of the request.
    bool claim_is_probe = false;
    /// While a check is open: when it ends for good (the database's clock). Set once, when the
    /// unclear send is recorded, and never moved.
    std::optional<std::int64_t> probe_deadline_ms;
    std::int32_t probe_checks = 0; ///< checks already sent for this unclear send
    /// A check found more than one row for the request's key (`send_again` is then refused for
    /// good), or a duplicate look found more than one across its generations.
    bool duplicate_found = false;
};

/// The leader fence of a write: the lock name and epoch `LeaderElector::epoch_fence_sql` embeds.
struct LeaderFence {
    std::string lock_name;
    std::int64_t epoch = 0;
};

/// Fixed reason strings the sender writes to `outcome_reason` (at most 128 characters each).
namespace reason {
inline constexpr std::string_view kDelivered = "delivered";
inline constexpr std::string_view kRejectedByVendor = "rejected_by_vendor";
inline constexpr std::string_view kNotSent = "not_sent";
inline constexpr std::string_view kNoEffect = "no_effect";
inline constexpr std::string_view kAmbiguousSend = "ambiguous_send";
inline constexpr std::string_view kSenderException = "sender_exception";
inline constexpr std::string_view kAuthFailed = "auth_failed";
inline constexpr std::string_view kThrottled = "throttled";
inline constexpr std::string_view kThrottleBeyondHorizon = "throttle_beyond_horizon";
inline constexpr std::string_view kDeliveredReferenceUnknown = "delivered_reference_unknown";
inline constexpr std::string_view kReadFailed = "read_failed";
inline constexpr std::string_view kPaced = "paced";
inline constexpr std::string_view kClaimLostBeforeIntent = "claim_lost_before_intent";
inline constexpr std::string_view kClaimLostAfterIntent = "claim_lost_after_intent";
/// Written by the sender for the check of an unclear send (a definition that finds its record by
/// its key). Every reason of a check starts with kProbePrefix.
inline constexpr std::string_view kProbeFound = "probe_found";
inline constexpr std::string_view kProbeFoundReferenceUnknown = "probe_found_reference_unknown";
inline constexpr std::string_view kProbeFoundNone = "probe_found_none";
inline constexpr std::string_view kProbeFoundMany = "probe_found_many";
inline constexpr std::string_view kProbeRetry = "probe_retry";
inline constexpr std::string_view kProbeTimedOut = "probe_timed_out";
inline constexpr std::string_view kProbeLost = "probe_lost";
inline constexpr std::string_view kProbePrefix = "probe_";
/// Written by an operator action (PR 1.9, replay PR 2.4), never by the sender.
inline constexpr std::string_view kOperatorCancelled = "operator_cancelled";
inline constexpr std::string_view kOperatorDelivered = "operator_delivered";
inline constexpr std::string_view kOperatorResend = "operator_resend";
inline constexpr std::string_view kOperatorReplayed = "operator_replayed";
inline constexpr std::string_view kOperatorAbandoned = "operator_abandoned";
} // namespace reason

/// The two attempt results (the `result` text of an attempt row) with which the sender ends an
/// attempt whose effect on the vendor is unknown. The sender writes them and the resolution
/// service's check of an earlier attempt reads them, so both use these.
namespace attempt_result {
inline constexpr std::string_view kAmbiguous = "ambiguous";
inline constexpr std::string_view kException = "exception";
} // namespace attempt_result

/// Longest `external_ref` the store accepts (the column's own bound, in bytes here).
inline constexpr std::size_t kMaxExternalRefBytes = 256;

/// What a settle does to the check of an unclear send. `None` and `Open` end a claim that sent the
/// request; `Again` and `End` end a claim that was a check. A settle whose kind does not match the
/// claim changes nothing.
enum class ProbeStep : std::uint8_t {
    None,  ///< no check is involved
    Open,  ///< the send was unclear: open a check, due after `probe_delay`
    Again, ///< the check had no usable answer: ask again after `probe_delay`, deadline unchanged
    End,   ///< the check is over: it ends here, delivered or held for an operator
};

/// How a sender ends an attempt after a send: the new state, the attempt's result text (at most
/// 64 characters), the reason, and for retry_wait how long until the next attempt. A delivered
/// request may also carry the vendor's reference to its record. `probe` and `probe_delay` apply
/// to a check (see ProbeStep): `Open` and `Again` need `to` = needs_resolution, `End` needs
/// delivered or needs_resolution, and `duplicate_found` is allowed only with `End` and
/// needs_resolution.
struct SettleSpec {
    RequestState to = RequestState::NeedsResolution;
    std::string result;
    std::string reason;
    std::chrono::seconds delay{0};           ///< retry_wait only
    std::optional<std::string> external_ref; ///< delivered only, at most kMaxExternalRefBytes
    ProbeStep probe = ProbeStep::None;
    std::chrono::seconds probe_delay{0}; ///< Open and Again only: the wait before the next check
    bool duplicate_found = false;
};

/// How a claimed request leaves `sending` when nothing was sent (no attempt row exists): back to
/// retry_wait after `delay`, or dead. `audit_owed` is set for a request an audit row must follow.
///
/// A claim that was a check goes back to needs_resolution (`to`), never to retry_wait or dead; its
/// `delay` is the wait before the next check. With `probe_end` the check is closed instead, with
/// `reason`, and `audit_owed` as given. `probe_end` is read only when `to` is needs_resolution.
struct ReleaseSpec {
    RequestState to = RequestState::RetryWait;
    std::string reason;
    std::chrono::seconds delay{0};
    bool audit_owed = false;
    bool probe_end = false;
};

/// Requests whose outcome audit row is still owed, for the reconciler: the rows that could be read
/// (never with variables) and how many could not (a stored value the checked parser refused).
struct AuditOwedPage {
    std::vector<RequestRecord> rows;
    std::size_t unreadable = 0;
};

/// What one reclaim pass did.
struct ReclaimCounts {
    std::size_t unsent = 0;    ///< claim lost before intent: back to retry_wait
    std::size_t ambiguous = 0; ///< claim lost after intent: needs_resolution
    std::size_t checks = 0;    ///< lost claims of a check, back to needs_resolution
};

/// How a finished duplicate look ended.
enum class DuplicateResult : std::uint8_t {
    Clear,      ///< at most one record was seen; not proof that no other exists
    Duplicate,  ///< more than one record was seen
    NotChecked, ///< no usable answer in time, or the look was refused
};
[[nodiscard]] constexpr std::string_view duplicate_result_name(DuplicateResult r) noexcept {
    switch (r) {
    case DuplicateResult::Clear:
        return "clear";
    case DuplicateResult::Duplicate:
        return "duplicate";
    case DuplicateResult::NotChecked:
        return "not_checked";
    }
    return "not_checked";
}

/// A delivered request whose duplicate look is due, and where the look stands. Every send again and
/// every replay carries its own wire key, so the look reads once for each generation and adds up
/// the rows. Never carries variables.
struct DuplicateLook {
    RequestRecord request;       ///< state `delivered`, no variables, no claim
    std::int32_t generation = 1; ///< the generation to read next
    std::int32_t rows = 0;       ///< rows seen in the generations before it (0 or 1)
    std::int64_t ends_at_ms = 0; ///< when the look ends with no usable answer (database's clock)
    bool overdue = false;        ///< that time has come: end it, read nothing
};

/// What one step of a look came to. The step names the generation it was made for: a step for
/// another generation changes nothing.
struct DuplicateStep {
    enum class Kind : std::uint8_t {
        Defer,   ///< nothing was decided: try the same generation later
        Advance, ///< this generation was read: go on to the next one, due at once
        Finish,  ///< the look is over, with `result`
    };
    Kind kind = Kind::Defer;
    std::int32_t generation = 1;
    std::int32_t rows = 0;                   ///< Advance: rows seen so far (0 or 1)
    std::chrono::seconds delay{0};           ///< Defer: the least wait; the store may wait longer
    std::optional<DuplicateResult> result{}; ///< Finish only
};

/// The key a receiver-dedup or probe-and-reconcile definition sends: 32 lower-case hex characters
/// of SHA-256 over the length-prefixed fields "yuzu-outbound-wire-key-v1", the request id and the
/// generation. Derived, never stored and never the caller's string. nullopt when the digest
/// provider fails.
[[nodiscard]] std::optional<std::string> derive_wire_key(std::string_view request_id,
                                                         std::int32_t generation);

/// Requests per state and the rendered bytes of the queued ones.
struct QueueCounts {
    std::array<std::int64_t, kRequestStateCount> by_state{};
    std::int64_t queued_bytes = 0;
    [[nodiscard]] std::int64_t queued_requests() const noexcept {
        std::int64_t total = 0;
        for (std::size_t i = 0; i < kRequestStateCount; ++i) {
            if (counts_toward_queue(static_cast<RequestState>(i)))
                total += by_state[i];
        }
        return total;
    }
};

} // namespace yuzu::server::outbound
