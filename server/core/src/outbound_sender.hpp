#pragma once

/// @file outbound_sender.hpp
/// The outbound sender, part 1 (PR 1.6): claims a queued request on the leader, repeats every
/// send-time check on the claimed row, opens the credential, renders, records a durable send
/// intent, sends once through the transport, classifies the answer and settles it. It recovers a
/// claim a crash left behind and does not repeat a mutation whose send may already have started.
///
/// ORDER OF ONE ATTEMPT (docs/outbound-sender.md has the table): claim; reauthorise on one
/// snapshot of the connection; re-validate the row; open the credential; render; prepare and
/// inject; the intent audit row; the intent insert; the pre-send recheck; the send; wipe; classify;
/// settle; the outcome audit row. Nothing before the intent insert writes a byte to the network,
/// and a refusal before it leaves no attempt row. An exception after the intent insert is
/// ambiguous.
///
/// THIS PR'S RESULT TABLE IS CONSERVATIVE (outbound_sender.cpp, `map_result`): one table for every
/// guarantee class. Retry-After is not honoured. A not-sent, no-effect, throttled or read-failed
/// result goes back to retry_wait for every class and is sent again (a read whose send was
/// ambiguous is repeated too: a read is retry-safe); an ambiguous or effect-assumed mutation goes
/// to needs_resolution and is never repeated. The per-class handling is PR 1.7.
///
/// Vendor response text never reaches an audit row, a log line, a metric label or an error string:
/// only fixed reason names and the numeric status class. A request's variables, its caller key,
/// the credential and the wire key are never logged either.
///
/// The sender does not own its thread: server.cpp runs `tick()` from the `outbound_request.deliver`
/// job (background_jobs.hpp, FencedLeaderOnly). The leader gate there is the attempt gate; the
/// correctness fence is in each store write.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "outbound_connection.hpp"
#include "outbound_connection_store.hpp"
#include "outbound_enqueue_service.hpp"
#include "outbound_prepare.hpp"
#include "outbound_request.hpp"
#include "outbound_transport.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

class DefinitionCatalogue;
class OutboundRequestStore;

/// Why an attempt ended before a send. Each has a fixed name (the `reason` label of
/// `yuzu_server_outbound_authorization_refused_total`) and is either a hold (the request goes back
/// to retry_wait and is tried again) or a denial (the request ends `dead`).
enum class SendRefusal : std::uint8_t {
    SubmitterNotPermitted, ///< denial: the submitter is gone or no longer permitted
    AuthorityUnavailable,  ///< hold: the authority could not say
    ConnectionRemoved,     ///< denial
    ConnectionPaused,      ///< hold: resume works, a pause is not destructive
    StoreUnavailable,      ///< hold: a connection read failed
    DefinitionNotAllowed,  ///< denial
    DefinitionNotShipped,  ///< denial: no loaded pack has the definition
    PackChanged,           ///< denial: the pack digest is not the one the request was made against
    ConnectionInvalid,     ///< denial: the stored row fails the write-time rules
    ConnectionChanged,     ///< hold: the row moved between the read and the open
    CredentialMismatch,    ///< denial: sealed for another destination (tamper)
    CredentialMissing,     ///< denial: no sealed credential on a scheme that needs one
    CredentialUnavailable, ///< hold: the sealed credential cannot be opened (the key may recover)
    RenderFault,           ///< denial: a deterministic render fault
    PrepareFailed,         ///< denial
    InjectFailed,          ///< denial: the credential does not fit its header
    AuditUnavailable,      ///< hold: the intent audit row could not be stored
    InternalError,         ///< hold: an exception before the intent insert
    ClaimTooShort,         ///< hold: the claim has no room left for a whole send
    kCount,
};

inline constexpr std::size_t kSendRefusalCount = static_cast<std::size_t>(SendRefusal::kCount);

[[nodiscard]] constexpr std::string_view send_refusal_name(SendRefusal r) noexcept {
    switch (r) {
    case SendRefusal::SubmitterNotPermitted:
        return "submitter_not_permitted";
    case SendRefusal::AuthorityUnavailable:
        return "authority_unavailable";
    case SendRefusal::ConnectionRemoved:
        return "connection_removed";
    case SendRefusal::ConnectionPaused:
        return "connection_paused";
    case SendRefusal::StoreUnavailable:
        return "store_unavailable";
    case SendRefusal::DefinitionNotAllowed:
        return "definition_not_allowed";
    case SendRefusal::DefinitionNotShipped:
        return "definition_not_shipped";
    case SendRefusal::PackChanged:
        return "pack_changed";
    case SendRefusal::ConnectionInvalid:
        return "connection_invalid";
    case SendRefusal::ConnectionChanged:
        return "connection_changed";
    case SendRefusal::CredentialMismatch:
        return "credential_mismatch";
    case SendRefusal::CredentialMissing:
        return "credential_missing";
    case SendRefusal::CredentialUnavailable:
        return "credential_unavailable";
    case SendRefusal::RenderFault:
        return "render_fault";
    case SendRefusal::PrepareFailed:
        return "prepare_failed";
    case SendRefusal::InjectFailed:
        return "inject_failed";
    case SendRefusal::AuditUnavailable:
        return "audit_unavailable";
    case SendRefusal::InternalError:
        return "internal_error";
    case SendRefusal::ClaimTooShort:
        return "claim_too_short";
    case SendRefusal::kCount:
        break;
    }
    return "unknown";
}

/// true: the request is held and tried again; false: it ends `dead`.
[[nodiscard]] constexpr bool send_refusal_is_hold(SendRefusal r) noexcept {
    switch (r) {
    case SendRefusal::AuthorityUnavailable:
    case SendRefusal::ConnectionPaused:
    case SendRefusal::StoreUnavailable:
    case SendRefusal::ConnectionChanged:
    case SendRefusal::CredentialUnavailable:
    case SendRefusal::AuditUnavailable:
    case SendRefusal::InternalError:
    case SendRefusal::ClaimTooShort:
        return true;
    default:
        return false;
    }
}

/// What the submitter check found.
enum class AuthorityVerdict : std::uint8_t {
    Permitted,
    Denied,  ///< the submitter is gone or no longer permitted: the request ends dead
    Unknown, ///< it could not be told: the request is held, never sent
};

/// Is the principal that submitted a request still allowed to have it sent? The securable that
/// will answer this arrives with the submit surface (PR 1.8); until then server.cpp wires "the
/// principal still holds the Administrator role on an active account" (the first release is
/// administrator-only).
class SubmitterAuthority {
public:
    virtual ~SubmitterAuthority() = default;
    [[nodiscard]] virtual AuthorityVerdict check(std::string_view submitter) const = 0;
};

/// A SubmitterAuthority that asks a function: how server.cpp wires the administrator check, and how
/// a test supplies its own.
class FunctionSubmitterAuthority final : public SubmitterAuthority {
public:
    explicit FunctionSubmitterAuthority(std::function<AuthorityVerdict(std::string_view)> fn)
        : fn_(std::move(fn)) {}
    [[nodiscard]] AuthorityVerdict check(std::string_view submitter) const override {
        // No function means the authority cannot tell: a hold, never a send.
        return fn_ ? fn_(submitter) : AuthorityVerdict::Unknown;
    }

private:
    std::function<AuthorityVerdict(std::string_view)> fn_;
};

/// The store seam of the sender, so it can be tested without a database. The production
/// implementation (StoreSenderBackend) forwards to the two Postgres stores.
class SenderBackend {
public:
    template <class T> using RequestResult = std::expected<T, RequestError>;
    virtual ~SenderBackend() = default;
    [[nodiscard]] virtual bool open() const = 0;
    [[nodiscard]] virtual RequestResult<std::vector<std::string>> expire_due(std::size_t limit) = 0;
    [[nodiscard]] virtual RequestResult<ReclaimCounts> reclaim_expired(std::size_t limit,
                                                                       const LeaderFence&) = 0;
    [[nodiscard]] virtual RequestResult<std::optional<RequestRecord>>
    claim_next(const LeaderFence&, std::chrono::seconds ttl) = 0;
    [[nodiscard]] virtual RequestResult<bool>
    record_send_intent(std::string_view id, std::string_view token, const LeaderFence&) = 0;
    [[nodiscard]] virtual RequestResult<bool> settle(std::string_view id, std::string_view token,
                                                     const SettleSpec&, const LeaderFence&) = 0;
    [[nodiscard]] virtual RequestResult<bool> release_unsent(std::string_view id,
                                                             std::string_view token,
                                                             const ReleaseSpec&,
                                                             const LeaderFence&) = 0;
    [[nodiscard]] virtual RequestResult<bool>
    record_late_result(std::string_view id, std::string_view token, std::string_view result) = 0;
    [[nodiscard]] virtual RequestResult<bool> mark_audit_written(std::string_view id,
                                                                 std::int32_t attempt_no) = 0;
    /// Requests whose outcome audit row is still owed (the gauge's source).
    [[nodiscard]] virtual RequestResult<std::int64_t> count_audit_owed() const = 0;
    [[nodiscard]] virtual std::expected<Connection, ConnectionError>
    connection(std::int64_t id) const = 0;
    [[nodiscard]] virtual std::expected<OpenedCredential, ConnectionError>
    open_credential(const Connection& snapshot) const = 0;
};

/// The production backend: the two Postgres stores.
class StoreSenderBackend final : public SenderBackend {
public:
    StoreSenderBackend(OutboundRequestStore& requests, const OutboundConnectionStore& connections)
        : requests_(requests), connections_(connections) {}
    [[nodiscard]] bool open() const override;
    [[nodiscard]] RequestResult<std::vector<std::string>> expire_due(std::size_t limit) override;
    [[nodiscard]] RequestResult<ReclaimCounts> reclaim_expired(std::size_t limit,
                                                               const LeaderFence&) override;
    [[nodiscard]] RequestResult<std::optional<RequestRecord>>
    claim_next(const LeaderFence&, std::chrono::seconds ttl) override;
    [[nodiscard]] RequestResult<bool>
    record_send_intent(std::string_view id, std::string_view token, const LeaderFence&) override;
    [[nodiscard]] RequestResult<bool> settle(std::string_view id, std::string_view token,
                                             const SettleSpec&, const LeaderFence&) override;
    [[nodiscard]] RequestResult<bool> release_unsent(std::string_view id, std::string_view token,
                                                     const ReleaseSpec&,
                                                     const LeaderFence&) override;
    [[nodiscard]] RequestResult<bool> record_late_result(std::string_view id,
                                                         std::string_view token,
                                                         std::string_view result) override;
    [[nodiscard]] RequestResult<bool> mark_audit_written(std::string_view id,
                                                         std::int32_t attempt_no) override;
    [[nodiscard]] RequestResult<std::int64_t> count_audit_owed() const override;
    [[nodiscard]] std::expected<Connection, ConnectionError>
    connection(std::int64_t id) const override;
    [[nodiscard]] std::expected<OpenedCredential, ConnectionError>
    open_credential(const Connection& snapshot) const override;

private:
    OutboundRequestStore& requests_;
    const OutboundConnectionStore& connections_;
};

/// Admits one audit row per key per window, so a queue behind one broken connection does not write
/// a row per request. The counters beside it are never throttled. Bounded: when `kMaxKeys` live
/// keys are held, a new key is refused until one ages out. Thread-safe.
class AuditThrottle {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kMaxKeys = 4096;
    explicit AuditThrottle(std::chrono::seconds window = std::chrono::minutes{5})
        : window_(window) {}
    [[nodiscard]] bool admit(const std::string& key, Clock::time_point now = Clock::now());

private:
    std::chrono::seconds window_;
    std::mutex mutex_;
    std::map<std::string, Clock::time_point> last_;
};

/// Everything the sender borrows or is given. References must outlive the sender.
struct SenderDeps {
    SenderBackend& backend;
    const DefinitionCatalogue& catalogue;
    OutboundTransport& transport;
    const SubmitterAuthority& authority;
    /// One row per call; false means it was not stored. Empty counts as a sink that cannot store.
    SubmitAuditSink audit;
    /// The fence of this process's current leadership, or nullopt when it holds none.
    std::function<std::optional<LeaderFence>()> fence;
    /// May this process still act as leader (the attempt gate, checked again just before a send)?
    std::function<bool()> leader_ok;
    /// Has the process been asked to stop?
    std::function<bool()> stop_requested;
    /// The monotonic clock; a test passes its own. Empty means steady_clock::now.
    std::function<std::chrono::steady_clock::time_point()> now;
    /// TEST SEAM, empty in production: called with the prepared request after the injected header
    /// value was zeroed and before the request is destroyed, on every path that built one.
    std::function<void(const PreparedRequest&)> wipe_observer;
    yuzu::MetricsRegistry* metrics = nullptr;
};

class OutboundSender {
public:
    explicit OutboundSender(SenderDeps deps);

    OutboundSender(const OutboundSender&) = delete;
    OutboundSender& operator=(const OutboundSender&) = delete;
    OutboundSender(OutboundSender&&) = delete;
    OutboundSender& operator=(OutboundSender&&) = delete;
    ~OutboundSender() = default;

    /// Describes and pre-seeds every series this class writes. Call before the first tick.
    void seed_metrics();

    /// One pass: expire due requests, reclaim expired claims, then claim and attempt requests until
    /// none is due, `kMaxClaimsPerTick` were attempted, the stop flag is set or leadership is
    /// lost. Returns the number of requests attempted. Catches nothing: a caller that must not
    /// die on an exception wraps it.
    std::size_t tick();

private:
    void attempt_one(const RequestRecord& record, std::chrono::steady_clock::time_point claimed);
    [[nodiscard]] std::chrono::steady_clock::time_point now() const;

    SenderDeps deps_;
    AuditThrottle hold_throttle_; ///< rows for held requests: one per connection and reason
};

/// What a classified result does to the request in this PR (the conservative table, one for every
/// guarantee class). `transport` is what the transport knew: NotSent separates "not_sent" from a
/// vendor's definite "no_effect". Delivered ends `delivered`; Rejected and AuthFailed end `dead`;
/// NoEffect, Throttled and ReadFailed wait kRetryHold in retry_wait; Ambiguous and EffectAssumed
/// wait for an operator in needs_resolution. A value outside the enum is Ambiguous.
[[nodiscard]] SettleSpec map_result(ContractOutcome outcome, SendOutcome transport);

/// The status class label of an HTTP status: "2xx", "3xx", "4xx", "5xx" or "none" (no response).
[[nodiscard]] constexpr std::string_view status_class(int status) noexcept {
    if (status >= 200 && status < 300)
        return "2xx";
    if (status >= 300 && status < 400)
        return "3xx";
    if (status >= 400 && status < 500)
        return "4xx";
    if (status >= 500 && status < 600)
        return "5xx";
    return "none";
}

} // namespace yuzu::server::outbound
