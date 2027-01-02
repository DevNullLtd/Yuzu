#pragma once

/// @file outbound_sender.hpp
/// The outbound sender (PR 1.6, completed by PR 1.7): claims a queued request on the leader,
/// repeats every send-time check on the claimed row, opens the credential, renders, records a
/// durable send intent, sends once through the transport, classifies the answer and settles it. It
/// recovers a claim a crash left behind and does not repeat a mutation whose send may already have
/// started. Up to kSenderWorkers workers run at once, but the store hands a connection to one
/// worker at a time (at most one request `sending` per connection). A duplicate look holds no
/// claim: sends of the same connection can overlap its read, one at a time.
///
/// ORDER OF ONE ATTEMPT (docs/outbound-sender.md has the table): claim; the spacing check (a
/// connection that is still waiting gets the claim back unsent); the circuit check (a connection
/// whose circuit is open gets the claim back unsent); reauthorise on one snapshot of the
/// connection; re-validate the row; the quota admission (a quota group that is held or out of
/// budget gets the claim back unsent); open the credential; render; prepare and inject; load the
/// client key, when the connection names a client certificate (a fault holds the request, with no
/// intent row and no attempt row); the intent audit row; the intent insert; the pre-send recheck; the send; wipe; classify; read the budget
/// headers and apply the holds; settle; the outcome audit row. Nothing before the intent insert
/// writes a byte to the network, and a refusal before it leaves no attempt row. An exception after
/// the intent insert is ambiguous. A connection that authenticates with the OAuth 2.0 client
/// credentials grant gets an access token at the "open the credential" step (a cached one, or one
/// fetched from its token endpoint, see outbound_token.hpp) instead of a sealed credential.
///
/// THE RESULT TABLE (outbound_sender.cpp, `map_result`; docs/outbound-sender.md has it row by
/// row): delivered and a success whose reference could not be read end `delivered` (not for a
/// definition with a `job` block, which never assumes an effect); a definite refusal ends `dead`; a
/// refused credential, a throttle, a send that did not reach the vendor, a vendor answer of no
/// effect and a failed read of the answer wait in retry_wait (backoff, a vendor's Retry-After as a
/// floor; a throttle that ends the request, see `throttle_ends_request`, goes to `dead`); only an
/// answer classed ambiguous, a started job (the server does not poll) or a value outside the table
/// waits in needs_resolution and is never repeated. A request of a class other than C waits there
/// for an operator; a class C mutation waits with an open check (below). There is no re-send of a
/// class A request in this release: an ambiguous answer is handled as for every other class.
///
/// THE CHECK OF A CLASS C MUTATION: an unclear send of a mutation whose definition declares the
/// probe-and-reconcile guarantee waits in needs_resolution with an open check, which `map_result`
/// leaves to the sender: the settle opens the check (`ProbeStep::Open`, the settle delay of the
/// declaration). After the delay the store hands the request out again as a check
/// (`RequestRecord::claim_is_probe`). The check goes through the same steps as a send, with three
/// differences: the allow check and the digest check are on the mutation's definition, the
/// definition rendered is the read the declaration's `probe` names (no variables, the same wire
/// key), and every exit before the send gives the claim back to needs_resolution or leaves it to
/// expire and be reclaimed there. The answer is
/// read with evaluate_probe (`classify_probe_result`) and mapped by `map_probe_result`: one row is
/// `delivered`; none, or more than one, ends the check and an operator decides; an answer that
/// decides nothing asks again until the check's deadline. A check never ends in `pending`,
/// `retry_wait` or `dead`, and nothing here sends the mutation again.
///
/// THE DUPLICATE LOOK: a delivered class C request whose mutation was sent more than once
/// is read once more, an hour after it was delivered, for every generation (each has its own wire
/// key), with the read its declaration names. The housekeeping worker makes it, only on a pass
/// whose claim loop attempted nothing, and at most one vendor read per `kDuplicateLookInterval`.
/// The look goes through the same steps as a check up to the send, then writes an `attempted` audit
/// row and sends the read. Its answer is read with classify_probe_result and counted as 0, 1 or 2
/// rows; two or more in all generations end the look as `duplicate`, the last generation read with
/// fewer ends it as `clear`, an answer that decides nothing waits, and a look with no usable answer
/// in `kDuplicateLookLimit` ends as `not_checked`. A look only reads: it never sends the mutation
/// and never settles, releases or marks a request, never records a send intent or a late result,
/// and never moves a request. The one store write it makes is its own step
/// (`record_duplicate_step`), and a finished look is audited before that step is stored.
///
/// Vendor response text never reaches an audit row, a log line, a metric label or an error string:
/// only fixed reason names and the numeric status class. A request's variables, its caller key,
/// the credential and the wire key are never logged either.
///
/// The sender does not own the thread it starts on: server.cpp runs `run()` from the
/// `outbound_request.deliver` job (background_jobs.hpp, FencedLeaderOnly). `run()` starts the other
/// workers and joins every one of them before it returns. The leader gate there is the attempt
/// gate; the correctness fence is in each store write.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "outbound_backoff.hpp"
#include "outbound_circuit_breaker.hpp"
#include "outbound_connection.hpp"
#include "outbound_connection_store.hpp"
#include "outbound_enqueue_service.hpp"
#include "outbound_prepare.hpp"
#include "outbound_quota_groups.hpp"
#include "outbound_request.hpp"
#include "outbound_send_pacer.hpp"
#include "outbound_token.hpp"
#include "outbound_transport.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::outbound {

class DefinitionCatalogue;
class OutboundRequestStore;

/// Workers `run()` starts by default. A connection's queued requests hold at most one of them (the
/// claim), so one backlog cannot take every worker.
inline constexpr std::size_t kSenderWorkers = 4;

/// Why an attempt ended before a send. Each has a fixed name (the `reason` label of
/// `yuzu_server_outbound_authorization_refused_total`) and is either a hold (the request goes back
/// to retry_wait and is tried again) or a denial (the request ends `dead`). For a check of a class
/// C mutation both stay in needs_resolution: a hold leaves its check open, a denial ends the check
/// (reason `probe_` and the name); a check is never `dead`. A duplicate look reads a hold as a
/// wait (the look is tried again later) and a denial as the end of the look (`not_checked`, with
/// the name in its audit row).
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
    TokenUnavailable,      ///< hold: no access token now (the token endpoint is down or unusable)
    TokenRefused,          ///< hold: the token endpoint refused the connection's client credentials
    ClientKeyUnavailable,  ///< hold: our client key file cannot be used now (a fix lets it send)
    ClientCertificateExpired, ///< hold: our client certificate is out of date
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
    case SendRefusal::TokenUnavailable:
        return "token_unavailable";
    case SendRefusal::TokenRefused:
        return "token_refused";
    case SendRefusal::ClientKeyUnavailable:
        return "client_key_unavailable";
    case SendRefusal::ClientCertificateExpired:
        return "client_certificate_expired";
    case SendRefusal::kCount:
        break;
    }
    return "unknown";
}

/// true: the request is held and tried again; false: it ends `dead` (a check: its check ends).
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
    case SendRefusal::TokenUnavailable:
    case SendRefusal::TokenRefused:
    case SendRefusal::ClientKeyUnavailable:
    case SendRefusal::ClientCertificateExpired:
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

/// Is the principal that submitted a request still allowed to have it sent? The submit surface
/// answers it with OutboundSubmitterAuthority (outbound_submitter_authority.hpp): the principal
/// still holds `OutboundRequest:Execute` on an active local account. A federated submitter (its
/// id contains a colon) is refused by the sender itself before it asks.
class SubmitterAuthority {
public:
    virtual ~SubmitterAuthority() = default;
    [[nodiscard]] virtual AuthorityVerdict check(std::string_view submitter) const = 0;
};

/// A SubmitterAuthority that asks a function: how a test supplies its own check.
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
    /// The oldest due request of a connection that is not in `excluded_connections`.
    [[nodiscard]] virtual RequestResult<std::optional<RequestRecord>>
    claim_next(const LeaderFence&, std::chrono::seconds ttl,
               std::span<const std::int64_t> excluded_connections) = 0;
    /// `probe_delay` is the settle delay of a class C mutation's declaration (the store keeps it
    /// for the reclaim of a claim lost after the intent); empty for every other send and for a
    /// check.
    [[nodiscard]] virtual RequestResult<bool>
    record_send_intent(std::string_view id, std::string_view token, const LeaderFence&,
                       std::optional<std::chrono::seconds> probe_delay) = 0;
    [[nodiscard]] virtual RequestResult<bool> settle(std::string_view id, std::string_view token,
                                                     const SettleSpec&, const LeaderFence&) = 0;
    [[nodiscard]] virtual RequestResult<bool> release_unsent(std::string_view id,
                                                             std::string_view token,
                                                             const ReleaseSpec&,
                                                             const LeaderFence&) = 0;
    [[nodiscard]] virtual RequestResult<bool>
    record_late_result(std::string_view id, std::string_view token, std::string_view result) = 0;
    /// Clears the owed flag of the attempt once its row is stored, while the request still holds
    /// `outcome_reason`, the reason the row was built from (see
    /// OutboundRequestStore::mark_audit_written).
    [[nodiscard]] virtual RequestResult<bool>
    mark_audit_written(std::string_view id, std::int32_t attempt_no,
                       std::string_view outcome_reason) = 0;
    /// Ends the check of every request whose check deadline has passed, whatever its connection's
    /// state; returns how many. At most `limit`.
    [[nodiscard]] virtual RequestResult<std::size_t> end_overdue_probes(std::size_t limit,
                                                                        const LeaderFence&) = 0;
    /// The delivered request whose duplicate look is due first (see
    /// OutboundRequestStore::next_duplicate_look).
    [[nodiscard]] virtual RequestResult<std::optional<DuplicateLook>>
    next_duplicate_look(const LeaderFence&, std::span<const std::int64_t> excluded_connections) = 0;
    /// Stores one step of that look. false: the step no longer applies.
    [[nodiscard]] virtual RequestResult<bool>
    record_duplicate_step(const LeaderFence&, std::string_view id, const DuplicateStep&) = 0;
    /// Requests whose outcome audit row is still owed (the gauge's source).
    [[nodiscard]] virtual RequestResult<std::int64_t> count_audit_owed() const = 0;
    /// The age in seconds since the request last changed (`updated_at`) of the oldest request
    /// that owes its outcome audit row and is not `sending`; 0 when none (the oldest-owed
    /// gauge's source).
    [[nodiscard]] virtual RequestResult<std::int64_t> oldest_audit_owed_age_seconds() const = 0;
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
    claim_next(const LeaderFence&, std::chrono::seconds ttl,
               std::span<const std::int64_t> excluded_connections) override;
    [[nodiscard]] RequestResult<bool>
    record_send_intent(std::string_view id, std::string_view token, const LeaderFence&,
                       std::optional<std::chrono::seconds> probe_delay) override;
    [[nodiscard]] RequestResult<bool> settle(std::string_view id, std::string_view token,
                                             const SettleSpec&, const LeaderFence&) override;
    [[nodiscard]] RequestResult<bool> release_unsent(std::string_view id, std::string_view token,
                                                     const ReleaseSpec&,
                                                     const LeaderFence&) override;
    [[nodiscard]] RequestResult<bool> record_late_result(std::string_view id,
                                                         std::string_view token,
                                                         std::string_view result) override;
    [[nodiscard]] RequestResult<bool> mark_audit_written(std::string_view id,
                                                         std::int32_t attempt_no,
                                                         std::string_view outcome_reason) override;
    [[nodiscard]] RequestResult<std::size_t> end_overdue_probes(std::size_t limit,
                                                                const LeaderFence&) override;
    [[nodiscard]] RequestResult<std::optional<DuplicateLook>>
    next_duplicate_look(const LeaderFence&,
                        std::span<const std::int64_t> excluded_connections) override;
    [[nodiscard]] RequestResult<bool> record_duplicate_step(const LeaderFence&, std::string_view id,
                                                            const DuplicateStep&) override;
    [[nodiscard]] RequestResult<std::int64_t> count_audit_owed() const override;
    [[nodiscard]] RequestResult<std::int64_t> oldest_audit_owed_age_seconds() const override;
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

/// The quota group each connection last asked to send in, so the claim can leave out the
/// connections whose group is held. Filled by the attempts, read before each claim. Memory only;
/// bounded: at most `kMaxConnections` connections are tracked, and a connection not yet tracked
/// when the table is full is never left out (its claims are given back). Thread-safe.
class ConnectionGroups {
public:
    static constexpr std::size_t kMaxConnections = 4096;
    /// The connection's group is `group` from now on.
    void note(std::int64_t connection_id, std::string_view group);
    /// The tracked connections whose group the engine holds at `now`, in id order.
    [[nodiscard]] std::vector<std::int64_t> held(const OutboundQuotaGroups& quota,
                                                 OutboundQuotaGroups::Clock::time_point now) const;
    /// Connections tracked now (for tests and the bound).
    [[nodiscard]] std::size_t tracked() const;

private:
    mutable std::mutex mutex_;
    std::map<std::int64_t, std::string> group_of_;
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
    /// The random source of the backoff jitter. Empty means a process-local generator.
    JitterFn jitter;
    /// The least time between two sends to one connection. A test passes zero.
    std::chrono::milliseconds min_send_interval = kMinSendInterval;
    /// How many workers `run()` starts (at least one).
    std::size_t workers = kSenderWorkers;
    /// The per-connection circuit breaker. A test passes one with its own thresholds and reads it
    /// afterwards. Empty means no breaker: every send is admitted and no result is counted.
    std::shared_ptr<OutboundCircuitBreaker> circuit = std::make_shared<OutboundCircuitBreaker>();
    /// Where the client key of a connection that names a client certificate is read, once for each
    /// send, check and duplicate look (and for a token call to the connection's own host). May be
    /// null: such a connection is then held with `client_key_unavailable`, and nothing is
    /// sent. Must outlive the sender.
    const ClientIdentitySource* client_identities = nullptr;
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

    /// One pass: expire due requests, reclaim expired claims, end the checks past their deadline,
    /// then claim and attempt requests until
    /// none is due, `kMaxClaimsPerTick` were attempted, the stop flag is set or leadership is
    /// lost. When that attempted nothing, one pass of duplicate looks follows (see the duplicate
    /// look above). Returns the number of requests attempted; a look is not counted. Catches
    /// nothing: a caller that must not die on an exception wraps it. One caller at a time (the
    /// housekeeping worker of `run()`): the least time between two look reads relies on it.
    std::size_t tick();

    /// The claiming half of tick(): no housekeeping. What the other workers run.
    std::size_t work();

    /// Runs `deps.workers` workers until the stop flag is set: the calling thread runs the one
    /// that also does the housekeeping (tick), the others are started here and joined here, so
    /// no worker outlives this call. A worker idles one second when nothing is due and loops at
    /// once after a pass that attempted something. A pass that throws is logged and the worker
    /// carries on.
    void run();

private:
    void worker_loop(bool housekeeping);
    void housekeeping(const LeaderFence& fence);
    std::size_t claim_loop();
    /// The duplicate looks of one housekeeping pass: up to `kMaxLooksPerPass` due looks are
    /// examined, and the pass ends after the first vendor read.
    void duplicate_pass();
    /// The connections neither a claim nor a look may use now: those whose quota group is held and
    /// those whose circuit is open.
    [[nodiscard]] std::vector<std::int64_t>
    excluded_connections(const LeaderFence& fence, std::chrono::steady_clock::time_point at);
    /// May a look read the vendor at `at`? At most one read per `kDuplicateLookInterval`.
    [[nodiscard]] bool look_read_allowed(std::chrono::steady_clock::time_point at);
    void note_look_read(std::chrono::steady_clock::time_point at);
    [[nodiscard]] bool stopping() const;
    void attempt_one(const RequestRecord& record, std::chrono::steady_clock::time_point claimed);
    [[nodiscard]] std::chrono::steady_clock::time_point now() const;

    SenderDeps deps_;
    AuditThrottle hold_throttle_; ///< rows for held requests: one per connection and reason
    JitterFn jitter_fn_; ///< the backoff's random source (deps.jitter, or a process-local one)
    OutboundSendPacer pacer_;
    OutboundQuotaGroups quota_; ///< group holds and budgets, shared by the connections of a group
    ConnectionGroups groups_;   ///< which group each connection is in, for the claim's exclusion
    OAuthTokenSource tokens_;   ///< access tokens of the OAuth connections; memory only
    std::mutex in_flight_mutex_;
    std::int64_t in_flight_ = 0; ///< attempts in progress; guarded by in_flight_mutex_
    std::mutex look_mutex_;
    /// When the last look read the vendor (this sender's clock); guarded by look_mutex_.
    std::optional<std::chrono::steady_clock::time_point> last_look_read_;
};

/// Everything the result table reads about one answer.
struct ResultInput {
    ContractOutcome outcome = ContractOutcome::Ambiguous;
    SendOutcome transport =
        SendOutcome::Ambiguous;            ///< separates "not sent" from a vendor's "no effect"
    std::optional<RetryAfter> retry_after; ///< the vendor's stated wait, when it gave one
    std::optional<std::string> reference;  ///< the reference the evaluator extracted
    bool expired = false;                  ///< the request is at or past its own expiry
    int attempt_no = 1;                    ///< this attempt (1 is the first)
};

/// What the table decides: how to settle, how long the connection is held in the pacer (the
/// refused-credential hold), how long the connection's quota group is held (a throttle), and
/// whether the answer was a throttle (for the counters).
struct MappedResult {
    SettleSpec spec;
    std::chrono::seconds pacer_hold{0};
    std::chrono::seconds group_hold{0}; ///< a throttle's hold of the quota group; 0 otherwise
    bool throttled = false;
};

/// The result table (one table for every guarantee class; class A is handled as D). `jitter` is
/// the backoff's random source. A value outside the enum is Ambiguous.
[[nodiscard]] MappedResult map_result(const ResultInput& in, const JitterFn& jitter);

/// Everything the check's result table reads about one answer.
struct ProbeResultInput {
    ContractOutcome outcome = ContractOutcome::ReadFailed;
    /// The finding evaluate_probe made. A finding with an outcome other than Delivered is no
    /// finding.
    std::optional<ProbeFinding> finding;
    std::optional<std::string> reference;  ///< the reference read from the one row, when it was
    bool reference_fault = false;          ///< a reference was declared and could not be read
    std::optional<RetryAfter> retry_after; ///< the vendor's stated wait, when it gave one
    int checks_before = 0;                 ///< checks already sent for this unclear send
};

/// The result table of a check (`docs/outbound-sender.md` has it row by row). The settle it returns
/// is never to `retry_wait`, `dead` or `pending`: One is `delivered` (`probe_found`, or
/// `probe_found_reference_unknown` when a reference was declared and not readable or is over the
/// column's bound), None ends the check and holds for an operator (`probe_found_none`), Many ends
/// it with `duplicate_found` set (`probe_found_many`), and an answer with no finding asks again
/// (`probe_retry`, the backoff of the checks made so far, raised to a Retry-After; a refused
/// credential holds the connection for kAuthHold; a throttle holds the quota group).
[[nodiscard]] MappedResult map_probe_result(const ProbeResultInput& in, const JitterFn& jitter);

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
