#include "outbound_sender.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/secure_zero.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <exception>
#include <random>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include "outbound_audit_reconciler.hpp"
#include "outbound_credential_injection.hpp"
#include "outbound_pack.hpp"
#include "outbound_render.hpp"
#include "outbound_request_store.hpp"
#include "outbound_submit_common.hpp"
#include "outbound_transport.hpp"
#include "web_utils.hpp"

namespace yuzu::server::outbound {
namespace {

using Clock = std::chrono::steady_clock;

constexpr const char* kRefusedMetric = "yuzu_server_outbound_authorization_refused_total";
constexpr const char* kStaleMetric = "yuzu_server_outbound_stale_settlements_total";
constexpr const char* kReclaimedMetric = "yuzu_server_outbound_reclaimed_total";
constexpr const char* kStatusClassMetric = "yuzu_server_outbound_send_status_class_total";
constexpr const char* kAuditOwedMetric = "yuzu_server_outbound_audit_owed";
constexpr const char* kAuditOwedOldestMetric = "yuzu_server_outbound_audit_owed_oldest_seconds";
constexpr const char* kRetriesMetric = "yuzu_server_outbound_retries_total";
constexpr const char* kThrottledMetric = "yuzu_server_outbound_throttled_total";
constexpr const char* kThrottleBeyondMetric = "yuzu_server_outbound_throttle_beyond_horizon_total";
constexpr const char* kInFlightMetric = "yuzu_server_outbound_in_flight";
constexpr const char* kPacedMetric = "yuzu_server_outbound_paced_total";
constexpr const char* kCircuitTransitionsMetric = "yuzu_server_outbound_circuit_transitions_total";
constexpr const char* kCircuitSignalsMetric = "yuzu_server_outbound_circuit_signals_total";
constexpr const char* kCircuitDeferredMetric = "yuzu_server_outbound_circuit_deferred_total";
constexpr const char* kCircuitConnectionsMetric = "yuzu_server_outbound_circuit_connections";
constexpr const char* kProbesMetric = "yuzu_server_outbound_probes_total";
constexpr const char* kDuplicateChecksMetric = "yuzu_server_outbound_duplicate_checks_total";

/// The `finding` label values of the probes counter: what a check came to. `undecided` is an
/// answer that decided nothing (the check asks again).
constexpr std::string_view kProbeFindings[] = {"none", "one", "many", "undecided"};

/// The `result` label values of the duplicate looks counter. `undecided` is a vendor read that
/// decided nothing (the look is tried again later); the other three end a look.
constexpr std::string_view kDuplicateResults[] = {"clear", "duplicate", "undecided", "not_checked"};

// The breaker's table is never smaller than the number of connections the store allows.
static_assert(OutboundCircuitBreaker::kMaxTracked >= kMaxConnections);

/// The reasons a request goes back to retry_wait after a send (the label of the retries counter).
constexpr std::string_view kRetryReasons[] = {reason::kNotSent, reason::kNoEffect,
                                              reason::kReadFailed, reason::kAuthFailed,
                                              reason::kThrottled};

constexpr const char* kPrincipal = "system:outbound-sender";
constexpr const char* kCorrelation = "outbound-sender";
constexpr const char* kIntentAction = "outbound.request.send_intent";
constexpr const char* kOutcomeAction = "outbound.request.outcome";
constexpr const char* kRevokedAction = "outbound.request.authorization_revoked";
constexpr const char* kTokenFetchAction = "outbound.request.token_fetch";
constexpr const char* kCircuitOpenedAction = "outbound.request.circuit_opened";
constexpr const char* kCircuitClosedAction = "outbound.request.circuit_closed";
constexpr const char* kDuplicateAction = "outbound.request.duplicate_check";

constexpr std::string_view kStatusClasses[] = {"2xx", "3xx", "4xx", "5xx", "none"};

[[nodiscard]] bool header_named(HeaderView headers, std::string_view name) noexcept {
    if (name.empty())
        return false;
    for (const auto& header : headers) {
        if (std::ranges::equal(header.first, name, [](char a, char b) {
                const auto lower = [](char c) {
                    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
                };
                return lower(a) == lower(b);
            }))
            return true;
    }
    return false;
}

/// What the budget headers of one answer came to, for a pack that declared them.
struct BudgetObservation {
    std::optional<BudgetReading> reading;
    std::string_view result = "none"; ///< the label of the observations counter
};

/// Reads the declared budget headers of one answer. `result` is "budget" when any field was
/// readable, "unreadable" when a declared header is present but none was readable (a duplicate, an
/// empty, oversized or garbled value), and "none" when no declared header is present.
[[nodiscard]] BudgetObservation observe_budget(const BudgetHeaders& declared, HeaderView headers,
                                               const EvalContext& ctx) {
    BudgetObservation out;
    out.reading = read_budget(declared, headers, ctx);
    if (out.reading)
        out.result = "budget";
    else if (header_named(headers, declared.limit) || header_named(headers, declared.remaining) ||
             header_named(headers, declared.reset))
        out.result = "unreadable";
    return out;
}

/// A throttle answer with no readable Retry-After, from a pack that declared a reset header, is
/// delayed by the time that header gives. Anything else keeps the Retry-After the evaluator read.
[[nodiscard]] std::optional<RetryAfter>
retry_after_or_reset(ContractOutcome outcome, const std::optional<RetryAfter>& read,
                     const std::optional<BudgetReading>& reading, const EvalContext& ctx) {
    if (read || outcome != ContractOutcome::Throttled || !reading || !reading->reset_in)
        return read;
    const std::chrono::seconds horizon = retry_horizon(ctx);
    return RetryAfter{*reading->reset_in, horizon, *reading->reset_in > horizon};
}

/// How long a request waits after the vendor refused an access token that had been accepted
/// before: the next attempt fetches a new token.
constexpr std::chrono::seconds kTokenRefreshDelay{1};

/// The declaration of a class C mutation, or nullptr for any other definition.
[[nodiscard]] const ProbeReconcileDecl* probe_decl(const RequestDefinition& def) noexcept {
    if (!def.guarantee)
        return nullptr;
    return std::get_if<ProbeReconcileDecl>(&*def.guarantee);
}

/// The refusal that names why a sealed credential could not be opened.
[[nodiscard]] SendRefusal credential_refusal(ConnectionError error) noexcept {
    switch (error) {
    case ConnectionError::CredentialMismatch:
        return SendRefusal::CredentialMismatch;
    case ConnectionError::CredentialMissing:
        return SendRefusal::CredentialMissing;
    case ConnectionError::CredentialUnavailable:
        return SendRefusal::CredentialUnavailable;
    case ConnectionError::Changed:
        return SendRefusal::ConnectionChanged;
    case ConnectionError::NotFound:
        return SendRefusal::ConnectionRemoved;
    default:
        return SendRefusal::StoreUnavailable;
    }
}

/// The extra worker threads of `OutboundSender::run`. Every thread started here is joined by
/// `join_all` and by the destructor, so none outlives the call that made the group. A thread that
/// cannot be started is logged and skipped: the sender then runs with fewer workers.
class WorkerGroup {
public:
    WorkerGroup() = default;
    WorkerGroup(const WorkerGroup&) = delete;
    WorkerGroup& operator=(const WorkerGroup&) = delete;
    WorkerGroup(WorkerGroup&&) = delete;
    WorkerGroup& operator=(WorkerGroup&&) = delete;
    ~WorkerGroup() { join_all(); }

    void start(std::function<void()> fn) {
        try {
            threads_.emplace_back(std::move(fn));
        } catch (const std::system_error& e) {
            spdlog::error("outbound_sender: a worker thread could not be started ({})", e.what());
        }
    }
    void join_all() noexcept {
        for (auto& t : threads_) {
            if (t.joinable())
                t.join();
        }
        threads_.clear();
    }

private:
    std::vector<std::thread> threads_;
};

/// Counts one attempt in flight for the gauge, for as long as it lives. The count and the gauge
/// change under one mutex, so the gauge never ends on a value an earlier change left behind.
class InFlightScope {
public:
    InFlightScope(std::mutex& mu, std::int64_t& n, yuzu::MetricsRegistry* m)
        : mu_(mu), n_(n), metrics_(m) {
        change(+1);
    }
    InFlightScope(const InFlightScope&) = delete;
    InFlightScope& operator=(const InFlightScope&) = delete;
    InFlightScope(InFlightScope&&) = delete;
    InFlightScope& operator=(InFlightScope&&) = delete;
    ~InFlightScope() { change(-1); }

private:
    void change(std::int64_t by) {
        const std::lock_guard<std::mutex> lock{mu_};
        n_ += by;
        if (metrics_)
            metrics_->gauge(kInFlightMetric).set(static_cast<double>(n_));
    }
    std::mutex& mu_;
    std::int64_t& n_;
    yuzu::MetricsRegistry* metrics_;
};

/// The closed, lower case names of a circuit state (log text, audit detail, metric label).
[[nodiscard]] constexpr std::string_view circuit_state_name(CircuitState state) noexcept {
    switch (state) {
    case CircuitState::Closed:
        return "closed";
    case CircuitState::Open:
        return "open";
    case CircuitState::HalfOpen:
        return "half_open";
    }
    return "closed";
}

/// The closed, lower case names of a breaker signal (the label of the signals counter).
[[nodiscard]] constexpr std::string_view circuit_signal_name(BreakerSignal signal) noexcept {
    switch (signal) {
    case BreakerSignal::Success:
        return "success";
    case BreakerSignal::Failure:
        return "failure";
    case BreakerSignal::Neutral:
        return "neutral";
    }
    return "neutral";
}

/// Sets the two states of the circuit gauge from the breaker's counts. Two threads can read
/// different counts, so after writing a thread reads again and repeats while the counts moved
/// (at most eight rounds): an older reading does not stay in the gauge. Never throws.
void refresh_circuit_gauge(const OutboundCircuitBreaker& breaker,
                           yuzu::MetricsRegistry* metrics) noexcept {
    if (metrics == nullptr)
        return;
    try {
        for (int round = 0; round < 8; ++round) {
            const auto c = breaker.counts();
            metrics->gauge(kCircuitConnectionsMetric, {{"state", "open"}})
                .set(static_cast<double>(c.open));
            metrics->gauge(kCircuitConnectionsMetric, {{"state", "half_open"}})
                .set(static_cast<double>(c.half_open));
            const auto again = breaker.counts();
            if (again.open == c.open && again.half_open == c.half_open)
                return;
        }
    } catch (...) { // a metric failure never stops a send
    }
}

/// Zeroes the credential header an attempt injected, once, on every route out of the attempt, and
/// then tells the test observer (empty in production) what the request holds. The header value is
/// the only credential byte the sender still holds after the opened credential is dropped.
class HeaderWipe {
public:
    explicit HeaderWipe(const std::function<void(const PreparedRequest&)>& observer) noexcept
        : observer_(observer) {}
    HeaderWipe(const HeaderWipe&) = delete;
    HeaderWipe& operator=(const HeaderWipe&) = delete;
    HeaderWipe(HeaderWipe&&) = delete;
    HeaderWipe& operator=(HeaderWipe&&) = delete;
    ~HeaderWipe() { wipe(); }

    /// `request` must outlive this guard; `injected` is the index of the credential header, or
    /// npos when none was injected.
    void arm(PreparedRequest* request) noexcept { request_ = request; }
    void injected_at(std::size_t index) noexcept { index_ = index; }

    void wipe() noexcept {
        if (request_ == nullptr || done_)
            return;
        done_ = true;
        if (index_ < request_->headers.size())
            ::yuzu::secure_zero(request_->headers[index_].second);
        if (observer_) {
            try {
                observer_(*request_);
            } catch (...) { // a test observer only; nothing to do
            }
        }
    }

private:
    const std::function<void(const PreparedRequest&)>& observer_;
    PreparedRequest* request_ = nullptr;
    std::size_t index_ = static_cast<std::size_t>(-1);
    bool done_ = false;
};

/// How one duplicate look ended, for the pass that made it.
enum class LookExit : std::uint8_t {
    Halt, ///< the pass ends: no leadership, a stop, a failed or refused store call, or a failed
          ///< audit row (no step was stored, except that a look whose `attempted` row failed waits)
    Moved, ///< a step was stored and the vendor was not read: the pass goes on to the next look
    Read,  ///< the vendor was read: the pass ends
};

/// One attempt at one claimed request, or one duplicate look at a delivered one. A send or a check
/// is run by run(); the order is the one outbound_sender.hpp states. A look is run by run_look()
/// and goes through the same before_send, with the branches its `look_` pointer selects: it holds
/// no claim, sends no mutation and never settles, releases or marks a request, records a send
/// intent or a late result; its one store write is `record_duplicate_step`.
class AttemptRun {
public:
    AttemptRun(SenderDeps& deps, AuditThrottle& hold_throttle, OutboundSendPacer& pacer,
               OAuthTokenSource& tokens, const JitterFn& jitter, const RequestRecord& record,
               Clock::time_point claimed_at, OutboundQuotaGroups& quota, ConnectionGroups& groups,
               const DuplicateLook* look = nullptr)
        : deps_(deps), throttle_(hold_throttle), pacer_(pacer), tokens_(tokens), jitter_(jitter),
          rec_(record), claimed_at_(claimed_at), wipe_(deps.wipe_observer), quota_(quota),
          groups_(groups), look_(look) {}

    void run() {
        if (!rec_.attempt_token) {
            spdlog::error("outbound_sender: a claimed request {} has no attempt token", rec_.id);
            return;
        }
        token_ = *rec_.attempt_token;
        try {
            if (before_send() == BeforeSend::Stop)
                return;
        } catch (const std::exception& e) {
            // Before the intent insert nothing was sent: hold the request.
            spdlog::error("outbound_sender: request {}: exception before the send: {}", rec_.id,
                          e.what());
            if (!intent_tried_)
                finish_unsent_quietly(SendRefusal::InternalError);
            return;
        } catch (...) {
            if (!intent_tried_)
                finish_unsent_quietly(SendRefusal::InternalError);
            return;
        }
        try {
            send_and_settle();
        } catch (...) {
            // After the intent insert an exception says nothing about what the vendor did.
            spdlog::error("outbound_sender: request {}: exception after the intent; ambiguous",
                          rec_.id);
            wipe_.wipe();
            try {
                settle_with(exception_result());
            } catch (...) { // the claim then expires and is reclaimed
            }
            report_circuit();
        }
    }

    /// One duplicate look (the object was made with one): ends it or reads the vendor once, and
    /// says which. An exception holds the look (it is tried again later) and is never rethrown.
    [[nodiscard]] LookExit run_look() {
        look_exit_ = LookExit::Halt;
        try {
            if (look_->overdue) {
                // Seven days with no usable answer: the look ends, nothing is read.
                look_not_checked("timed_out");
                return look_exit_;
            }
            if (before_send() == BeforeSend::Stop)
                return look_exit_;
            send_look();
        } catch (const std::exception& e) {
            spdlog::error("outbound_sender: request {}: exception in a duplicate look: {}", rec_.id,
                          e.what());
            after_look_exception();
        } catch (...) {
            spdlog::error("outbound_sender: request {}: exception in a duplicate look", rec_.id);
            after_look_exception();
        }
        return look_sent_ ? LookExit::Read : look_exit_;
    }

private:
    [[nodiscard]] bool looking() const noexcept { return look_ != nullptr; }
    [[nodiscard]] Clock::time_point now() const { return deps_.now ? deps_.now() : Clock::now(); }

    /// What an exception after the intent settles. A send is unclear: needs_resolution, and the
    /// check of a class C mutation opens. A check asks again (it read nothing, and nothing here
    /// ever sends the mutation again); the result text stays `exception`, so the mutation's own
    /// unclear attempt is not hidden.
    [[nodiscard]] SettleSpec exception_result() const {
        SettleSpec spec;
        spec.to = RequestState::NeedsResolution;
        spec.result = std::string{attempt_result::kException};
        if (rec_.claim_is_probe) {
            spec.reason = std::string{reason::kProbeRetry};
            spec.probe = ProbeStep::Again;
            spec.probe_delay = kHeldCheckDelay;
            return spec;
        }
        spec.reason = std::string{reason::kSenderException};
        open_check_if_class_c(spec);
        return spec;
    }

    /// An unclear send of a class C mutation settles with the check opened, after the settle delay
    /// of its declaration. Any other send, and a spec that is not an unclear one, is left as it is.
    void open_check_if_class_c(SettleSpec& spec) const {
        if (rec_.claim_is_probe || spec.to != RequestState::NeedsResolution)
            return;
        const ProbeReconcileDecl* decl = mutation_ != nullptr ? probe_decl(*mutation_) : nullptr;
        if (decl == nullptr)
            return;
        spec.probe = ProbeStep::Open;
        spec.probe_delay = decl->settle_delay;
    }

    /// The settle delay the intent insert stores for a send of a class C mutation (the store opens
    /// the check from it when the claim is lost after the intent); empty for every other send and
    /// for a check.
    [[nodiscard]] std::optional<std::chrono::seconds> intent_probe_delay() const {
        if (rec_.claim_is_probe || mutation_ == nullptr)
            return std::nullopt;
        if (const ProbeReconcileDecl* decl = probe_decl(*mutation_))
            return decl->settle_delay;
        return std::nullopt;
    }

    [[nodiscard]] std::string base_detail() const {
        return "connection=" + std::to_string(rec_.connection_id) +
               " pack=" + audit_token(rec_.pack) +
               " definition=" + audit_token(rec_.definition_id) +
               " attempt=" + std::to_string(rec_.attempt_no);
    }

    bool audit(const char* action, const char* result, const std::string& detail) {
        if (!deps_.audit)
            return false;
        try {
            return deps_.audit(
                SubmitAuditRow{kPrincipal, kCorrelation, action, result, rec_.id, detail, {}});
        } catch (...) {
            return false;
        }
    }

    /// The fence of the leadership this process holds now, or nullopt: no write is made without
    /// one, and a claim left alone expires and is reclaimed.
    std::optional<LeaderFence> fence() const { return deps_.fence ? deps_.fence() : std::nullopt; }

    void count_refusal(SendRefusal r) const {
        if (deps_.metrics)
            deps_.metrics->counter(kRefusedMetric, {{"reason", std::string{send_refusal_name(r)}}})
                .increment();
    }

    /// The release of a claim that sent nothing and is held: a send goes back to retry_wait, a
    /// check back to needs_resolution with its check still open (its reason and owed row
    /// untouched). The one place that picks the state of a give-back; a check never goes to
    /// retry_wait or dead.
    [[nodiscard]] ReleaseSpec held_release(std::string reason_text,
                                           std::chrono::seconds delay) const {
        ReleaseSpec spec;
        spec.to = rec_.claim_is_probe ? RequestState::NeedsResolution : RequestState::RetryWait;
        spec.probe_end = false;
        spec.reason = std::move(reason_text);
        spec.delay = delay;
        spec.audit_owed = false;
        return spec;
    }

    /// The audit detail that marks the row of a check.
    [[nodiscard]] const char* check_tag() const noexcept {
        return rec_.claim_is_probe ? " probe=true" : "";
    }

    /// End the claim before any send: a hold back to retry_wait (a check: back to needs_resolution
    /// with its check open), or a denial to dead with an audit row (a check: its check ends in
    /// needs_resolution, reason `probe_` and the refusal's name, never dead). `reason_text` is a
    /// fixed name.
    void finish_unsent(SendRefusal r, const std::string& reason_text) {
        if (looking()) {
            // A look has no claim to give back and adds to no refusal metric: a hold waits, a
            // denial ends the look.
            if (r == SendRefusal::ConnectionRemoved)
                tokens_.forget(rec_.connection_id);
            if (send_refusal_is_hold(r))
                look_defer(kDuplicateLookRetry);
            else
                look_not_checked(reason_text);
            return;
        }
        count_refusal(r);
        if (r == SendRefusal::ConnectionRemoved)
            tokens_.forget(rec_.connection_id);
        const bool hold = send_refusal_is_hold(r);
        const auto f = fence();
        if (!f) {
            spdlog::warn("outbound_sender: request {}: no leadership to release the claim",
                         rec_.id);
            return;
        }
        ReleaseSpec spec;
        if (hold) {
            spec = held_release(reason_text, kHeldCheckDelay);
        } else if (rec_.claim_is_probe) {
            spec.to = RequestState::NeedsResolution;
            spec.probe_end = true;
            spec.reason = std::string{reason::kProbePrefix} + reason_text;
            spec.audit_owed = true;
        } else {
            spec.to = RequestState::Dead;
            spec.reason = reason_text;
            spec.audit_owed = true;
        }
        const auto released = deps_.backend.release_unsent(rec_.id, token_, spec, *f);
        if (!released) {
            spdlog::warn("outbound_sender: request {}: release failed ({}); the claim will expire",
                         rec_.id, request_error_name(released.error()));
            return;
        }
        if (!*released)
            return; // stale: another leader owns it now
        const std::string detail = base_detail() + " reason=" + spec.reason +
                                   (hold ? " disposition=held" : " disposition=denied") +
                                   check_tag();
        if (hold) {
            // One row per connection and reason per window; the counter above is never throttled.
            const std::string key = std::to_string(rec_.connection_id) + ":" + reason_text;
            if (throttle_.admit(key))
                (void)audit(kRevokedAction, "held", detail);
            return;
        }
        if (audit(kRevokedAction, "denied", detail))
            (void)deps_.backend.mark_audit_written(rec_.id, rec_.attempt_no, spec.reason);
        else
            spdlog::warn("outbound_sender: request {}: the denial audit row was not stored; "
                         "audit_owed stays set",
                         rec_.id);
    }

    void finish_unsent_quietly(SendRefusal r) noexcept {
        try {
            finish_unsent(r, std::string{send_refusal_name(r)});
        } catch (...) {
            // Best effort: this runs on an error path and is noexcept; the claim then expires and
            // the request is reclaimed, so there is nothing more to do here.
        }
    }

    /// Give the claim back unsent because the connection is being spaced. No audit row: nothing
    /// was refused, the request only waits. The delay is the remaining time rounded up to whole
    /// seconds, at least one.
    void release_paced(std::chrono::milliseconds wait) {
        if (looking()) {
            look_defer(look_wait(wait));
            return;
        }
        if (deps_.metrics)
            deps_.metrics->counter(kPacedMetric).increment();
        give_back_waiting(wait);
    }

    /// Give the claim back unsent because the quota group is held or out of budget: the twin of
    /// release_paced. The stored reason is the same (`paced`); the counter says which cause.
    void release_quota(std::chrono::milliseconds wait, QuotaWhy why) {
        if (looking()) {
            look_defer(look_wait(wait));
            return;
        }
        if (deps_.metrics)
            deps_.metrics
                ->counter(OutboundQuotaGroups::kDeferredMetric,
                          {{"reason", std::string{quota_why_name(why)}}})
                .increment();
        give_back_waiting(wait);
    }

    /// The release both twins make: state retry_wait (a check: needs_resolution, check open),
    /// reason `paced`, the wait as the delay.
    void give_back_waiting(std::chrono::milliseconds wait) {
        if (looking()) { // never reached by a look: its twins above branch first
            look_defer(look_wait(wait));
            return;
        }
        const auto f = fence();
        if (!f) {
            spdlog::warn("outbound_sender: request {}: no leadership to release the claim",
                         rec_.id);
            return;
        }
        const ReleaseSpec spec = held_release(
            std::string{reason::kPaced},
            std::max(std::chrono::seconds{1}, std::chrono::ceil<std::chrono::seconds>(wait)));
        const auto released = deps_.backend.release_unsent(rec_.id, token_, spec, *f);
        if (!released)
            spdlog::warn("outbound_sender: request {}: release failed ({}); the claim will expire",
                         rec_.id, request_error_name(released.error()));
    }

    /// Give the claim back unsent because the connection's circuit is open (the claim reached
    /// the check although the claim loop leaves an open connection's work alone: the circuit opened
    /// in between). The twin of `release_paced`: the same reason, no audit row, the delay is the
    /// wait rounded up to whole seconds, at least one.
    void release_circuit(std::chrono::milliseconds wait) {
        if (looking()) {
            look_defer(look_wait(wait));
            return;
        }
        if (deps_.metrics)
            deps_.metrics->counter(kCircuitDeferredMetric).increment();
        const auto f = fence();
        if (!f) {
            spdlog::warn("outbound_sender: request {}: no leadership to release the claim",
                         rec_.id);
            return;
        }
        const ReleaseSpec spec = held_release(
            std::string{reason::kPaced},
            std::max(std::chrono::seconds{1}, std::chrono::ceil<std::chrono::seconds>(wait)));
        const auto released = deps_.backend.release_unsent(rec_.id, token_, spec, *f);
        if (!released)
            spdlog::warn("outbound_sender: request {}: release failed ({}); the claim will expire",
                         rec_.id, request_error_name(released.error()));
    }

    /// Asks the breaker whether this connection may be sent to. False means the claim was given
    /// back unsent. Otherwise the permit, if the breaker issued one, is kept until the send's
    /// result is noted; a permit that is never resolved gives a trial slot back when this attempt
    /// ends. A breaker that is not there admits everything.
    [[nodiscard]] bool admit_circuit() {
        if (!deps_.circuit)
            return true;
        const auto f = fence();
        auto admission = deps_.circuit->admit(
            CircuitKey{rec_.connection_id, f ? f->epoch : std::int64_t{0}}, now());
        report_transition(admission.transition);
        if (admission.kind == CircuitAdmission::Kind::Deferred) {
            release_circuit(admission.wait);
            return false;
        }
        permit_ = std::move(admission.permit);
        circuit_tracked_ = admission.kind == CircuitAdmission::Kind::Closed ||
                           admission.kind == CircuitAdmission::Kind::Trial;
        return true;
    }

    /// Records what the send came to. Once per attempt, and only when the breaker issued a permit
    /// (not when there is no breaker, no fence or the term is older). Calls nothing that can
    /// block; what the transition means for metrics, log and audit is reported after the settle by
    /// `report_circuit`.
    void note_circuit(BreakerSignal signal) noexcept {
        if (!circuit_tracked_)
            return;
        circuit_tracked_ = false;
        try {
            circuit_signal_ = signal;
            circuit_transition_ = permit_.resolve(signal, now());
        } catch (...) { // the signal is dropped
        }
    }

    /// Reports what `note_circuit` recorded: the signal counter, then the transition (counter, log
    /// line, throttled audit row, gauge). Called after the settle, so a slow audit store cannot
    /// delay it. Does nothing when nothing was recorded. Never throws.
    void report_circuit() noexcept {
        try {
            const auto signal = std::exchange(circuit_signal_, std::nullopt);
            const auto transition = std::exchange(circuit_transition_, CircuitTransition{});
            if (signal && deps_.metrics)
                deps_.metrics
                    ->counter(kCircuitSignalsMetric,
                              {{"signal", std::string{circuit_signal_name(*signal)}}})
                    .increment();
            report_transition(transition);
        } catch (...) { // reporting never stops an attempt
        }
    }

    /// Metrics, log line, throttled audit row and gauge for one breaker transition. The audit rows
    /// are for open and closed; a move to half-open has a counter and a log line only.
    void report_transition(const CircuitTransition& t) {
        if (!deps_.circuit)
            return;
        if (!t.changed) {
            if (t.cleared)
                refresh_circuit_gauge(*deps_.circuit, deps_.metrics);
            return;
        }
        const std::string_view to = circuit_state_name(t.to);
        if (deps_.metrics)
            deps_.metrics->counter(kCircuitTransitionsMetric, {{"to", std::string{to}}})
                .increment();
        const auto id = rec_.connection_id;
        const bool after_trial = t.from == CircuitState::HalfOpen;
        switch (t.to) {
        case CircuitState::Open:
            if (after_trial)
                spdlog::warn("outbound_sender: connection {}: circuit open again after a failed "
                             "trial, no sends for {} s",
                             id, t.open_for.count());
            else
                spdlog::warn("outbound_sender: connection {}: circuit open after {} consecutive "
                             "failures, no sends for {} s",
                             id, t.failures, t.open_for.count());
            break;
        case CircuitState::HalfOpen:
            spdlog::info("outbound_sender: connection {}: circuit half open, one trial send is "
                         "allowed",
                         id);
            break;
        case CircuitState::Closed:
            spdlog::info("outbound_sender: connection {}: circuit closed after a successful trial",
                         id);
            break;
        }
        if (t.to == CircuitState::Open || t.to == CircuitState::Closed) {
            const bool opened = t.to == CircuitState::Open;
            const char* const action = opened ? kCircuitOpenedAction : kCircuitClosedAction;
            // One row per connection and action per window; the counter and the log line above are
            // never throttled.
            const std::string key =
                std::string{opened ? "circuit_opened:" : "circuit_closed:"} + std::to_string(id);
            if (throttle_.admit(key, now())) {
                (void)audit(action, "recorded",
                            base_detail() + " from=" + std::string{circuit_state_name(t.from)} +
                                " to=" + std::string{to} +
                                " failures=" + std::to_string(t.failures) +
                                " open_seconds=" + std::to_string(t.open_for.count()));
            }
        }
        refresh_circuit_gauge(*deps_.circuit, deps_.metrics);
    }

    /// What follows a classified answer, in order: the quota engine reads the answer (the budget
    /// the vendor declared; a send that never reached the vendor gives its unit back), a throttle
    /// holds the whole quota group, and a refused credential holds the connection in the pacer.
    /// A fault in the quota engine is logged and never changes how the request settles.
    void apply_holds(const MappedResult& mapped, const std::optional<BudgetObservation>& observed,
                     SendOutcome transport) {
        const auto at = now();
        try {
            if (ticket_) {
                if (observed) {
                    // The answer was definite and the pack declared headers. A throttle that gave a
                    // reset has used up the window: the engine learns "no sends left until then".
                    std::optional<BudgetReading> reading = observed->reading;
                    if (mapped.throttled && reading && reading->reset_in)
                        reading->remaining = 0;
                    if (deps_.metrics)
                        deps_.metrics
                            ->counter(OutboundQuotaGroups::kObservationsMetric,
                                      {{"result", std::string{observed->result}}})
                            .increment();
                    // A declared header that was present but unreadable is ignored: the ticket is
                    // left to end unobserved (the unit stays spent) and what the engine has learned
                    // does not change. Only an answer with no declared header lifts the budget.
                    if (observed->result != "unreadable")
                        quota_.observe(*ticket_, reading, true, at);
                } else if (transport == SendOutcome::NotSent && pack_ != nullptr &&
                           pack_->throttle()) {
                    quota_.observe(*ticket_, std::nullopt, false, at);
                }
            }
            if (mapped.throttled && mapped.group_hold > std::chrono::seconds{0}) {
                quota_.hold_group(quota_group_, mapped.group_hold, at);
                if (deps_.metrics)
                    deps_.metrics->counter(OutboundQuotaGroups::kGroupHoldsMetric).increment();
            }
        } catch (const std::exception& e) {
            spdlog::error("outbound_sender: request {}: the quota engine failed: {}", rec_.id,
                          e.what());
        } catch (...) {
            spdlog::error("outbound_sender: request {}: the quota engine failed", rec_.id);
        }
        if (mapped.pacer_hold > std::chrono::seconds{0})
            pacer_.hold_for(rec_.connection_id, mapped.pacer_hold, at);
    }

    /// True when the whole send (its deadline, the transport's drain wait and the margin) still
    /// fits before the local claim deadline. Used before and after the send intent. A look holds no
    /// claim: for it `claimed_at_` is the time the look started.
    [[nodiscard]] bool claim_has_room() const {
        return now() + kSendDeadline + kTransportDrainAllowance + kClaimMargin <=
               claimed_at_ + kClaimTtl;
    }

    /// What steps 3 to 8 of the attempt came to: Stop ends the attempt (a refusal was written, or
    /// no send is possible).
    enum class BeforeSend { Proceed, Stop };

    // --- the duplicate look -------------------------------------------------------------------

    /// The wait a held look asks for when the connection must still wait `wait`: whole seconds,
    /// rounded up, at least one. The store waits longer when the request is old.
    [[nodiscard]] static std::chrono::seconds look_wait(std::chrono::milliseconds wait) {
        return std::max(std::chrono::seconds{1}, std::chrono::ceil<std::chrono::seconds>(wait));
    }

    /// The audit detail of a look's row: the request's base detail, then what the look came to.
    /// `generations` and `rows` count the generations read and the rows seen in them; `why` is a
    /// fixed name. Never a key, body, reference or token.
    [[nodiscard]] std::string look_detail(std::string_view result, std::int32_t generations,
                                          std::int32_t rows, std::string_view why) const {
        return base_detail() + " result=" + std::string{result} +
               " generations=" + std::to_string(generations) + " rows=" + std::to_string(rows) +
               " reason=" + audit_token(why);
    }

    void count_duplicate(std::string_view label) const {
        if (deps_.metrics)
            deps_.metrics->counter(kDuplicateChecksMetric, {{"result", std::string{label}}})
                .increment();
    }

    /// Stores one step of the look and says whether it took effect. Sets the look's exit: Moved
    /// when it did, Halt when there is no leadership, the call failed or the step no longer
    /// applies (the same look would be found again at once).
    bool store_look_step(const DuplicateStep& step) {
        const auto f = fence();
        if (!f) {
            spdlog::warn(
                "outbound_sender: request {}: no leadership to store a duplicate look step",
                rec_.id);
            look_exit_ = LookExit::Halt;
            return false;
        }
        const auto stored = deps_.backend.record_duplicate_step(*f, rec_.id, step);
        if (!stored) {
            spdlog::warn("outbound_sender: request {}: a duplicate look step was not stored ({})",
                         rec_.id, request_error_name(stored.error()));
            look_exit_ = LookExit::Halt;
            return false;
        }
        if (!*stored) {
            spdlog::info("outbound_sender: request {}: a duplicate look step no longer applies",
                         rec_.id);
            look_exit_ = LookExit::Halt;
            return false;
        }
        look_exit_ = LookExit::Moved;
        return true;
    }

    /// Nothing was decided: the same generation is looked at again later (at least `delay`; the
    /// store waits longer for an old request). A wait past the whole limit is cut to it: the store
    /// refuses a longer one, and a step that is refused leaves this look first in every later pass.
    void look_defer(std::chrono::seconds delay) {
        DuplicateStep step;
        step.kind = DuplicateStep::Kind::Defer;
        step.generation = look_->generation;
        step.delay = std::min(delay, kDuplicateLookLimit);
        (void)store_look_step(step);
    }

    /// The look is over. The row is audited first; when it cannot be stored nothing is stored and
    /// the look stays due. A step that took effect is counted, and a duplicate is also an error
    /// line with ids only.
    void finish_look(DuplicateResult result, std::string_view why, std::int32_t generations,
                     std::int32_t rows) {
        if (!fence()) {
            spdlog::warn("outbound_sender: request {}: no leadership to end a duplicate look",
                         rec_.id);
            look_exit_ = LookExit::Halt;
            return;
        }
        const std::string_view name = duplicate_result_name(result);
        if (!audit(kDuplicateAction, result == DuplicateResult::Clear ? "success" : "recorded",
                   look_detail(name, generations, rows, why))) {
            spdlog::warn("outbound_sender: request {}: the duplicate look's audit row was not "
                         "stored; the look stays due",
                         rec_.id);
            look_exit_ = LookExit::Halt;
            return;
        }
        DuplicateStep step;
        step.kind = DuplicateStep::Kind::Finish;
        step.generation = look_->generation;
        step.result = result;
        if (!store_look_step(step))
            return;
        count_duplicate(name);
        if (result == DuplicateResult::Duplicate)
            spdlog::error("outbound_sender: request {} on connection {}: the duplicate look found "
                          "more than one record",
                          rec_.id, rec_.connection_id);
    }

    /// The look ends without an answer, for the fixed reason `why`.
    void look_not_checked(std::string_view why) {
        finish_look(DuplicateResult::NotChecked, why, look_->generation - 1, look_->rows);
    }

    /// An exception in a look: the look waits, and what the send did to the breaker is reported.
    /// Never throws.
    void after_look_exception() noexcept {
        try {
            wipe_.wipe();
            look_defer(kDuplicateLookRetry);
        } catch (...) { // the look stays due and is found again
        }
        report_circuit();
    }

    /// Step 8 of a look: the leadership and the time still hold, and the `attempted` audit row is
    /// stored (failing closed: with no row, no read). Nothing is written to a request.
    BeforeSend before_look_send() {
        if (!deps_.fence || !fence()) {
            spdlog::warn("outbound_sender: request {}: leadership lost before a duplicate look",
                         rec_.id);
            look_exit_ = LookExit::Halt;
            return BeforeSend::Stop;
        }
        // The look's own start stands in for the claim: the whole read must fit in the same time.
        if (!claim_has_room()) {
            look_defer(kDuplicateLookRetry);
            return BeforeSend::Stop;
        }
        if (!audit(kDuplicateAction, "attempted",
                   look_detail("none", look_->generation - 1, look_->rows, "none"))) {
            spdlog::warn("outbound_sender: request {}: the duplicate look's attempt row was not "
                         "stored; nothing is read",
                         rec_.id);
            look_defer(kDuplicateLookRetry);
            look_exit_ = LookExit::Halt;
            return BeforeSend::Stop;
        }
        return BeforeSend::Proceed;
    }

    /// Steps 9 to 12 of a look: the last look at the leadership, the read, and what it came to.
    void send_look() {
        const bool leading = deps_.leader_ok && deps_.leader_ok();
        const bool stopping = deps_.stop_requested && deps_.stop_requested();
        if (!leading || stopping) {
            spdlog::warn("outbound_sender: request {}: a duplicate look is not read (leader={} "
                         "stop={})",
                         rec_.id, leading, stopping);
            look_exit_ = LookExit::Halt;
            return;
        }
        if (!claim_has_room()) {
            look_defer(kDuplicateLookRetry);
            return;
        }
        // From here the quota unit counts as spent, as for a check.
        if (ticket_)
            quota_.mark_sent(*ticket_);
        look_sent_ = true;
        SendResult result;
        try {
            result = deps_.transport.send(prepared_->request, Deadline{now() + kSendDeadline});
        } catch (...) {
            pacer_.note_send_end(rec_.connection_id, now());
            wipe_.wipe();
            spdlog::error("outbound_sender: request {}: the transport threw in a duplicate look",
                          rec_.id);
            note_circuit(BreakerSignal::Failure);
            count_duplicate("undecided");
            look_defer(kDuplicateLookRetry);
            report_circuit();
            return;
        }
        pacer_.note_send_end(rec_.connection_id, now());
        wipe_.wipe();
        // The rows this generation holds, when the answer was usable; the wait otherwise.
        std::optional<std::int32_t> added;
        std::chrono::seconds delay = kDuplicateLookRetry;
        try {
            const EvalContext ctx{std::chrono::system_clock::now(),
                                  std::chrono::system_clock::time_point{
                                      std::chrono::milliseconds{look_->ends_at_ms}}};
            const ProbeVerdict probe = classify_probe_result(*definition_, wire_key_, result, ctx);
            const Evaluation& evaluation = probe.evaluation;
            std::optional<BudgetObservation> observed;
            if (pack_ != nullptr && pack_->throttle() &&
                result.core.outcome == SendOutcome::Definite)
                observed = observe_budget(*pack_->throttle(),
                                          HeaderView{result.core.response_headers}, ctx);
            ProbeResultInput in;
            in.outcome = evaluation.outcome;
            in.finding = probe.finding;
            in.retry_after = retry_after_or_reset(evaluation.outcome, evaluation.retry_after,
                                                  observed ? observed->reading : std::nullopt, ctx);
            const MappedResult mapped = map_probe_result(in, jitter_);
            note_circuit(breaker_signal(result.core.outcome, result.core.reason, result.core.status,
                                        mapped.throttled));
            const MappedResult settled =
                token_generation_ ? token_feedback(mapped, evaluation, result.core.outcome)
                                  : mapped;
            delay = settled.spec.probe_delay;
            apply_holds(settled, observed, result.core.outcome);
            if (evaluation.outcome == ContractOutcome::Delivered && probe.finding) {
                switch (*probe.finding) {
                case ProbeFinding::None:
                    added = 0;
                    break;
                case ProbeFinding::One:
                    added = 1;
                    break;
                case ProbeFinding::Many:
                    added = 2;
                    break;
                case ProbeFinding::kCount:
                    break;
                }
            }
        } catch (...) {
            added.reset();
            delay = kDuplicateLookRetry;
        }
        count_status(result.core.status);
        finish_read(added, delay);
        report_circuit();
    }

    /// What one read of one generation came to. Two rows or more in all generations read: a
    /// duplicate. Fewer rows after the last generation: clear. Fewer rows with generations left:
    /// on to the next one. No usable answer: the same generation later.
    void finish_read(const std::optional<std::int32_t>& added, std::chrono::seconds delay) {
        if (!added) {
            count_duplicate("undecided");
            look_defer(delay);
            return;
        }
        const std::int32_t total = look_->rows + *added;
        if (total >= 2) {
            finish_look(DuplicateResult::Duplicate, "duplicate_found", look_->generation, total);
        } else if (look_->generation >= rec_.generation) {
            finish_look(DuplicateResult::Clear, "none", look_->generation, total);
        } else {
            DuplicateStep step;
            step.kind = DuplicateStep::Kind::Advance;
            step.generation = look_->generation;
            step.rows = total;
            (void)store_look_step(step);
        }
    }

    /// Steps 3 to 8 of the attempt. `intent_tried_` is set once the intent insert was tried: an
    /// exception from then on is ambiguous, never "not sent".
    BeforeSend before_send() {
        // 2. Spacing: a connection inside its minimum interval, or held after a refused
        // credential, gets the claim back unsent; nothing is read or written for it. (A throttle
        // holds the quota group, which is checked at admission, not here.)
        if (const auto wait = pacer_.wait_needed(rec_.connection_id, now());
            wait > std::chrono::milliseconds{0}) {
            release_paced(wait);
            return BeforeSend::Stop;
        }
        // 2b. The circuit check: a connection whose circuit is open gets the claim back unsent;
        // nothing is read or written for it.
        if (!admit_circuit())
            return BeforeSend::Stop;
        // 3. Reauthorise on one snapshot of the connection. A federated submitter (its id contains
        // a colon) cannot submit: the first release is local administrators only. A stored one is
        // a request the authority is not asked about: it ends dead with the usual denial row.
        if (is_federated_principal(rec_.submitter)) {
            finish_unsent(SendRefusal::SubmitterNotPermitted,
                          std::string{send_refusal_name(SendRefusal::SubmitterNotPermitted)});
            return BeforeSend::Stop;
        }
        switch (deps_.authority.check(rec_.submitter)) {
        case AuthorityVerdict::Permitted:
            break;
        case AuthorityVerdict::Denied:
            finish_unsent(SendRefusal::SubmitterNotPermitted,
                          std::string{send_refusal_name(SendRefusal::SubmitterNotPermitted)});
            return BeforeSend::Stop;
        case AuthorityVerdict::Unknown:
            finish_unsent(SendRefusal::AuthorityUnavailable,
                          std::string{send_refusal_name(SendRefusal::AuthorityUnavailable)});
            return BeforeSend::Stop;
        }
        const auto connection = deps_.backend.connection(rec_.connection_id);
        if (!connection) {
            // A store error is a hold, never a refusal (ADR-0036): only NotFound is "removed".
            const SendRefusal r = connection.error() == ConnectionError::NotFound
                                      ? SendRefusal::ConnectionRemoved
                                      : SendRefusal::StoreUnavailable;
            finish_unsent(r, std::string{send_refusal_name(r)});
            return BeforeSend::Stop;
        }
        const Connection& snapshot = *connection;
        const auto refuse = [&](SendRefusal r) {
            finish_unsent(r, std::string{send_refusal_name(r)});
            return BeforeSend::Stop;
        };
        if (snapshot.paused)
            return refuse(SendRefusal::ConnectionPaused);
        if (!snapshot.allows(rec_.pack, rec_.definition_id))
            return refuse(SendRefusal::DefinitionNotAllowed);
        const RequestDefinition* definition = deps_.catalogue.find(rec_.pack, rec_.definition_id);
        const Pack* pack = deps_.catalogue.find_pack(rec_.pack);
        if (definition == nullptr || pack == nullptr)
            return refuse(SendRefusal::DefinitionNotShipped);
        if (to_hex(pack->digest()) != rec_.pack_digest_hex)
            return refuse(SendRefusal::PackChanged);
        mutation_ = definition;
        std::optional<DefinitionRef> check_ref;
        if (rec_.claim_is_probe || looking()) {
            // A check and a look render the read their mutation's declaration names. The mutation
            // must still be a class C one, the read still in the pack and still a probe read, and a
            // check must carry its deadline (a look has its own end): otherwise there is nothing to
            // send.
            const ProbeReconcileDecl* decl = probe_decl(*definition);
            const RequestDefinition* read =
                decl != nullptr ? deps_.catalogue.find(rec_.pack, decl->probe) : nullptr;
            if (definition->effect != Effect::Mutation || read == nullptr ||
                read->effect != Effect::Read || !read->matches.has_value())
                return refuse(SendRefusal::DefinitionNotShipped);
            if (rec_.claim_is_probe && !rec_.probe_deadline_ms)
                return refuse(SendRefusal::InternalError);
            check_ref = DefinitionRef{rec_.pack, read->id};
            definition = read;
        } else if (definition->matches.has_value() || is_job_poll(*definition)) {
            // A check request is sent only as the check of its mutation, and a job poll is never
            // sent (the server does not poll), so a queued one of either is refused here, before
            // any credential is opened.
            return refuse(SendRefusal::DefinitionNotAllowed);
        }
        definition_ = definition;

        // 4. Row re-validation: rows are not re-validated on read. Only this request's definition
        // (for a check, its mutation and its read) is kept in the list checked, so one other
        // definition a pack update dropped does not end every request of the connection. A client
        // chain is read by its form: one that the policy of a write refuses is held at the identity
        // load, not ended here.
        ConnectionSpec checked = snapshot.spec;
        checked.allowed = {DefinitionRef{rec_.pack, rec_.definition_id}};
        if (check_ref)
            checked.allowed.push_back(*check_ref);
        if (validate_stored_connection(checked, deps_.catalogue))
            return refuse(SendRefusal::ConnectionInvalid);

        // 4a. Quota admission: the connection's quota group may be held after a throttle, or out of
        // budget for the pack's declared window. A wait gives the claim back unsent before any
        // credential is opened. A ticket reserved here is given back by its destructor on every
        // exit before the send.
        pack_ = pack;
        quota_group_ = quota_group_key(snapshot.spec, rec_.connection_id);
        groups_.note(rec_.connection_id, quota_group_);
        const std::optional<BudgetHeaders>& declared = pack->throttle();
        const std::string_view quota_scope =
            declared && declared->scope == ThrottleScope::Definition
                ? std::string_view{definition->id}
                : std::string_view{};
        {
            QuotaAdmission admission =
                quota_.admit(quota_group_, quota_scope, declared.has_value(), now());
            if (!admission.admitted()) {
                release_quota(admission.wait, admission.why);
                return BeforeSend::Stop;
            }
            ticket_.emplace(std::move(admission.ticket));
        }

        // 5. Open the credential on that snapshot. Scheme none has no credential. The OAuth scheme
        // gets an access token instead (a cached one or a fetch from its token endpoint): nothing
        // is sent to the resource yet and no attempt row exists, so a token fault is a hold. It
        // comes after the quota admission, so a token fault gives the reserved unit back and the
        // circuit permit, if one was issued, is freed unresolved: neither counts a result.
        std::optional<OpenedCredential> opened;
        std::optional<TokenLease> lease;
        if (snapshot.spec.auth == AuthScheme::OAuth2ClientCredentials) {
            auto token = tokens_.acquire(snapshot);
            if (!token)
                return refuse_token_fault(token.error());
            lease.emplace(std::move(*token));
            audit_token_fetch(lease->fetch());
        } else if (snapshot.spec.auth != AuthScheme::None) {
            auto got = deps_.backend.open_credential(snapshot);
            if (!got)
                return refuse(credential_refusal(got.error()));
            opened.emplace(std::move(*got));
        }

        // 6. Render from the stored variables, the snapshot's prefix and the derived wire key.
        // A check, and a look, is rendered with no variables: its one input is the wire key (a
        // look's is the one of the generation it reads).
        const auto values =
            (rec_.claim_is_probe || looking())
                ? std::optional<VariableValues>{VariableValues{}}
                : decode_canonical_variables(rec_.variables.value_or(std::string{}));
        const auto wire_key =
            derive_wire_key(rec_.id, looking() ? look_->generation : rec_.generation);
        if (!wire_key) {
            if (looking()) {
                // No key, nothing to look for: the look ends, with the refusal's name.
                look_not_checked(send_refusal_name(SendRefusal::InternalError));
                return BeforeSend::Stop;
            }
            return refuse(SendRefusal::InternalError);
        }
        wire_key_ = *wire_key;
        if (!values) {
            finish_unsent(SendRefusal::RenderFault, "render_bad_variables");
            return BeforeSend::Stop;
        }
        std::optional<PreparedSend> prepared;
        {
            // Built, used and dropped here: RenderInput holds views.
            const RenderInput input{snapshot.spec.path_prefix,
                                    AuthInjection{snapshot.spec.auth, snapshot.spec.api_key_header},
                                    *values, *wire_key, rec_.id};
            auto rendered = render(*definition, input);
            if (!rendered) {
                // A deterministic fault: retrying would loop (#10490).
                finish_unsent(SendRefusal::RenderFault,
                              "render_" + std::string{render_fault_name(rendered.error())});
                return BeforeSend::Stop;
            }
            // 7. Prepare: always https; the transport still vets every resolved address.
            auto made = to_prepared_request(std::move(*rendered), "https", snapshot.host_port(),
                                            snapshot.destination_policy());
            if (!made)
                return refuse(SendRefusal::PrepareFailed);
            // The connection's TLS trust settings travel with every request made here: a send, a
            // check and a duplicate look all go out through this one request.
            made->request.tls = snapshot.spec.tls;
            prepared.emplace(std::move(*made));
        }
        prepared_ = std::move(prepared);
        wipe_.arm(&prepared_->request);
        if (opened) {
            const CredentialView view{opened->user(), opened->secret()};
            if (!inject_credential(prepared_->request, prepared_->auth, view).has_value())
                return refuse(SendRefusal::InjectFailed);
            wipe_.injected_at(prepared_->request.headers.size() - 1);
        }
        if (lease) {
            const CredentialView view{{}, lease->bytes()};
            if (!inject_credential(prepared_->request, prepared_->auth, view).has_value())
                return refuse(SendRefusal::InjectFailed);
            wipe_.injected_at(prepared_->request.headers.size() - 1);
            token_generation_ = lease->generation();
        }
        opened.reset(); // the credential bytes are wiped here; only the header value remains
        lease.reset();  // the token copy is wiped here too

        // 7a. The client key, when the connection names a client certificate: read for this one
        // attempt, after the credential and before anything is announced. A fault holds the
        // request with no intent row and no attempt row, and the quota unit goes back.
        {
            auto identity = load_client_identity(deps_.client_identities, snapshot.spec.tls);
            if (!identity)
                return refuse(identity.error() == ClientIdentityFault::CertificateExpired
                                  ? SendRefusal::ClientCertificateExpired
                                  : SendRefusal::ClientKeyUnavailable);
            prepared_->request.client_identity = std::move(*identity);
        }

        // 8. A look has no intent: it writes its own audit row and sends the read.
        if (looking())
            return before_look_send();

        // 8. The send intent: the audit row first (fail closed), then the durable attempt row.
        if (!deps_.fence || !fence()) {
            spdlog::warn("outbound_sender: request {}: leadership lost before the intent", rec_.id);
            return BeforeSend::Stop;
        }
        // A send that cannot finish inside its claim is held before the intent: the claim is
        // released and the held audit row is written, but no intent audit row and no attempt
        // row. The same check runs again after the intent.
        if (!claim_has_room())
            return refuse(SendRefusal::ClaimTooShort);
        if (!audit(kIntentAction, "attempted", base_detail() + check_tag()))
            return refuse(SendRefusal::AuditUnavailable);
        const auto f = fence();
        if (!f)
            return BeforeSend::Stop;
        intent_tried_ = true;
        const auto intent =
            deps_.backend.record_send_intent(rec_.id, token_, *f, intent_probe_delay());
        if (!intent) {
            spdlog::warn("outbound_sender: request {}: the intent insert failed ({}); not sent",
                         rec_.id, request_error_name(intent.error()));
            return BeforeSend::Stop;
        }
        if (!*intent) {
            spdlog::info("outbound_sender: request {}: the intent was refused; not sent", rec_.id);
            return BeforeSend::Stop;
        }
        return BeforeSend::Proceed;
    }

    /// The audit row of one call to the token endpoint, written by the attempt whose own call made
    /// it (the note is set for no other). Best effort: it never blocks or fails an attempt. A row
    /// of a failed call is written once per connection and result per window, as the held rows
    /// are; a successful call is written every time (one per token lifetime). The row holds only
    /// the result and the status class.
    void audit_token_fetch(const std::optional<TokenFetchNote>& note) {
        if (!note)
            return;
        const std::string result{note->result};
        if (note->result != "ok" &&
            !throttle_.admit(std::to_string(rec_.connection_id) + ":token_fetch:" + result))
            return;
        (void)audit(kTokenFetchAction, result.c_str(),
                    token_fetch_audit_detail(rec_.connection_id, *note));
    }

    /// End the claim before any send because no access token could be had. A token fault holds
    /// the connection in the pacer for the wait the token source states, so the requests queued
    /// behind it are given back unsent before anything is read; a fault of the sealed credential
    /// keeps the refusal of step 5.
    BeforeSend refuse_token_fault(const TokenFault& fault) {
        SendRefusal r = SendRefusal::TokenUnavailable;
        switch (fault.kind) {
        case TokenFaultKind::Credential:
            r = credential_refusal(fault.credential_error);
            break;
        case TokenFaultKind::Refused:
            r = SendRefusal::TokenRefused;
            break;
        case TokenFaultKind::ClientKeyUnavailable:
            r = SendRefusal::ClientKeyUnavailable;
            break;
        case TokenFaultKind::ClientCertificateExpired:
            r = SendRefusal::ClientCertificateExpired;
            break;
        case TokenFaultKind::Unavailable:
        case TokenFaultKind::InvalidResponse:
        case TokenFaultKind::kCount:
            break;
        }
        if (fault.kind != TokenFaultKind::Credential && fault.retry_in > std::chrono::seconds{0})
            pacer_.hold_for(rec_.connection_id, fault.retry_in, now());
        audit_token_fetch(fault.fetch);
        finish_unsent(r, std::string{send_refusal_name(r)});
        return BeforeSend::Stop;
    }

    /// What the answer says about the access token this attempt sent. A complete answer that is
    /// not a refusal of the credential shows the token was accepted. A refusal the pack declares
    /// (a rule decided it) asks the token source whether the token had been accepted before: if so
    /// it is dropped and the request retries after a second with a new token; if not, the
    /// request and the connection keep the full hold. A refusal no rule decided keeps the full
    /// hold and leaves the token alone.
    [[nodiscard]] MappedResult token_feedback(MappedResult mapped, const Evaluation& evaluation,
                                              SendOutcome transport) {
        if (transport != SendOutcome::Definite)
            return mapped;
        if (evaluation.outcome != ContractOutcome::AuthFailed) {
            tokens_.report_accepted(rec_.connection_id, *token_generation_);
            return mapped;
        }
        if (evaluation.by_rule && tokens_.report_rejected(rec_.connection_id, *token_generation_) ==
                                      RejectAction::Refresh) {
            if (rec_.claim_is_probe || looking())
                mapped.spec.probe_delay = kTokenRefreshDelay;
            else
                mapped.spec.delay = kTokenRefreshDelay;
            mapped.pacer_hold = std::chrono::seconds{0};
        }
        return mapped;
    }

    /// Steps 9 to 14.
    void send_and_settle() {
        // 9. Pre-send recheck, the second look at the claim (the first is before the intent). The
        // claim must still cover the whole send, its drain wait and the margin; a failure leaves
        // an attempt row with no byte sent, and the claim expires into needs_resolution
        // (conservative, documented).
        const bool leading = deps_.leader_ok && deps_.leader_ok();
        const bool stopping = deps_.stop_requested && deps_.stop_requested();
        const bool room = claim_has_room();
        if (!leading || stopping || !room) {
            spdlog::warn("outbound_sender: request {}: not sent after the intent (leader={} "
                         "stop={} claim_room={})",
                         rec_.id, leading, stopping, room);
            return;
        }
        // 10. Send. From here the quota unit counts as spent: the ticket's destructor does not give
        // it back. Only an answer that says no byte left (a transport result of not sent) does,
        // in apply_holds.
        if (ticket_)
            quota_.mark_sent(*ticket_);
        SendResult result;
        try {
            result = deps_.transport.send(prepared_->request, Deadline{now() + kSendDeadline});
        } catch (...) {
            pacer_.note_send_end(rec_.connection_id, now());
            wipe_.wipe();
            spdlog::error("outbound_sender: request {}: the transport threw; ambiguous", rec_.id);
            note_circuit(BreakerSignal::Failure);
            settle_with(exception_result());
            report_circuit();
            return;
        }
        pacer_.note_send_end(rec_.connection_id, now());
        // 12. Wipe, before anything else runs.
        wipe_.wipe();
        prepared_->request.client_identity.reset();
        // 11. Classify; an exception here is ambiguous too. A check is read by evaluate_probe and
        // its expiry is the check's deadline.
        SettleSpec spec;
        try {
            const bool check = rec_.claim_is_probe;
            const std::int64_t horizon_ms =
                check ? rec_.probe_deadline_ms.value_or(0) : rec_.expires_at_ms;
            const EvalContext ctx{
                std::chrono::system_clock::now(),
                std::chrono::system_clock::time_point{std::chrono::milliseconds{horizon_ms}}};
            SendVerdict plain;
            ProbeVerdict probe;
            if (check)
                probe = classify_probe_result(*definition_, wire_key_, result, ctx);
            else
                plain = classify_send_result(*definition_, result, ctx);
            const Evaluation& evaluation = check ? probe.evaluation : plain.verdict.evaluation;
            ResultInput in;
            in.outcome = evaluation.outcome;
            in.transport = result.core.outcome;
            std::optional<BudgetObservation> observed;
            if (pack_ != nullptr && pack_->throttle() &&
                result.core.outcome == SendOutcome::Definite)
                observed = observe_budget(*pack_->throttle(),
                                          HeaderView{result.core.response_headers}, ctx);
            in.retry_after = retry_after_or_reset(evaluation.outcome, evaluation.retry_after,
                                                  observed ? observed->reading : std::nullopt, ctx);
            in.reference = plain.verdict.extracted.reference;
            // The Retry-After reader gives delay 0 and no "beyond" at or past expiry, so the
            // sender checks the request's own expiry itself.
            in.expired = ctx.now >= ctx.expires_at;
            in.attempt_no = rec_.attempt_no;
            ProbeResultInput probe_in;
            probe_in.outcome = evaluation.outcome;
            probe_in.finding = probe.finding;
            probe_in.reference = probe.reference;
            probe_in.reference_fault = probe.reference_fault.has_value();
            probe_in.retry_after = in.retry_after;
            probe_in.checks_before = rec_.probe_checks;
            const MappedResult mapped =
                check ? map_probe_result(probe_in, jitter_) : map_result(in, jitter_);
            note_circuit(breaker_signal(result.core.outcome, result.core.reason, result.core.status,
                                        mapped.throttled));
            // The circuit signal above is the send's own result. The token feedback tells the
            // token source whether the token was accepted or refused, which can drop the cached
            // token; the result it returns changes only how long the request and the connection
            // wait.
            const MappedResult settled =
                token_generation_ ? token_feedback(mapped, evaluation, result.core.outcome)
                                  : mapped;
            spec = settled.spec;
            open_check_if_class_c(spec);
            throttled_ = settled.throttled;
            apply_holds(settled, observed, result.core.outcome);
        } catch (...) {
            spec = exception_result();
        }
        count_status(result.core.status);
        if (settle_with(spec))
            count_settled(spec);
        report_circuit();
    }

    /// The counters of a settle that took effect: retries by reason, throttles.
    void count_settled(const SettleSpec& spec) const {
        if (rec_.claim_is_probe)
            count_check(spec);
        if (!deps_.metrics)
            return;
        if (spec.to == RequestState::RetryWait)
            deps_.metrics->counter(kRetriesMetric, {{"reason", spec.reason}}).increment();
        if (throttled_)
            deps_.metrics->counter(kThrottledMetric).increment();
        if (spec.reason == reason::kThrottleBeyondHorizon)
            deps_.metrics->counter(kThrottleBeyondMetric).increment();
    }

    /// What one check came to, counted once its settle took effect. A finding is read from the
    /// settle's reason, as the audit row reads it; any other reason is an answer that decided
    /// nothing. More than one row is also an error line, with ids only.
    void count_check(const SettleSpec& spec) const {
        const std::string_view finding = probe_reason_finding(spec.reason);
        if (deps_.metrics)
            deps_.metrics
                ->counter(kProbesMetric,
                          {{"finding", std::string{finding.empty() ? std::string_view{"undecided"}
                                                                   : finding}}})
                .increment();
        if (finding == "many")
            spdlog::error("outbound_sender: request {} on connection {}: the check found more than "
                          "one row; send_again is refused",
                          rec_.id, rec_.connection_id);
    }

    void count_status(int status) const {
        const std::string label{status_class(status)};
        if (deps_.metrics)
            deps_.metrics->counter(kStatusClassMetric, {{"class", label}}).increment();
        if (status != 0 && (status < 200 || status >= 300))
            spdlog::info("outbound_sender: request {}: the vendor answered with status class {}",
                         rec_.id, label);
    }

    /// Insert-only evidence of what the send or check returned. Not fenced (it records a former
    /// leader's result), changes no request state, and a result already stored is never replaced.
    /// A late finding of more than one row also sets `duplicate_found` on the request.
    void record_late(const SettleSpec& spec) {
        const auto late = deps_.backend.record_late_result(rec_.id, token_, spec.result);
        if (!late)
            spdlog::warn("outbound_sender: request {}: the late result was not stored", rec_.id);
    }

    void count_stale() const {
        if (deps_.metrics)
            deps_.metrics->counter(kStaleMetric).increment();
    }

    /// 13 and 14: settle, or when the settle cannot run or is stale record the late result; then
    /// the outcome audit. When the settle is stale the sender tries to store the late result; if
    /// that store itself fails the result is only logged. Either way the request is left to expire
    /// and be reclaimed.
    bool settle_with(const SettleSpec& spec) {
        const auto f = fence();
        if (!f) {
            // Leadership is known lost: the settle cannot run, which is the stale case.
            spdlog::warn("outbound_sender: request {}: leadership lost before the settle; the "
                         "late result is recorded and the claim will expire and be reclaimed",
                         rec_.id);
            count_stale();
            record_late(spec);
            return false;
        }
        const auto settled = deps_.backend.settle(rec_.id, token_, spec, *f);
        if (!settled) {
            // Unknown whether the settle committed; the late result is insert-only and a no-op
            // when it did. Not counted: the settle was not found stale.
            spdlog::error("outbound_sender: request {}: settle failed ({}); the claim will "
                          "expire and be reclaimed",
                          rec_.id, request_error_name(settled.error()));
            record_late(spec);
            return false;
        }
        if (!*settled) {
            // Stale: another leader owns the request. Only evidence is written, no state; the
            // one request-row mark is the late finding of more than one row (see
            // record_late_result), which refuses a send_again.
            count_stale();
            record_late(spec);
            return false;
        }
        // The value of a reference is never written to an audit row, only whether one is held.
        // A check's row carries ` probe=true` and its finding, derived from the reason as the
        // reconciler derives them.
        const std::string detail = base_detail() + " state=" + std::string{state_name(spec.to)} +
                                   " reason=" + spec.reason +
                                   (spec.external_ref ? " has_ref=true" : " has_ref=false") +
                                   probe_audit_suffix(spec.reason);
        // A delivery whose reference could not be read is flagged: it is recorded, not a success.
        const bool clean_success = is_clean_success(spec.to, spec.reason);
        if (audit(kOutcomeAction, clean_success ? "success" : "recorded", detail)) {
            (void)deps_.backend.mark_audit_written(rec_.id, rec_.attempt_no, spec.reason);
        } else {
            // The flag stays set; a failed audit write never causes a second send of this request.
            // A `retry_wait` request that owes its row is not claimed again until the row is
            // stored (by the reconciler, or by an operator action that writes it first).
            spdlog::warn("outbound_sender: request {}: the outcome audit row was not stored; "
                         "audit_owed stays set",
                         rec_.id);
        }
        return true;
    }

    SenderDeps& deps_;
    AuditThrottle& throttle_;
    OutboundSendPacer& pacer_;
    OAuthTokenSource& tokens_;
    const JitterFn& jitter_;
    bool throttled_ = false;
    const RequestRecord& rec_;
    Clock::time_point claimed_at_;
    std::string token_;
    /// What is rendered and read: a send's definition, or a check's read.
    const RequestDefinition* definition_ = nullptr;
    /// The definition of the request row (a check's mutation).
    const RequestDefinition* mutation_ = nullptr;
    /// The key this attempt carries or looks for. Never logged.
    std::string wire_key_;
    std::optional<PreparedSend> prepared_;
    std::optional<std::uint64_t> token_generation_; ///< the access token this attempt sent
    HeaderWipe wipe_;
    OutboundQuotaGroups& quota_;
    ConnectionGroups& groups_;
    const Pack* pack_ = nullptr;
    // The group key the admission used, and the quota unit it reserved (refunded unless sent).
    std::string quota_group_;
    std::optional<QuotaTicket> ticket_;
    bool intent_tried_ = false;
    CircuitPermit permit_;         ///< the breaker's permit for this attempt, if it issued one
    bool circuit_tracked_ = false; ///< permit_ is waiting for the send's result
    std::optional<BreakerSignal> circuit_signal_; ///< noted, not yet reported
    CircuitTransition circuit_transition_;        ///< noted, not yet reported
    const DuplicateLook* look_ = nullptr;         ///< set for a look, null for a send or a check
    LookExit look_exit_ = LookExit::Halt;         ///< how the look's last step left the pass
    bool look_sent_ = false;                      ///< the look's read was handed to the transport
};

} // namespace

// --- backend ---------------------------------------------------------------------------------

bool StoreSenderBackend::open() const {
    return requests_.is_open() && connections_.is_open();
}
SenderBackend::RequestResult<std::vector<std::string>>
StoreSenderBackend::expire_due(std::size_t limit) {
    return requests_.expire_due(limit);
}
SenderBackend::RequestResult<ReclaimCounts>
StoreSenderBackend::reclaim_expired(std::size_t limit, const LeaderFence& fence) {
    return requests_.reclaim_expired(limit, fence);
}
SenderBackend::RequestResult<std::optional<RequestRecord>>
StoreSenderBackend::claim_next(const LeaderFence& fence, std::chrono::seconds ttl,
                               std::span<const std::int64_t> excluded_connections) {
    return requests_.claim_next(fence, ttl, excluded_connections);
}
SenderBackend::RequestResult<bool>
StoreSenderBackend::record_send_intent(std::string_view id, std::string_view token,
                                       const LeaderFence& fence,
                                       std::optional<std::chrono::seconds> probe_delay) {
    return requests_.record_send_intent(id, token, fence, probe_delay);
}
SenderBackend::RequestResult<std::size_t>
StoreSenderBackend::end_overdue_probes(std::size_t limit, const LeaderFence& fence) {
    return requests_.end_overdue_probes(limit, fence);
}
SenderBackend::RequestResult<bool> StoreSenderBackend::settle(std::string_view id,
                                                              std::string_view token,
                                                              const SettleSpec& spec,
                                                              const LeaderFence& fence) {
    return requests_.settle(id, token, spec, fence);
}
SenderBackend::RequestResult<bool> StoreSenderBackend::release_unsent(std::string_view id,
                                                                      std::string_view token,
                                                                      const ReleaseSpec& spec,
                                                                      const LeaderFence& fence) {
    return requests_.release_unsent(id, token, spec, fence);
}
SenderBackend::RequestResult<bool> StoreSenderBackend::record_late_result(std::string_view id,
                                                                          std::string_view token,
                                                                          std::string_view result) {
    return requests_.record_late_result(id, token, result);
}
SenderBackend::RequestResult<std::optional<DuplicateLook>>
StoreSenderBackend::next_duplicate_look(const LeaderFence& fence,
                                        std::span<const std::int64_t> excluded_connections) {
    return requests_.next_duplicate_look(fence, excluded_connections);
}
SenderBackend::RequestResult<bool>
StoreSenderBackend::record_duplicate_step(const LeaderFence& fence, std::string_view id,
                                          const DuplicateStep& step) {
    return requests_.record_duplicate_step(fence, id, step);
}
SenderBackend::RequestResult<bool>
StoreSenderBackend::mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                       std::string_view outcome_reason) {
    return requests_.mark_audit_written(id, attempt_no, outcome_reason);
}
SenderBackend::RequestResult<std::int64_t> StoreSenderBackend::count_audit_owed() const {
    return requests_.count_audit_owed();
}
SenderBackend::RequestResult<std::int64_t>
StoreSenderBackend::oldest_audit_owed_age_seconds() const {
    return requests_.oldest_audit_owed_age_seconds();
}
std::expected<Connection, ConnectionError> StoreSenderBackend::connection(std::int64_t id) const {
    return connections_.get(id);
}
std::expected<OpenedCredential, ConnectionError>
StoreSenderBackend::open_credential(const Connection& snapshot) const {
    return connections_.open_credential(snapshot);
}

// --- throttle --------------------------------------------------------------------------------

bool AuditThrottle::admit(const std::string& key, Clock::time_point now) {
    const std::lock_guard<std::mutex> lock{mutex_};
    const auto found = last_.find(key);
    if (found != last_.end()) {
        if (now - found->second < window_)
            return false;
        found->second = now;
        return true;
    }
    if (last_.size() >= kMaxKeys) {
        // Age out what is past the window; if the set is still full of live keys, refuse.
        std::erase_if(last_, [&](const auto& entry) { return now - entry.second >= window_; });
        if (last_.size() >= kMaxKeys)
            return false;
    }
    last_.emplace(key, now);
    return true;
}

void ConnectionGroups::note(std::int64_t connection_id, std::string_view group) {
    const std::lock_guard<std::mutex> lock{mutex_};
    const auto found = group_of_.find(connection_id);
    if (found != group_of_.end()) {
        if (found->second != group)
            found->second = std::string{group};
        return;
    }
    if (group_of_.size() < kMaxConnections)
        group_of_.emplace(connection_id, std::string{group});
}

std::vector<std::int64_t> ConnectionGroups::held(const OutboundQuotaGroups& quota,
                                                 OutboundQuotaGroups::Clock::time_point now) const {
    std::vector<std::int64_t> out;
    const std::lock_guard<std::mutex> lock{mutex_};
    for (const auto& [connection_id, group] : group_of_) {
        if (quota.held(group, now))
            out.push_back(connection_id);
    }
    return out;
}

std::size_t ConnectionGroups::tracked() const {
    const std::lock_guard<std::mutex> lock{mutex_};
    return group_of_.size();
}

// --- result table ----------------------------------------------------------------------------

MappedResult map_result(const ResultInput& in, const JitterFn& jitter) {
    MappedResult out;
    SettleSpec& spec = out.spec;
    const auto set = [&](RequestState to, std::string_view result, std::string_view why) {
        spec.to = to;
        spec.result = std::string{result};
        spec.reason = std::string{why};
    };
    // A wait: backoff for this attempt, raised to the vendor's Retry-After when it gave one.
    const auto wait = [&](RequestState to, std::string_view result, std::string_view why) {
        set(to, result, why);
        spec.delay = next_delay(in.attempt_no, in.retry_after, jitter).seconds;
    };
    // A vendor's request to slow down. The quota group (every connection that shares it) waits as
    // long as the request does; when the request itself ends, it still waits the larger of the
    // backoff and the vendor's stated time (at most the 72 hour horizon), so the requests queued
    // behind it respect the vendor's delay too.
    const auto throttle = [&] {
        out.throttled = true;
        const Delay d = next_delay(in.attempt_no, in.retry_after, jitter);
        if (throttle_ends_request(in.retry_after, in.expired)) {
            set(RequestState::Dead, reason::kThrottled, reason::kThrottleBeyondHorizon);
            out.group_hold = std::min(d.seconds, kRetryAfterHorizonCap);
            return;
        }
        set(RequestState::RetryWait, reason::kThrottled, reason::kThrottled);
        spec.delay = d.seconds;
        out.group_hold = d.seconds;
    };
    switch (in.outcome) {
    case ContractOutcome::Delivered:
        set(RequestState::Delivered, reason::kDelivered, reason::kDelivered);
        // A reference past the column's bound is not stored; the delivery stands.
        if (in.reference && !in.reference->empty() && in.reference->size() <= kMaxExternalRefBytes)
            spec.external_ref = *in.reference;
        return out;
    case ContractOutcome::Rejected:
        set(RequestState::Dead, "rejected", reason::kRejectedByVendor);
        return out;
    case ContractOutcome::AuthFailed:
        // A rotated or wrong credential is an operator's fix: the request waits (it is still
        // bound by its expiry) and so does the connection, so one bad credential does not burn
        // every request queued behind it.
        set(RequestState::RetryWait, reason::kAuthFailed, reason::kAuthFailed);
        spec.delay = kAuthHold;
        out.pacer_hold = kAuthHold;
        return out;
    case ContractOutcome::Throttled:
        throttle();
        return out;
    case ContractOutcome::NoEffect:
        if (in.retry_after) { // a vendor that says "no effect" and "wait" is throttling
            throttle();
            return out;
        }
        if (in.transport == SendOutcome::NotSent)
            wait(RequestState::RetryWait, reason::kNotSent, reason::kNotSent);
        else
            wait(RequestState::RetryWait, reason::kNoEffect, reason::kNoEffect);
        return out;
    case ContractOutcome::ReadFailed:
        wait(RequestState::RetryWait, reason::kReadFailed, reason::kReadFailed);
        return out;
    case ContractOutcome::EffectAssumed:
        // A success whose reference could not be read, or whose body could not when no rule for the
        // status has conditions: the effect almost certainly happened, and waiting for an operator
        // would invite a duplicate. Delivered, flagged.
        set(RequestState::Delivered, reason::kDeliveredReferenceUnknown,
            reason::kDeliveredReferenceUnknown);
        return out;
    case ContractOutcome::JobStarted: // the server does not poll: a started job is an unclear send
    case ContractOutcome::Ambiguous:
    case ContractOutcome::kCount:
        break;
    }
    // Ambiguous, a started job, and any value outside the enum: an operator decides, nothing is
    // repeated.
    set(RequestState::NeedsResolution, attempt_result::kAmbiguous, reason::kAmbiguousSend);
    return out;
}

MappedResult map_probe_result(const ProbeResultInput& in, const JitterFn& jitter) {
    MappedResult out;
    SettleSpec& spec = out.spec;
    // Every row of this table leaves the request in needs_resolution (or delivered): a check never
    // ends in pending, retry_wait or dead, because that would send the mutation again.
    spec.to = RequestState::NeedsResolution;
    const auto settle = [&](ProbeStep step, std::string_view why) {
        spec.probe = step;
        spec.result = std::string{why};
        spec.reason = std::string{why};
    };
    // An answer that decided nothing: the check asks again after the backoff of the checks made so
    // far, raised to the vendor's Retry-After; the deadline ends it if it never decides.
    const auto again = [&](std::chrono::seconds delay) {
        settle(ProbeStep::Again, reason::kProbeRetry);
        spec.probe_delay = std::min(delay, kMaxProbeDelay); // the longest wait the store takes
    };

    // A finding with an outcome other than Delivered is no finding.
    const std::optional<ProbeFinding> finding =
        in.outcome == ContractOutcome::Delivered ? in.finding : std::nullopt;
    if (finding) {
        switch (*finding) {
        case ProbeFinding::One: {
            // One row is the record the mutation made: delivered. A reference that was declared and
            // could not be read, or does not fit its column, is not stored and is flagged.
            const bool unknown = in.reference_fault ||
                                 (in.reference && (in.reference->empty() ||
                                                   in.reference->size() > kMaxExternalRefBytes));
            spec.to = RequestState::Delivered;
            settle(ProbeStep::End,
                   unknown ? reason::kProbeFoundReferenceUnknown : reason::kProbeFound);
            if (!unknown && in.reference)
                spec.external_ref = *in.reference;
            return out;
        }
        case ProbeFinding::Many:
            // More than one row: the check ends, the request waits for an operator and the
            // mutation is never sent again.
            settle(ProbeStep::End, reason::kProbeFoundMany);
            spec.duplicate_found = true;
            return out;
        case ProbeFinding::None:
            // THE ONE PLACE that decides what no row means: the check ends and the request waits
            // for an operator. It is not proof the record is absent: the account may not see it.
            settle(ProbeStep::End, reason::kProbeFoundNone);
            return out;
        case ProbeFinding::kCount:
            break;
        }
    }

    switch (in.outcome) {
    case ContractOutcome::AuthFailed:
        // A refused credential holds the connection, as it does for a send.
        again(kAuthHold);
        out.pacer_hold = kAuthHold;
        return out;
    case ContractOutcome::Throttled: {
        // A throttle holds the whole quota group, as it does for a send.
        out.throttled = true;
        const Delay d = next_delay(in.checks_before + 1, in.retry_after, jitter);
        again(d.seconds);
        out.group_hold = std::min(d.seconds, kRetryAfterHorizonCap);
        return out;
    }
    case ContractOutcome::JobStarted: // a check is a read, which starts no job: it decided nothing
    default:
        break;
    }
    again(next_delay(in.checks_before + 1, in.retry_after, jitter).seconds);
    return out;
}

// --- the sender ------------------------------------------------------------------------------

namespace {

/// A uniform whole number from 0 to `ceiling`, from a generator each thread seeds once.
std::int64_t process_jitter(std::int64_t ceiling) {
    if (ceiling <= 0)
        return 0;
    thread_local std::mt19937_64 gen{std::random_device{}()};
    return std::uniform_int_distribution<std::int64_t>{0, ceiling}(gen);
}

} // namespace

OutboundSender::OutboundSender(SenderDeps deps)
    : deps_(std::move(deps)), jitter_fn_(deps_.jitter ? deps_.jitter : JitterFn{process_jitter}),
      pacer_(deps_.min_send_interval),
      tokens_(OAuthTokenSource::Config{
          .transport = deps_.transport,
          .open = [this](const Connection& c) { return deps_.backend.open_credential(c); },
          .now = [this] { return now(); },
          .jitter = jitter_fn_,
          .metrics = deps_.metrics,
          .url_scheme = "https",
          .policy = std::nullopt,
          .client_identities = deps_.client_identities}) {}

Clock::time_point OutboundSender::now() const {
    return deps_.now ? deps_.now() : Clock::now();
}

void OutboundSender::seed_metrics() {
    auto* m = deps_.metrics;
    if (m == nullptr)
        return;
    OutboundCircuitBreaker::seed_metrics(*m);
    m->describe(kRefusedMetric, "Outbound requests refused or held by a send-time check, by reason",
                "counter");
    m->describe(kStaleMetric, "Outbound settlements refused as stale (a former leader's result)",
                "counter");
    m->describe(kReclaimedMetric, "Outbound claims taken back after they expired, by kind",
                "counter");
    m->describe(kStatusClassMetric, "Outbound sends by the class of the vendor's status",
                "counter");
    m->describe(kAuditOwedMetric, "Outbound requests whose outcome audit row is still owed",
                "gauge");
    m->describe(kAuditOwedOldestMetric,
                "Age in seconds of the oldest owed outbound outcome audit row of a request that "
                "is not being sent, 0 when none",
                "gauge");
    for (std::size_t i = 0; i < kSendRefusalCount; ++i)
        m->counter(kRefusedMetric,
                   {{"reason", std::string{send_refusal_name(static_cast<SendRefusal>(i))}}});
    m->counter(kStaleMetric);
    for (const char* kind : {"unsent", "ambiguous", "check"})
        m->counter(kReclaimedMetric, {{"kind", kind}});
    m->describe(kProbesMetric,
                "Outbound checks of a class C mutation by what they found (undecided: the answer "
                "decided nothing and the check asks again)",
                "counter");
    for (const auto finding : kProbeFindings)
        m->counter(kProbesMetric, {{"finding", std::string{finding}}});
    m->describe(kDuplicateChecksMetric,
                "Outbound duplicate looks of delivered class C requests by result (undecided: a "
                "vendor read that decided nothing, tried again later)",
                "counter");
    for (const auto label : kDuplicateResults)
        m->counter(kDuplicateChecksMetric, {{"result", std::string{label}}});
    for (const auto label : kStatusClasses)
        m->counter(kStatusClassMetric, {{"class", std::string{label}}});
    m->gauge(kAuditOwedMetric);
    m->gauge(kAuditOwedOldestMetric);
    m->describe(kRetriesMetric, "Outbound requests sent back to retry_wait after a send, by reason",
                "counter");
    m->describe(kThrottledMetric, "Outbound sends the vendor answered with a request to slow down",
                "counter");
    m->describe(kThrottleBeyondMetric,
                "Outbound requests ended because the vendor's stated wait is beyond their life",
                "counter");
    m->describe(kInFlightMetric, "Attempts in progress now (workers inside an attempt)", "gauge");
    m->describe(kPacedMetric,
                "Outbound claims given back unsent because the connection is being spaced",
                "counter");
    for (const auto why : kRetryReasons)
        m->counter(kRetriesMetric, {{"reason", std::string{why}}});
    m->counter(kThrottledMetric);
    m->counter(kThrottleBeyondMetric);
    m->gauge(kInFlightMetric);
    m->counter(kPacedMetric);
    OutboundQuotaGroups::seed_metrics(*m);
    tokens_.seed_metrics();
}

std::size_t OutboundSender::tick() {
    if (!deps_.backend.open())
        return 0;
    const auto first = deps_.fence ? deps_.fence() : std::nullopt;
    if (!first)
        return 0;
    housekeeping(*first);
    const std::size_t attempted = claim_loop();
    // A pass whose claims returned no request may look at a delivered one. Claiming always goes
    // first, and a look is not counted in what the pass returns.
    if (attempted == 0)
        duplicate_pass();
    return attempted;
}

std::size_t OutboundSender::work() {
    if (!deps_.backend.open())
        return 0;
    const auto first = deps_.fence ? deps_.fence() : std::nullopt;
    if (!first)
        return 0;
    return claim_loop();
}

void OutboundSender::housekeeping(const LeaderFence& first) {
    // Housekeeping first: requests past their time, then claims a crash or a pause left behind,
    // then the checks past their deadline.
    // A request that expires ran out of life before it was delivered (it was never sent, or it was
    // sent and left in retry_wait) and expiry writes no audit row of its own: the count is logged,
    // and nothing else (no id, connection or vendor text).
    const auto expired = deps_.backend.expire_due(kMaxClaimsPerTick);
    if (!expired)
        spdlog::warn("outbound_sender: expiring requests failed ({})",
                     request_error_name(expired.error()));
    else if (!expired->empty())
        spdlog::warn("outbound_sender: {} request(s) expired before they were delivered",
                     expired->size());
    const auto reclaimed = deps_.backend.reclaim_expired(kMaxClaimsPerTick, first);
    if (!reclaimed) {
        spdlog::warn("outbound_sender: reclaiming claims failed ({})",
                     request_error_name(reclaimed.error()));
    } else if (deps_.metrics) {
        if (reclaimed->unsent > 0)
            deps_.metrics->counter(kReclaimedMetric, {{"kind", "unsent"}})
                .increment(static_cast<double>(reclaimed->unsent));
        if (reclaimed->ambiguous > 0)
            deps_.metrics->counter(kReclaimedMetric, {{"kind", "ambiguous"}})
                .increment(static_cast<double>(reclaimed->ambiguous));
        if (reclaimed->checks > 0)
            deps_.metrics->counter(kReclaimedMetric, {{"kind", "check"}})
                .increment(static_cast<double>(reclaimed->checks));
    }
    // The checks past their deadline end here, before any claim and whatever state their
    // connection is in (paused, circuit open, quota held or removed).
    const auto overdue = deps_.backend.end_overdue_probes(kMaxClaimsPerTick, first);
    if (!overdue)
        spdlog::warn("outbound_sender: ending overdue checks failed ({})",
                     request_error_name(overdue.error()));
    else if (*overdue > 0)
        spdlog::warn("outbound_sender: {} check(s) ended at their time limit", *overdue);
    if (deps_.metrics) {
        if (const auto owed = deps_.backend.count_audit_owed())
            deps_.metrics->gauge(kAuditOwedMetric).set(static_cast<double>(*owed));
        if (const auto oldest = deps_.backend.oldest_audit_owed_age_seconds())
            deps_.metrics->gauge(kAuditOwedOldestMetric).set(static_cast<double>(*oldest));
    }
}

std::size_t OutboundSender::claim_loop() {
    std::size_t attempted = 0;
    while (attempted < kMaxClaimsPerTick) {
        if ((deps_.stop_requested && deps_.stop_requested()) ||
            !(deps_.leader_ok && deps_.leader_ok()))
            break;
        const auto f = deps_.fence ? deps_.fence() : std::nullopt;
        if (!f)
            break;
        // The local clock is read BEFORE the claim, so the local claim deadline is never later
        // than the database's.
        const auto claimed_at = now();
        // The connections whose quota group a throttle answer holds are not claimed: they would
        // only be given back unsent, one claim and one release for each queued request. The
        // connections whose circuit is open are left out too, so their requests are neither
        // claimed nor given back.
        const std::vector<std::int64_t> excluded = excluded_connections(*f, claimed_at);
        const auto claimed = deps_.backend.claim_next(*f, kClaimTtl, excluded);
        if (!claimed) {
            spdlog::warn("outbound_sender: claiming failed ({})",
                         request_error_name(claimed.error()));
            break;
        }
        if (!claimed->has_value())
            break;
        ++attempted;
        attempt_one(**claimed, claimed_at);
    }
    return attempted;
}

std::vector<std::int64_t> OutboundSender::excluded_connections(const LeaderFence& f,
                                                               Clock::time_point at) {
    std::vector<std::int64_t> excluded = groups_.held(quota_, at);
    if (deps_.circuit) {
        // A claim or a look under a newer leader term empties the breaker before the list is read.
        if (deps_.circuit->append_open(excluded, f.epoch, at).cleared)
            refresh_circuit_gauge(*deps_.circuit, deps_.metrics);
    }
    return excluded;
}

bool OutboundSender::look_read_allowed(Clock::time_point at) {
    const std::lock_guard<std::mutex> lock{look_mutex_};
    return !last_look_read_ || at - *last_look_read_ >= kDuplicateLookInterval;
}

void OutboundSender::note_look_read(Clock::time_point at) {
    const std::lock_guard<std::mutex> lock{look_mutex_};
    last_look_read_ = at;
}

void OutboundSender::duplicate_pass() {
    // Up to kMaxLooksPerPass due looks are examined and the pass ends after the first vendor read,
    // at a stop, when leadership is lost, when a store call fails or a step does not take effect,
    // and when an audit row cannot be stored. While the least time between two reads has not passed
    // an overdue look still ends (it reads nothing), but the first look that is not overdue ends
    // the pass.
    for (std::size_t examined = 0; examined < kMaxLooksPerPass; ++examined) {
        if ((deps_.stop_requested && deps_.stop_requested()) ||
            !(deps_.leader_ok && deps_.leader_ok()))
            return;
        const auto f = deps_.fence ? deps_.fence() : std::nullopt;
        if (!f)
            return;
        const auto started = now();
        const std::vector<std::int64_t> excluded = excluded_connections(*f, started);
        const auto next = deps_.backend.next_duplicate_look(*f, excluded);
        if (!next) {
            spdlog::warn("outbound_sender: finding a duplicate look failed ({})",
                         request_error_name(next.error()));
            return;
        }
        if (!next->has_value())
            return;
        const DuplicateLook& look = **next;
        if (!look.overdue && !look_read_allowed(started))
            return;
        AttemptRun run{deps_,        hold_throttle_, pacer_, tokens_, jitter_fn_,
                       look.request, started,        quota_, groups_, &look};
        const LookExit exit = run.run_look();
        if (exit == LookExit::Read) {
            note_look_read(now());
            return;
        }
        if (exit == LookExit::Halt)
            return;
    }
}

bool OutboundSender::stopping() const {
    // No stop function means nothing could ever end run(): read it as "stop".
    return !deps_.stop_requested || deps_.stop_requested();
}

void OutboundSender::worker_loop(bool with_housekeeping) {
    while (!stopping()) {
        std::size_t attempted = 0;
        try {
            // The leader gate: a replica that is not the leader does nothing, not even the
            // housekeeping. No gate function means "not the leader" (fail closed).
            if (deps_.leader_ok && deps_.leader_ok()) {
                attempted = with_housekeeping ? tick() : work();
            } else if (deps_.circuit) {
                // Not the leader: the breaker state is not kept, and its gauge reads 0.
                (void)deps_.circuit->clear();
                refresh_circuit_gauge(*deps_.circuit, deps_.metrics);
            }
        } catch (const std::exception& e) {
            spdlog::error("outbound_sender: a pass threw ({}) - continuing", e.what());
        } catch (...) {
            spdlog::error("outbound_sender: a pass threw an unknown exception - continuing");
        }
        if (attempted > 0)
            continue;
        for (int i = 0; i < 10 && !stopping(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
}

void OutboundSender::run() {
    // The group joins every thread it started when this function returns, however it returns.
    WorkerGroup group;
    const std::size_t workers = std::max<std::size_t>(deps_.workers, 1);
    for (std::size_t i = 1; i < workers; ++i)
        group.start([this] { worker_loop(false); });
    worker_loop(true);
    group.join_all();
}

void OutboundSender::attempt_one(const RequestRecord& record, Clock::time_point claimed) {
    const InFlightScope in_flight{in_flight_mutex_, in_flight_, deps_.metrics};
    AttemptRun run{deps_,  hold_throttle_, pacer_, tokens_, jitter_fn_,
                   record, claimed,        quota_, groups_};
    run.run();
}

} // namespace yuzu::server::outbound
