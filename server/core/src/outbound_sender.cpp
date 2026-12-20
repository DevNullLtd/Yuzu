#include "outbound_sender.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/secure_zero.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <exception>
#include <utility>

#include "outbound_credential_injection.hpp"
#include "outbound_pack.hpp"
#include "outbound_render.hpp"
#include "outbound_request_store.hpp"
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

constexpr const char* kPrincipal = "system:outbound-sender";
constexpr const char* kCorrelation = "outbound-sender";
constexpr const char* kIntentAction = "outbound.request.send_intent";
constexpr const char* kOutcomeAction = "outbound.request.outcome";
constexpr const char* kRevokedAction = "outbound.request.authorization_revoked";

constexpr std::string_view kStatusClasses[] = {"2xx", "3xx", "4xx", "5xx", "none"};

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

/// One attempt at one claimed request. Everything it does is in run(); the order is the one
/// outbound_sender.hpp states.
class AttemptRun {
public:
    AttemptRun(SenderDeps& deps, AuditThrottle& hold_throttle, const RequestRecord& record,
               Clock::time_point claimed_at)
        : deps_(deps), throttle_(hold_throttle), rec_(record), claimed_at_(claimed_at),
          wipe_(deps.wipe_observer) {}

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
            } catch (...) { // the claim then expires and is reclaimed as ambiguous
            }
        }
    }

private:
    [[nodiscard]] Clock::time_point now() const { return deps_.now ? deps_.now() : Clock::now(); }

    [[nodiscard]] static SettleSpec exception_result() {
        SettleSpec spec;
        spec.to = RequestState::NeedsResolution;
        spec.result = "exception";
        spec.reason = std::string{reason::kSenderException};
        return spec;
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
                SubmitAuditRow{kPrincipal, kCorrelation, action, result, rec_.id, detail});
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

    /// End the claim before any send: a hold back to retry_wait, or a denial to dead with an audit
    /// row. `reason_text` is a fixed name.
    void finish_unsent(SendRefusal r, const std::string& reason_text) {
        count_refusal(r);
        const bool hold = send_refusal_is_hold(r);
        const auto f = fence();
        if (!f) {
            spdlog::warn("outbound_sender: request {}: no leadership to release the claim",
                         rec_.id);
            return;
        }
        ReleaseSpec spec;
        spec.to = hold ? RequestState::RetryWait : RequestState::Dead;
        spec.reason = reason_text;
        spec.delay = hold ? kHeldCheckDelay : std::chrono::seconds{0};
        spec.audit_owed = !hold;
        const auto released = deps_.backend.release_unsent(rec_.id, token_, spec, *f);
        if (!released) {
            spdlog::warn("outbound_sender: request {}: release failed ({}); the claim will expire",
                         rec_.id, request_error_name(released.error()));
            return;
        }
        if (!*released)
            return; // stale: another leader owns it now
        const std::string detail = base_detail() + " reason=" + reason_text +
                                   (hold ? " disposition=held" : " disposition=denied");
        if (hold) {
            // One row per connection and reason per window; the counter above is never throttled.
            const std::string key = std::to_string(rec_.connection_id) + ":" + reason_text;
            if (throttle_.admit(key))
                (void)audit(kRevokedAction, "held", detail);
            return;
        }
        if (audit(kRevokedAction, "denied", detail))
            (void)deps_.backend.mark_audit_written(rec_.id, rec_.attempt_no);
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

    /// True when the whole send (its deadline, the transport's drain wait and the margin) still
    /// fits before the local claim deadline. Used before and after the send intent.
    [[nodiscard]] bool claim_has_room() const {
        return now() + kSendDeadline + kTransportDrainAllowance + kClaimMargin <=
               claimed_at_ + kClaimTtl;
    }

    /// What steps 3 to 8 of the attempt came to: Stop ends the attempt (a refusal was written, or
    /// no send is possible).
    enum class BeforeSend { Proceed, Stop };

    /// Steps 3 to 8 of the attempt. `intent_tried_` is set once the intent insert was tried: an
    /// exception from then on is ambiguous, never "not sent".
    BeforeSend before_send() {
        // 3. Reauthorise on one snapshot of the connection.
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
        definition_ = definition;

        // 4. Row re-validation: rows are not re-validated on read. Only this request's definition
        // is kept in the list checked, so one other definition a pack update dropped does not
        // end every request of the connection.
        ConnectionSpec checked = snapshot.spec;
        checked.allowed = {DefinitionRef{rec_.pack, rec_.definition_id}};
        if (validate_connection(checked, deps_.catalogue))
            return refuse(SendRefusal::ConnectionInvalid);

        // 5. Open the credential on that snapshot. Scheme none has no credential.
        std::optional<OpenedCredential> opened;
        if (snapshot.spec.auth != AuthScheme::None) {
            auto got = deps_.backend.open_credential(snapshot);
            if (!got) {
                switch (got.error()) {
                case ConnectionError::CredentialMismatch:
                    return refuse(SendRefusal::CredentialMismatch);
                case ConnectionError::CredentialMissing:
                    return refuse(SendRefusal::CredentialMissing);
                case ConnectionError::CredentialUnavailable:
                    return refuse(SendRefusal::CredentialUnavailable);
                case ConnectionError::Changed:
                    return refuse(SendRefusal::ConnectionChanged);
                case ConnectionError::NotFound:
                    return refuse(SendRefusal::ConnectionRemoved);
                default:
                    return refuse(SendRefusal::StoreUnavailable);
                }
            }
            opened.emplace(std::move(*got));
        }

        // 6. Render from the stored variables, the snapshot's prefix and the derived wire key.
        const auto values = decode_canonical_variables(rec_.variables.value_or(std::string{}));
        const auto wire_key = derive_wire_key(rec_.id, rec_.generation);
        if (!wire_key)
            return refuse(SendRefusal::InternalError);
        if (!values) {
            finish_unsent(SendRefusal::RenderFault, "render_bad_variables");
            return BeforeSend::Stop;
        }
        std::optional<PreparedSend> prepared;
        {
            // Built, used and dropped here: RenderInput holds views.
            const RenderInput input{snapshot.spec.path_prefix,
                                    AuthInjection{snapshot.spec.auth, snapshot.spec.api_key_header},
                                    *values, *wire_key};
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
        opened.reset(); // the credential bytes are wiped here; only the header value remains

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
        if (!audit(kIntentAction, "attempted", base_detail()))
            return refuse(SendRefusal::AuditUnavailable);
        const auto f = fence();
        if (!f)
            return BeforeSend::Stop;
        intent_tried_ = true;
        const auto intent = deps_.backend.record_send_intent(rec_.id, token_, *f);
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
        // 10. Send.
        SendResult result;
        try {
            result = deps_.transport.send(prepared_->request, Deadline{now() + kSendDeadline});
        } catch (...) {
            wipe_.wipe();
            spdlog::error("outbound_sender: request {}: the transport threw; ambiguous", rec_.id);
            settle_with(exception_result());
            return;
        }
        // 12. Wipe, before anything else runs.
        wipe_.wipe();
        // 11. Classify; an exception here is ambiguous too.
        SettleSpec spec;
        try {
            const EvalContext ctx{std::chrono::system_clock::now(),
                                  std::chrono::system_clock::time_point{
                                      std::chrono::milliseconds{rec_.expires_at_ms}}};
            const auto verdict = classify_send_result(*definition_, result, ctx);
            spec = map_result(verdict.verdict.evaluation.outcome, result.core.outcome);
        } catch (...) {
            spec = exception_result();
        }
        count_status(result.core.status);
        settle_with(spec);
    }

    void count_status(int status) const {
        const std::string label{status_class(status)};
        if (deps_.metrics)
            deps_.metrics->counter(kStatusClassMetric, {{"class", label}}).increment();
        if (status != 0 && (status < 200 || status >= 300))
            spdlog::info("outbound_sender: request {}: the vendor answered with status class {}",
                         rec_.id, label);
    }

    /// Insert-only evidence of what the send returned. Not fenced (it records a former leader's
    /// result), changes no request state, and a result already stored is never replaced.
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
    /// and be reclaimed as ambiguous.
    void settle_with(const SettleSpec& spec) {
        const auto f = fence();
        if (!f) {
            // Leadership is known lost: the settle cannot run, which is the stale case.
            spdlog::warn("outbound_sender: request {}: leadership lost before the settle; the "
                         "late result is recorded and the claim will expire as ambiguous",
                         rec_.id);
            count_stale();
            record_late(spec);
            return;
        }
        const auto settled = deps_.backend.settle(rec_.id, token_, spec, *f);
        if (!settled) {
            // Unknown whether the settle committed; the late result is insert-only and a no-op
            // when it did. Not counted: the settle was not found stale.
            spdlog::error("outbound_sender: request {}: settle failed ({}); the claim will "
                          "expire as ambiguous",
                          rec_.id, request_error_name(settled.error()));
            record_late(spec);
            return;
        }
        if (!*settled) {
            // Stale: another leader owns the request. Only evidence is written, no state.
            count_stale();
            record_late(spec);
            return;
        }
        const std::string detail =
            base_detail() + " state=" + std::string{state_name(spec.to)} + " reason=" + spec.reason;
        if (audit(kOutcomeAction, spec.to == RequestState::Delivered ? "success" : "recorded",
                  detail)) {
            (void)deps_.backend.mark_audit_written(rec_.id, rec_.attempt_no);
        } else {
            // The flag stays set; a failed audit write never causes a second send of this request.
            spdlog::warn("outbound_sender: request {}: the outcome audit row was not stored; "
                         "audit_owed stays set",
                         rec_.id);
        }
    }

    SenderDeps& deps_;
    AuditThrottle& throttle_;
    const RequestRecord& rec_;
    Clock::time_point claimed_at_;
    std::string token_;
    const RequestDefinition* definition_ = nullptr;
    std::optional<PreparedSend> prepared_;
    HeaderWipe wipe_;
    bool intent_tried_ = false;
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
StoreSenderBackend::claim_next(const LeaderFence& fence, std::chrono::seconds ttl) {
    return requests_.claim_next(fence, ttl);
}
SenderBackend::RequestResult<bool>
StoreSenderBackend::record_send_intent(std::string_view id, std::string_view token,
                                       const LeaderFence& fence) {
    return requests_.record_send_intent(id, token, fence);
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
SenderBackend::RequestResult<bool> StoreSenderBackend::mark_audit_written(std::string_view id,
                                                                          std::int32_t attempt_no) {
    return requests_.mark_audit_written(id, attempt_no);
}
SenderBackend::RequestResult<std::int64_t> StoreSenderBackend::count_audit_owed() const {
    return requests_.count_audit_owed();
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

// --- result table ----------------------------------------------------------------------------

SettleSpec map_result(ContractOutcome outcome, SendOutcome transport) {
    SettleSpec spec;
    const auto hold = [&](std::string_view result, std::string_view why) {
        spec.to = RequestState::RetryWait;
        spec.result = std::string{result};
        spec.reason = std::string{why};
        spec.delay = kRetryHold;
    };
    switch (outcome) {
    case ContractOutcome::Delivered:
        spec.to = RequestState::Delivered;
        spec.result = "delivered";
        spec.reason = std::string{reason::kDelivered};
        return spec;
    case ContractOutcome::Rejected:
    case ContractOutcome::AuthFailed:
        spec.to = RequestState::Dead;
        spec.result = "rejected";
        spec.reason = std::string{reason::kRejectedByVendor};
        return spec;
    case ContractOutcome::Throttled:
        hold("throttled", reason::kNoEffect);
        return spec;
    case ContractOutcome::NoEffect:
    case ContractOutcome::ReadFailed:
        if (transport == SendOutcome::NotSent)
            hold("not_sent", reason::kNotSent);
        else if (outcome == ContractOutcome::ReadFailed)
            // A read whose transport answer was ambiguous or effect-assumed: retry-safe for a
            // read, but the attempt must not say "no effect" about a send that may have landed.
            hold("read_failed", reason::kNoEffect);
        else
            hold("no_effect", reason::kNoEffect);
        return spec;
    case ContractOutcome::EffectAssumed:
        spec.to = RequestState::NeedsResolution;
        spec.result = "effect_assumed";
        spec.reason = std::string{reason::kEffectAssumed};
        return spec;
    case ContractOutcome::Ambiguous:
    case ContractOutcome::kCount:
        break;
    }
    spec.to = RequestState::NeedsResolution;
    spec.result = "ambiguous";
    spec.reason = std::string{reason::kAmbiguousSend};
    return spec;
}

// --- the sender ------------------------------------------------------------------------------

OutboundSender::OutboundSender(SenderDeps deps) : deps_(std::move(deps)) {}

Clock::time_point OutboundSender::now() const {
    return deps_.now ? deps_.now() : Clock::now();
}

void OutboundSender::seed_metrics() {
    auto* m = deps_.metrics;
    if (m == nullptr)
        return;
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
    for (std::size_t i = 0; i < kSendRefusalCount; ++i)
        m->counter(kRefusedMetric,
                   {{"reason", std::string{send_refusal_name(static_cast<SendRefusal>(i))}}});
    m->counter(kStaleMetric);
    for (const char* kind : {"unsent", "ambiguous"})
        m->counter(kReclaimedMetric, {{"kind", kind}});
    for (const auto label : kStatusClasses)
        m->counter(kStatusClassMetric, {{"class", std::string{label}}});
    m->gauge(kAuditOwedMetric);
}

std::size_t OutboundSender::tick() {
    if (!deps_.backend.open())
        return 0;
    const auto first = deps_.fence ? deps_.fence() : std::nullopt;
    if (!first)
        return 0;

    // Housekeeping first: requests past their time, then claims a crash or a pause left behind.
    if (const auto expired = deps_.backend.expire_due(kMaxClaimsPerTick); !expired)
        spdlog::warn("outbound_sender: expiring requests failed ({})",
                     request_error_name(expired.error()));
    const auto reclaimed = deps_.backend.reclaim_expired(kMaxClaimsPerTick, *first);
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
    }
    if (deps_.metrics) {
        if (const auto owed = deps_.backend.count_audit_owed())
            deps_.metrics->gauge(kAuditOwedMetric).set(static_cast<double>(*owed));
    }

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
        const auto claimed = deps_.backend.claim_next(*f, kClaimTtl);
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

void OutboundSender::attempt_one(const RequestRecord& record, Clock::time_point claimed) {
    AttemptRun run{deps_, hold_throttle_, record, claimed};
    run.run();
}

} // namespace yuzu::server::outbound
