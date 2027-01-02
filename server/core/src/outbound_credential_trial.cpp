/// @file outbound_credential_trial.cpp
/// The test of a staged OAuth client credential. See outbound_credential_trial.hpp for the rules;
/// this file holds the limiter and the run.

#include "outbound_credential_trial.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <utility>

#include "outbound_token.hpp"

namespace yuzu::server::outbound {
namespace {

/// The `status_class` literals a result may carry. The note's own text is never passed on: only
/// one of these five, so a result never carries anything else.
[[nodiscard]] std::string_view fixed_status_class(std::string_view in) noexcept {
    for (const std::string_view known : {"2xx", "3xx", "4xx", "5xx"}) {
        if (in == known)
            return known;
    }
    return "none";
}

/// The `result` literal of a call that gave no token.
[[nodiscard]] std::string_view fixed_failure_result(TokenFaultKind kind) noexcept {
    switch (kind) {
    case TokenFaultKind::Refused:
        return "refused";
    case TokenFaultKind::InvalidResponse:
        return "invalid_response";
    case TokenFaultKind::Credential:
    case TokenFaultKind::Unavailable:
    case TokenFaultKind::ClientKeyUnavailable:
    case TokenFaultKind::ClientCertificateExpired:
    case TokenFaultKind::kCount:
        break;
    }
    return "unavailable";
}

/// One line per finished test: the connection id and a fixed literal. A logging failure never
/// changes the answer of a test that has been made.
void log_finished(std::int64_t id, std::string_view result) noexcept {
    try {
        spdlog::info("outbound_credential_trial: connection {} result {}", id, result);
    } catch (...) { // NOLINT(bugprone-empty-catch): the answer matters more than its log line
    }
}

} // namespace

// --- permit ------------------------------------------------------------------------------------

CredentialTrial::Permit::Permit(Permit&& other) noexcept
    : trial_(std::exchange(other.trial_, nullptr)), id_(other.id_) {}

CredentialTrial::Permit::~Permit() {
    if (trial_ != nullptr)
        trial_->release(id_);
}

// --- the limiter -------------------------------------------------------------------------------

CredentialTrial::CredentialTrial(Config config) : cfg_(std::move(config)) {}

CredentialTrial::~CredentialTrial() = default;

CredentialTrial::Clock::time_point CredentialTrial::now_() const {
    return cfg_.now ? cfg_.now() : Clock::now();
}

std::expected<CredentialTrial::Permit, TrialDenied> CredentialTrial::admit(std::int64_t id) {
    if (cfg_.stopping && cfg_.stopping())
        return std::unexpected(TrialDenied{ConnectionError::StoreUnavailable, {}});

    std::lock_guard lock(mu_);
    // The clock is read before anything changes, so a clock that throws leaves the limiter as it
    // was.
    const Clock::time_point now = now_();

    // Prune. A slot with no test running and an interval that is over holds nothing. A running
    // slot is never pruned, whatever its age: its permit gives it back.
    for (auto it = slots_.begin(); it != slots_.end();) {
        const Slot& s = it->second;
        const bool over = !s.called_at.has_value() || now - *s.called_at >= kTrialInterval;
        if (!s.running && over)
            it = slots_.erase(it);
        else
            ++it;
    }

    if (const auto it = slots_.find(id); it != slots_.end()) {
        const Slot& s = it->second;
        std::chrono::milliseconds retry =
            std::chrono::duration_cast<std::chrono::milliseconds>(kTrialBusyRetry);
        if (s.called_at.has_value()) {
            // The call has started, running or finished: the time left of the interval, rounded
            // up to a whole millisecond and never longer than the interval itself (the clock may
            // be set back by a test). A running call can be older than the interval, so the
            // lower bound is one millisecond. A running slot whose call has not started keeps
            // kTrialBusyRetry.
            const auto left = kTrialInterval - (now - *s.called_at);
            retry = std::clamp(
                std::chrono::ceil<std::chrono::milliseconds>(left), std::chrono::milliseconds{1},
                std::chrono::duration_cast<std::chrono::milliseconds>(kTrialInterval));
        }
        return std::unexpected(TrialDenied{ConnectionError::TestTooSoon, retry});
    }
    if (running_ >= kMaxConcurrentTrials) {
        return std::unexpected(
            TrialDenied{ConnectionError::TestBusy,
                        std::chrono::duration_cast<std::chrono::milliseconds>(kTrialBusyRetry)});
    }

    // The only step that can throw comes first: nothing is counted until the slot exists.
    const auto it = slots_.try_emplace(id).first;
    it->second.running = true;
    ++running_;
    return Permit{*this, id};
}

void CredentialTrial::release(std::int64_t id) noexcept {
    std::lock_guard lock(mu_);
    const auto it = slots_.find(id);
    if (it == slots_.end() || !it->second.running)
        return;
    it->second.running = false;
    if (running_ > 0)
        --running_;
    // No call was made: the interval is not used up, and nothing is kept for this connection.
    if (!it->second.called_at.has_value())
        slots_.erase(it);
}

// --- the run -----------------------------------------------------------------------------------

std::expected<TrialResult, ConnectionError>
CredentialTrial::run(Permit permit, std::int64_t revision, std::int64_t next_revision) {
    // The permit is held here, declared first, so it is given back last: after the credential and
    // the token have been destroyed, on every way out, an exception included.
    Permit held{std::move(permit)};
    if (held.trial_ != this || !cfg_.open || !cfg_.transport)
        return std::unexpected(ConnectionError::StoreUnavailable);
    const std::int64_t id = held.id_;

    if (cfg_.stopping && cfg_.stopping())
        return std::unexpected(ConnectionError::StoreUnavailable);

    // No lock is held from here to the end of the call.
    auto next = cfg_.open(id, revision, next_revision);
    if (!next)
        return std::unexpected(next.error());

    const DestinationPolicy policy =
        cfg_.policy.has_value() ? *cfg_.policy : next->connection.destination_policy();
    const std::chrono::milliseconds deadline =
        cfg_.deadline.has_value()
            ? *cfg_.deadline
            : std::chrono::duration_cast<std::chrono::milliseconds>(kTokenFetchDeadline);

    // The key is read as a send would read it, for the token endpoint this connection names. A
    // fault ends the test before the call, so nobody is contacted and the interval is not used.
    const auto identity = load_token_identity(cfg_.client_identities, next->connection.spec);
    if (!identity) {
        if (identity.error() == ClientIdentityFault::CertificateExpired) {
            log_finished(id, connection_error_name(ConnectionError::ClientCertificateExpired));
            return std::unexpected(ConnectionError::ClientCertificateExpired);
        }
        log_finished(id, connection_error_name(ConnectionError::ClientKeyUnavailable));
        return std::unexpected(ConnectionError::ClientKeyUnavailable);
    }

    // The second check of the server's state, as late as it can be made.
    if (cfg_.stopping && cfg_.stopping())
        return std::unexpected(ConnectionError::StoreUnavailable);

    {
        // The start of the call is recorded before the call, so that a call that throws has used
        // the interval. The clock is read first: a clock that throws leaves the slot as it was.
        // A permit always has its running slot; without one no call is made.
        std::lock_guard lock(mu_);
        const Clock::time_point started = now_();
        const auto it = slots_.find(id);
        if (it == slots_.end() || !it->second.running)
            return std::unexpected(ConnectionError::StoreUnavailable);
        it->second.called_at = started;
    }

    const TokenCall call =
        call_token_endpoint(*cfg_.transport, next->connection.spec.oauth, cfg_.url_scheme, policy,
                            token_endpoint_tls(next->connection.spec), next->credential, deadline,
                            *identity);

    if (!call.note.has_value()) {
        // The credential cannot be sent under the connection's client authentication: no call was
        // made, so the interval is not used.
        {
            std::lock_guard lock(mu_);
            if (const auto it = slots_.find(id); it != slots_.end())
                it->second.called_at.reset();
        }
        log_finished(id, connection_error_name(ConnectionError::NextUnusable));
        return std::unexpected(ConnectionError::NextUnusable);
    }

    TrialResult out;
    out.status_class = fixed_status_class(call.note->status_class);
    out.result = call.token.has_value() ? std::string_view{"ok"} : fixed_failure_result(call.kind);
    log_finished(id, out.result);
    return out;
}

} // namespace yuzu::server::outbound
