#include "stream_revalidate.hpp"

#include <yuzu/server/auth_types.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <random>

namespace yuzu::server::stream_revalidate {

RevalidateGrace::Outcome RevalidateGrace::on_verdict(auth::CredentialCheck verdict) {
    switch (verdict) {
    case auth::CredentialCheck::kRevoked:
        // Authoritative revocation — an immediate kill, no grace.
        return Outcome::kCloseCredentialRevoked;
    case auth::CredentialCheck::kIndeterminate:
        // The auth backend is unreachable — that is NOT a revocation. Ride it out for a bounded
        // grace window rather than cutting every live stream on the fleet at the same instant.
        // The deadline carries a per-stream jitter chosen ONCE here (Config::jitter_max).
        if (!grace_deadline_.has_value()) {
            // #2367: the budget is measured from the last AUTHORITATIVE confirmation, not from
            // this tick. A credential re-check served from a cache (kValidStale below) keeps the
            // stream alive without re-confirming anything, so starting the clock here would let
            // cache residency and the grace window ADD — the stream rides the cache, then
            // collects a full fresh grace window on top. Backdating keeps total survival past a
            // real confirmation bounded by `grace`, however much of it was spent on cached
            // answers.
            grace_start_ = last_authoritative_ok_;
            std::chrono::milliseconds jitter{0};
            if (cfg_.jitter_max.count() > 0) {
                // A per-stream offset in [0, jitter_max]. thread_local RNG seeded once per worker;
                // non-cryptographic — this only decorrelates timers, it guards nothing.
                static thread_local std::minstd_rand rng{static_cast<std::uint32_t>(
                    std::chrono::steady_clock::now().time_since_epoch().count())};
                // The modulo is done in the int64 (chrono::rep) domain and the span is clamped to
                // a sane ceiling FIRST. If the knob ever becomes operator-controlled, a raw
                // static_cast<uint32>(count()) + 1 could wrap to 0 (div-by-zero) on a 32-bit
                // result_type, or silently truncate a > UINT32_MAX-ms value. Contain it here.
                constexpr std::int64_t kMaxJitterMs = 3600 * 1000; // one hour is plenty
                const std::int64_t span =
                    std::min<std::int64_t>(cfg_.jitter_max.count(), kMaxJitterMs);
                jitter = std::chrono::milliseconds{static_cast<std::int64_t>(rng()) % (span + 1)};
            }
            grace_deadline_ = *grace_start_ + cfg_.grace + jitter;
        }
        // Expiry is tested below, after the switch (kValidStale can clear a deadline, so the test
        // must run once the verdict is known, not inline here).
        break;
    case auth::CredentialCheck::kValid:
        // An AUTHORITATIVE confirmation: the store was asked and answered.
        last_authoritative_ok_ = now();
        clear_grace_deadline_();
        break;
    case auth::CredentialCheck::kValidStale:
        // Valid, but nothing was asked of the store on this tick — the answer came from a cache
        // with a known maximum age. Advance the floor: without using the cache entry (positive
        // evidence the store confirmed this principal within max_staleness),
        // last_authoritative_ok_ would only refresh on the tick that happens to MISS. A principal
        // with several concurrent streams refreshes the shared entry from whichever stream ticks
        // first, so every OTHER stream would ride cached answers far longer than the TTL and then
        // face a deadline already in the past the instant the store blipped: zero grace, all at
        // once. Clamping to now - max_staleness bounds that to one cache window per stream and
        // can only ever move the floor FORWARD (never past now), so it cannot extend a life.
        // Then CLEAR the deadline exactly as kValid does — a cache hit is as much a confirmation
        // as a read-through (the entry cannot exist unless an authoritative read succeeded within
        // the window, and a revoke erases it synchronously). Leaving a deadline armed here was
        // the round-1 defect: two streams on one principal, the outage ends, the first re-reads
        // and warms the shared entry, and the second then rides hits with an outage-era deadline
        // still counting down — closing auth_unavailable against a reachable store and an Active
        // principal, contradicting CH-4's recovered-backend invariant.
        if (cfg_.max_staleness.count() > 0) {
            last_authoritative_ok_ = std::max(last_authoritative_ok_, now() - cfg_.max_staleness);
        }
        clear_grace_deadline_();
        break;
    default:
        // Fail CLOSED on an enumerator this state machine does not know, matching
        // auth_routes.cpp's `return R::kRevoked` fall-out: falling out of the switch would leave
        // the stream RUNNING on an auth answer nobody interpreted.
        return Outcome::kCloseAuthUnavailable;
    }

    // Fire a backdated kIndeterminate deadline on its OWN arming tick. Only the kIndeterminate arm
    // leaves a deadline armed past this point (kValid and kValidStale both cleared it above); its
    // deadline is backdated to last_authoritative_ok_, so it can already be in the past when first
    // armed, and the pre-#2367 "arm now, test next tick" shape would grant an extra tick of life
    // to a stream whose budget was already spent.
    if (grace_deadline_.has_value() && now() > *grace_deadline_) {
        return Outcome::kCloseAuthUnavailable;
    }
    return Outcome::kContinue;
}

// ── StreamAuthorityWatch ────────────────────────────────────────────────────

StreamRecheck::StreamRecheck() : credential(auth::CredentialCheck::kIndeterminate) {}

StreamRecheck::StreamRecheck(auth::CredentialCheck credential_in, std::vector<ScopeRead> scopes_in)
    : credential(credential_in), scopes(std::move(scopes_in)) {}

const char* close_reason_text(StreamCloseReason reason) noexcept {
    switch (reason) {
    case StreamCloseReason::kCredentialRevoked:
        return "credential_revoked";
    case StreamCloseReason::kAuthorityChanged:
        return "authority_changed";
    case StreamCloseReason::kAuthUnavailable:
        return "auth_unavailable";
    case StreamCloseReason::kLifetimeExpired:
        return "lifetime_expired";
    }
    return "auth_unavailable"; // a value outside the enumerators: the fail-closed reason
}

const char* close_cause_text(StreamCloseCause cause) noexcept {
    switch (cause) {
    case StreamCloseCause::kNone:
        return "none";
    case StreamCloseCause::kCredentialRevoked:
        return "credential_revoked";
    case StreamCloseCause::kScopeShrunk:
        return "scope_shrunk";
    case StreamCloseCause::kScopeGrew:
        return "scope_grew";
    case StreamCloseCause::kForbidden:
        return "forbidden";
    case StreamCloseCause::kDegradedGraceExpired:
        return "degraded_grace_expired";
    case StreamCloseCause::kInvariant:
        return "invariant";
    case StreamCloseCause::kLifetime:
        return "lifetime";
    }
    return "invariant";
}

StreamCloseCause classify_scope_change(const ScopeSet& attach, const ScopeSet& now) {
    if (attach == now)
        return StreamCloseCause::kNone;
    // A filter replacing unfiltered authority is a narrowing; unfiltered replacing a filter is
    // a widening.
    if (!now.has_value())
        return StreamCloseCause::kScopeGrew;
    if (!attach.has_value())
        return StreamCloseCause::kScopeShrunk;
    for (const auto& id : *attach)
        if (!now->contains(id))
            return StreamCloseCause::kScopeShrunk;
    return StreamCloseCause::kScopeGrew;
}

namespace {

// Uniform in [0, max_ms], non-cryptographic: it only decorrelates timers and guards nothing.
// The span is clamped first so a future operator-controlled value cannot wrap the modulus.
std::chrono::milliseconds jitter_up_to(std::chrono::milliseconds max) {
    if (max.count() <= 0)
        return std::chrono::milliseconds{0};
    static thread_local std::minstd_rand rng{static_cast<std::uint32_t>(
        std::chrono::steady_clock::now().time_since_epoch().count())};
    constexpr std::int64_t kMaxJitterMs = 3600 * 1000;
    const std::int64_t span = std::min<std::int64_t>(max.count(), kMaxJitterMs);
    return std::chrono::milliseconds{static_cast<std::int64_t>(rng()) % (span + 1)};
}

bool credential_is_valid(auth::CredentialCheck c) noexcept {
    return c == auth::CredentialCheck::kValid || c == auth::CredentialCheck::kValidStale;
}

} // namespace

StreamAuthorityWatch::StreamAuthorityWatch(std::string principal,
                                           std::vector<ScopeSet> attach_scopes, Config cfg,
                                           Clock clock, RecheckFn recheck)
    : principal_(std::move(principal)), attach_scopes_(std::move(attach_scopes)),
      cfg_(std::move(cfg)), clock_(std::move(clock)), recheck_(std::move(recheck)),
      grace_(RevalidateGrace::Config{cfg_.grace, cfg_.grace_jitter_max,
                                     std::chrono::milliseconds{0}},
             clock_) {
    const auto t0 = now();
    // Subtracted, never added: the cap is the maximum.
    lifetime_deadline_ =
        t0 + cfg_.lifetime - jitter_up_to(std::min(cfg_.lifetime_jitter_max, cfg_.lifetime / 10));
    next_check_ = next_interval_after(t0);
}

StreamAuthorityWatch::TimePoint StreamAuthorityWatch::next_interval_after(TimePoint t) const {
    return t + cfg_.tick + jitter_up_to(cfg_.tick_jitter_max);
}

StreamAuthorityWatch::Decision StreamAuthorityWatch::close(StreamCloseReason reason,
                                                           StreamCloseCause cause) {
    closed_ = Decision{Action::kClose, reason, cause};
    return *closed_;
}

StreamAuthorityWatch::Decision StreamAuthorityWatch::judge(const StreamRecheck& answer,
                                                           TimePoint asked_at) {
    auto verdict = answer.credential;
    if (credential_is_valid(verdict)) {
        // A scope count that differs from the attach-time count is a wiring fault: the watch
        // cannot say what it would be comparing, so it must not keep the stream.
        if (answer.scopes.size() != attach_scopes_.size())
            return close(StreamCloseReason::kAuthorityChanged, StreamCloseCause::kInvariant);
        bool degraded = false;
        for (std::size_t i = 0; i < answer.scopes.size(); ++i) {
            const auto& read = answer.scopes[i];
            switch (read.answer) {
            case ScopeAnswer::kAdmitted: {
                const auto change = classify_scope_change(attach_scopes_[i], read.scope);
                if (change == StreamCloseCause::kNone)
                    break; // the same scope confirms, from a stale view or not
                if (!read.stale_view)
                    return close(StreamCloseReason::kAuthorityChanged, change);
                degraded = true; // a different scope from a stale view is not acted on
                break;
            }
            case ScopeAnswer::kForbidden:
                return close(StreamCloseReason::kAuthorityChanged, StreamCloseCause::kForbidden);
            case ScopeAnswer::kInvariantViolated:
                return close(StreamCloseReason::kAuthorityChanged, StreamCloseCause::kInvariant);
            case ScopeAnswer::kDegraded:
                degraded = true;
                break;
            default: // an answer this machine does not know: fail closed
                return close(StreamCloseReason::kAuthorityChanged, StreamCloseCause::kInvariant);
            }
        }
        // A readable credential with an unreadable scope store is one unreadable spell: it
        // rides the same grace, measured from the last full confirmation. So does a credential
        // answered from a cache the database has not freshly confirmed (kValidStale): a definitive
        // answer above still closes at once, but nothing is credited.
        if (degraded || verdict == auth::CredentialCheck::kValidStale)
            verdict = auth::CredentialCheck::kIndeterminate;
    }
    // The grace is measured from when the database confirmed the answer: no later than when this
    // recheck was asked, less the answer's own age. A fresh confirmation sets the mark first and is
    // then moved back to that.
    const auto confirmed_at = asked_at - answer.confirmation_age;
    if (verdict != auth::CredentialCheck::kValid)
        grace_.confirmed_no_later_than(confirmed_at);
    const auto outcome = grace_.on_verdict(verdict);
    if (verdict == auth::CredentialCheck::kValid)
        grace_.confirmed_no_later_than(confirmed_at);
    switch (outcome) {
    case RevalidateGrace::Outcome::kContinue:
        return Decision{};
    case RevalidateGrace::Outcome::kCloseCredentialRevoked:
        return close(StreamCloseReason::kCredentialRevoked, StreamCloseCause::kCredentialRevoked);
    case RevalidateGrace::Outcome::kCloseAuthUnavailable:
        return close(StreamCloseReason::kAuthUnavailable,
                     StreamCloseCause::kDegradedGraceExpired);
    }
    return close(StreamCloseReason::kAuthUnavailable, StreamCloseCause::kDegradedGraceExpired);
}

StreamAuthorityWatch::Decision StreamAuthorityWatch::on_pass() {
    if (closed_)
        return *closed_;
    const auto t = now();
    if (t >= next_check_) {
        StreamRecheck answer;
        try {
            answer = recheck_ ? recheck_() : StreamRecheck{};
        } catch (...) {
            // The recheck is the only thing here that touches a store. A throw is an
            // unreadable store, never a revocation and never a pass.
            answer = StreamRecheck{};
        }
        // Scheduled from when the recheck RETURNED, thrown or not: timed from its start, a
        // recheck slower than the tick would be due again between every two frames.
        next_check_ = next_interval_after(now());
        const auto decision = judge(answer, t);
        if (decision.action == Action::kClose)
            return decision;
    }
    // The grace window is judged on every pass: waiting for the next recheck would add up to one
    // interval to it. No store read is needed, the deadline is already set.
    if (grace_expired(now()))
        return close(StreamCloseReason::kAuthUnavailable, StreamCloseCause::kDegradedGraceExpired);
    // The lifetime is judged AFTER the recheck so a stream that is both past its lifetime and
    // no longer authorised closes with the audited reason. It is judged against the clock NOW,
    // not `t`: a recheck that was slow enough to cross the deadline must not buy the stream one
    // more tick and one more store read.
    if (now() >= lifetime_deadline_)
        return close(StreamCloseReason::kLifetimeExpired, StreamCloseCause::kLifetime);
    return Decision{};
}

std::chrono::milliseconds StreamAuthorityWatch::wait_hint(std::chrono::milliseconds cap) const {
    const auto t = now();
    auto until = std::min(next_check_, lifetime_deadline_);
    // The grace closes strictly AFTER its deadline, so wake just past it, never on it (a wake on
    // the deadline would get kContinue with a zero wait, and spin).
    if (const auto deadline = grace_.grace_deadline())
        until = std::min(until, *deadline + std::chrono::milliseconds{1});
    if (until <= t)
        return std::chrono::milliseconds{0};
    const auto left = std::chrono::ceil<std::chrono::milliseconds>(until - t);
    return std::min(cap, left);
}

}  // namespace yuzu::server::stream_revalidate
