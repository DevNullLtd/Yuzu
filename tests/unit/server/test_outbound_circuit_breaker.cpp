/**
 * test_outbound_circuit_breaker.cpp -- PR 2.2 (outbound REST engine): the per-connection circuit
 * breaker (outbound_circuit_breaker.hpp). An injected `now`; no sleeping. No database.
 */
#include "outbound_circuit_breaker.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using Clock = OutboundCircuitBreaker::Clock;
using Kind = CircuitAdmission::Kind;
using S = BreakerSignal;

namespace {

const Clock::time_point t0 = Clock::time_point{} + 1000s;
constexpr std::int64_t kConn = 7;

CircuitKey key(std::int64_t connection = kConn, std::int64_t epoch = 1) {
    return CircuitKey{connection, epoch};
}

/// One admitted send to the connection that ends with `signal` at `now`.
CircuitTransition send(OutboundCircuitBreaker& b, BreakerSignal signal, Clock::time_point now,
                       std::int64_t connection = kConn, std::int64_t epoch = 1) {
    auto a = b.admit(key(connection, epoch), now);
    REQUIRE(a.kind == Kind::Closed);
    return a.permit.resolve(signal, now);
}

/// Five failures one second apart from `start`. Returns the time the breaker may next be tried.
Clock::time_point open_breaker(OutboundCircuitBreaker& b, Clock::time_point start = t0,
                               std::int64_t connection = kConn) {
    CircuitTransition last;
    for (int i = 0; i < 5; ++i)
        last = send(b, S::Failure, start + std::chrono::seconds{i}, connection);
    REQUIRE(last.changed);
    REQUIRE(last.to == CircuitState::Open);
    return start + 4s + last.open_for;
}

} // namespace

static_assert(!std::is_copy_constructible_v<CircuitPermit>);
static_assert(!std::is_copy_assignable_v<CircuitPermit>);
static_assert(std::is_nothrow_move_constructible_v<CircuitPermit>);
static_assert(std::is_nothrow_move_assignable_v<CircuitPermit>);
static_assert(std::is_nothrow_destructible_v<CircuitPermit>);
static_assert(!std::is_copy_constructible_v<CircuitAdmission>);
static_assert(!std::is_copy_constructible_v<OutboundCircuitBreaker>);
// The arguments are declval'd: `Clock::time_point{}` is itself not a noexcept expression
// (the standard does not declare the time_point default constructor noexcept), so building one
// inside noexcept() would test the argument, not the call.
static_assert(noexcept(std::declval<OutboundCircuitBreaker&>().admit(
    std::declval<const CircuitKey&>(), std::declval<Clock::time_point>())));
static_assert(noexcept(std::declval<CircuitPermit&>().resolve(S::Failure,
                                                              std::declval<Clock::time_point>())));
static_assert(noexcept(std::declval<CircuitPermit&>().release()));
static_assert(noexcept(std::declval<const OutboundCircuitBreaker&>().counts()));
static_assert(noexcept(std::declval<OutboundCircuitBreaker&>().clear()));
static_assert(breaker_signal(SendOutcome::Definite, OutcomeReason::Complete, 503, false) ==
              S::Failure);

// ---- the signal rule -------------------------------------------------------------------------

TEST_CASE("breaker_signal: every outcome reason has its documented signal", "[outbound_breaker]") {
    using R = OutcomeReason;
    // In declaration order of OutcomeReason; the std::array size ties the table to the enum.
    constexpr std::array<BreakerSignal, kOutcomeReasonCount> expected{
        S::Neutral, // InvalidRequest
        S::Neutral, // DestinationRefused
        S::Failure, // DestinationUnresolved
        S::Neutral, // DestinationResolverBusy
        S::Neutral, // DeadlineBeforeConnect
        S::Neutral, // LocalResourceUnavailable
        S::Failure, // PreWriteError
        S::Failure, // DeadlineDuringConnect
        S::Neutral, // FinalBeforeBody
        S::Neutral, // FinalMidBody
        S::Neutral, // FinalAckUnsampled
        S::Failure, // ReconnectRefused
        S::Failure, // DeadlineExceeded
        S::Failure, // ErrorAfterHeaderWriter
        S::Failure, // ErrorNotAllowListed
        S::Failure, // ExceptionDuringSend
        S::Success, // SuccessOverCap
        S::Success, // SuccessTruncated
        S::Success, // SuccessBodyReadFailed
        S::Failure, // SuccessDeadline
        S::Success, // SuccessBodyEncoded
        S::Success, // Complete, with status 200
    };
    static_assert(static_cast<std::size_t>(R::Complete) + 1 == kOutcomeReasonCount);
    for (std::size_t i = 0; i < kOutcomeReasonCount; ++i) {
        const auto reason = static_cast<R>(i);
        INFO("reason " << reason_name(reason));
        CHECK(breaker_signal(outcome_of(reason), reason, 200, false) == expected[i]);
        if (reason != R::Complete) {
            // The status is read only for a complete answer.
            for (const int status : {0, 100, 404, 429, 503, 600, -1})
                CHECK(breaker_signal(outcome_of(reason), reason, status, false) == expected[i]);
        }
    }
}

TEST_CASE("breaker_signal: a complete answer is judged by its status", "[outbound_breaker]") {
    const auto sig = [](int status) {
        return breaker_signal(SendOutcome::Definite, OutcomeReason::Complete, status, false);
    };
    for (const int status :
         {200, 201, 204, 299, 301, 304, 399, 400, 401, 403, 404, 422, 428, 430, 499}) {
        INFO("status " << status);
        CHECK(sig(status) == S::Success);
    }
    for (const int status : {500, 501, 502, 503, 504, 599}) {
        INFO("status " << status);
        CHECK(sig(status) == S::Failure);
    }
    // 429 asks us to slow down; a status that is not a final answer or not a status says nothing.
    for (const int status : {429, 100, 101, 199, 600, 0, -1, 99, std::numeric_limits<int>::max(),
                             std::numeric_limits<int>::min()}) {
        INFO("status " << status);
        CHECK(sig(status) == S::Neutral);
    }
}

TEST_CASE("breaker_signal: a throttle is neutral whatever the reason and status",
          "[outbound_breaker]") {
    for (std::size_t i = 0; i < kOutcomeReasonCount; ++i) {
        const auto reason = static_cast<OutcomeReason>(i);
        INFO("reason " << reason_name(reason));
        for (const int status : {0, 200, 429, 500, 503})
            CHECK(breaker_signal(outcome_of(reason), reason, status, true) == S::Neutral);
    }
}

TEST_CASE("breaker_signal: the sentinel and a value outside the enum say nothing",
          "[outbound_breaker]") {
    for (const int status : {0, 200, 503}) {
        CHECK(breaker_signal(SendOutcome::Ambiguous, OutcomeReason::kCount, status, false) ==
              S::Neutral);
        CHECK(breaker_signal(SendOutcome::Ambiguous, static_cast<OutcomeReason>(200), status,
                             false) == S::Neutral);
    }
}

// ---- Closed ----------------------------------------------------------------------------------

TEST_CASE("breaker: a connection with no failures is not tracked", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    auto a = b.admit(key(), t0);
    CHECK(a.kind == Kind::Closed);
    CHECK_FALSE(a.transition.changed);
    CHECK(b.tracked() == 0);
    // A success or a neutral result of a connection without a run creates nothing.
    CHECK_FALSE(a.permit.resolve(S::Success, t0).changed);
    CHECK_FALSE(send(b, S::Neutral, t0).changed);
    CHECK(b.tracked() == 0);
}

TEST_CASE("breaker: four failures do not open it, the fifth does", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    for (int i = 0; i < 4; ++i)
        CHECK_FALSE(send(b, S::Failure, t0 + std::chrono::seconds{i}).changed);
    CHECK(b.counts().open == 0);
    CHECK(b.tracked() == 1);
    const auto t = send(b, S::Failure, t0 + 4s);
    CHECK(t.changed);
    CHECK(t.from == CircuitState::Closed);
    CHECK(t.to == CircuitState::Open);
    CHECK(t.failures == 5);
    CHECK(t.open_for == 30s);
    CHECK(b.counts().open == 1);
    CHECK(b.counts().half_open == 0);
}

TEST_CASE("breaker: the threshold, the windows and the durations come from the config",
          "[outbound_breaker]") {
    CircuitBreakerConfig cfg;
    cfg.failure_threshold = 2;
    cfg.failure_window = 10s;
    cfg.open_base = 5s;
    cfg.open_cap = 7s;
    cfg.trial_lease = 3s;
    cfg.half_open_defer = 2s;
    OutboundCircuitBreaker b{cfg};
    CHECK_FALSE(send(b, S::Failure, t0).changed);
    const auto opened = send(b, S::Failure, t0 + 1s);
    REQUIRE(opened.changed);
    CHECK(opened.open_for == 5s);
    const auto due = t0 + 6s;
    const auto early = b.admit(key(), due - 1ms);
    CHECK(early.kind == Kind::Deferred);
    CHECK(early.wait == 1ms);
    auto trial = b.admit(key(), due);
    REQUIRE(trial.kind == Kind::Trial);
    const auto second = b.admit(key(), due);
    CHECK(second.kind == Kind::Deferred);
    CHECK(second.wait == 2000ms);
    // The lease is 3 s: one second short it holds, at 3 s the trial is granted again.
    CHECK(b.admit(key(), due + 2999ms).kind == Kind::Deferred);
    auto again = b.admit(key(), due + 3s);
    CHECK(again.kind == Kind::Trial);
    const auto failed = again.permit.resolve(S::Failure, due + 3s);
    CHECK(failed.open_for == 7s); // 10 s doubled, held at the cap
}

TEST_CASE("breaker: a success resets the run and forgets the connection", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    for (int i = 0; i < 4; ++i)
        send(b, S::Failure, t0 + std::chrono::seconds{i});
    CHECK(b.tracked() == 1);
    CHECK_FALSE(send(b, S::Success, t0 + 4s).changed);
    CHECK(b.tracked() == 0);
    for (int i = 0; i < 4; ++i)
        CHECK_FALSE(send(b, S::Failure, t0 + std::chrono::seconds{5 + i}).changed);
    CHECK(send(b, S::Failure, t0 + 9s).changed);
}

TEST_CASE("breaker: a neutral result neither counts nor resets the run", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    send(b, S::Failure, t0);
    send(b, S::Failure, t0 + 1s);
    CHECK_FALSE(send(b, S::Neutral, t0 + 2s).changed);
    CHECK_FALSE(send(b, S::Neutral, t0 + 3s).changed);
    // Two failures so far: neutrals did not count.
    CHECK_FALSE(send(b, S::Failure, t0 + 4s).changed);
    CHECK_FALSE(send(b, S::Failure, t0 + 5s).changed);
    // And they did not reset: the fifth failure opens.
    CHECK(send(b, S::Failure, t0 + 6s).changed);
}

TEST_CASE("breaker: a gap of more than the failure window restarts the run", "[outbound_breaker]") {
    SECTION("a longer gap restarts the count at one") {
        OutboundCircuitBreaker b;
        for (int i = 0; i < 4; ++i)
            send(b, S::Failure, t0 + std::chrono::seconds{i});
        const auto restart = t0 + 3s + 301s;
        CHECK_FALSE(send(b, S::Failure, restart).changed); // count 1
        for (int i = 1; i <= 3; ++i)
            CHECK_FALSE(send(b, S::Failure, restart + std::chrono::seconds{i}).changed);
        CHECK(send(b, S::Failure, restart + 4s).changed); // the fifth since the restart
    }
    SECTION("a gap of exactly the window continues the run") {
        OutboundCircuitBreaker b;
        for (int i = 0; i < 4; ++i)
            send(b, S::Failure, t0 + std::chrono::seconds{i});
        CHECK(send(b, S::Failure, t0 + 3s + 300s).changed);
    }
}

// ---- Open ------------------------------------------------------------------------------------

TEST_CASE("breaker: an open breaker defers with the exact time left", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b); // t0 + 34 s
    CHECK(due == t0 + 34s);
    const auto a = b.admit(key(), t0 + 10s);
    CHECK(a.kind == Kind::Deferred);
    CHECK(a.wait == 24000ms);
    CHECK_FALSE(a.transition.changed);
    const auto last = b.admit(key(), due - 1ms);
    CHECK(last.kind == Kind::Deferred);
    CHECK(last.wait == 1ms);
    // A deferral grants nothing: another connection is untouched.
    CHECK(b.admit(key(kConn + 1), t0 + 10s).kind == Kind::Closed);
    CHECK(b.counts().open == 1);
}

TEST_CASE("breaker: only the trial can close or extend an open breaker", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    // Two sends admitted while Closed that finish after the breaker opened.
    auto late_ok = b.admit(key(), t0);
    auto late_bad = b.admit(key(), t0);
    REQUIRE(late_ok.kind == Kind::Closed);
    REQUIRE(late_bad.kind == Kind::Closed);
    const auto due = open_breaker(b, t0 + 1s);
    CHECK_FALSE(late_ok.permit.resolve(S::Success, t0 + 10s).changed);
    CHECK_FALSE(late_bad.permit.resolve(S::Failure, t0 + 10s).changed);
    CHECK(b.counts().open == 1);
    CHECK(b.tracked() == 1);
    // Still open, and not extended: due at the time the fifth failure set.
    const auto wait = b.admit(key(), due - 1ms);
    CHECK(wait.kind == Kind::Deferred);
    CHECK(wait.wait == 1ms);
    CHECK(b.admit(key(), due).kind == Kind::Trial);
}

TEST_CASE("breaker: a permit that was not granted does nothing when resolved",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto deferred = b.admit(key(), t0 + 10s);
    REQUIRE(deferred.kind == Kind::Deferred);
    CHECK_FALSE(deferred.permit.resolve(S::Failure, t0 + 10s).changed);
    CHECK_FALSE(deferred.permit.resolve(S::Success, t0 + 10s).changed);
    CHECK(b.counts().open == 1);
    CHECK(b.admit(key(), due).kind == Kind::Trial);
}

// ---- HalfOpen --------------------------------------------------------------------------------

TEST_CASE("breaker: the first admission after the window is the one trial", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto trial = b.admit(key(), due);
    REQUIRE(trial.kind == Kind::Trial);
    CHECK(trial.transition.changed);
    CHECK(trial.transition.from == CircuitState::Open);
    CHECK(trial.transition.to == CircuitState::HalfOpen);
    CHECK(b.counts().open == 0);
    CHECK(b.counts().half_open == 1);
    // A second admission, in the same instant or later, waits.
    const auto second = b.admit(key(), due);
    CHECK(second.kind == Kind::Deferred);
    CHECK(second.wait == 5000ms);
    CHECK(b.admit(key(), due + 4s).kind == Kind::Deferred);
    // Another connection is not held by this one's trial.
    CHECK(b.admit(key(kConn + 1), due).kind == Kind::Closed);
}

TEST_CASE("breaker: a successful trial closes the breaker and forgets the connection",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto trial = b.admit(key(), due);
    REQUIRE(trial.kind == Kind::Trial);
    const auto t = trial.permit.resolve(S::Success, due + 1s);
    CHECK(t.changed);
    CHECK(t.from == CircuitState::HalfOpen);
    CHECK(t.to == CircuitState::Closed);
    CHECK(b.tracked() == 0);
    CHECK(b.counts().open == 0);
    CHECK(b.counts().half_open == 0);
    // A new run starts from zero.
    for (int i = 0; i < 4; ++i)
        CHECK_FALSE(send(b, S::Failure, due + std::chrono::seconds{2 + i}).changed);
}

TEST_CASE("breaker: failed trials reopen it for twice as long, up to the cap",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    auto due = open_breaker(b); // the first window is 30 s
    const std::array<std::chrono::seconds, 6> expected{60s, 120s, 240s, 240s, 240s, 240s};
    for (const auto want : expected) {
        auto trial = b.admit(key(), due);
        REQUIRE(trial.kind == Kind::Trial);
        const auto t = trial.permit.resolve(S::Failure, due);
        CHECK(t.changed);
        CHECK(t.from == CircuitState::HalfOpen);
        CHECK(t.to == CircuitState::Open);
        CHECK(t.open_for == want);
        const auto wait = b.admit(key(), due);
        CHECK(wait.kind == Kind::Deferred);
        CHECK(wait.wait == want);
        due += want;
    }
    CHECK(b.counts().open == 1);
}

TEST_CASE("breaker: a neutral trial keeps it half open and frees the slot", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto first = b.admit(key(), due);
    REQUIRE(first.kind == Kind::Trial);
    CHECK_FALSE(first.permit.resolve(S::Neutral, due + 1s).changed);
    CHECK(b.counts().half_open == 1);
    auto next = b.admit(key(), due + 1s);
    CHECK(next.kind == Kind::Trial);
    CHECK_FALSE(next.transition.changed); // already half open
}

TEST_CASE("breaker: a released trial permit frees the slot without a signal",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto first = b.admit(key(), due);
    REQUIRE(first.kind == Kind::Trial);
    CHECK(b.admit(key(), due).kind == Kind::Deferred);
    first.permit.release();
    CHECK(b.counts().half_open == 1);
    auto next = b.admit(key(), due);
    CHECK(next.kind == Kind::Trial);
    // Releasing is not a failure: the breaker did not reopen.
    CHECK(b.counts().open == 0);
}

TEST_CASE("breaker: a trial whose lease ran out is granted again, and the old one is ignored",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto old_trial = b.admit(key(), due);
    REQUIRE(old_trial.kind == Kind::Trial);
    CHECK(b.admit(key(), due + 119s).kind == Kind::Deferred);
    auto new_trial = b.admit(key(), due + 120s);
    REQUIRE(new_trial.kind == Kind::Trial);
    // The first trial's late result changes nothing: the second one is the trial now.
    CHECK_FALSE(old_trial.permit.resolve(S::Failure, due + 121s).changed);
    CHECK(b.counts().half_open == 1);
    CHECK(b.admit(key(), due + 121s).kind == Kind::Deferred);
    old_trial.permit.release();
    CHECK(b.admit(key(), due + 121s).kind == Kind::Deferred);
    const auto t = new_trial.permit.resolve(S::Success, due + 122s);
    CHECK(t.changed);
    CHECK(t.to == CircuitState::Closed);
}

TEST_CASE("breaker: the open time doubles up to the cap and never overflows",
          "[outbound_breaker]") {
    SECTION("a very long run of failed trials") {
        CircuitBreakerConfig cfg;
        cfg.failure_threshold = 1;
        cfg.open_base = 1s;
        cfg.open_cap = 10'000'000s;
        OutboundCircuitBreaker b{cfg};
        const auto opened = send(b, S::Failure, t0);
        REQUIRE(opened.changed);
        CHECK(opened.open_for == 1s);
        auto due = t0 + opened.open_for;
        for (int trips = 2; trips <= 60; ++trips) {
            // The doubling stops after 20 steps: 2^20 s is under the cap here.
            const std::chrono::seconds want{std::int64_t{1} << std::min(trips - 1, 20)};
            auto trial = b.admit(key(), due);
            REQUIRE(trial.kind == Kind::Trial);
            const auto t = trial.permit.resolve(S::Failure, due);
            INFO("trips " << trips);
            REQUIRE(t.changed);
            CHECK(t.open_for == want);
            due += t.open_for;
        }
    }
    SECTION("a base above the cap is held at the cap") {
        CircuitBreakerConfig cfg;
        cfg.failure_threshold = 1;
        cfg.open_base = 100s;
        cfg.open_cap = 40s;
        OutboundCircuitBreaker b{cfg};
        const auto opened = send(b, S::Failure, t0);
        CHECK(opened.open_for == 40s);
        auto trial = b.admit(key(), t0 + 40s);
        REQUIRE(trial.kind == Kind::Trial);
        CHECK(trial.permit.resolve(S::Failure, t0 + 40s).open_for == 40s);
    }
}

// ---- leader term -----------------------------------------------------------------------------

TEST_CASE("breaker: a higher epoch empties the table and starts a new term", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    open_breaker(b);
    send(b, S::Failure, t0, kConn + 1);
    REQUIRE(b.tracked() == 2);
    auto a = b.admit(key(kConn, 2), t0 + 10s);
    CHECK(a.kind == Kind::Closed);
    CHECK(a.transition.cleared);
    CHECK_FALSE(a.transition.changed);
    CHECK(b.tracked() == 0);
    CHECK(b.counts().open == 0);
    // The same epoch again clears nothing.
    send(b, S::Failure, t0 + 11s, kConn, 2);
    auto again = b.admit(key(kConn, 2), t0 + 12s);
    CHECK_FALSE(again.transition.cleared);
    CHECK(b.tracked() == 1);
}

TEST_CASE("breaker: a higher epoch on an empty table reports nothing cleared",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    CHECK_FALSE(b.admit(key(kConn, 1), t0).transition.cleared);
    CHECK_FALSE(b.admit(key(kConn, 2), t0).transition.cleared);
}

TEST_CASE("breaker: a lower epoch or no epoch is admitted untracked", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    open_breaker(b); // epoch 1
    SECTION("a lower epoch") {
        static_cast<void>(b.admit(key(kConn + 1, 3), t0)); // the term moves to 3
        REQUIRE(b.tracked() == 0);
        auto late = b.admit(key(kConn, 2), t0 + 1s);
        CHECK(late.kind == Kind::Untracked);
        // Its result is ignored and creates no entry.
        for (int i = 0; i < 10; ++i)
            CHECK_FALSE(late.permit.resolve(S::Failure, t0 + 1s).changed);
        CHECK(b.tracked() == 0);
    }
    SECTION("epoch 0 leaves the table alone") {
        auto none = b.admit(key(kConn, 0), t0 + 1s);
        CHECK(none.kind == Kind::Untracked);
        CHECK_FALSE(none.transition.cleared);
        CHECK(b.counts().open == 1);
        CHECK(b.admit(key(kConn, 1), t0 + 1s).kind == Kind::Deferred);
    }
}

TEST_CASE("breaker: a result that arrives after the table was emptied is ignored",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    SECTION("after a new term") {
        auto old_send = b.admit(key(kConn, 1), t0);
        REQUIRE(old_send.kind == Kind::Closed);
        static_cast<void>(b.admit(key(kConn + 1, 2), t0 + 1s));
        CHECK_FALSE(old_send.permit.resolve(S::Failure, t0 + 2s).changed);
        CHECK(b.tracked() == 0);
    }
    SECTION("after clear") {
        auto old_send = b.admit(key(), t0);
        REQUIRE(old_send.kind == Kind::Closed);
        CHECK_FALSE(b.clear().cleared); // nothing was tracked
        CHECK_FALSE(old_send.permit.resolve(S::Failure, t0 + 1s).changed);
        CHECK(b.tracked() == 0);
    }
    SECTION("a trial permit after clear") {
        const auto due = open_breaker(b);
        auto trial = b.admit(key(), due);
        REQUIRE(trial.kind == Kind::Trial);
        CHECK(b.clear().cleared);
        // The connection is Closed and untracked again; the old trial changes nothing.
        CHECK_FALSE(trial.permit.resolve(S::Failure, due).changed);
        CHECK(b.tracked() == 0);
        CHECK(b.admit(key(), due).kind == Kind::Closed);
    }
}

TEST_CASE("breaker: clear empties the table and reports whether it held entries",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    CHECK_FALSE(b.clear().cleared);
    open_breaker(b);
    send(b, S::Failure, t0, kConn + 1);
    CHECK(b.clear().cleared);
    CHECK(b.tracked() == 0);
    CHECK(b.counts().open == 0);
    CHECK(b.admit(key(), t0 + 10s).kind == Kind::Closed);
}

// ---- bounds and the claim feed ---------------------------------------------------------------

TEST_CASE("breaker: the table holds at most kMaxTracked connections", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    constexpr std::int64_t kMax = static_cast<std::int64_t>(OutboundCircuitBreaker::kMaxTracked);
    for (std::int64_t id = 1; id <= kMax; ++id)
        send(b, S::Failure, t0, id);
    REQUIRE(b.tracked() == OutboundCircuitBreaker::kMaxTracked);
    // One more connection fails five times: admitted every time, never counted, never opened.
    constexpr std::int64_t kExtra = kMax + 1000;
    for (int i = 0; i < 6; ++i)
        CHECK_FALSE(send(b, S::Failure, t0 + std::chrono::seconds{i}, kExtra).changed);
    CHECK(b.tracked() == OutboundCircuitBreaker::kMaxTracked);
    CHECK(b.counts().open == 0);
    CHECK(b.admit(key(kExtra), t0 + 10s).kind == Kind::Closed);
}

TEST_CASE("breaker: a full table drops the entries idle for longer than a run plus an open time",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    constexpr std::int64_t kHalf =
        static_cast<std::int64_t>(OutboundCircuitBreaker::kMaxTracked / 2);
    for (std::int64_t id = 1; id <= kHalf; ++id)
        send(b, S::Failure, t0, id);
    for (std::int64_t id = kHalf + 1; id <= 2 * kHalf; ++id)
        send(b, S::Failure, t0 + 300s, id);
    REQUIRE(b.tracked() == OutboundCircuitBreaker::kMaxTracked);
    constexpr std::int64_t kNew = 100'000;
    // Idle for exactly 300 s + 240 s is not longer than it: the table stays full.
    send(b, S::Failure, t0 + 540s, kNew);
    CHECK(b.tracked() == OutboundCircuitBreaker::kMaxTracked);
    // A second longer: the first half is dropped, the second half (idle 241 s) stays.
    send(b, S::Failure, t0 + 541s, kNew);
    CHECK(b.tracked() == static_cast<std::size_t>(kHalf) + 1);
}

TEST_CASE("breaker: append_open lists the open connections that are not yet due",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    open_breaker(b, t0, 1);
    const auto due = open_breaker(b, t0, 2); // both due at t0 + 34 s
    send(b, S::Failure, t0, 3);              // a run, still Closed
    send(b, S::Failure, t0, 3);

    std::vector<std::int64_t> out{99};
    b.append_open(out, 1, t0 + 20s);
    std::ranges::sort(out);
    CHECK(out == std::vector<std::int64_t>{1, 2, 99});
    CHECK(b.counts().open == 2);
    CHECK(b.counts().half_open == 0);

    // Connection 2 takes its trial: half open connections are not listed, so it can be claimed.
    auto trial = b.admit(key(2), due);
    REQUIRE(trial.kind == Kind::Trial);
    CHECK(b.counts().open == 1);
    CHECK(b.counts().half_open == 1);
    out.clear();
    b.append_open(out, 1, t0 + 20s);
    CHECK(out == std::vector<std::int64_t>{1});
    // At the due time connection 1 is not listed either (a claim may take its trial), though it
    // stays Open until that claim arrives.
    out.clear();
    b.append_open(out, 1, due);
    CHECK(out.empty());
    CHECK(b.counts().open == 1);
}

TEST_CASE("breaker: append_open under a newer epoch empties the table and lists nothing",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    open_breaker(b, t0, 1); // epoch 1
    open_breaker(b, t0, 2);
    auto stale = b.admit(key(3), t0 + 6s); // a send of epoch 1 still in flight
    REQUIRE(stale.kind == Kind::Closed);
    REQUIRE(b.counts().open == 2);

    std::vector<std::int64_t> out{99};
    const auto t = b.append_open(out, 2, t0 + 20s); // the claim runs under epoch 2
    CHECK(t.cleared);
    CHECK_FALSE(t.changed);
    CHECK(out == std::vector<std::int64_t>{99}); // nothing of the old term is listed
    CHECK(b.tracked() == 0);
    CHECK(b.counts().open == 0);
    // A result of the earlier term that arrives now is ignored.
    CHECK_FALSE(stale.permit.resolve(S::Failure, t0 + 21s).changed);
    CHECK(b.tracked() == 0);
    // A send of the new term is tracked as in a fresh breaker.
    CHECK(b.admit(key(1, 2), t0 + 22s).kind == Kind::Closed);
}

TEST_CASE("breaker: append_open under the same epoch lists, under an older or no epoch lists "
          "nothing and clears nothing",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    open_breaker(b, t0, 1);
    REQUIRE(b.admit(key(5, 2), t0).kind == Kind::Closed); // the breaker has seen epoch 2
    // epoch 2 emptied the table when it was first seen: connection 1 is gone, open it again
    for (int i = 0; i < 5; ++i)
        send(b, S::Failure, t0 + std::chrono::seconds{i}, 1, 2);
    REQUIRE(b.counts().open == 1);

    std::vector<std::int64_t> out;
    auto t = b.append_open(out, 2, t0 + 10s);
    CHECK_FALSE(t.cleared);
    CHECK(out == std::vector<std::int64_t>{1});
    out.clear();
    t = b.append_open(out, 1, t0 + 10s); // a late worker of epoch 1
    CHECK_FALSE(t.cleared);
    CHECK(out.empty());
    t = b.append_open(out, 0, t0 + 10s); // no fence
    CHECK_FALSE(t.cleared);
    CHECK(out.empty());
    CHECK(b.counts().open == 1);
}

TEST_CASE("breaker: entries are erased when a breaker closes", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    REQUIRE(b.tracked() == 1);
    auto trial = b.admit(key(), due);
    REQUIRE(trial.kind == Kind::Trial);
    trial.permit.resolve(S::Success, due);
    CHECK(b.tracked() == 0);
}

// ---- the permit ------------------------------------------------------------------------------

TEST_CASE("permit: an empty permit does nothing", "[outbound_breaker]") {
    CircuitPermit empty;
    CHECK_FALSE(empty.resolve(S::Failure, t0).changed);
    empty.release();
    CircuitPermit moved{std::move(empty)};
    CHECK_FALSE(moved.resolve(S::Failure, t0).changed);
}

TEST_CASE("permit: a trial permit that goes out of scope frees the trial slot",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    {
        auto trial = b.admit(key(), due);
        REQUIRE(trial.kind == Kind::Trial);
        CHECK(b.admit(key(), due).kind == Kind::Deferred);
    }
    CHECK(b.admit(key(), due).kind == Kind::Trial);
    CHECK(b.counts().open == 0); // not a failure
}

TEST_CASE("permit: a result is recorded once", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto trial = b.admit(key(), due);
    REQUIRE(trial.kind == Kind::Trial);
    CHECK(trial.permit.resolve(S::Failure, due).changed);
    CHECK_FALSE(trial.permit.resolve(S::Success, due).changed);
    trial.permit.release();
    CHECK(b.counts().open == 1);
    CHECK(b.counts().half_open == 0);
}

TEST_CASE("permit: a closed-kind permit records once and counts one failure",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    auto a = b.admit(key(), t0);
    REQUIRE(a.kind == Kind::Closed);
    a.permit.resolve(S::Failure, t0);
    a.permit.resolve(S::Failure, t0);
    a.permit.resolve(S::Failure, t0);
    // One failure counted, so four more are needed to open.
    for (int i = 1; i <= 3; ++i)
        CHECK_FALSE(send(b, S::Failure, t0 + std::chrono::seconds{i}).changed);
    CHECK(send(b, S::Failure, t0 + 4s).changed);
}

TEST_CASE("permit: a moved-from permit is inert and the moved-to one holds the slot",
          "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto trial = b.admit(key(), due);
    REQUIRE(trial.kind == Kind::Trial);
    CircuitPermit holder{std::move(trial.permit)};
    // The moved-from permit neither frees the slot nor records a result.
    trial.permit.release();                                     // NOLINT(bugprone-use-after-move)
    CHECK_FALSE(trial.permit.resolve(S::Failure, due).changed); // NOLINT(bugprone-use-after-move)
    CHECK(b.admit(key(), due).kind == Kind::Deferred);
    const auto t = holder.resolve(S::Failure, due);
    CHECK(t.changed);
    CHECK(t.to == CircuitState::Open);
}

TEST_CASE("permit: assigning over a permit gives up the trial slot it held", "[outbound_breaker]") {
    OutboundCircuitBreaker b;
    const auto due1 = open_breaker(b, t0, 1);
    const auto due2 = open_breaker(b, t0, 2);
    REQUIRE(due1 == due2);
    auto first = b.admit(key(1), due1);
    auto second = b.admit(key(2), due2);
    REQUIRE(first.kind == Kind::Trial);
    REQUIRE(second.kind == Kind::Trial);
    CircuitPermit held{std::move(first.permit)};
    held = std::move(second.permit);
    // Connection 1's slot is free again; connection 2's is now held by `held`.
    CHECK(b.admit(key(1), due1).kind == Kind::Trial);
    CHECK(b.admit(key(2), due2).kind == Kind::Deferred);
    CHECK(held.resolve(S::Success, due2).changed);
}

// ---- concurrency -----------------------------------------------------------------------------

TEST_CASE("breaker: many threads keep one trial per connection and lose no transition",
          "[outbound_breaker][concurrency]") {
    CircuitBreakerConfig cfg;
    cfg.failure_threshold = 3;
    cfg.failure_window = 100s;
    cfg.open_base = 1s;
    cfg.open_cap = 4s;
    cfg.trial_lease = 1'000'000s; // a lease never runs out here, so one trial at a time is exact
    cfg.half_open_defer = 1s;
    OutboundCircuitBreaker b{cfg};

    constexpr int kThreads = 8;
    constexpr int kRounds = 25'000; // 200 000 rounds in all
    constexpr int kConns = 3;
    std::atomic<std::int64_t> clock_ms{0};
    std::array<std::atomic<int>, kConns> trials_out{};
    // Transitions seen per connection: closed to open, open to half open, half open to open,
    // half open to closed.
    std::array<std::array<std::atomic<int>, 4>, kConns> tally{};
    std::atomic<int> violations{0};

    const auto note = [&](int c, const CircuitTransition& t) {
        if (!t.changed)
            return;
        if (t.from == CircuitState::Closed && t.to == CircuitState::Open)
            tally[c][0].fetch_add(1);
        else if (t.from == CircuitState::Open && t.to == CircuitState::HalfOpen)
            tally[c][1].fetch_add(1);
        else if (t.from == CircuitState::HalfOpen && t.to == CircuitState::Open)
            tally[c][2].fetch_add(1);
        else if (t.from == CircuitState::HalfOpen && t.to == CircuitState::Closed)
            tally[c][3].fetch_add(1);
        else
            violations.fetch_add(1);
    };
    const auto finish = [&](int c, CircuitPermit& permit, std::uint32_t pick,
                            Clock::time_point now) {
        switch (pick % 6) {
        case 0:
        case 1:
        case 2:
            note(c, permit.resolve(S::Failure, now));
            break;
        case 3:
            note(c, permit.resolve(S::Success, now));
            break;
        case 4:
            note(c, permit.resolve(S::Neutral, now));
            break;
        default:
            permit.release();
            break;
        }
    };

    const auto worker = [&](std::uint32_t seed) {
        std::mt19937 rng{seed};
        for (int r = 0; r < kRounds; ++r) {
            const int c = static_cast<int>(rng() % kConns);
            const auto step = static_cast<std::int64_t>(1 + rng() % 400);
            const auto now =
                Clock::time_point{} + 1000s + std::chrono::milliseconds{clock_ms.fetch_add(step)};
            auto a = b.admit(key(c + 1), now);
            note(c, a.transition);
            switch (a.kind) {
            case Kind::Untracked:
                violations.fetch_add(1); // epoch 1 is always tracked here
                break;
            case Kind::Deferred:
                if (a.wait <= 0ms)
                    violations.fetch_add(1);
                break;
            case Kind::Closed:
                finish(c, a.permit, rng(), now);
                break;
            case Kind::Trial:
                // Counted out before the slot is given up, so a count of two is a real second
                // trial in flight.
                if (trials_out[c].fetch_add(1) != 0)
                    violations.fetch_add(1);
                std::this_thread::yield();
                trials_out[c].fetch_sub(1);
                finish(c, a.permit, rng(), now);
                break;
            }
        }
    };

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
        threads.emplace_back(worker, static_cast<std::uint32_t>(1000 + t));
    for (auto& t : threads)
        t.join();

    CHECK(violations.load() == 0);
    int opens = 0;
    int closes = 0;
    std::size_t open_now = 0;
    std::size_t half_open_now = 0;
    for (int c = 0; c < kConns; ++c) {
        INFO("connection " << c);
        CHECK(trials_out[c].load() == 0);
        const int to_open = tally[c][0].load() + tally[c][2].load() - tally[c][1].load();
        const int half = tally[c][1].load() - tally[c][2].load() - tally[c][3].load();
        // Each change was reported once: what the reports add up to is what the table holds.
        CHECK(to_open >= 0);
        CHECK(to_open <= 1);
        CHECK(half >= 0);
        CHECK(half <= 1);
        CHECK(to_open + half <= 1);
        open_now += static_cast<std::size_t>(to_open);
        half_open_now += static_cast<std::size_t>(half);
        opens += tally[c][0].load();
        closes += tally[c][3].load();
    }
    CHECK(b.counts().open == open_now);
    CHECK(b.counts().half_open == half_open_now);
    CHECK(b.tracked() <= static_cast<std::size_t>(kConns));
    // The run was not vacuous: breakers opened and closed.
    CHECK(opens > 0);
    CHECK(closes > 0);
}

// ---- metrics ---------------------------------------------------------------------------------

TEST_CASE("breaker: the metrics are described and seeded at zero", "[outbound_breaker][metrics]") {
    yuzu::MetricsRegistry metrics;
    OutboundCircuitBreaker::seed_metrics(metrics);
    // Read from the serialised registry, never through counter()/gauge(): a lookup creates a
    // missing series at 0, so it would pass with the seeding deleted.
    const std::string text = metrics.serialize();
    for (const char* to : {"open", "half_open", "closed"})
        CHECK(text.find(std::string{"yuzu_server_outbound_circuit_transitions_total{to=\""} + to +
                        "\"} 0") != std::string::npos);
    for (const char* signal : {"failure", "success", "neutral"})
        CHECK(text.find(std::string{"yuzu_server_outbound_circuit_signals_total{signal=\""} +
                        signal + "\"} 0") != std::string::npos);
    CHECK(text.find("yuzu_server_outbound_circuit_deferred_total 0") != std::string::npos);
    for (const char* state : {"open", "half_open"})
        CHECK(text.find(std::string{"yuzu_server_outbound_circuit_connections{state=\""} + state +
                        "\"} 0") != std::string::npos);
    // The help text is ASCII.
    CHECK(std::ranges::all_of(text, [](char ch) { return static_cast<unsigned char>(ch) < 0x80; }));
    CHECK(text.find("# HELP yuzu_server_outbound_circuit_connections ") != std::string::npos);
}

// ---- snapshot --------------------------------------------------------------------------------

TEST_CASE("snapshot: nothing is tracked, nothing is listed", "[outbound_breaker][snapshot]") {
    OutboundCircuitBreaker b;
    CHECK(b.snapshot(1, t0).empty());
    CHECK(b.snapshot(0, t0).empty());
    CHECK(b.snapshot(-1, t0).empty());
    // A connection that only ever succeeded or was neutral is not tracked, so it is not listed.
    CHECK_FALSE(send(b, S::Success, t0).changed);
    CHECK_FALSE(send(b, S::Neutral, t0).changed);
    CHECK(b.snapshot(1, t0).empty());
}

TEST_CASE("snapshot: a table with an entry answers only for its own term",
          "[outbound_breaker][snapshot]") {
    OutboundCircuitBreaker b;
    open_breaker(b);
    REQUIRE(b.snapshot(1, t0 + 5s).size() == 1);
    // Epoch 0 is no fence: never answered, even by a table whose own epoch is not 0.
    CHECK(b.snapshot(0, t0 + 5s).empty());
    CHECK(b.snapshot(-1, t0 + 5s).empty());
    // A caller in a newer term than the table (no claim has been made under it yet) is told
    // nothing, not the earlier term's entries; so is a caller in an older term.
    CHECK(b.snapshot(2, t0 + 5s).empty());
    CHECK(b.snapshot(3, t0 + 5s).empty());
    // Once the new term has started the old term's entries are gone and its reader is refused.
    auto a = b.admit(key(kConn, 2), t0 + 6s);
    CHECK(a.transition.cleared);
    CHECK(b.snapshot(2, t0 + 6s).empty());
    CHECK(b.snapshot(1, t0 + 6s).empty());
    send(b, S::Failure, t0 + 7s, kConn, 2);
    CHECK(b.snapshot(2, t0 + 7s).size() == 1);
    CHECK(b.snapshot(1, t0 + 7s).empty());
}

TEST_CASE("snapshot: one row per tracked connection, ordered by connection id",
          "[outbound_breaker][snapshot]") {
    OutboundCircuitBreaker b;
    open_breaker(b, t0, 9);
    send(b, S::Failure, t0, 3);
    send(b, S::Failure, t0 + 1s, 3);
    send(b, S::Failure, t0, 5);
    // A success erases a run, so connection 4 is not listed.
    send(b, S::Failure, t0, 4);
    send(b, S::Success, t0 + 1s, 4);

    const auto rows = b.snapshot(1, t0 + 10s);
    REQUIRE(rows.size() == 3);
    CHECK(rows[0].connection_id == 3);
    CHECK(rows[0].state == CircuitState::Closed);
    CHECK(rows[0].failures == 2);
    CHECK(rows[0].trips == 0);
    CHECK(rows[0].retry_in == 0s);
    CHECK(rows[1].connection_id == 5);
    CHECK(rows[1].state == CircuitState::Closed);
    CHECK(rows[1].failures == 1);
    CHECK(rows[2].connection_id == 9);
    CHECK(rows[2].state == CircuitState::Open);
    CHECK(rows[2].failures == 5);
    CHECK(rows[2].trips == 1);
}

TEST_CASE("snapshot: the time left on an open breaker rounds up and is 0 once due",
          "[outbound_breaker][snapshot]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b); // opened at t0 + 4s for 30 s
    REQUIRE(due == t0 + 34s);
    const auto retry_at = [&](Clock::duration at) {
        const auto rows = b.snapshot(1, due + at);
        REQUIRE(rows.size() == 1);
        REQUIRE(rows[0].state == CircuitState::Open);
        return rows[0].retry_in;
    };
    CHECK(retry_at(-30s) == 30s);
    CHECK(retry_at(-29s - 500ms) == 30s);
    CHECK(retry_at(-29s) == 29s);
    CHECK(retry_at(-1001ms) == 2s);
    CHECK(retry_at(-1s) == 1s);
    CHECK(retry_at(-1ms) == 1s);
    CHECK(retry_at(0s) == 0s);
    CHECK(retry_at(1ms) == 0s);
    CHECK(retry_at(90s) == 0s);
}

TEST_CASE("snapshot: a half-open breaker and a doubled open time are reported",
          "[outbound_breaker][snapshot]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    auto trial = b.admit(key(), due);
    REQUIRE(trial.kind == Kind::Trial);
    auto rows = b.snapshot(1, due);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].state == CircuitState::HalfOpen);
    CHECK(rows[0].failures == 5);
    CHECK(rows[0].trips == 1);
    CHECK(rows[0].retry_in == 0s);

    const auto failed = trial.permit.resolve(S::Failure, due + 1s);
    REQUIRE(failed.changed);
    REQUIRE(failed.to == CircuitState::Open);
    rows = b.snapshot(1, due + 1s);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].state == CircuitState::Open);
    CHECK(rows[0].trips == 2);
    CHECK(rows[0].retry_in == 60s);
}

TEST_CASE("snapshot: it reads and changes nothing", "[outbound_breaker][snapshot]") {
    OutboundCircuitBreaker b;
    const auto due = open_breaker(b);
    send(b, S::Failure, t0, 3);
    REQUIRE(b.tracked() == 2);
    const auto before = b.counts();

    // Reading at and after the due time grants no trial: the breaker is still Open, so the next
    // admission is the one that grants it and reports the transition.
    for (int i = 0; i < 3; ++i) {
        const auto rows = b.snapshot(1, due + 5s);
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].state == CircuitState::Open);
    }
    CHECK(b.tracked() == 2);
    CHECK(b.counts().open == before.open);
    CHECK(b.counts().half_open == before.half_open);

    // A reader in another term does not start that term: the breaker's own epoch is unchanged,
    // so its entries survive and a send of the current term still finds them.
    CHECK(b.snapshot(7, due + 5s).empty());
    CHECK(b.tracked() == 2);
    const auto a = b.admit(key(), due + 5s);
    CHECK(a.kind == Kind::Trial);
    CHECK(a.transition.changed);
    CHECK(a.transition.from == CircuitState::Open);
    CHECK_FALSE(a.transition.cleared);
}

TEST_CASE("snapshot: a permit issued before the read still resolves after it",
          "[outbound_breaker][snapshot]") {
    OutboundCircuitBreaker b;
    auto a = b.admit(key(), t0);
    REQUIRE(a.kind == Kind::Closed);
    CHECK(b.snapshot(1, t0).empty());
    CHECK(b.snapshot(9, t0).empty());
    CHECK_FALSE(a.permit.resolve(S::Failure, t0).changed);
    const auto rows = b.snapshot(1, t0);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].failures == 1);
}
