#pragma once

/// @file clock_offset.hpp
/// Endpoint clock-offset measurement carried on the heartbeat.
///
/// Each heartbeat exchange gives three numbers: the agent's wall clock when it
/// sends, the round trip timed on a monotonic clock, and the responder's wall
/// clock in `HeartbeatResponse.server_time`. The responder is whatever answers
/// the heartbeat: a gateway for an agent behind one, otherwise the server.
///
///     offset_ms      = t1_wall_ms + rtt_ms / 2 - ts_ms   (positive: agent clock AHEAD)
///     uncertainty_ms = ceil(rtt_ms / 2) + hidden_sleep_ms + 2
///                      (hidden_sleep_ms <= 100: sleep the steady clock missed; +2 ms truncation)
///
/// The estimate is the usable sample with the shortest round trip among the
/// last kClockWindowSize, which is the sample least affected by uneven network
/// delay (the same filter NTP applies).
///
/// WHAT THIS IS NOT. It measures the agent's clock against the responder's
/// clock, not against true time, and the value is SELF-REPORTED by the agent:
/// it is a health signal and must never be an input to a security decision
/// (authorization, certificate checks, audit timestamps). Nothing here sets
/// or adjusts any clock.
///
/// Everything in this header is pure: no clock reads, no I/O. Callers pass the
/// readings in, so the arithmetic is deterministic and testable. The one clock
/// that needs a platform choice is `suspend_inclusive_now_ms()`, declared in
/// clock_suspend_inclusive.hpp.
///
/// Design record: docs/adr/0076-endpoint-clock-offset-measurement.md.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <vector>

namespace yuzu::agent::clockoff {

// ── Heartbeat tag keys ───────────────────────────────────────────────────────
// Wire names, stable from first release. No server code reads them yet; PR 2
// moves them to a shared header under common/include/ so the agent and the
// server use one copy (ADR-0076, Delivery).
/// Estimated offset in ms, signed decimal; positive means the agent clock is ahead.
inline constexpr const char* kClockTagOffsetMs = "yuzu.clock_offset_ms";
/// Uncertainty of that estimate in ms (half the round trip rounded up, plus any
/// sleep during the call the steady clock missed, plus two).
inline constexpr const char* kClockTagUncertMs = "yuzu.clock_uncert_ms";
/// Number of wall-clock jumps detected since the agent started.
inline constexpr const char* kClockTagJumps = "yuzu.clock_jumps";
/// Signed size in ms of the most recent jump (positive: the clock moved forward).
inline constexpr const char* kClockTagLastJumpMs = "yuzu.clock_last_jump_ms";

// ── Tunables ─────────────────────────────────────────────────────────────────
/// Samples kept in the rolling window.
inline constexpr std::size_t kClockWindowSize = 8;
/// A sample whose round trip exceeds this is discarded: its uncertainty would
/// be too wide to be worth reporting.
inline constexpr std::int64_t kClockMaxRttMs = 2000;
/// A sample older than this (monotonic) is dropped, so one fast sample cannot
/// outlive the network conditions it was taken under. The agent raises it to
/// two heartbeat intervals when the interval is longer, or every sample would
/// expire before it is reported (see max_sample_age_ms).
inline constexpr std::int64_t kClockMaxSampleAgeMs = 10 * 60 * 1000;
/// Wall-versus-monotonic disagreement above this between two readings means
/// the wall clock was stepped: the window is flushed, since its samples
/// describe the old clock. Low enough to catch the steps NTP daemons make
/// (ntpd steps above 128 ms), above GetTickCount64's resolution plus normal
/// Windows slewing within a 30 s interval.
inline constexpr std::int64_t kClockFlushThresholdMs = 100;
/// Drift allowance added to kClockFlushThresholdMs when the sleep-inclusive
/// clock drifts from the wall clock (Windows only, kSuspendInclusiveClockDrifts),
/// as a fraction of the time between the two readings:
/// 1/kClockDriftAllowanceDivisor = 100 ppm. GetTickCount64 runs at the
/// uncorrected hardware rate while the time service corrects the wall clock;
/// without this, a long heartbeat interval would flush the window on every
/// beat and never report an offset. 3 ms at 30 s, 360 ms at one hour.
inline constexpr std::int64_t kClockDriftAllowanceDivisor = 10'000;
/// A step larger than this is also counted and reported as a clock jump.
inline constexpr std::int64_t kClockJumpThresholdMs = 1000;
/// An exchange is discarded when the sleep-inclusive clock measured its round
/// trip this much longer than the steady clock did: the system slept during
/// the call, and the steady clock (which on Linux stops in sleep)
/// would hide the delay. Well above GetTickCount64's 10-16 ms resolution.
inline constexpr std::int64_t kClockMaxSuspendGapMs = 100;
/// Millisecond rounding allowance in the uncertainty: the agent's send time,
/// the round trip and the responder's time are each truncated to whole ms.
inline constexpr std::int64_t kClockRoundingMs = 2;

/// One usable heartbeat exchange.
struct ClockSample {
    std::int64_t offset_ms{0};
    std::int64_t uncertainty_ms{0};
    std::int64_t rtt_ms{0};
    std::int64_t taken_mono_ms{0}; ///< monotonic time the sample was taken
};

/// The value reported on the heartbeat.
struct ClockEstimate {
    std::int64_t offset_ms{0};
    std::int64_t uncertainty_ms{0};
};

namespace detail {
/// a + b, or nullopt if it would overflow int64_t.
[[nodiscard]] inline std::optional<std::int64_t> checked_add(std::int64_t a,
                                                             std::int64_t b) noexcept {
    if ((b > 0 && a > std::numeric_limits<std::int64_t>::max() - b) ||
        (b < 0 && a < std::numeric_limits<std::int64_t>::min() - b))
        return std::nullopt;
    return a + b;
}
/// a - b, or nullopt if it would overflow int64_t.
[[nodiscard]] inline std::optional<std::int64_t> checked_sub(std::int64_t a,
                                                             std::int64_t b) noexcept {
    if ((b < 0 && a > std::numeric_limits<std::int64_t>::max() + b) ||
        (b > 0 && a < std::numeric_limits<std::int64_t>::min() + b))
        return std::nullopt;
    return a - b;
}
} // namespace detail

/// Turns one heartbeat exchange into a sample, or nullopt when it is unusable:
/// the responder sent no time (`ts_ms <= 0`, an older responder), the round
/// trip is negative or above kClockMaxRttMs, the system slept during the call
/// (`inclusive_rtt_ms`, the same round trip on the sleep-inclusive clock,
/// exceeds `rtt_ms` by more than kClockMaxSuspendGapMs), or the arithmetic
/// would overflow. The caller passes only exchanges whose RPC returned OK.
///
/// The uncertainty bounds the offset's error at the time of the exchange when
/// the network delay is the same in both directions: half the round trip,
/// rounded up, plus kClockRoundingMs for the three readings truncated to whole
/// milliseconds, plus the sleep the steady clock missed (`inclusive_rtt_ms -
/// rtt_ms`, at most kClockMaxSuspendGapMs). The midpoint is placed on the steady
/// round trip, so a sleep before the request left can move the responder's
/// stamp by the whole sleep, not half of it.
[[nodiscard]] inline std::optional<ClockSample> make_sample(std::int64_t t1_wall_ms,
                                                            std::int64_t rtt_ms,
                                                            std::int64_t inclusive_rtt_ms,
                                                            std::int64_t ts_ms,
                                                            std::int64_t now_mono_ms) noexcept {
    if (ts_ms <= 0 || rtt_ms < 0 || rtt_ms > kClockMaxRttMs)
        return std::nullopt;
    const auto slept = detail::checked_sub(inclusive_rtt_ms, rtt_ms);
    if (!slept || *slept > kClockMaxSuspendGapMs)
        return std::nullopt;
    const auto midpoint = detail::checked_add(t1_wall_ms, rtt_ms / 2);
    if (!midpoint)
        return std::nullopt;
    const auto offset = detail::checked_sub(*midpoint, ts_ms);
    if (!offset)
        return std::nullopt;
    // *slept <= kClockMaxSuspendGapMs and rtt_ms <= kClockMaxRttMs here: no overflow.
    const std::int64_t hidden_sleep = std::max<std::int64_t>(0, *slept);
    return ClockSample{*offset, (rtt_ms + 1) / 2 + hidden_sleep + kClockRoundingMs, rtt_ms,
                       now_mono_ms};
}

/// The sample age limit for a heartbeat interval: kClockMaxSampleAgeMs, or two
/// intervals when that is longer, so the previous beat's sample is still
/// usable when the next beat reports it. A non-positive interval gets the
/// default; one too large to double in milliseconds gets the maximum.
[[nodiscard]] inline std::int64_t max_sample_age_ms(std::chrono::seconds heartbeat_interval) noexcept {
    const auto s = static_cast<std::int64_t>(heartbeat_interval.count());
    if (s <= 0)
        return kClockMaxSampleAgeMs;
    if (s > std::numeric_limits<std::int64_t>::max() / 2000)
        return std::numeric_limits<std::int64_t>::max();
    return std::max(kClockMaxSampleAgeMs, 2000 * s);
}

/// Whether a wall-versus-monotonic step reported by ClockJumpDetector is large
/// enough to count and report as a clock jump (every step it reports flushes).
[[nodiscard]] inline bool is_reported_jump(std::int64_t step_ms) noexcept {
    return step_ms > kClockJumpThresholdMs || step_ms < -kClockJumpThresholdMs;
}

/// Rolling window of usable samples. Used by one thread only.
///
/// LIMIT: the estimate is the fastest recent exchange, so after the clock is
/// corrected gradually (slewed by a time service, which on Linux and macOS
/// moves the sleep-inclusive clock too and so is invisible to the jump
/// detector), the reported offset can trail the correction until a newer
/// exchange becomes the fastest or the old one ages out. Steps are flushed.
class ClockOffsetEstimator {
public:
    explicit ClockOffsetEstimator(std::int64_t max_age_ms = kClockMaxSampleAgeMs) noexcept
        : max_age_ms_(max_age_ms) {}

    /// Adds a sample; the oldest is evicted once the window is full.
    void add(const ClockSample& s) {
        samples_.push_back(s);
        if (samples_.size() > kClockWindowSize)
            samples_.erase(samples_.begin());
    }

    /// Discards every sample (after a clock jump, or a new session whose
    /// responder may differ).
    void flush() noexcept { samples_.clear(); }

    /// The sample with the shortest round trip among those no older than the
    /// age limit at `now_mono_ms`; ties go to the newest. Expired samples are
    /// removed. nullopt when no usable sample remains, which the caller
    /// reports as absent tags, never as zero.
    [[nodiscard]] std::optional<ClockEstimate> estimate(std::int64_t now_mono_ms) {
        std::erase_if(samples_, [now_mono_ms, this](const ClockSample& s) {
            const auto age = detail::checked_sub(now_mono_ms, s.taken_mono_ms);
            return !age || *age > max_age_ms_ || *age < 0;
        });
        const ClockSample* best = nullptr;
        for (const auto& s : samples_) {
            if (best == nullptr || s.rtt_ms <= best->rtt_ms)
                best = &s; // `<=` with oldest-first order: a tie picks the newest
        }
        if (best == nullptr)
            return std::nullopt;
        return ClockEstimate{best->offset_ms, best->uncertainty_ms};
    }

    [[nodiscard]] std::size_t size() const noexcept { return samples_.size(); }

private:
    std::int64_t max_age_ms_;
    std::vector<ClockSample> samples_; // oldest first
};

/// Detects a step of the wall clock by comparing how far it moved against a
/// monotonic clock that keeps counting through system sleep. Fed a pair of
/// readings at each check point (the agent uses three per heartbeat: the tag
/// build, just before the RPC and just after it). Because the monotonic clock
/// includes sleep, a
/// resume from sleep advances both together and is not reported. On Linux and
/// macOS a time service's gradual slewing adjusts both clocks and cancels out.
/// On Windows GetTickCount64 is not adjusted, so a slew accumulates in the
/// wall clock only, so the detector is built with the drift allowance there:
/// above kClockFlushThresholdMs plus the allowance between two readings a
/// difference flushes the window, above kClockJumpThresholdMs it also counts
/// as a jump. The allowance means a step smaller than it is not seen over a
/// long interval (360 ms at a one-hour interval, on top of the 100 ms), which
/// is why it is off on Linux and macOS. The
/// detector lives with one connection: a step while disconnected is not
/// counted.
class ClockJumpDetector {
public:
    /// `drift_allowance`: add 100 ppm of the elapsed monotonic time to the step
    /// threshold. Pass kSuspendInclusiveClockDrifts (clock_suspend_inclusive.hpp).
    explicit ClockJumpDetector(bool drift_allowance = false) noexcept
        : drift_allowance_(drift_allowance) {}

    /// Records a reading. Returns the step in ms (Δwall - Δmonotonic) when it
    /// exceeds kClockFlushThresholdMs (plus, when enabled, the drift allowance
    /// for the elapsed monotonic time) in either direction, else nullopt; the
    /// caller flushes on any step and counts it when is_reported_jump(). The
    /// first reading only sets the baseline.
    [[nodiscard]] std::optional<std::int64_t> observe(std::int64_t wall_ms,
                                                      std::int64_t mono_ms) noexcept {
        std::optional<std::int64_t> jump;
        if (have_prev_) {
            const auto d_wall = detail::checked_sub(wall_ms, prev_wall_ms_);
            const auto d_mono = detail::checked_sub(mono_ms, prev_mono_ms_);
            if (d_wall && d_mono) {
                const auto diff = detail::checked_sub(*d_wall, *d_mono);
                // d_mono / divisor cannot overflow; a negative d_mono gets no allowance.
                const std::int64_t limit =
                    kClockFlushThresholdMs +
                    (drift_allowance_ && *d_mono > 0 ? *d_mono / kClockDriftAllowanceDivisor
                                                     : 0);
                if (diff && (*diff > limit || *diff < -limit))
                    jump = *diff;
            }
        }
        prev_wall_ms_ = wall_ms;
        prev_mono_ms_ = mono_ms;
        have_prev_ = true;
        return jump;
    }

private:
    bool drift_allowance_;
    bool have_prev_{false};
    std::int64_t prev_wall_ms_{0};
    std::int64_t prev_mono_ms_{0};
};

} // namespace yuzu::agent::clockoff
