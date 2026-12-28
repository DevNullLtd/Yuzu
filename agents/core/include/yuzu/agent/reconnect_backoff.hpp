#pragma once

/**
 * reconnect_backoff.hpp -- the agent's reconnect delay, as a pure function of its
 * own previous delay.
 *
 * No I/O, no clock, no platform dependency. The random source is INJECTED, so the
 * schedule is unit-testable without waiting or seeding anything.
 *
 * Decorrelated jitter (owner decision on #5990, 2026-10-17; Marc Brooker, "Exponential
 * Backoff And Jitter", AWS Architecture Blog, 2015):
 *
 *     delay = min( cap , random_between( base , previous_delay * 3 ) )
 *
 * with base 1 s, cap 300 s, and previous_delay set back to base after a successful
 * Register. The first retry is therefore 1 to 3 s.
 *
 * Why this exists (HA WS-13, #291, #5990): the delay used to be a fixed 2, 4, 8 ... 256 s
 * ladder, so every agent that lost the same gateway node or server came back at the same
 * instants, wave after wave. Each delay now depends on the agent's OWN previous delay
 * and a random draw, not on the retry number, so agents that start together drift apart.
 *
 * Behaviour a reader should know:
 *   - The FIRST retry is whole seconds in 1..3, so a cohort that lost a stream together
 *     still lands in three one-second buckets (about a third each). The spread widens with
 *     every retry; this scheme does not remove the first wave, it breaks it into three.
 *   - The delay is never below base (1 s), so a misbehaving random source cannot make the
 *     reconnect loop spin, and never above cap (300 s) nor three times the previous delay.
 *   - The MEAN delay grows about 1.5x per retry (the old ladder doubled), but a typical
 *     single agent's delay grows much more slowly, so in a long outage an agent retries
 *     about twice as often as the old ladder did. Simulated, 30 minutes down: a mean of
 *     about 28 attempts against 13 for the old ladder, and a steady-state mean delay of
 *     about 135 s against 256 s. That is the cost of the shorter average wait and the
 *     better spread; it is the owner's choice on #5990. The average return after an
 *     outage is usually sooner, but the slowest 1% of agents can wait longer than under
 *     the old ladder (simulated p99 about 285 s against 250 s), because a wait that
 *     started just before the server returned can be up to 300 s.
 *   - When previous_delay * 3 exceeds the cap, a draw above the cap becomes the cap
 *     itself, so the cap carries extra probability mass (this is the formula as decided).
 *
 * A refusal can say when to come back (#10067): a gateway that sheds load answers Register
 * UNAVAILABLE with the trailer kRetryAfterTrailer, in ms. The wait is then the longer of the
 * agent's own delay and that time plus a random part (hinted_delay), never above the cap. The
 * hint is not fed back into previous(): the agent's own delay keeps growing by its own
 * draws, so one long hint does not make the waits after it long too.
 *
 * NOT covered here, deliberately: the heartbeat-driven forced re-registration cooldown
 * (`forced_rereg_streak_`, #1894). It is a separate damper keyed on NOT_FOUND /
 * UNAUTHENTICATED heartbeats and is unchanged.
 */

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>
#include <system_error>

namespace yuzu::agent {

/// Smallest reconnect delay and the value `previous_delay` returns to after a success.
inline constexpr int kReconnectBaseSecs = 1;

/// Upper bound of a single reconnect delay, in seconds.
inline constexpr int kMaxReconnectDelaySecs = 300;

/// A delay is drawn from [base, previous_delay * this].
inline constexpr int kReconnectGrowthFactor = 3;

/// Smallest wait between the retries of an enrolled-but-no-certificate Register. The server
/// issues one certificate per agent per 30 s (server.cpp, kCsrIssueMinInterval), so four waits
/// of at least this many seconds put the last bounded retry (kMaxCsrAttempts = 5) outside
/// that window, as the old fixed 2+4+8+16 s ladder did. Plain reconnects use the base.
inline constexpr int kReconnectCsrRetryFloorSecs = 8;

/// Decorrelated-jitter reconnect delay. Owns the one piece of state the scheme needs: the
/// previous delay. Single-threaded by design (the agent's reconnect loop is on one thread).
class ReconnectBackoff {
public:
    /// The delay most recently returned by next(), or the base after reset().
    constexpr int previous() const noexcept { return previous_; }

    /// Registration succeeded: the next failure starts again from the base.
    constexpr void reset() noexcept { previous_ = kReconnectBaseSecs; }

    /// The delay to wait before the next attempt, in seconds, and the new `previous_delay`.
    ///
    /// `uniform_in(lo, hi)` must return an integer in [lo, hi] (inclusive). Whatever it
    /// returns is clamped back into that window, so a faulty source can neither spin the
    /// loop (below base) nor exceed three times the previous delay.
    ///
    /// `floor_secs` raises a too-short draw to at least that many seconds (never above the
    /// cap); the floored value becomes the new `previous_delay`. It exists for the one retry
    /// loop that must not outrun a server-side throttle (kReconnectCsrRetryFloorSecs); every
    /// other caller leaves it at the base, which changes nothing.
    template <class UniformIn>
    int next(UniformIn&& uniform_in, int floor_secs = kReconnectBaseSecs) {
        const int hi = previous_ * kReconnectGrowthFactor;
        const int pick = std::clamp(static_cast<int>(uniform_in(kReconnectBaseSecs, hi)),
                                    kReconnectBaseSecs, hi);
        previous_ = std::min(std::max(pick, floor_secs), kMaxReconnectDelaySecs);
        return previous_;
    }

private:
    int previous_ = kReconnectBaseSecs;
};

/// The trailer of a refused Register that says how long to stay away, in decimal ms. The
/// gateway's name for it (yuzu_gw_retry_hint.erl).
inline constexpr std::string_view kRetryAfterTrailer = "x-yuzu-retry-after-ms";

/// The value of kRetryAfterTrailer in whole seconds, rounded up and at most the cap. Nothing for
/// a value that is not a positive decimal number: the agent then waits as if no hint came.
inline std::optional<int> parse_retry_after_secs(std::string_view value) noexcept {
    std::uint64_t ms = 0;
    const char* const end = value.data() + value.size();
    const auto [ptr, ec] = std::from_chars(value.data(), end, ms);
    if (ptr == end && ec == std::errc::result_out_of_range)
        return kMaxReconnectDelaySecs;
    if (ptr != end || ec != std::errc{} || ms == 0)
        return std::nullopt;
    constexpr std::uint64_t kCapMs = std::uint64_t{kMaxReconnectDelaySecs} * 1000;
    return static_cast<int>((std::min(ms, kCapMs) + 999) / 1000);
}

/// The least spread of hinted_delay(): a gateway can give one hint to thousands of agents within a
/// second, and the first own delay (1..3 s) spreads no less.
inline constexpr int kMinHintSpreadSecs = 3;

/// The wait after a refusal that asked for `hint_secs`: never shorter than the agent's own
/// `own_delay` or than the hint, with a spread of up to a tenth (at least kMinHintSpreadSecs)
/// above the hint so that agents given the same hint do not return together. Never above the cap,
/// so a hint at the cap has no spread.
/// `uniform_in` is as for ReconnectBackoff::next().
template <class UniformIn>
int hinted_delay(int own_delay, int hint_secs, UniformIn&& uniform_in) {
    const int spread = std::max(kMinHintSpreadSecs, hint_secs / 10);
    const int extra = std::clamp(static_cast<int>(uniform_in(0, spread)), 0, spread);
    return std::min(std::max(own_delay, hint_secs + extra), kMaxReconnectDelaySecs);
}

/// Words that seed the agent's reconnect random engine, and whether they are the degraded
/// kind.
struct ReconnectSeed {
    std::array<std::uint32_t, 4> words{};
    bool degraded = false; ///< true when `entropy` failed and `fallback` supplied the words
};

/// Builds the seed words. `entropy()` is the OS source (it may THROW, as
/// std::random_device does when no entropy source can be opened); if it does, every word
/// comes from `fallback()` instead and `degraded` is set, so a failed entropy source costs
/// the agent seed quality (a weak seed is fine for jitter, which is not a secret) and never
/// a std::terminate on a path that has no handler. `fallback` must not throw and should
/// return a different value per call and per process (clocks, a thread id, a counter), never
/// a constant, or agents cloned from one image would share a sequence.
template <class Entropy, class Fallback>
ReconnectSeed reconnect_seed(Entropy&& entropy, Fallback&& fallback) {
    ReconnectSeed seed;
    try {
        for (auto& w : seed.words)
            w = static_cast<std::uint32_t>(entropy());
    } catch (...) {
        seed.degraded = true;
        for (auto& w : seed.words)
            w = static_cast<std::uint32_t>(fallback());
    }
    return seed;
}

} // namespace yuzu::agent
