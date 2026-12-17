/**
 * test_clock_offset.cpp — the heartbeat clock-offset estimator and jump
 * detector (pure, fed made-up readings, so nothing here depends on real time),
 * plus a smoke test of the platform's sleep-inclusive monotonic clock.
 */
#include "clock_offset.hpp"
#include "clock_suspend_inclusive.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <limits>
#include <string_view>

using namespace yuzu::agent::clockoff;

namespace {
constexpr std::int64_t kMax = std::numeric_limits<std::int64_t>::max();
constexpr std::int64_t kMin = std::numeric_limits<std::int64_t>::min();

ClockSample sample(std::int64_t offset, std::int64_t rtt, std::int64_t at) {
    return ClockSample{offset, (rtt + 1) / 2 + kClockRoundingMs, rtt, at};
}
} // namespace

TEST_CASE("clock tag keys are stable", "[clock_offset]") {
    // Wire names: a server reader (ADR-0076 PR 2) will match on them, so renaming
    // one would silently drop the signal.
    STATIC_CHECK(std::string_view(kClockTagOffsetMs) == "yuzu.clock_offset_ms");
    STATIC_CHECK(std::string_view(kClockTagUncertMs) == "yuzu.clock_uncert_ms");
    STATIC_CHECK(std::string_view(kClockTagJumps) == "yuzu.clock_jumps");
    STATIC_CHECK(std::string_view(kClockTagLastJumpMs) == "yuzu.clock_last_jump_ms");
}

TEST_CASE("make_sample: offset sign and uncertainty", "[clock_offset]") {
    SECTION("agent ahead of responder is positive") {
        // Sent at 10'000, 100 ms round trip, responder stamped 9'050 at the midpoint.
        const auto s = make_sample(10'000, 100, 100, 9'050, 5);
        REQUIRE(s);
        CHECK(s->offset_ms == 1'000);
        CHECK(s->uncertainty_ms == 52);
        CHECK(s->rtt_ms == 100);
        CHECK(s->taken_mono_ms == 5);
    }
    SECTION("agent behind responder is negative") {
        const auto s = make_sample(10'000, 40, 40, 12'020, 0);
        REQUIRE(s);
        CHECK(s->offset_ms == -2'000);
        CHECK(s->uncertainty_ms == 22);
    }
    SECTION("zero round trip still carries the rounding allowance") {
        const auto s = make_sample(500, 0, 0, 500, 0);
        REQUIRE(s);
        CHECK(s->offset_ms == 0);
        CHECK(s->uncertainty_ms == kClockRoundingMs);
    }
    SECTION("an odd round trip rounds its half up") {
        const auto s = make_sample(500, 1, 1, 500, 0);
        REQUIRE(s);
        CHECK(s->uncertainty_ms == 1 + kClockRoundingMs);
    }
}

TEST_CASE("make_sample: unusable exchanges are rejected", "[clock_offset]") {
    CHECK_FALSE(make_sample(10'000, 50, 50, 0, 0));   // responder sent no time
    CHECK_FALSE(make_sample(10'000, 50, 50, -5, 0));  // nonsense responder time
    CHECK_FALSE(make_sample(10'000, -1, -1, 9'000, 0)); // negative round trip
    CHECK_FALSE(make_sample(10'000, kClockMaxRttMs + 1, kClockMaxRttMs + 1, 9'000, 0));
    CHECK(make_sample(10'000, kClockMaxRttMs, kClockMaxRttMs, 9'000, 0)); // the limit is usable
}

TEST_CASE("make_sample: a sleep during the call discards the exchange", "[clock_offset]") {
    // The steady clock stops in sleep on Linux, so a call that spanned
    // a sleep shows a short steady round trip and a long sleep-inclusive one.
    const auto kept = make_sample(10'000, 20, 20 + kClockMaxSuspendGapMs, 9'990, 0); // the limit
    REQUIRE(kept);
    // The hidden sleep is added whole: a sleep before the request left moves the responder's
    // stamp by all of it, not half.
    CHECK(kept->uncertainty_ms == (20 + 1) / 2 + kClockMaxSuspendGapMs + kClockRoundingMs);
    CHECK(kept->rtt_ms == 20); // selection still uses the steady round trip
    CHECK_FALSE(make_sample(10'000, 20, 20 + kClockMaxSuspendGapMs + 1, 9'990, 0));
    CHECK_FALSE(make_sample(10'000, 20, 20 + 3'600'000, 9'990, 0)); // an hour asleep
    // The sleep-inclusive clock's coarser tick can read a little shorter: kept.
    CHECK(make_sample(10'000, 20, 5, 9'990, 0));
    // A nonsense difference that would overflow is discarded, not undefined.
    CHECK_FALSE(make_sample(10'000, 20, kMin, 9'990, 0));
}

TEST_CASE("make_sample: overflow is rejected, not undefined", "[clock_offset]") {
    CHECK_FALSE(make_sample(kMax, 100, 100, 1, 0));    // t1 + rtt/2 overflows
    CHECK_FALSE(make_sample(kMin, 0, 0, kMax, 0));     // t1 - ts overflows
    const auto ok = make_sample(kMax - 50, 100, 100, 1, 0);
    REQUIRE(ok);
    CHECK(ok->offset_ms == kMax - 1);
}

TEST_CASE("estimator: empty and single sample", "[clock_offset]") {
    ClockOffsetEstimator est;
    CHECK_FALSE(est.estimate(0));
    est.add(sample(250, 30, 0));
    const auto e = est.estimate(0);
    REQUIRE(e);
    CHECK(e->offset_ms == 250);
    CHECK(e->uncertainty_ms == 15 + kClockRoundingMs);
}

TEST_CASE("estimator: shortest round trip wins, ties go to the newest", "[clock_offset]") {
    ClockOffsetEstimator est;
    est.add(sample(100, 80, 0));
    est.add(sample(200, 20, 1));
    est.add(sample(300, 60, 2));
    REQUIRE(est.estimate(3));
    CHECK(est.estimate(3)->offset_ms == 200);

    est.add(sample(400, 20, 4)); // ties with the 20 ms sample, newer
    CHECK(est.estimate(5)->offset_ms == 400);
}

TEST_CASE("estimator: window holds the last eight samples", "[clock_offset]") {
    ClockOffsetEstimator est;
    est.add(sample(-7, 1, 0)); // fastest, but will be evicted
    for (std::int64_t i = 1; i <= static_cast<std::int64_t>(kClockWindowSize); ++i)
        est.add(sample(i, 10 + i, i));
    CHECK(est.size() == kClockWindowSize);
    const auto e = est.estimate(10);
    REQUIRE(e);
    CHECK(e->offset_ms == 1); // rtt 11 is now the fastest left
}

TEST_CASE("estimator: samples expire by age", "[clock_offset]") {
    ClockOffsetEstimator est;
    est.add(sample(111, 5, 0));
    est.add(sample(222, 50, kClockMaxSampleAgeMs));
    // At exactly the age limit the old sample is still kept.
    CHECK(est.estimate(kClockMaxSampleAgeMs)->offset_ms == 111);
    // One millisecond later it expires and the slower, younger one is used.
    CHECK(est.estimate(kClockMaxSampleAgeMs + 1)->offset_ms == 222);
    CHECK(est.size() == 1);
    // Everything expired: absent, never zero.
    CHECK_FALSE(est.estimate(3 * kClockMaxSampleAgeMs));
    CHECK(est.size() == 0);
}

TEST_CASE("estimator: the age limit follows a long heartbeat interval", "[clock_offset]") {
    using std::chrono::seconds;
    CHECK(max_sample_age_ms(seconds{30}) == kClockMaxSampleAgeMs);
    CHECK(max_sample_age_ms(seconds{300}) == kClockMaxSampleAgeMs);
    CHECK(max_sample_age_ms(seconds{3'600}) == 7'200'000);
    // Nonsense intervals: no overflow either way.
    CHECK(max_sample_age_ms(seconds{0}) == kClockMaxSampleAgeMs);
    CHECK(max_sample_age_ms(seconds{-5}) == kClockMaxSampleAgeMs);
    CHECK(max_sample_age_ms(seconds{std::numeric_limits<seconds::rep>::min()}) ==
          kClockMaxSampleAgeMs);
    CHECK(max_sample_age_ms(seconds{std::numeric_limits<seconds::rep>::max()}) == kMax);

    // At a one-hour interval the previous beat's sample is still reported.
    ClockOffsetEstimator est{max_sample_age_ms(seconds{3'600})};
    est.add(sample(42, 10, 0));
    const auto e = est.estimate(3'600'000 + 500);
    REQUIRE(e);
    CHECK(e->offset_ms == 42);
    // The default limit would have expired it.
    ClockOffsetEstimator fixed;
    fixed.add(sample(42, 10, 0));
    CHECK_FALSE(fixed.estimate(3'600'000 + 500));
}

TEST_CASE("estimator: a sample stamped after 'now' is dropped", "[clock_offset]") {
    ClockOffsetEstimator est;
    est.add(sample(1, 5, 1'000));
    CHECK_FALSE(est.estimate(500));
}

TEST_CASE("estimator: an age that would overflow drops the sample", "[clock_offset]") {
    ClockOffsetEstimator est;
    est.add(sample(1, 5, kMin));
    CHECK_FALSE(est.estimate(kMax));
    CHECK(est.size() == 0);
}

TEST_CASE("estimator: flush empties the window", "[clock_offset]") {
    ClockOffsetEstimator est;
    est.add(sample(1, 5, 0));
    est.add(sample(2, 6, 0));
    est.flush();
    CHECK(est.size() == 0);
    CHECK_FALSE(est.estimate(0));
}

TEST_CASE("jump detector: steady clocks report nothing", "[clock_offset]") {
    ClockJumpDetector d;
    CHECK_FALSE(d.observe(1'000'000, 0)); // baseline only
    CHECK_FALSE(d.observe(1'030'000, 30'000));
    CHECK_FALSE(d.observe(1'060'005, 60'000)); // a few ms of slewing is not a step
}

TEST_CASE("jump detector: a step below the jump threshold is still reported for a flush",
          "[clock_offset]") {
    // ntpd steps corrections above 128 ms: the window must not keep the old clock's samples.
    ClockJumpDetector d;
    (void)d.observe(0, 0);
    const auto step = d.observe(30'000 + 900, 30'000);
    REQUIRE(step);
    CHECK(*step == 900);
    CHECK_FALSE(is_reported_jump(*step)); // flushed, not counted as a jump
    // The flush threshold is not a step; one more millisecond is.
    CHECK_FALSE(d.observe(60'900 + kClockFlushThresholdMs, 60'000));
    CHECK(d.observe(90'900 + 2 * kClockFlushThresholdMs + 1, 90'000));
}

TEST_CASE("jump detector: the drift allowance grows with the time between readings",
          "[clock_offset]") {
    // Windows: GetTickCount64 is not disciplined, so over an hour it drifts from a corrected
    // wall clock by the crystal error. 100 ppm of an hour is 360 ms on top of the 100 ms.
    constexpr std::int64_t kHour = 3'600'000;
    ClockJumpDetector d{true}; // as built on Windows (kSuspendInclusiveClockDrifts)
    (void)d.observe(0, 0);
    CHECK_FALSE(d.observe(kHour + 300, kHour)); // 83 ppm of drift: not a step
    CHECK_FALSE(d.observe(2 * kHour + 300 + 460, 2 * kHour)); // at the limit
    const auto step = d.observe(3 * kHour + 760 + 461, 3 * kHour);
    REQUIRE(step);
    CHECK(*step == 461);
}

TEST_CASE("jump detector: without the drift allowance a sub-second step is seen at any interval",
          "[clock_offset]") {
    // Linux and macOS slew both clocks together, so they get no allowance: a 450 ms step over a
    // one-hour interval must still flush, or the old offset would be reported for hours.
    constexpr std::int64_t kHour = 3'600'000;
    ClockJumpDetector d; // as built on Linux and macOS
    (void)d.observe(0, 0);
    const auto step = d.observe(kHour + 450, kHour);
    REQUIRE(step);
    CHECK(*step == 450);
#if defined(_WIN32)
    STATIC_CHECK(kSuspendInclusiveClockDrifts);
#else
    STATIC_CHECK_FALSE(kSuspendInclusiveClockDrifts);
#endif
}

TEST_CASE("jump detector: opposite steps around one call are each seen", "[clock_offset]") {
    // Readings at the tag build, just before the RPC and just after it: a +500 ms step before
    // the call and a -500 ms step after it would cancel over the whole interval.
    ClockJumpDetector d;
    (void)d.observe(1'000'000, 0);                  // tag build
    const auto before = d.observe(1'000'010 + 500, 10); // just before the RPC
    REQUIRE(before);
    CHECK(*before == 500);
    const auto after = d.observe(1'000'050, 50); // just after the RPC, stepped back
    REQUIRE(after);
    CHECK(*after == -500);
}

TEST_CASE("jump detector: forward and backward steps", "[clock_offset]") {
    ClockJumpDetector d;
    (void)d.observe(1'000'000, 0);
    const auto fwd = d.observe(1'030'000 + 5'000, 30'000);
    REQUIRE(fwd);
    CHECK(*fwd == 5'000);
    const auto back = d.observe(1'065'000 - 120'000, 60'000);
    REQUIRE(back);
    CHECK(*back == -120'000);
}

TEST_CASE("jump detector: the reporting threshold in both directions", "[clock_offset]") {
    CHECK_FALSE(is_reported_jump(kClockJumpThresholdMs));
    CHECK(is_reported_jump(kClockJumpThresholdMs + 1));
    CHECK_FALSE(is_reported_jump(-kClockJumpThresholdMs));
    CHECK(is_reported_jump(-kClockJumpThresholdMs - 1));
    CHECK_FALSE(is_reported_jump(0));
}

TEST_CASE("jump detector: the flush threshold backwards", "[clock_offset]") {
    ClockJumpDetector d;
    (void)d.observe(100'000, 0);
    CHECK_FALSE(d.observe(100'000 + 30'000 - kClockFlushThresholdMs, 30'000));
    const auto back = d.observe(100'000 + 60'000 - 2 * kClockFlushThresholdMs - 1, 60'000);
    REQUIRE(back);
    CHECK(*back == -kClockFlushThresholdMs - 1);
}

TEST_CASE("jump detector: sleep advances both clocks and is not a jump", "[clock_offset]") {
    ClockJumpDetector d;
    (void)d.observe(1'000'000, 0);
    constexpr std::int64_t kEightHours = 8LL * 60 * 60 * 1000;
    CHECK_FALSE(d.observe(1'000'000 + kEightHours, kEightHours));
}

TEST_CASE("jump detector: extreme readings do not overflow", "[clock_offset]") {
    ClockJumpDetector d;
    (void)d.observe(kMin, 0);
    CHECK_FALSE(d.observe(kMax, 0)); // wall delta overflows: ignored, re-baselined
    CHECK_FALSE(d.observe(kMax, 0));

    ClockJumpDetector m;
    (void)m.observe(0, kMin);
    CHECK_FALSE(m.observe(0, kMax)); // monotonic delta overflows

    ClockJumpDetector x;
    (void)x.observe(0, 0);
    CHECK_FALSE(x.observe(kMax, kMin + 1)); // each delta fits, their difference overflows
}

TEST_CASE("suspend-inclusive clock reads and does not go backwards", "[clock_offset]") {
    const auto a = suspend_inclusive_now_ms();
    const auto b = suspend_inclusive_now_ms();
    REQUIRE(a);
    REQUIRE(b);
    CHECK(*a >= 0);
    CHECK(*b >= *a);
}
