/**
 * test_clock_offset.cpp — the heartbeat clock-offset estimator and jump
 * detector (pure, fed made-up readings, so nothing here depends on real time),
 * plus a smoke test of the platform's sleep-inclusive monotonic clock.
 */
#include "clock_offset.hpp"
#include "clock_suspend_inclusive.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <limits>
#include <string_view>

using namespace yuzu::agent::clockoff;

namespace {
constexpr std::int64_t kMax = std::numeric_limits<std::int64_t>::max();
constexpr std::int64_t kMin = std::numeric_limits<std::int64_t>::min();

ClockSample sample(std::int64_t offset, std::int64_t rtt, std::int64_t at) {
    return ClockSample{offset, rtt / 2 + 1, rtt, at};
}
} // namespace

TEST_CASE("clock tag keys are stable", "[clock_offset]") {
    // The server parses by these names; changing one silently drops the signal.
    STATIC_CHECK(std::string_view(kClockTagOffsetMs) == "yuzu.clock_offset_ms");
    STATIC_CHECK(std::string_view(kClockTagUncertMs) == "yuzu.clock_uncert_ms");
    STATIC_CHECK(std::string_view(kClockTagJumps) == "yuzu.clock_jumps");
    STATIC_CHECK(std::string_view(kClockTagLastJumpMs) == "yuzu.clock_last_jump_ms");
}

TEST_CASE("make_sample: offset sign and uncertainty", "[clock_offset]") {
    SECTION("agent ahead of responder is positive") {
        // Sent at 10'000, 100 ms round trip, responder stamped 9'050 at the midpoint.
        const auto s = make_sample(10'000, 100, 9'050, 5);
        REQUIRE(s);
        CHECK(s->offset_ms == 1'000);
        CHECK(s->uncertainty_ms == 51);
        CHECK(s->rtt_ms == 100);
        CHECK(s->taken_mono_ms == 5);
    }
    SECTION("agent behind responder is negative") {
        const auto s = make_sample(10'000, 40, 12'020, 0);
        REQUIRE(s);
        CHECK(s->offset_ms == -2'000);
        CHECK(s->uncertainty_ms == 21);
    }
    SECTION("zero round trip still carries one millisecond of uncertainty") {
        const auto s = make_sample(500, 0, 500, 0);
        REQUIRE(s);
        CHECK(s->offset_ms == 0);
        CHECK(s->uncertainty_ms == 1);
    }
}

TEST_CASE("make_sample: unusable exchanges are rejected", "[clock_offset]") {
    CHECK_FALSE(make_sample(10'000, 50, 0, 0));   // responder sent no time
    CHECK_FALSE(make_sample(10'000, 50, -5, 0));  // nonsense responder time
    CHECK_FALSE(make_sample(10'000, -1, 9'000, 0)); // negative round trip
    CHECK_FALSE(make_sample(10'000, kClockMaxRttMs + 1, 9'000, 0));
    CHECK(make_sample(10'000, kClockMaxRttMs, 9'000, 0)); // the limit itself is usable
}

TEST_CASE("make_sample: overflow is rejected, not undefined", "[clock_offset]") {
    CHECK_FALSE(make_sample(kMax, 100, 1, 0));    // t1 + rtt/2 overflows
    CHECK_FALSE(make_sample(kMin, 0, kMax, 0));   // t1 - ts overflows
    const auto ok = make_sample(kMax - 50, 100, 1, 0);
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
    CHECK(e->uncertainty_ms == 16);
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

TEST_CASE("estimator: a sample stamped after 'now' is dropped", "[clock_offset]") {
    ClockOffsetEstimator est;
    est.add(sample(1, 5, 1'000));
    CHECK_FALSE(est.estimate(500));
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
    CHECK_FALSE(d.observe(1'060'005, 60'000)); // a few ms of slewing is not a jump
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

TEST_CASE("jump detector: the threshold itself is not a jump", "[clock_offset]") {
    ClockJumpDetector d;
    (void)d.observe(0, 0);
    CHECK_FALSE(d.observe(30'000 + kClockJumpThresholdMs, 30'000));
    CHECK(d.observe(60'000 + kClockJumpThresholdMs + kClockJumpThresholdMs + 1, 60'000));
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
    CHECK_FALSE(d.observe(kMax, 0)); // delta overflows: ignored, re-baselined
    CHECK_FALSE(d.observe(kMax, 0));
}

TEST_CASE("suspend-inclusive clock reads and does not go backwards", "[clock_offset]") {
    const auto a = suspend_inclusive_now_ms();
    const auto b = suspend_inclusive_now_ms();
    REQUIRE(a);
    REQUIRE(b);
    CHECK(*a >= 0);
    CHECK(*b >= *a);
}
