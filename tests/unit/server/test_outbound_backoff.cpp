/**
 * test_outbound_backoff.cpp -- PR 1.7 (outbound REST engine): the retry delay
 * (outbound_backoff.hpp). Pure: no clock, no I/O; the random source is a fixed function.
 */
#include "outbound_backoff.hpp"

#include <catch2/catch_test_macros.hpp>

#include <climits>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;

namespace {

/// A random source that always answers the lowest value (0) or the highest (the ceiling).
const JitterFn kLow = [](std::int64_t) {
    return std::int64_t{0};
};
const JitterFn kHigh = [](std::int64_t ceiling) {
    return ceiling;
};

RetryAfter stated(std::chrono::seconds delay, bool beyond = false) {
    return RetryAfter{delay, 100s, beyond};
}

} // namespace

TEST_CASE("backoff: the ceiling doubles from the base and is held at the cap",
          "[outbound_backoff]") {
    CHECK(backoff_ceiling(1) == kBackoffBase);
    CHECK(backoff_ceiling(2) == kBackoffBase * 2);
    CHECK(backoff_ceiling(3) == kBackoffBase * 4);
    CHECK(backoff_ceiling(4) == 40s);
    // 5 * 2^7 = 640 is under the 900 s cap; 5 * 2^8 = 1280 is over it.
    CHECK(backoff_ceiling(8) == 640s);
    CHECK(backoff_ceiling(9) == kBackoffCap);
    CHECK(backoff_ceiling(10) == kBackoffCap);
}

TEST_CASE("backoff: no attempt number overflows or exceeds the cap", "[outbound_backoff]") {
    for (const int n : {0, -1, INT_MIN, 1, 2, 10, 20, 21, 63, 64, 65, 1000, INT_MAX}) {
        const auto c = backoff_ceiling(n);
        INFO("attempt " << n);
        CHECK(c >= kBackoffBase);
        CHECK(c <= kBackoffCap);
        CHECK(next_delay(n, std::nullopt, kHigh).seconds <= kBackoffCap);
    }
    CHECK(backoff_ceiling(0) == kBackoffBase);
    CHECK(backoff_ceiling(-5) == kBackoffBase);
    CHECK(backoff_ceiling(64) == kBackoffCap);
}

TEST_CASE("backoff: full jitter spans one second to the ceiling", "[outbound_backoff]") {
    // The lowest random value still waits one second; the highest waits the whole ceiling.
    CHECK(next_delay(1, std::nullopt, kLow).seconds == 1s);
    CHECK(next_delay(1, std::nullopt, kHigh).seconds == kBackoffBase);
    CHECK(next_delay(4, std::nullopt, kLow).seconds == 1s);
    CHECK(next_delay(4, std::nullopt, kHigh).seconds == 40s);
    CHECK(next_delay(30, std::nullopt, kHigh).seconds == kBackoffCap);
    // The random source is asked for the ceiling of this attempt.
    std::vector<std::int64_t> asked;
    const JitterFn spy = [&](std::int64_t c) {
        asked.push_back(c);
        return std::int64_t{3};
    };
    CHECK(next_delay(3, std::nullopt, spy).seconds == 3s);
    CHECK(asked == std::vector<std::int64_t>{20});
}

TEST_CASE("backoff: a random value outside 0..ceiling is held to that range",
          "[outbound_backoff]") {
    const JitterFn huge = [](std::int64_t) {
        return std::int64_t{INT64_MAX};
    };
    const JitterFn negative = [](std::int64_t) {
        return std::int64_t{-50};
    };
    CHECK(next_delay(1, std::nullopt, huge).seconds == kBackoffBase);
    CHECK(next_delay(1, std::nullopt, negative).seconds == 1s);
    CHECK(next_delay(12, std::nullopt, huge).seconds == kBackoffCap);
}

TEST_CASE("backoff: no random source means no jitter, the whole ceiling", "[outbound_backoff]") {
    CHECK(next_delay(1, std::nullopt, JitterFn{}).seconds == kBackoffBase);
    CHECK(next_delay(2, std::nullopt, JitterFn{}).seconds == kBackoffBase * 2);
}

TEST_CASE("backoff: Retry-After is a floor, never a ceiling", "[outbound_backoff]") {
    // Above the backoff: the vendor's wait wins, even above the cap.
    CHECK(next_delay(1, stated(120s), kLow).seconds == 120s);
    CHECK(next_delay(1, stated(120s), kHigh).seconds == 120s);
    CHECK(next_delay(1, stated(3600s), kHigh).seconds == 3600s);
    // Below the backoff: the backoff wins.
    CHECK(next_delay(4, stated(2s), kHigh).seconds == 40s);
    CHECK(next_delay(4, stated(2s), kLow).seconds == 2s);
    // Equal to a high jitter: either.
    CHECK(next_delay(2, stated(10s), kHigh).seconds == 10s);
    // A zero Retry-After does not lower anything.
    CHECK(next_delay(2, stated(0s), kHigh).seconds == 10s);
    CHECK(next_delay(2, stated(0s), kLow).seconds == 1s);
}

TEST_CASE("backoff: a stated delay saturated at 366 days is carried whole", "[outbound_backoff]") {
    const auto d = next_delay(1, stated(kMaxRetryAfterSaturation, true), kHigh);
    CHECK(d.seconds == kMaxRetryAfterSaturation);
    CHECK(d.beyond_horizon);
}

TEST_CASE("backoff: beyond_horizon is the reader's fact, passed through", "[outbound_backoff]") {
    CHECK_FALSE(next_delay(1, stated(60s, false), kHigh).beyond_horizon);
    CHECK(next_delay(1, stated(60s, true), kHigh).beyond_horizon);
    CHECK_FALSE(next_delay(1, std::nullopt, kHigh).beyond_horizon);
}

TEST_CASE("backoff: a request is ended, not waited for, past its horizon or its expiry",
          "[outbound_backoff]") {
    CHECK_FALSE(throttle_ends_request(stated(60s, false), false));
    CHECK(throttle_ends_request(stated(60s, true), false));
    CHECK(throttle_ends_request(stated(60s, false), true)); // already expired
    CHECK(throttle_ends_request(std::nullopt, true));       // throttled with no header, expired
    CHECK_FALSE(throttle_ends_request(std::nullopt, false));
    // At expiry the Retry-After reader states delay 0 and no "beyond": expiry decides.
    CHECK(throttle_ends_request(RetryAfter{0s, 0s, false}, true));
}

TEST_CASE("backoff: with no Retry-After the delay is exactly the jittered backoff",
          "[outbound_backoff]") {
    for (int n = 1; n <= 12; ++n) {
        const auto d = next_delay(n, std::nullopt, kHigh);
        INFO("attempt " << n);
        CHECK(d.seconds == backoff_ceiling(n));
        CHECK_FALSE(d.beyond_horizon);
    }
}
