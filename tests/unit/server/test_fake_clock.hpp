#pragma once
// Test helper: a frozen, advanceable clock for RateLimiter's injectable `NowFn`. Refill and
// staleness never depend on real time, so a descheduled test thread cannot flip a count.

#include "rate_limiter.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>

namespace yuzu::test {

struct FakeClock {
    std::atomic<std::int64_t> ns{1'000'000'000'000};
    yuzu::server::RateLimiter::NowFn fn() {
        return [this] {
            return yuzu::server::RateLimiter::Clock::time_point(std::chrono::nanoseconds(ns.load()));
        };
    }
    void advance(std::chrono::seconds s) {
        ns += std::chrono::duration_cast<std::chrono::nanoseconds>(s).count();
    }
};

} // namespace yuzu::test
