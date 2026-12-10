#include "clock_suspend_inclusive.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <time.h> // POSIX clock_gettime, CLOCK_BOOTTIME (not guaranteed by <ctime>)
#endif

namespace yuzu::agent::clockoff {

std::optional<std::int64_t> suspend_inclusive_now_ms() noexcept {
#if defined(_WIN32)
    // Includes time spent in sleep and hibernation (see the header).
    return static_cast<std::int64_t>(GetTickCount64());
#elif defined(__linux__) || defined(__APPLE__)
#if defined(__linux__)
    constexpr clockid_t kClock = CLOCK_BOOTTIME;
#else
    constexpr clockid_t kClock = CLOCK_MONOTONIC;
#endif
    timespec ts{};
    if (clock_gettime(kClock, &ts) != 0)
        return std::nullopt;
    return static_cast<std::int64_t>(ts.tv_sec) * 1000 +
           static_cast<std::int64_t>(ts.tv_nsec) / 1000000;
#else
    return std::nullopt;
#endif
}

} // namespace yuzu::agent::clockoff
