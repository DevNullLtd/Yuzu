#pragma once

/// @file clock_suspend_inclusive.hpp
/// A monotonic clock that keeps counting while the system sleeps, used by the
/// clock-jump detector (clock_offset.hpp) so a resume from sleep is not
/// mistaken for a wall-clock step. `std::chrono::steady_clock` does not
/// guarantee this on every platform, so each OS names its clock explicitly:
///
///  - Linux:   clock_gettime(CLOCK_BOOTTIME), "identical to CLOCK_MONOTONIC,
///             except that it also includes any time that the system is
///             suspended" (clock_gettime(2)).
///  - macOS:   clock_gettime(CLOCK_MONOTONIC), which "will continue to
///             increment while the system is asleep" (Darwin clock_gettime(3));
///             CLOCK_UPTIME_RAW is the one that stops during sleep.
///  - Windows: GetTickCount64. Microsoft's "Interrupt Time" page: "To retrieve
///             elapsed time that accounts for sleep or hibernation, use the
///             GetTickCount or GetTickCount64 function". Its resolution
///             (typically 10-16 ms) is far finer than the 1 s jump threshold.

#include <cstdint>
#include <optional>

#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::clockoff {

/// Milliseconds on the suspend-inclusive monotonic clock, from an arbitrary
/// origin. nullopt if the clock cannot be read on this platform.
YUZU_EXPORT std::optional<std::int64_t> suspend_inclusive_now_ms() noexcept;

/// Whether that clock runs at the uncorrected hardware rate while the time
/// service corrects the wall clock, so the two drift apart between readings.
/// True only for Windows (GetTickCount64). On Linux and macOS the time service
/// slews both clocks together (measured on macOS under an active kernel
/// frequency correction of -2.7 ppm: CLOCK_MONOTONIC tracked CLOCK_REALTIME to
/// 0.000 ppm while CLOCK_MONOTONIC_RAW drifted -2.74 ppm), so the jump
/// detector needs no drift allowance and must not have one: it would hide
/// real steps over long intervals.
#if defined(_WIN32)
inline constexpr bool kSuspendInclusiveClockDrifts = true;
#else
inline constexpr bool kSuspendInclusiveClockDrifts = false;
#endif

} // namespace yuzu::agent::clockoff
