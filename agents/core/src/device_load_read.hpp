#pragma once

/**
 * device_load_read.hpp -- agent core's one device load reading: processor, disk response, memory and battery, as
 * the neutral yuzu::shared::DeviceLoadReading. It stands on the existing per-OS readers and their own
 * derivations (dex_perf_breach.hpp, dex_macos_perf.hpp, dex_linux_proc.hpp, battery_read.hpp) and adds no rate
 * arithmetic. Per OS: Windows processor busy, commit charge and disk time per operation; macOS processor busy,
 * 100 - kern.memorystatus_level and disk SERVICE time; Linux processor busy, 100 * (MemTotal - MemAvailable) /
 * MemTotal and disk time per operation over whole local disks.
 *
 * Core keeps no state: the caller owns the baseline the processor and disk rates are taken against, so a first
 * reading on a fresh baseline has no rate (on Windows no memory either: its derivation needs two readings).
 * Blocking OS work (syscalls, IOKit walk, /proc and sysfs reads, disk ioctls); no deadline of its own.
 */

#include <device_load_reading.hpp>

#include <yuzu/plugin.h> // YUZU_EXPORT

#if defined(_WIN32)
#include "dex_perf_breach.hpp"
#elif defined(__APPLE__)
#include "dex_macos_perf.hpp"
#else
#include "dex_linux_proc.hpp"
#endif

#include <utility>

namespace yuzu::agent {

/// The previous raw counters of ONE caller. Default = no baseline.
struct DeviceLoadBaseline {
#if defined(_WIN32)
    win::PerfBreachCounters counters{};
#elif defined(__APPLE__)
    macos::CpuTicks cpu{};
    macos::DiskTotals disk{};
#else
    lnx::CpuJiffies cpu{};
    lnx::DiskIoTotals disk{};
#endif
};

/// One reading, against and into `baseline`. Never throws: a signal whose acquisition fails or throws is
/// unreadable, and only that one.
[[nodiscard]] YUZU_EXPORT yuzu::shared::DeviceLoadReading read_device_load(DeviceLoadBaseline& baseline) noexcept;

namespace detail {

/// ONE signal's acquisition. A throw is THAT signal unreadable (a value-initialised std::optional<double> is
/// nullopt and a value-initialised BatteryPower is unreadable), never the whole reading.
template <typename T, typename F>
[[nodiscard]] T contained(F&& acquire) noexcept {
    try {
        return std::forward<F>(acquire)();
    } catch (...) {
        return T{};
    }
}

using DeviceLoadFn = yuzu::shared::DeviceLoadReading (*)(DeviceLoadBaseline&);

/// TEST SEAM: `enable=true` makes read_device_load return `fn(baseline)` (a null `fn` leaves the real reader);
/// `enable=false` restores the real reader. Test-only, never reachable by an operator. Callers MUST restore
/// (`enable=false`) before the test ends, or a later test observes the substituted reading. The installed
/// function must not throw.
YUZU_EXPORT void set_device_load_for_test(DeviceLoadFn fn, bool enable) noexcept;

} // namespace detail

} // namespace yuzu::agent
