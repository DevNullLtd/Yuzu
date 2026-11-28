#pragma once

/**
 * device_load_read.hpp -- agent core's one device load reading: processor, disk response, memory and battery, as
 * the neutral yuzu::shared::DeviceLoadReading. It stands on the existing per-OS readers and their own
 * derivations (dex_perf_breach.hpp, dex_macos_perf.hpp, dex_linux_proc.hpp, battery_read.hpp) and adds no rate
 * arithmetic. Per OS: Windows processor busy, commit charge and disk time per operation; macOS processor busy,
 * 100 - kern.memorystatus_level and disk SERVICE time; Linux processor busy, 100 * (MemTotal - MemAvailable) /
 * MemTotal and disk time per operation over whole local disks. Windows processor busy is read only on a host with
 * one processor group: the counter behind it covers one group.
 *
 * ONE BOUNDED CALL PER READING (ADR-3008). The OS work blocks (syscalls, IOKit walk, /proc and sysfs reads,
 * disk ioctls), so it runs on an agent-core worker behind the single-flight driver, with a process-wide slot of
 * its own, and the caller gets its thread back within the deadline it passes. The caller owns the baseline the
 * processor and disk rates are taken against: it passes a copy, the worker reads against that copy and returns
 * the new one. A first reading on a fresh baseline has no rate (on Windows no memory either: its derivation
 * needs two readings).
 */

#include <device_load_reading.hpp>

#include <yuzu/agent/bounded_status.hpp> // types only: a plugin includes this header (ADR-3008 D5)
#include <yuzu/plugin.h>               // YUZU_EXPORT

#include "dex_perf_breach.hpp" // portable: the Windows counter sample and its pure derivation
#if defined(__APPLE__)
#include "dex_macos_perf.hpp"
#elif !defined(_WIN32)
#include "dex_linux_proc.hpp"
#endif

#include <chrono>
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

/// What one read answered. Unless `status` is Completed, `reading` has nothing readable and `baseline` is the
/// default one.
struct DeviceLoadRead {
    BoundedStatus status = BoundedStatus::Rejected;
    yuzu::shared::DeviceLoadReading reading;
    DeviceLoadBaseline baseline;
};

/// A healthy reading takes milliseconds; this bounds an OS call that does not return. file_search_shell.cpp
/// asserts it against the slice grace.
inline constexpr std::chrono::milliseconds kDeviceLoadDeadline{1000};

/// One reading against `previous`, waiting at most `deadline`. A signal whose acquisition fails or throws is
/// unreadable, and only that one, except that on Windows processor, memory and disk come from one counter read
/// and a throw there, or a failed comparison with the previous read, leaves all three unreadable.
[[nodiscard]] YUZU_EXPORT DeviceLoadRead read_device_load(const DeviceLoadBaseline& previous,
                                                          std::chrono::milliseconds deadline);

/// What a caller keeps of one read: a read that did not complete is every signal unreadable and leaves the
/// caller's baseline as it was, so a caller whose baseline is still default gets no rate from its next completed
/// reading either.
[[nodiscard]] inline yuzu::shared::DeviceLoadReading keep_load_read(DeviceLoadBaseline& baseline,
                                                                    const DeviceLoadRead& read) noexcept {
    if (read.status != BoundedStatus::Completed)
        return {};
    baseline = read.baseline;
    return read.reading;
}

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

/// PURE: one derived Windows counter sample as the reading's processor, disk and memory figures (no battery).
/// GetSystemTimes covers only the calling thread's processor group, so with more than one active group the
/// processor figure stays unread; memory and disk cover the whole device.
[[nodiscard]] inline yuzu::shared::DeviceLoadReading windows_load_reading(const win::PerfBreachSample& s,
                                                                          unsigned processor_groups) noexcept {
    yuzu::shared::DeviceLoadReading r;
    if (s.valid && processor_groups <= 1)
        r.cpu_pct = s.cpu_pct;
    if (s.valid && s.disk_valid)
        r.disk_ms = s.disk_lat_ms;
    if (s.commit_valid)
        r.memory_pct = s.commit_pct;
    return r;
}

using DeviceLoadFn = yuzu::shared::DeviceLoadReading (*)(DeviceLoadBaseline&);

/// TEST SEAM: `enable=true` makes the bounded worker run `fn(baseline)` in place of the OS reads, on agent
/// core's worker thread, against the worker's own copy of the baseline (a null `fn` leaves the real reader);
/// `enable=false` restores the real reader. Test-only, never reachable by an operator. Callers MUST restore
/// (`enable=false`) before the test ends, or a later test observes the substituted reading. The installed
/// function must not throw and must touch only state that outlives the worker; a test that blocks one must
/// release it and wait for the slot to recover before it ends.
YUZU_EXPORT void set_device_load_for_test(DeviceLoadFn fn, bool enable) noexcept;

} // namespace detail

} // namespace yuzu::agent
