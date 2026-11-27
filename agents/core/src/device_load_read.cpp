/**
 * device_load_read.cpp -- the per-OS glue of read_device_load() (device_load_read.hpp) over the existing core
 * readers and derivations. Each signal is acquired, derived and re-baselined inside its own detail::contained
 * call, except on Windows, where processor, memory and disk share one counter read and one call. A rate signal
 * moves its previous counters out before acquiring, so a failed or throwing read leaves that signal's baseline at
 * its default and the next reading starts a fresh delta.
 */

#include "device_load_read.hpp"

#include <yuzu/agent/battery_read.hpp>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h> // GetActiveProcessorGroupCount
#endif

#include <atomic>
#include <optional>
#include <utility>

namespace yuzu::agent {

namespace {

std::atomic<detail::DeviceLoadFn> g_test_reading{nullptr};

} // namespace

namespace detail {

void set_device_load_for_test(DeviceLoadFn fn, bool enable) noexcept {
    g_test_reading.store(enable ? fn : nullptr);
}

} // namespace detail

yuzu::shared::DeviceLoadReading read_device_load(DeviceLoadBaseline& baseline) noexcept {
    if (const auto fn = g_test_reading.load())
        return fn(baseline);

    yuzu::shared::DeviceLoadReading out;

#if defined(_WIN32)
    // One acquisition: processor, commit charge and disk come from the same counter read.
    out = detail::contained<yuzu::shared::DeviceLoadReading>([&baseline] {
        const win::PerfBreachCounters prev = std::exchange(baseline.counters, {});
        baseline.counters = win::read_perf_breach_counters();
        return detail::windows_load_reading(win::derive_breach_sample(prev, baseline.counters),
                                            ::GetActiveProcessorGroupCount());
    });
#elif defined(__APPLE__)
    using Value = std::optional<double>;
    out.cpu_pct = detail::contained<Value>([&baseline] {
        const macos::CpuTicks prev = std::exchange(baseline.cpu, {});
        baseline.cpu = macos::read_cpu_ticks();
        return macos::cpu_busy_pct(prev, baseline.cpu);
    });
    out.disk_ms = detail::contained<Value>([&baseline] {
        const macos::DiskTotals prev = std::exchange(baseline.disk, {});
        baseline.disk = macos::read_disk_totals();
        return macos::disk_await_ms(prev, baseline.disk);
    });
    out.memory_pct = detail::contained<Value>(
        [] { return macos::read_memorystatus_level().transform(macos::memory_pressure_pct); });
#else
    using Value = std::optional<double>;
    out.cpu_pct = detail::contained<Value>([&baseline] {
        const lnx::CpuJiffies prev = std::exchange(baseline.cpu, {});
        if (const auto text = lnx::read_proc_file("/proc/stat"))
            baseline.cpu = lnx::parse_proc_stat(*text);
        return lnx::cpu_busy_pct(prev, baseline.cpu);
    });
    out.disk_ms = detail::contained<Value>([&baseline] {
        const lnx::DiskIoTotals prev = std::exchange(baseline.disk, {});
        if (const auto text = lnx::read_proc_file("/proc/diskstats"))
            baseline.disk = lnx::parse_diskstats(*text);
        return lnx::disk_await_ms(prev, baseline.disk);
    });
    out.memory_pct = detail::contained<Value>(
        [] { return lnx::read_proc_file("/proc/meminfo").and_then(lnx::parse_mem_used_pct); });
#endif

    out.battery = detail::contained<yuzu::shared::BatteryPower>(
        [] { return yuzu::shared::battery_power(read_battery()); });
    return out;
}

} // namespace yuzu::agent
