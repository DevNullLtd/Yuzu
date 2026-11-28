/**
 * device_load_read.cpp -- read_device_load() (device_load_read.hpp): the bounded shell, with its own
 * single-flight slot, around the per-OS glue over the existing core readers and derivations. Each signal is
 * acquired, derived and re-baselined inside its own detail::contained call, except on Windows, where processor,
 * memory and disk share one counter read and one call. A rate signal moves its previous counters out before
 * acquiring, so a failed or throwing read leaves that signal's baseline at its default and the next reading
 * starts a fresh delta.
 */

#include "device_load_read.hpp"

#include "win_bounded_run.hpp"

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

// Process-wide: one reading in flight.
SingleFlightSlot& g_load_slot = win::detail::new_slot();

std::atomic<detail::DeviceLoadFn> g_test_reading{nullptr};

} // namespace

namespace detail {

void set_device_load_for_test(DeviceLoadFn fn, bool enable) noexcept {
    g_test_reading.store(enable ? fn : nullptr);
}

} // namespace detail

namespace {

yuzu::shared::DeviceLoadReading read_raw(DeviceLoadBaseline& baseline) noexcept {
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

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

DeviceLoadRead read_device_load(const DeviceLoadBaseline& previous, std::chrono::milliseconds deadline) {
    // By value only: after the caller returns, the worker touches nothing but its own copies and the slot.
    return win::detail::run_bounded_read<DeviceLoadRead>(
        g_load_slot, deadline, "device_load", [baseline = previous, fn = g_test_reading.load()]() mutable {
            DeviceLoadRead out;
            out.reading = fn ? fn(baseline) : read_raw(baseline);
            out.baseline = baseline;
            return out;
        });
}

} // namespace yuzu::agent
