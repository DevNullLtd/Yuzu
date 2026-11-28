/**
 * file_search_load.hpp -- the device load check of the on-demand file search: the limits, the per-signal
 * judgement of one reading, and the tracker one slice's worker runs it through. Pure: STL only; the reading and
 * the sleep are injected, and no clock, thread, lock or I/O lives here.
 *
 * FOUR SIGNALS: processor, disk response, memory and battery. Each is judged on its own, with hysteresis: it
 * turns busy at its busy limit and, once busy (latched), stays busy until it is past its clear limit. A signal
 * that cannot be read is named unchecked, never blocks a search and drops its latch; it never hides a signal
 * that can be read. No battery and external power are both clear. A reading agent core could not finish in its
 * time limit arrives here as one with nothing readable (agents/core/src/device_load_read.hpp) and follows the
 * same rules as any reading: judged, every signal is unchecked and every latch drops; as the first reading
 * before a slice it is the baseline (ONE SLICE, below) and is not judged.
 *
 * ONE SLICE. precheck() runs before any search work: a first reading that lacks a rate (processor or disk) is a
 * baseline only, so it waits precheck_window and judges a second one; a busy device refuses the slice. The pacer
 * (file_search_governor.hpp) then calls sample() every `interval`; yield_after busy readings in a row set
 * yield_due(), which ends the slice. There is no override.
 *
 * With no reader there is no load check: every call does nothing and the report says every signal unchecked.
 */
#pragma once

#include "device_load_reading.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::shared::file_search {

/// A set of signals.
using LoadSignals = std::uint8_t;
inline constexpr LoadSignals kLoadCpu = 1;
inline constexpr LoadSignals kLoadDisk = 2;
inline constexpr LoadSignals kLoadMemory = 4;
inline constexpr LoadSignals kLoadBattery = 8;
inline constexpr LoadSignals kLoadAll = 15;

/// The owner-ruled defaults, pending load testing. Every comparison uses a field of this struct.
struct LoadLimits {
    double cpu_busy_pct{90};
    double cpu_clear_pct{70};
    double disk_busy_ms{25};
    double disk_clear_ms{15};
    double memory_busy_pct{90};
    double memory_clear_pct{80};
    int battery_busy_pct{20};  // on battery power, busy UNDER this charge
    int battery_clear_pct{25}; // once busy, stays busy up to and including this charge
    std::chrono::milliseconds interval{2'000};
    unsigned yield_after{3}; // busy readings in a row that end a slice
    std::chrono::milliseconds busy_pause{1'000};
    // May not go below one second: a reader may stamp its readings in whole seconds (the Windows counters do),
    // and two readings with the same stamp give no rate.
    std::chrono::milliseconds precheck_window{1'000};
};

[[nodiscard]] inline bool valid(const LoadLimits& l) noexcept {
    return l.cpu_clear_pct <= l.cpu_busy_pct && l.disk_clear_ms <= l.disk_busy_ms &&
           l.memory_clear_pct <= l.memory_busy_pct && l.battery_busy_pct <= l.battery_clear_pct &&
           l.interval.count() > 0 && l.yield_after >= 1 && l.busy_pause.count() >= 0 &&
           l.precheck_window >= std::chrono::seconds{1};
}

struct LoadVerdict {
    LoadSignals busy{0};
    LoadSignals unchecked{0};
};

/// PURE: one reading against the limits; `latched` is the set that was busy at the previous judgement.
[[nodiscard]] inline LoadVerdict judge_load(LoadSignals latched, const DeviceLoadReading& r,
                                            const LoadLimits& l) noexcept {
    LoadVerdict v;
    const auto rate = [&](LoadSignals bit, const std::optional<double>& value, double busy_at, double clear_below) {
        if (!value)
            v.unchecked |= bit;
        else if (*value >= busy_at || ((latched & bit) != 0 && *value >= clear_below))
            v.busy |= bit;
    };
    rate(kLoadCpu, r.cpu_pct, l.cpu_busy_pct, l.cpu_clear_pct);
    rate(kLoadDisk, r.disk_ms, l.disk_busy_ms, l.disk_clear_ms);
    rate(kLoadMemory, r.memory_pct, l.memory_busy_pct, l.memory_clear_pct);

    const BatteryPower& b = r.battery;
    const bool on_battery = b.source == PowerSource::battery;
    if (b.source == PowerSource::unreadable || (on_battery && b.percent < 0))
        v.unchecked |= kLoadBattery;
    else if (on_battery && (b.percent < l.battery_busy_pct ||
                            ((latched & kLoadBattery) != 0 && b.percent <= l.battery_clear_pct)))
        v.busy |= kLoadBattery;
    return v;
}

/// "none", "all", or the names of the set in the order cpu, disk, memory, battery, joined by '+'.
[[nodiscard]] inline std::string load_signals_token(LoadSignals s) {
    if (s == 0)
        return "none";
    if (s == kLoadAll)
        return "all";
    constexpr std::array<const char*, 4> kNames{"cpu", "disk", "memory", "battery"};
    std::string out;
    for (std::size_t i = 0; i < kNames.size(); ++i) {
        if ((s & (1u << i)) == 0)
            continue;
        if (!out.empty())
            out += '+';
        out += kNames[i];
    }
    return out;
}

/// One reading for a log line; '-' is a value that could not be read.
[[nodiscard]] inline std::string load_reading_text(const DeviceLoadReading& r) {
    const auto number = [](const std::optional<double>& v) -> std::string {
        if (!v)
            return "-";
        return std::format("{:.1f}", *v);
    };
    std::string battery = "-";
    if (r.battery.source == PowerSource::no_battery)
        battery = "none";
    else if (r.battery.source == PowerSource::external)
        battery = "external";
    else if (r.battery.source == PowerSource::battery && r.battery.percent >= 0)
        battery = std::to_string(r.battery.percent);
    return "cpu=" + number(r.cpu_pct) + " disk_ms=" + number(r.disk_ms) + " memory=" + number(r.memory_pct) +
           " battery=" + battery;
}

/// One reading per call; the reader holds its own rate baseline.
using LoadReader = std::function<DeviceLoadReading()>;

/// What one slice's load check found.
struct LoadReport {
    bool refused{false}; // busy before the slice: nothing was searched
    bool yielded{false}; // busy for yield_after readings in a row during the slice
    LoadSignals busy{0};              // every signal judged busy at any reading of the slice
    LoadSignals unchecked{kLoadAll};  // every signal unreadable at any judged reading; all when none was judged
    LoadSignals latched{0};           // busy at the last judgement: what the next slice starts from
    LoadSignals last_busy{0};         // the verdict of the MOST RECENT reading judged busy
    DeviceLoadReading last_busy_reading{}; // and the values of that same reading
};

/// The agent log's text for a slice the load check refused, ended early or slowed: which of the three, the status
/// the slice answered with (a busy answer made no progress), then the signals and the values of the last reading
/// judged busy. Empty when no reading was busy.
[[nodiscard]] inline std::string load_log_text(const LoadReport& r, std::string_view answer) {
    if (r.busy == 0)
        return {};
    const char* what = r.refused ? "not started" : r.yielded ? "slice ended early" : "slice slowed";
    return std::format("{}, answered {}: {} ({})", what, answer, load_signals_token(r.last_busy),
                       load_reading_text(r.last_busy_reading));
}

class LoadTracker {
public:
    /// `latched` carries the hysteresis from the previous slice; it is dropped when there is no reader.
    LoadTracker(const LoadLimits& limits, LoadReader reader, LoadSignals latched)
        : limits_(limits), reader_(std::move(reader)) {
        if (reader_)
            report_.latched = latched;
    }

    [[nodiscard]] bool enabled() const noexcept { return static_cast<bool>(reader_); }
    [[nodiscard]] const LoadReport& report() const noexcept { return report_; }
    [[nodiscard]] bool busy_now() const noexcept { return report_.latched != 0; }
    [[nodiscard]] bool yield_due() const noexcept { return report_.yielded; }

    /// The check before a slice. true = refused. `sleep` waits out the measuring window.
    [[nodiscard]] bool precheck(const std::function<void(std::chrono::milliseconds)>& sleep) {
        if (!enabled())
            return false;
        DeviceLoadReading r = take();
        if (!r.cpu_pct || !r.disk_ms) { // a rate needs two readings: this one was the baseline
            sleep(limits_.precheck_window);
            r = take();
        }
        judge(r);
        streak_ = 0;
        report_.refused = report_.latched != 0;
        return report_.refused;
    }

    /// One reading during a slice.
    void sample() {
        if (!enabled())
            return;
        streak_ = judge(take()).busy != 0 ? streak_ + 1 : 0;
        report_.yielded = report_.yielded || streak_ >= limits_.yield_after;
    }

private:
    /// A reader that throws is a reading with nothing readable.
    [[nodiscard]] DeviceLoadReading take() const noexcept {
        try {
            return reader_();
        } catch (...) {
            return {};
        }
    }

    LoadVerdict judge(const DeviceLoadReading& r) {
        const LoadVerdict v = judge_load(report_.latched, r, limits_);
        report_.latched = v.busy;
        report_.busy |= v.busy;
        if (judged_)
            report_.unchecked |= v.unchecked;
        else
            report_.unchecked = v.unchecked;
        judged_ = true;
        if (v.busy != 0) {
            report_.last_busy = v.busy;
            report_.last_busy_reading = r;
        }
        return v;
    }

    LoadLimits limits_;
    LoadReader reader_;
    LoadReport report_;
    unsigned streak_{0};
    bool judged_{false};
};

} // namespace yuzu::shared::file_search
