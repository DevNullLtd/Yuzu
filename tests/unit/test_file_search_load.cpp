/**
 * test_file_search_load.cpp -- unit tests for agents/shared/file_search_load.hpp: the load limits, the judgement
 * of one reading and the slice tracker. Readings and the sleep are injected; nothing here reads a device, a clock
 * or a thread.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - judge: a threshold written as a literal, a latch ignored, or an unreadable signal judged busy fails the
 *    judge cases.
 *  - precheck: no measuring window after a reading without rates, or a latch not carried in, fails its cases.
 *  - tracker: a streak not reset by a clear reading, a log pairing the busy signals with a later reading, or a
 *    throwing reader that escapes fails its case.
 */
#include <catch2/catch_test_macros.hpp>

#include <file_search_load.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fs = yuzu::shared::file_search;
using std::chrono::milliseconds;
using yuzu::shared::BatteryPower;
using yuzu::shared::DeviceLoadReading;
using yuzu::shared::PowerSource;

namespace {

DeviceLoadReading quiet() { return {10.0, 1.0, 20.0, {PowerSource::no_battery, -1}}; }
DeviceLoadReading with_cpu(double v) {
    auto r = quiet();
    r.cpu_pct = v;
    return r;
}
DeviceLoadReading with_disk(double v) {
    auto r = quiet();
    r.disk_ms = v;
    return r;
}
DeviceLoadReading with_memory(double v) {
    auto r = quiet();
    r.memory_pct = v;
    return r;
}
DeviceLoadReading with_battery(PowerSource source, int percent = -1) {
    auto r = quiet();
    r.battery = {source, percent};
    return r;
}

/// A reader that answers its readings in order and repeats the last; the sleeps the precheck asked for.
struct Script {
    std::vector<DeviceLoadReading> readings;
    std::size_t calls{0};
    std::vector<milliseconds> sleeps;
    fs::LoadReader reader() {
        return [this] {
            const std::size_t at = calls < readings.size() ? calls : readings.size() - 1;
            ++calls;
            return readings[at];
        };
    }
    std::function<void(milliseconds)> sleep() {
        return [this](milliseconds d) { sleeps.push_back(d); };
    }
};

} // namespace

TEST_CASE("load limits: the defaults are the ruled figures and are valid", "[file_search][file_search_load]") {
    const fs::LoadLimits d;
    CHECK(d.cpu_busy_pct == 90);
    CHECK(d.cpu_clear_pct == 70);
    CHECK(d.disk_busy_ms == 25);
    CHECK(d.disk_clear_ms == 15);
    CHECK(d.memory_busy_pct == 90);
    CHECK(d.memory_clear_pct == 80);
    CHECK(d.battery_busy_pct == 20);
    CHECK(d.battery_clear_pct == 25);
    CHECK(d.interval == milliseconds{2'000});
    CHECK(d.yield_after == 3);
    CHECK(d.busy_pause == milliseconds{1'000});
    CHECK(d.precheck_window == milliseconds{1'000});
    CHECK(fs::valid(d));

    const std::vector<std::function<void(fs::LoadLimits&)>> refused = {
        [](fs::LoadLimits& l) { l.cpu_clear_pct = l.cpu_busy_pct + 1; },
        [](fs::LoadLimits& l) { l.disk_clear_ms = l.disk_busy_ms + 1; },
        [](fs::LoadLimits& l) { l.memory_clear_pct = l.memory_busy_pct + 1; },
        [](fs::LoadLimits& l) { l.battery_busy_pct = l.battery_clear_pct + 1; },
        [](fs::LoadLimits& l) { l.interval = milliseconds{0}; },
        [](fs::LoadLimits& l) { l.yield_after = 0; },
        [](fs::LoadLimits& l) { l.busy_pause = milliseconds{-1}; },
        [](fs::LoadLimits& l) { l.precheck_window = milliseconds{999}; },
    };
    for (std::size_t i = 0; i < refused.size(); ++i) {
        INFO("refused limit " << i);
        fs::LoadLimits l;
        refused[i](l);
        CHECK_FALSE(fs::valid(l));
    }
}

TEST_CASE("load judge: each rate signal turns busy at its limit and clears only below its clear limit",
          "[file_search][file_search_load]") {
    const fs::LoadLimits l;
    struct Rate {
        fs::LoadSignals bit;
        DeviceLoadReading (*reading)(double);
        double busy;
        double clear;
    };
    for (const Rate& s : {Rate{fs::kLoadCpu, &with_cpu, 90, 70}, Rate{fs::kLoadDisk, &with_disk, 25, 15},
                          Rate{fs::kLoadMemory, &with_memory, 90, 80}}) {
        INFO("signal " << int{s.bit});
        CHECK(fs::judge_load(0, s.reading(s.busy), l).busy == s.bit);
        CHECK(fs::judge_load(0, s.reading(s.busy - 0.1), l).busy == 0);
        CHECK(fs::judge_load(0, s.reading(s.clear), l).busy == 0); // between the limits, not latched
        CHECK(fs::judge_load(s.bit, s.reading(s.busy - 0.1), l).busy == s.bit);
        CHECK(fs::judge_load(s.bit, s.reading(s.clear), l).busy == s.bit);
        CHECK(fs::judge_load(s.bit, s.reading(s.clear - 0.1), l).busy == 0);
        CHECK(fs::judge_load(s.bit, s.reading(s.busy), l).unchecked == 0);
    }
    // another signal's latch does not hold this one
    CHECK(fs::judge_load(fs::kLoadDisk, with_cpu(80), l).busy == 0);
}

TEST_CASE("load judge: battery is busy only on battery power with little charge left",
          "[file_search][file_search_load]") {
    const fs::LoadLimits l;
    const auto busy = [&](fs::LoadSignals latched, PowerSource source, int percent) {
        return fs::judge_load(latched, with_battery(source, percent), l).busy;
    };
    CHECK(busy(0, PowerSource::battery, 19) == fs::kLoadBattery);
    CHECK(busy(0, PowerSource::battery, 20) == 0);
    CHECK(busy(fs::kLoadBattery, PowerSource::battery, 20) == fs::kLoadBattery);
    CHECK(busy(fs::kLoadBattery, PowerSource::battery, 25) == fs::kLoadBattery);
    CHECK(busy(fs::kLoadBattery, PowerSource::battery, 26) == 0);
    CHECK(busy(fs::kLoadBattery, PowerSource::external, -1) == 0);
    CHECK(busy(fs::kLoadBattery, PowerSource::no_battery, -1) == 0);
    CHECK(fs::judge_load(0, with_battery(PowerSource::external), l).unchecked == 0);
    CHECK(fs::judge_load(0, with_battery(PowerSource::no_battery), l).unchecked == 0);
}

TEST_CASE("load judge: every threshold is a field of the limits", "[file_search][file_search_load]") {
    fs::LoadLimits l;
    l.cpu_busy_pct = 50;
    l.cpu_clear_pct = 30;
    l.disk_busy_ms = 100;
    l.disk_clear_ms = 50;
    l.memory_busy_pct = 40;
    l.memory_clear_pct = 10;
    l.battery_busy_pct = 40;
    l.battery_clear_pct = 50;
    CHECK(fs::judge_load(0, with_cpu(50), l).busy == fs::kLoadCpu);
    CHECK(fs::judge_load(fs::kLoadCpu, with_cpu(30), l).busy == fs::kLoadCpu);
    CHECK(fs::judge_load(fs::kLoadCpu, with_cpu(29), l).busy == 0);
    CHECK(fs::judge_load(0, with_disk(99), l).busy == 0); // the defaults would call this busy
    CHECK(fs::judge_load(0, with_disk(100), l).busy == fs::kLoadDisk);
    CHECK(fs::judge_load(fs::kLoadDisk, with_disk(50), l).busy == fs::kLoadDisk);
    CHECK(fs::judge_load(fs::kLoadDisk, with_disk(49), l).busy == 0);
    CHECK(fs::judge_load(0, with_memory(40), l).busy == fs::kLoadMemory);
    CHECK(fs::judge_load(fs::kLoadMemory, with_memory(10), l).busy == fs::kLoadMemory);
    CHECK(fs::judge_load(fs::kLoadMemory, with_memory(9), l).busy == 0);
    CHECK(fs::judge_load(0, with_battery(PowerSource::battery, 35), l).busy == fs::kLoadBattery);
    CHECK(fs::judge_load(fs::kLoadBattery, with_battery(PowerSource::battery, 50), l).busy == fs::kLoadBattery);
    CHECK(fs::judge_load(fs::kLoadBattery, with_battery(PowerSource::battery, 51), l).busy == 0);
}

TEST_CASE("load judge: an unreadable signal is unchecked, never busy, and drops its latch",
          "[file_search][file_search_load]") {
    const fs::LoadLimits l;
    auto r = quiet();
    r.cpu_pct.reset();
    fs::LoadVerdict v = fs::judge_load(fs::kLoadCpu, r, l);
    CHECK(v.busy == 0);
    CHECK(v.unchecked == fs::kLoadCpu);
    v = fs::judge_load(fs::kLoadBattery, with_battery(PowerSource::unreadable), l);
    CHECK(v.busy == 0);
    CHECK(v.unchecked == fs::kLoadBattery);
    v = fs::judge_load(0, with_battery(PowerSource::battery, -1), l); // on battery, charge unknown
    CHECK(v.busy == 0);
    CHECK(v.unchecked == fs::kLoadBattery);
    v = fs::judge_load(fs::kLoadAll, DeviceLoadReading{}, l);
    CHECK(v.busy == 0);
    CHECK(v.unchecked == fs::kLoadAll);
}

TEST_CASE("load text: signal sets and one reading", "[file_search][file_search_load]") {
    const std::vector<std::string> tokens = {"none",
                                             "cpu",
                                             "disk",
                                             "cpu+disk",
                                             "memory",
                                             "cpu+memory",
                                             "disk+memory",
                                             "cpu+disk+memory",
                                             "battery",
                                             "cpu+battery",
                                             "disk+battery",
                                             "cpu+disk+battery",
                                             "memory+battery",
                                             "cpu+memory+battery",
                                             "disk+memory+battery",
                                             "all"};
    for (std::size_t s = 0; s < tokens.size(); ++s)
        CHECK(fs::load_signals_token(static_cast<fs::LoadSignals>(s)) == tokens[s]);

    CHECK(fs::load_reading_text(DeviceLoadReading{}) == "cpu=- disk_ms=- memory=- battery=-");
    CHECK(fs::load_reading_text(quiet()) == "cpu=10.0 disk_ms=1.0 memory=20.0 battery=none");
    auto r = with_battery(PowerSource::battery, 7);
    r.cpu_pct = 93.25;
    r.disk_ms.reset();
    CHECK(fs::load_reading_text(r) == "cpu=93.2 disk_ms=- memory=20.0 battery=7");
    CHECK(fs::load_reading_text(with_battery(PowerSource::external)).ends_with(" battery=external"));
    CHECK(fs::load_reading_text(with_battery(PowerSource::battery, -1)).ends_with(" battery=-"));
}

TEST_CASE("load log text: what the slice did, its answer and the last busy reading, nothing when no reading was busy",
          "[file_search][file_search_load]") {
    fs::LoadReport r;
    CHECK(fs::load_log_text(r, "ok").empty());
    r.busy = fs::kLoadCpu | fs::kLoadDisk; // the slice's union; the line names the last busy reading only
    r.last_busy = fs::kLoadCpu;
    r.last_busy_reading = with_cpu(95);
    const std::string last = ": cpu (cpu=95.0 disk_ms=1.0 memory=20.0 battery=none)";
    CHECK(fs::load_log_text(r, "ok") == "slice slowed, answered ok" + last);
    // the same slice with no progress answers busy: its line must not read like one that advanced
    CHECK(fs::load_log_text(r, "busy") == "slice slowed, answered busy" + last);
    r.yielded = true;
    CHECK(fs::load_log_text(r, "ok") == "slice ended early, answered ok" + last);
    r.yielded = false;
    r.refused = true;
    CHECK(fs::load_log_text(r, "busy") == "not started, answered busy" + last);
}

TEST_CASE("load tracker: with no reader nothing is called and nothing was checked",
          "[file_search][file_search_load]") {
    Script s;
    fs::LoadTracker t({}, {}, fs::kLoadAll);
    CHECK_FALSE(t.enabled());
    CHECK_FALSE(t.precheck(s.sleep()));
    t.sample();
    CHECK(s.sleeps.empty());
    CHECK_FALSE(t.busy_now());
    CHECK_FALSE(t.yield_due());
    CHECK(t.report().unchecked == fs::kLoadAll);
    CHECK(t.report().busy == 0);
    CHECK(t.report().latched == 0);
}

TEST_CASE("load tracker: a first reading without rates is a baseline, judged one window later",
          "[file_search][file_search_load]") {
    auto no_cpu = with_memory(99); // never judged: the memory figure of the baseline does not count
    no_cpu.cpu_pct.reset();
    auto no_disk = quiet();
    no_disk.disk_ms.reset();
    for (const DeviceLoadReading& first : {no_cpu, no_disk}) {
        Script s{{first, quiet()}};
        fs::LoadTracker t({}, s.reader(), 0);
        CHECK_FALSE(t.precheck(s.sleep()));
        CHECK(s.calls == 2);
        CHECK(s.sleeps == std::vector<milliseconds>{milliseconds{1'000}});
        CHECK(t.report().busy == 0);
        CHECK(t.report().unchecked == 0);
    }
    Script complete{{quiet()}};
    fs::LoadTracker t({}, complete.reader(), 0);
    CHECK_FALSE(t.precheck(complete.sleep()));
    CHECK(complete.calls == 1);
    CHECK(complete.sleeps.empty());
    CHECK(t.report().unchecked == 0);
}

TEST_CASE("load tracker: a carried latch keeps a reading between the limits refused",
          "[file_search][file_search_load]") {
    Script s{{with_cpu(80)}};
    fs::LoadTracker latched({}, s.reader(), fs::kLoadCpu);
    CHECK(latched.precheck(s.sleep()));
    CHECK(latched.report().refused);
    CHECK(latched.report().latched == fs::kLoadCpu);
    fs::LoadTracker fresh({}, s.reader(), 0);
    CHECK_FALSE(fresh.precheck(s.sleep()));
    CHECK_FALSE(fresh.report().refused);
}

TEST_CASE("load tracker: a first reading that got no answer is the baseline like any other",
          "[file_search][file_search_load]") {
    auto second = with_memory(85); // between the limits, and no rate: the reader had no earlier reading
    second.cpu_pct.reset();
    second.disk_ms.reset();
    {
        Script s{{DeviceLoadReading{}, second}};
        fs::LoadTracker t({}, s.reader(), fs::kLoadMemory);
        CHECK(t.precheck(s.sleep()));
        CHECK(s.calls == 2);
        CHECK(s.sleeps == std::vector<milliseconds>{milliseconds{1'000}});
        CHECK(t.report().busy == fs::kLoadMemory);
        CHECK(t.report().latched == fs::kLoadMemory);
        CHECK(t.report().unchecked == (fs::kLoadCpu | fs::kLoadDisk));
    }
    {
        Script s{{DeviceLoadReading{}, second}};
        fs::LoadTracker t({}, s.reader(), 0);
        CHECK_FALSE(t.precheck(s.sleep()));
        CHECK(t.report().busy == 0);
        CHECK(t.report().unchecked == (fs::kLoadCpu | fs::kLoadDisk));
    }
    Script s{{DeviceLoadReading{}}}; // neither reading answered
    fs::LoadTracker t({}, s.reader(), fs::kLoadAll);
    CHECK_FALSE(t.precheck(s.sleep()));
    CHECK(s.calls == 2);
    CHECK(t.report().unchecked == fs::kLoadAll);
    CHECK(t.report().latched == 0);
    CHECK(t.report().busy == 0);
}

TEST_CASE("load tracker: a signal that cannot be read never hides one that can", "[file_search][file_search_load]") {
    auto r = with_battery(PowerSource::unreadable);
    r.cpu_pct = 95;
    Script s{{r}};
    fs::LoadTracker t({}, s.reader(), 0);
    CHECK(t.precheck(s.sleep()));
    CHECK(t.report().busy == fs::kLoadCpu);
    CHECK(t.report().unchecked == fs::kLoadBattery);
}

TEST_CASE("load tracker: three busy readings in a row end the slice, and a clear one restarts the count",
          "[file_search][file_search_load]") {
    const auto busy = with_cpu(95);
    Script s{{busy, busy, quiet(), busy, busy, busy, quiet()}};
    fs::LoadTracker t({}, s.reader(), 0);
    for (int i = 0; i < 5; ++i) {
        t.sample();
        CHECK_FALSE(t.yield_due());
    }
    t.sample(); // the third in a row since the clear one
    CHECK(t.yield_due());
    CHECK(t.report().yielded);
    t.sample(); // a later clear reading does not take it back
    CHECK(t.yield_due());
    CHECK_FALSE(t.busy_now());

    // the precheck reading does not count towards the streak
    Script after_precheck{{busy}};
    fs::LoadTracker u({}, after_precheck.reader(), 0);
    CHECK(u.precheck(after_precheck.sleep()));
    u.sample();
    u.sample();
    CHECK_FALSE(u.yield_due());
}

TEST_CASE("load tracker: the report keeps the most recent busy reading and its signals together",
          "[file_search][file_search_load]") {
    auto first = with_cpu(95);
    auto second = with_disk(40);
    auto recovered = quiet();
    Script s{{first, second, recovered}};
    fs::LoadTracker t({}, s.reader(), 0);
    t.sample();
    t.sample();
    t.sample();
    const fs::LoadReport& r = t.report();
    CHECK(r.busy == (fs::kLoadCpu | fs::kLoadDisk)); // the union over the slice
    CHECK(r.latched == 0);
    CHECK(r.last_busy == fs::kLoadDisk);
    CHECK(fs::load_reading_text(r.last_busy_reading) == "cpu=10.0 disk_ms=40.0 memory=20.0 battery=none");
}

TEST_CASE("load tracker: a reader that throws reads nothing, never an exception",
          "[file_search][file_search_load]") {
    std::vector<milliseconds> sleeps;
    fs::LoadTracker t({}, []() -> DeviceLoadReading { throw std::runtime_error("reader"); }, fs::kLoadCpu);
    bool refused = true;
    CHECK_NOTHROW(refused = t.precheck([&](milliseconds d) { sleeps.push_back(d); }));
    CHECK_FALSE(refused);
    CHECK_NOTHROW(t.sample());
    CHECK(t.report().unchecked == fs::kLoadAll);
    CHECK(t.report().busy == 0);
    CHECK(t.report().latched == 0);
}
