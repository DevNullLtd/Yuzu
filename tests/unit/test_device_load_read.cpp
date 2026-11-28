/**
 * test_device_load_read.cpp -- agent core's device load reading (agents/core/src/device_load_read.hpp) and the
 * battery read under it. What a caller keeps of a read, the seam, the bound, the containment and the Windows
 * counter mapping are driven with injected values; the real reads assert only that they complete, that every value
 * present is inside its range (never the host's load), that the battery is present where the battery read gives
 * one and, on macOS and Linux, that the memory figure is present where its source answers; the Linux sysfs battery
 * leg runs over a temporary directory, the one case here that writes to disk.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and, in the real cases, the OS): the
 * deadline on a detached worker is the property under test (one 1 ms wait). The real cases are the only check
 * that the shipped OS reads answer; their long deadline is never waited out on a healthy host. The bounded cases
 * share the production process-wide slot, so the one that blocks a reader opens its gate with a ScopeExit and
 * waits for the slot to recover; ordering comes from the gate.
 */
#include <catch2/catch_test_macros.hpp>

#include "device_load_read.hpp"
#include "test_helpers.hpp"

#include <file_search_load.hpp>
#include <yuzu/agent/battery_read.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>

using namespace std::chrono_literals;
namespace agent = yuzu::agent;
namespace fsr = yuzu::shared::file_search;
using yuzu::agent::BoundedStatus;
using yuzu::shared::BatteryPower;
using yuzu::shared::DeviceLoadReading;
using yuzu::shared::PowerSource;

namespace {

/// For reads that must complete: never the production deadline, so a slow runner cannot fail them.
constexpr auto kPatient = 30s;

/// A flag of the baseline a test can set to follow one baseline through a read.
bool& mark_of(agent::DeviceLoadBaseline& baseline) {
#if defined(_WIN32)
    return baseline.counters.valid;
#else
    return baseline.cpu.valid;
#endif
}

/// One real reading; the case fails unless it completed.
DeviceLoadReading real_reading(agent::DeviceLoadBaseline& baseline) {
    const agent::DeviceLoadRead read = agent::read_device_load(baseline, kPatient);
    REQUIRE(read.status == BoundedStatus::Completed);
    return agent::keep_load_read(baseline, read);
}

// A seam function has no captures: its gate and counter are static, set at the start of the case that uses them.
std::atomic<int> g_calls{0};
std::shared_future<void> g_gate;

} // namespace

TEST_CASE("device load: a read that did not complete is nothing readable and keeps the caller's baseline",
          "[device_load]") {
    for (const BoundedStatus status : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                                       BoundedStatus::Rejected}) {
        INFO("status " << static_cast<int>(status));
        agent::DeviceLoadRead read{status, {100.0, 1000.0, 100.0, {PowerSource::battery, 1}}, {}};
        mark_of(read.baseline) = true;
        agent::DeviceLoadBaseline baseline;
        const fsr::LoadVerdict v = fsr::judge_load(fsr::kLoadAll, agent::keep_load_read(baseline, read), {});
        CHECK(v.unchecked == fsr::kLoadAll);
        CHECK(v.busy == 0);
        CHECK_FALSE(mark_of(baseline));
    }
}

TEST_CASE("device load: a completed read is the reading and replaces the caller's baseline", "[device_load]") {
    agent::DeviceLoadRead read{BoundedStatus::Completed, {12.0, 3.0, 45.0, {PowerSource::external, -1}}, {}};
    mark_of(read.baseline) = true;
    agent::DeviceLoadBaseline baseline;
    const DeviceLoadReading kept = agent::keep_load_read(baseline, read);
    CHECK(kept.cpu_pct == 12.0);
    CHECK(kept.disk_ms == 3.0);
    CHECK(kept.memory_pct == 45.0);
    CHECK(kept.battery.source == PowerSource::external);
    CHECK(mark_of(baseline));
}

TEST_CASE("device load: a spent deadline starts no reader and leaves the slot free", "[device_load]") {
    yuzu::test::ScopeExit restore{[] { agent::detail::set_device_load_for_test(nullptr, false); }};
    g_calls = 0;
    agent::detail::set_device_load_for_test(
        [](agent::DeviceLoadBaseline&) {
            ++g_calls;
            return DeviceLoadReading{};
        },
        true);
    CHECK(agent::read_device_load({}, 0ms).status == BoundedStatus::TimedOut);
    CHECK(g_calls.load() == 0);
    CHECK(agent::read_device_load({}, kPatient).status == BoundedStatus::Completed);
}

TEST_CASE("device load: a reader that does not return costs its caller the deadline, and the slot recovers",
          "[device_load]") {
    std::promise<void> gate;
    g_gate = gate.get_future().share();
    g_calls = 0;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit restore{[&] {
        release();
        agent::detail::set_device_load_for_test(nullptr, false);
    }};
    agent::detail::set_device_load_for_test(
        [](agent::DeviceLoadBaseline&) {
            ++g_calls;
            g_gate.wait();
            return DeviceLoadReading{};
        },
        true);

    CHECK(agent::read_device_load({}, 1ms).status == BoundedStatus::TimedOut);
    // A host that stalls past the deadline before the hand-off starts no reader: ask again until one has been
    // entered (an abandoned slot starts no second one).
    REQUIRE(yuzu::test::spin_until([] {
        if (g_calls.load() == 0)
            static_cast<void>(agent::read_device_load({}, 1ms));
        return g_calls.load() > 0;
    }));

    CHECK(agent::read_device_load({}, kPatient).status == BoundedStatus::Abandoned);
    CHECK(g_calls.load() == 1);

    release();
    CHECK(yuzu::test::spin_until(
        [] { return agent::read_device_load({}, kPatient).status == BoundedStatus::Completed; }));
}

TEST_CASE("device load: an installed function is the reading, and restoring brings back the real reader",
          "[device_load]") {
    yuzu::test::ScopeExit restore{[] { agent::detail::set_device_load_for_test(nullptr, false); }};
    agent::detail::set_device_load_for_test(
        [](agent::DeviceLoadBaseline& worker) {
            mark_of(worker) = true;
            return DeviceLoadReading{1234.0, std::nullopt, std::nullopt, {PowerSource::external, -1}};
        },
        true);
    agent::DeviceLoadBaseline baseline;
    agent::DeviceLoadRead seamed = agent::read_device_load(baseline, kPatient);
    REQUIRE(seamed.status == BoundedStatus::Completed);
    CHECK(seamed.reading.cpu_pct == 1234.0);
    CHECK(seamed.reading.battery.source == PowerSource::external);
    CHECK(mark_of(seamed.baseline)); // the worker's baseline comes back by value
    CHECK_FALSE(mark_of(baseline));  // and the caller's argument is not touched

    agent::detail::set_device_load_for_test(nullptr, false);
    CHECK(real_reading(baseline).cpu_pct != 1234.0); // no real device reads 1234 percent
}

TEST_CASE("device load: contained answers its type's unreadable value when the acquisition throws", "[device_load]") {
    using Value = std::optional<double>;
    const auto thrown_rate = []() -> Value { throw std::runtime_error("rate"); };
    const auto thrown_battery = []() -> BatteryPower { throw std::runtime_error("battery"); };
    CHECK_FALSE(agent::detail::contained<Value>(thrown_rate).has_value());
    CHECK(agent::detail::contained<BatteryPower>(thrown_battery).source == PowerSource::unreadable);

    const DeviceLoadReading r{agent::detail::contained<Value>([] { return Value{95.0}; }),
                              agent::detail::contained<Value>([] { return Value{0.0}; }),
                              agent::detail::contained<Value>([] { return Value{0.0}; }),
                              agent::detail::contained<BatteryPower>(thrown_battery)};
    CHECK(r.cpu_pct == 95.0);
    const fsr::LoadVerdict v = fsr::judge_load(0, r, {});
    CHECK(v.busy == fsr::kLoadCpu);
    CHECK(v.unchecked == fsr::kLoadBattery);
}

TEST_CASE("device load: with more than one processor group the Windows processor figure is not read", "[device_load]") {
    const agent::win::PerfBreachSample s{.valid = true,
                                         .commit_valid = true,
                                         .disk_valid = true,
                                         .cpu_pct = 12.0,
                                         .commit_pct = 34.0,
                                         .disk_lat_ms = 5.0};
    CHECK(agent::detail::windows_load_reading(s, 1).cpu_pct == 12.0);
    const DeviceLoadReading two = agent::detail::windows_load_reading(s, 2);
    CHECK_FALSE(two.cpu_pct.has_value());
    CHECK(two.memory_pct == 34.0);
    CHECK(two.disk_ms == 5.0);
}

TEST_CASE("device load: the real reading completes and stays in range", "[device_load]") {
    agent::DeviceLoadBaseline baseline;
    for (int i = 0; i < 2; ++i) { // the second reading derives its rates against the first
        INFO("reading " << i);
        const DeviceLoadReading r = real_reading(baseline);
        if (r.cpu_pct) {
            CHECK(*r.cpu_pct >= 0.0);
            CHECK(*r.cpu_pct <= 100.0);
        }
        if (r.disk_ms)
            CHECK(*r.disk_ms >= 0.0);
        if (r.memory_pct) {
            CHECK(*r.memory_pct >= 0.0);
            CHECK(*r.memory_pct <= 100.0);
        }
        CHECK(r.battery.percent >= -1);
        CHECK(r.battery.percent <= 100);
    }
}

// The memory figure is one acquisition with no earlier reading to derive from. It is required only once the test
// has read the same source itself, so a host whose source does not answer skips.
TEST_CASE("device load: the real reading carries the memory figure where its source answers", "[device_load]") {
#if defined(_WIN32)
    SKIP("the Windows memory figure needs two readings: proven by the real-load runs");
#else
#if defined(__APPLE__)
    if (!agent::macos::read_memorystatus_level())
        SKIP("kern.memorystatus_level does not answer on this host");
#else
    std::ifstream meminfo{"/proc/meminfo"};
    const std::string text{std::istreambuf_iterator<char>{meminfo}, std::istreambuf_iterator<char>{}};
    if (!agent::lnx::parse_mem_used_pct(text))
        SKIP("/proc/meminfo does not give a memory figure on this host");
#endif
    agent::DeviceLoadBaseline baseline;
    REQUIRE(real_reading(baseline).memory_pct.has_value());
#endif
}

TEST_CASE("read_battery: never throws, and is never complete without an answer", "[device_load]") {
    yuzu::shared::BatteryRead r;
    CHECK_NOTHROW(r = agent::read_battery());
#if defined(__APPLE__)
    CHECK(r.ok); // this leg answers on every path
#endif
    if (!r.ok) // a host with no battery answers ok with zero rows or an absent-battery row
        CHECK_FALSE(r.complete);
}

TEST_CASE("device load: the real reading carries the battery where the battery read gives one", "[device_load]") {
    if (yuzu::shared::battery_power(agent::read_battery()).source == PowerSource::unreadable)
        SKIP("this host's power sources give no power fact");
    agent::DeviceLoadBaseline baseline;
    REQUIRE(real_reading(baseline).battery.source != PowerSource::unreadable);
}

#if defined(__linux__)
TEST_CASE("read_battery_sysfs: a supply that cannot be read leaves the read incomplete", "[device_load]") {
    namespace fs = std::filesystem;
    const yuzu::test::TempDir dir{"yuzu_test_power_supply_"};
    const auto supply = [&](const char* name, const char* uevent) {
        fs::create_directories(dir.path / name);
        std::ofstream(dir.path / name / "uevent") << uevent;
    };
    const auto sysfs = [&] { return agent::detail::read_battery_sysfs(dir.path.string()); };

    CHECK_FALSE(agent::detail::read_battery_sysfs((dir.path / "missing").string()).ok);

    supply("AC", "POWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE=1\n");
    auto r = sysfs();
    CHECK(r.ok);
    CHECK(r.complete);
    CHECK(r.rows.empty());

    supply("mouse0", "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_SCOPE=Device\nPOWER_SUPPLY_STATUS=Discharging\n"
                     "POWER_SUPPLY_CAPACITY=15\n");
    r = sysfs();
    CHECK(r.complete);
    CHECK(r.rows.size() == 1); // listed, as power_health reports it
    CHECK(yuzu::shared::battery_power(r).source == PowerSource::no_battery);
    fs::remove_all(dir.path / "mouse0");

    supply("BAT0", "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_CAPACITY=55\n");
    r = sysfs();
    CHECK(r.complete);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0].percent == 55);

    fs::create_directories(dir.path / "hidpp0"); // a supply with no uevent
    r = sysfs();
    CHECK(r.ok);
    CHECK_FALSE(r.complete);
    CHECK(r.rows.size() == 1);
    CHECK(yuzu::shared::battery_power(r).source == PowerSource::unreadable);
}
#endif
