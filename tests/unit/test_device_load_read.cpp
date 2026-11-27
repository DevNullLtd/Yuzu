/**
 * test_device_load_read.cpp -- agent core's device load reading (agents/core/src/device_load_read.hpp) and the
 * battery read under it. The seam, the containment and the Windows counter mapping are driven with injected
 * values; the real reads assert only that nothing throws, that every value present is inside its range (never the
 * host's load), that the battery is present where the battery read gives one and, on macOS and Linux, that the
 * memory figure is present where its source answers; the Linux sysfs battery leg runs over a temporary directory,
 * the one case here that writes to disk.
 */
#include <catch2/catch_test_macros.hpp>

#include "device_load_read.hpp"
#include "test_helpers.hpp"

#include <file_search_load.hpp>
#include <yuzu/agent/battery_read.hpp>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>

namespace agent = yuzu::agent;
namespace fsr = yuzu::shared::file_search;
using yuzu::shared::BatteryPower;
using yuzu::shared::DeviceLoadReading;
using yuzu::shared::PowerSource;

TEST_CASE("device load: an installed function is the reading, and restoring brings back the real reader",
          "[device_load]") {
    yuzu::test::ScopeExit restore{[] { agent::detail::set_device_load_for_test(nullptr, false); }};
    agent::detail::set_device_load_for_test(
        [](agent::DeviceLoadBaseline&) {
            return DeviceLoadReading{1234.0, std::nullopt, std::nullopt, {PowerSource::external, -1}};
        },
        true);
    agent::DeviceLoadBaseline baseline;
    const DeviceLoadReading seamed = agent::read_device_load(baseline);
    CHECK(seamed.cpu_pct == 1234.0);
    CHECK(seamed.battery.source == PowerSource::external);

    agent::detail::set_device_load_for_test(nullptr, false);
    CHECK(agent::read_device_load(baseline).cpu_pct != 1234.0); // no real device reads 1234 percent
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

TEST_CASE("device load: the real reading never throws and stays in range", "[device_load]") {
    agent::DeviceLoadBaseline baseline;
    for (int i = 0; i < 2; ++i) { // the second reading derives its rates against the first
        INFO("reading " << i);
        const DeviceLoadReading r = agent::read_device_load(baseline);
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
    REQUIRE(agent::read_device_load(baseline).memory_pct.has_value());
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
    REQUIRE(agent::read_device_load(baseline).battery.source != PowerSource::unreadable);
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
