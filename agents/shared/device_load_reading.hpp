/**
 * device_load_reading.hpp -- one reading of how busy a device is, as a neutral value: agent core fills it
 * (agents/core/src/device_load_read.hpp) and the file search judges it (file_search_load.hpp). An absent value,
 * and PowerSource::unreadable, mean that signal could not be read.
 */
#pragma once

#include <battery_parsers.hpp>

namespace yuzu::shared {

struct DeviceLoadReading {
    std::optional<double> cpu_pct;    // processor busy, percent, since the previous reading
    std::optional<double> disk_ms;    // physical disks, ms per completed operation, since the previous reading
    std::optional<double> memory_pct; // memory pressure, percent (the basis differs per OS)
    BatteryPower battery;
};

} // namespace yuzu::shared
