/**
 * power_health_macos.mm — Objective-C++ macOS boundary for power_health's
 * thermal leg. Second Objective-C++ (`.mm`) translation unit in the tree,
 * following wifi_corewlan.mm's shape (docs/native-objcpp-conventions.md) —
 * Foundation (NSProcessInfo) and IOKit (IOPMGetThermalWarningLevel) are both
 * public frameworks in the base macOS SDK, present with the Command Line
 * Tools SDK. Built with `-fobjc-arc`.
 *
 * Battery: not here. The read lives in agent core
 * (agents/core/src/battery_read.cpp, yuzu::agent::read_battery).
 *
 * Thermal: NSProcessInfo.thermalState is the primary (4-level, never
 * degrees) signal; IOPMGetThermalWarningLevel supplements it, with
 * kIOReturnNotFound (measured: `pmset -g therm` → "No thermal warning level
 * has been recorded" on an idle host, 2026-09-04) mapped to "not found",
 * never an error.
 */

#import <Foundation/Foundation.h>
#import <IOKit/pwr_mgt/IOPMLib.h>

#include "power_health_parsers.hpp"

namespace yuzu::power_health::macos_native {

void query_thermal(long& ns_thermal_state, bool& iopm_found, int32_t& iopm_warning_level) {
    @autoreleasepool {
        ns_thermal_state = static_cast<long>([[NSProcessInfo processInfo] thermalState]);
    }

    UInt32 level = 0;
    const IOReturn ret = IOPMGetThermalWarningLevel(&level);
    if (ret == kIOReturnNotFound) {
        // Measured normal case (no thermal event ever recorded) — honest
        // "not found", never treated as an error.
        iopm_found = false;
        iopm_warning_level = 0;
        return;
    }
    if (ret != kIOReturnSuccess) {
        iopm_found = false;
        iopm_warning_level = 0;
        return;
    }
    iopm_found = true;
    iopm_warning_level = static_cast<int32_t>(level);
}

} // namespace yuzu::power_health::macos_native
