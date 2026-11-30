#pragma once

/**
 * battery_read.hpp -- the one read of the OS power sources, shared by the power_health plugin (its `battery`
 * rows) and the device load reading (agents/core/src/device_load_read.hpp). The value types and every pure
 * classification live in agents/shared/battery_parsers.hpp; the OS reads live in agents/core/src/battery_read.cpp.
 */

#include <battery_parsers.hpp>

#include <yuzu/plugin.h> // YUZU_EXPORT

#include <string>

namespace yuzu::agent {

/// One read of every power source the OS lists. `ok` is false only when the read as a whole did not answer
/// (Windows: GetSystemPowerStatus failed; Linux: /sys/class/power_supply cannot be opened; macOS never).
/// `complete` is true only when every source the OS listed was read (BatteryRead's contract). Blocking OS work.
[[nodiscard]] YUZU_EXPORT yuzu::shared::BatteryRead read_battery();

#if !defined(_WIN32) && !defined(__APPLE__)
namespace detail {
/// The sysfs leg over a named directory: read_battery() passes "/sys/class/power_supply". Exposed for its unit
/// test.
[[nodiscard]] YUZU_EXPORT yuzu::shared::BatteryRead read_battery_sysfs(const std::string& dir);
} // namespace detail
#endif

} // namespace yuzu::agent
