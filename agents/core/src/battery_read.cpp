/**
 * battery_read.cpp -- the OS reads behind yuzu::agent::read_battery() (battery_read.hpp). Every classification is
 * the pure code of agents/shared/battery_parsers.hpp; this file only acquires the raw facts.
 *
 * Windows: GetSystemPowerStatus + CallNtPowerInformation(SystemBatteryState), both direct syscalls with no external
 * provider behind them, so they are not wrapped in a bounded call.
 * macOS: IOPSCopyPowerSourcesInfo/IOPSCopyPowerSourcesList -- deliberately NEVER the AppleSmartBattery IORegistry
 * node (Alex ruling). Every value read comes from the public IOPSKeys.h vocabulary. The CoreFoundation objects the
 * Copy calls return are owned by ScopedCFRef.
 * Linux: /sys/class/power_supply/<name>/uevent.
 */

#include <yuzu/agent/battery_read.hpp>

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <powrprof.h> // CallNtPowerInformation (linked: agents/core/meson.build)

#include <cstdint>

#elif defined(__APPLE__)

#include <yuzu/agent/scoped_cfref.hpp>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/ps/IOPSKeys.h>
#include <IOKit/ps/IOPowerSources.h>

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

#else

#include "dex_linux_proc.hpp" // lnx::read_proc_file

#include <filesystem>
#include <system_error>

#endif

namespace yuzu::agent {

#if defined(_WIN32)

yuzu::shared::BatteryRead read_battery() {
    yuzu::shared::BatteryRead out;
    SYSTEM_POWER_STATUS sps{};
    if (GetSystemPowerStatus(&sps) == 0)
        return out;

    SYSTEM_BATTERY_STATE nt{};
    const bool nt_ok = CallNtPowerInformation(SystemBatteryState, nullptr, 0, &nt, sizeof(nt)) == 0;

    yuzu::shared::WindowsBatteryRaw raw;
    raw.ac_line_status = sps.ACLineStatus;
    raw.battery_flag = sps.BatteryFlag;
    raw.battery_life_percent = sps.BatteryLifePercent;
    raw.battery_life_time = sps.BatteryLifeTime == 0xFFFFFFFFu ? -1 : static_cast<int32_t>(sps.BatteryLifeTime);
    raw.nt_info_valid = nt_ok;
    raw.nt_battery_present = nt_ok && nt.BatteryPresent != 0;
    raw.nt_charging = nt_ok && nt.Charging != 0;
    raw.nt_discharging = nt_ok && nt.Discharging != 0;

    // An unreadable battery flag classifies as a present row of state unknown, so the row itself carries it.
    out.ok = true;
    out.complete = true;
    out.rows.push_back(yuzu::shared::classify_windows_battery(raw));
    return out;
}

#elif defined(__APPLE__)

namespace {

std::optional<int> cf_number_to_int(CFTypeRef ref) {
    if (ref == nullptr || CFGetTypeID(ref) != CFNumberGetTypeID())
        return std::nullopt;
    int value = 0;
    if (!CFNumberGetValue(static_cast<CFNumberRef>(ref), kCFNumberIntType, &value))
        return std::nullopt;
    return value;
}

std::optional<bool> cf_bool_to_bool(CFTypeRef ref) {
    if (ref == nullptr || CFGetTypeID(ref) != CFBooleanGetTypeID())
        return std::nullopt;
    return CFBooleanGetValue(static_cast<CFBooleanRef>(ref)) != false;
}

std::optional<std::string> cf_string_to_std(CFTypeRef ref) {
    if (ref == nullptr || CFGetTypeID(ref) != CFStringGetTypeID())
        return std::nullopt;
    auto* s = static_cast<CFStringRef>(ref);
    const char* fast = CFStringGetCStringPtr(s, kCFStringEncodingUTF8);
    if (fast != nullptr)
        return std::string(fast);
    const CFIndex len = CFStringGetLength(s);
    const CFIndex max_size = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
    std::vector<char> buf(static_cast<std::size_t>(max_size));
    if (!CFStringGetCString(s, buf.data(), max_size, kCFStringEncodingUTF8))
        return std::nullopt;
    return std::string(buf.data());
}

} // namespace

yuzu::shared::BatteryRead read_battery() {
    yuzu::shared::BatteryRead out;
    out.ok = true;

    // Both Copy calls return null only on error; a device with no power source answers an empty list.
    ScopedCFRef<CFTypeRef> blob(IOPSCopyPowerSourcesInfo());
    if (!blob)
        return out; // honest empty -- no fabricated source, and not complete

    ScopedCFRef<CFArrayRef> list(IOPSCopyPowerSourcesList(blob.get()));
    if (!list)
        return out;

    out.complete = true;
    const CFIndex count = CFArrayGetCount(list.get());
    for (CFIndex i = 0; i < count; ++i) {
        CFTypeRef source = CFArrayGetValueAtIndex(list.get(), i);
        // IOPSGetPowerSourceDescription returns a dictionary NOT owned by
        // the caller (it's a reference into `blob`) -- no release here.
        CFDictionaryRef desc = IOPSGetPowerSourceDescription(blob.get(), source);
        if (desc == nullptr) {
            out.complete = false;
            continue;
        }

        yuzu::shared::IopsSourceView v;
        v.present = cf_bool_to_bool(CFDictionaryGetValue(desc, CFSTR(kIOPSIsPresentKey))).value_or(false);
        v.is_charging =
            cf_bool_to_bool(CFDictionaryGetValue(desc, CFSTR(kIOPSIsChargingKey))).value_or(false);

        // kIOPSACPowerValue is itself a CFSTR("AC Power") macro, not a C
        // string, so compare against the literal it expands to rather than
        // trying to compare a std::string against a CFStringRef directly.
        const auto state = cf_string_to_std(CFDictionaryGetValue(desc, CFSTR(kIOPSPowerSourceStateKey)));
        v.is_ac_power = state.has_value() && *state == "AC Power";

        v.current_capacity =
            cf_number_to_int(CFDictionaryGetValue(desc, CFSTR(kIOPSCurrentCapacityKey))).value_or(-1);
        v.max_capacity =
            cf_number_to_int(CFDictionaryGetValue(desc, CFSTR(kIOPSMaxCapacityKey))).value_or(-1);

        auto tte = cf_number_to_int(CFDictionaryGetValue(desc, CFSTR(kIOPSTimeToEmptyKey)));
        // kIOPSTimeRemainingUnknown is -1.0 (a double sentinel); the int
        // read above already lands on -1 for that case, so no extra
        // translation is needed.
        v.time_to_empty_min = tte.value_or(-1);

        out.rows.push_back(yuzu::shared::interpret_iops_source(v));
    }
    return out;
}

#else

namespace detail {

yuzu::shared::BatteryRead read_battery_sysfs(const std::string& dir) {
    yuzu::shared::BatteryRead out;
    std::error_code ec;
    std::filesystem::directory_iterator it(dir, ec);
    if (ec)
        return out;
    out.ok = true;
    out.complete = true;
    for (const std::filesystem::directory_iterator end; it != end; it.increment(ec)) {
        const auto uevent = lnx::read_proc_file((it->path() / "uevent").c_str());
        if (!uevent) { // this supply was not read: skipped, and the read says so
            out.complete = false;
            continue;
        }
        if (auto row = yuzu::shared::parse_linux_power_supply_uevent(*uevent))
            out.rows.push_back(*row);
    }
    if (ec) // the listing stopped part-way (the failed increment left the iterator at the end)
        out.complete = false;
    return out;
}

} // namespace detail

yuzu::shared::BatteryRead read_battery() {
    return detail::read_battery_sysfs("/sys/class/power_supply");
}

#endif

} // namespace yuzu::agent
