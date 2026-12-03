#pragma once

/**
 * battery_parsers.hpp -- the pure battery value types and interpretation helpers, shared by the power_health
 * plugin (its `battery` rows) and agent core's battery reader (yuzu::agent::read_battery, battery_read.hpp),
 * plus the reduction of one read to one power fact (battery_power) that the device load check judges.
 *
 * STL only and OS-free: every classification is unit-tested on every host (test_power_health_parsers.cpp);
 * the OS reads live in agents/core/src/battery_read.cpp and hand their raw results to these functions as plain
 * structs. Never a live OS handle or CF type here.
 *
 * Honest-status invariant: an unreadable, absent or unrecognised reading parses to an explicit "unknown"/-1
 * sentinel, never a fabricated value.
 */

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>
#include <system_error>
#include <vector>

namespace yuzu::shared {

// ─────────────────────────────────────────────────────────── battery ──────

/// Schema per the spec: one line per source with present, state, percent
/// (-1 = unknown), time_to_empty_min (-1 = unknown), cycle_count
/// (-1 = unknown), health_percent (-1 = unknown). No mechanism the reader
/// uses (GetSystemPowerStatus/CallNtPowerInformation SystemBatteryState,
/// IOPSCopyPowerSourcesInfo, or Linux sysfs) can honestly supply
/// cycle_count/health_percent on every OS, so those two fields are -1
/// wherever the underlying leg has no real source for them — never derived
/// from a proxy value.
/// `not_charging` is a REPORTED state, not a failure to read one.
///
/// A present battery sitting on AC, neither charging nor discharging and not at
/// 100%, is the ordinary state of a plugged-in laptop — Windows and macOS both
/// defer charging at a firmware stop threshold (commonly 80-95%) to preserve
/// cell life. Every one of those facts came from the OS. Reporting it as
/// `unknown`, the sentinel this enum reserves for "the OS told us nothing",
/// makes the modal state of a docked fleet indistinguishable from a broken
/// read — verified on real hardware (an HP ZBook Firefly reported
/// `battery|1|unknown|99|-1|-1|-1`, PR #4009 review).
///
/// So `unknown` must stay narrow: it means the read failed or the OS declined
/// to answer. Anything the OS did tell us gets a state of its own.
enum class BatteryState { charging, discharging, full, not_charging, ac_no_battery, unknown };

[[nodiscard]] constexpr std::string_view to_string(BatteryState s) {
    switch (s) {
    case BatteryState::charging:
        return "charging";
    case BatteryState::discharging:
        return "discharging";
    case BatteryState::full:
        return "full";
    case BatteryState::not_charging:
        return "not_charging";
    case BatteryState::ac_no_battery:
        return "ac_no_battery";
    case BatteryState::unknown:
        return "unknown";
    }
    return "unknown"; // unreachable — cases are exhaustive so -Wswitch flags enum drift
}

struct BatteryRow {
    bool present{false};
    BatteryState state{BatteryState::unknown};
    int percent{-1};
    int time_to_empty_min{-1};
    int cycle_count{-1};
    int health_percent{-1};
    bool peripheral{false}; // the battery of an attached device (a mouse, say), not of this machine
};

// ── Windows: GetSystemPowerStatus + CallNtPowerInformation(SystemBatteryState) ──
//
// Plain-struct injected view of the two Win32 outputs — never the real
// SYSTEM_POWER_STATUS/SYSTEM_BATTERY_STATE types, so this stays testable
// without <windows.h>. BatteryFlag == 128 is the measured (the-rig,
// 2026-09-04) honest "no system battery" result: ACLineStatus=1,
// BatteryFlag=128, BatteryLifePercent=255, BatteryLifeTime=-1. The
// battery-PRESENT branch below is driven purely through this struct, and that
// injected boundary is what kept it testable — but fixtures only prove the
// mapping you thought to write. A real HP ZBook Firefly run (PR #4009 review)
// found the AC-resting case classified as `unknown`, a state no fixture
// covered; it is `not_charging` now, with its own fixture on each branch.
struct WindowsBatteryRaw {
    uint8_t ac_line_status{0};      // 0 offline, 1 online, 255 unknown
    uint8_t battery_flag{255};      // 128 = no system battery; 255 = unknown
    uint8_t battery_life_percent{255}; // 0-100; 255 = unknown
    int32_t battery_life_time{-1};  // seconds; -1 = unknown
    bool nt_info_valid{false};      // whether CallNtPowerInformation succeeded
    bool nt_battery_present{false};
    bool nt_charging{false};
    bool nt_discharging{false};
};

[[nodiscard]] inline BatteryRow classify_windows_battery(const WindowsBatteryRaw& raw) {
    BatteryRow row;

    // BatteryFlag == 255 is the SYSTEM_POWER_STATUS contract's own "Unknown
    // status — unable to read the battery flag information," NOT a
    // battery-absence signal — but it also satisfies the 0x80 no-battery
    // bitmask below, so it must be special-cased BEFORE that check runs
    // (PH-009: the bitmask alone would otherwise report a genuinely
    // unknown-status host as confidently no-battery). CallNtPowerInformation
    // corroboration, when valid, still wins over an unknown sps flag either
    // way, so this only fires when NT info is itself unavailable.
    if (raw.battery_flag == 0xFF && !raw.nt_info_valid) {
        row.present = true; // never claim confirmed absence from an
                             // explicitly-"can't tell" flag
        row.state = BatteryState::unknown;
        return row; // percent/time/cycle/health all stay -1 — honest, not fabricated
    }

    // BatteryFlag bit 128 is the authoritative "no system battery" signal —
    // measured live on the-rig (a desktop with no battery hardware at all).
    // Never inferred from a zero/255 percent alone, since 255 also means
    // merely "unknown" on a machine that DOES have a battery. `!= 0xFF`
    // excludes the already-handled unknown-flag case above from this
    // bitmask test.
    const bool no_battery = raw.battery_flag != 0xFF && (raw.battery_flag & 0x80) != 0;
    if (no_battery || (raw.nt_info_valid && !raw.nt_battery_present)) {
        row.present = false;
        row.state = BatteryState::ac_no_battery;
        return row; // percent/time/cycle/health all stay -1 — honest, not fabricated
    }

    row.present = true;

    // ACLineStatus: 0 = offline, 1 = online, 255 = unknown. Only an explicit 1
    // licenses `not_charging` — 255 means the OS declined to say whether we are
    // on AC, and a battery that is neither charging nor discharging with no
    // known power source genuinely is `unknown`.
    const bool on_ac = raw.ac_line_status == 1;

    if (raw.nt_info_valid) {
        if (raw.nt_charging)
            row.state = BatteryState::charging;
        else if (raw.nt_discharging)
            row.state = BatteryState::discharging;
        else if (raw.battery_life_percent == 100)
            row.state = BatteryState::full;
        else if (on_ac)
            // Present, on AC, neither charging nor discharging, below 100%:
            // the firmware is holding at a charge stop threshold. This is the
            // MODAL state of a docked laptop, not a corner case, and it was
            // reported as `unknown` until PR #4009's review caught it on real
            // hardware (`battery|1|unknown|99|-1|-1|-1`).
            row.state = BatteryState::not_charging;
        else
            row.state = BatteryState::unknown;
    } else {
        // Fall back to the legacy BatteryFlag bits: 0x08 = charging.
        if (raw.battery_flag & 0x08)
            row.state = BatteryState::charging;
        else if (raw.battery_life_percent == 100 && on_ac)
            row.state = BatteryState::full;
        else if (raw.ac_line_status == 0)
            row.state = BatteryState::discharging;
        else if (on_ac)
            row.state = BatteryState::not_charging; // same resting case, legacy path
        else
            row.state = BatteryState::unknown; // ACLineStatus 255 — no power source known
    }

    row.percent = raw.battery_life_percent <= 100 ? static_cast<int>(raw.battery_life_percent) : -1;
    row.time_to_empty_min = raw.battery_life_time >= 0 ? raw.battery_life_time / 60 : -1;
    // cycle_count/health_percent: neither GetSystemPowerStatus nor
    // CallNtPowerInformation(SystemBatteryState) exposes a design-capacity
    // baseline or a cycle counter — BATTERY_QUERY_INFORMATION IOCTL would,
    // but that is a different acquisition and out of this package's scope.
    // Left at -1 (undeclared) rather than approximated from MaxCapacity
    // alone, which is a current-not-design figure and would misrepresent
    // health.
    return row;
}

// ── macOS: IOPSCopyPowerSourcesInfo/IOPSCopyPowerSourcesList ───────────────
//
// Plain-struct view of ONE power source's IOPS dictionary — never a raw
// CFDictionaryRef. agents/core/src/battery_read.cpp reads the real dictionary via
// IOPSGetPowerSourceDescription and fills this struct; interpret_iops_source
// does the honest classification. Deliberately never reads the
// AppleSmartBattery IORegistry node (spec ruling) — every field below comes
// from the public IOPSKeys.h vocabulary.
struct IopsSourceView {
    bool present{false};        // kIOPSIsPresentKey
    bool is_charging{false};    // kIOPSIsChargingKey
    bool is_ac_power{false};    // kIOPSPowerSourceStateKey == kIOPSACPowerValue
    int current_capacity{-1};   // kIOPSCurrentCapacityKey
    int max_capacity{-1};       // kIOPSMaxCapacityKey
    int time_to_empty_min{-1};  // kIOPSTimeToEmptyKey; -1 == kIOPSTimeRemainingUnknown
};

[[nodiscard]] inline BatteryRow interpret_iops_source(const IopsSourceView& v) {
    BatteryRow row;
    row.present = v.present;
    if (!v.present) {
        row.state = BatteryState::ac_no_battery;
        return row;
    }

    if (v.current_capacity >= 0 && v.max_capacity > 0) {
        row.percent = static_cast<int>(
            (static_cast<long long>(v.current_capacity) * 100) / v.max_capacity);
        row.percent = std::clamp(row.percent, 0, 100);
    }

    if (v.is_charging)
        row.state = BatteryState::charging;
    else if (row.percent == 100 && v.is_ac_power)
        row.state = BatteryState::full;
    else if (!v.is_ac_power)
        row.state = BatteryState::discharging;
    else
        // On AC, present, not charging, not at 100% — the same firmware
        // charge-hold Windows shows, and macOS's own "Battery Not Charging".
        // IOPS answered all three questions, so this is never `unknown`; that
        // sentinel is reserved for a read that told us nothing, and no branch
        // here qualifies.
        row.state = BatteryState::not_charging;

    row.time_to_empty_min = v.time_to_empty_min >= 0 ? v.time_to_empty_min : -1;
    // cycle_count/health_percent: IOPSKeys.h has no public key for either
    // (kIOPSBatteryHealthKey is a coarse Good/Fair/Poor string, not a
    // percentage, and is deprecated) — left -1 rather than mapping a coarse
    // enum onto a number that looks more precise than it is.
    return row;
}

// ── Linux: /sys/class/power_supply/<name>/uevent ───────────────────────────
//
// Parses the raw `KEY=VALUE` line format one supply directory's `uevent`
// file emits. Returns nullopt for a non-battery supply (POWER_SUPPLY_TYPE
// other than "Battery") so the caller can still notice an AC-only host.
[[nodiscard]] inline std::optional<BatteryRow>
parse_linux_power_supply_uevent(std::string_view uevent) {
    auto find_value = [&](std::string_view key) -> std::optional<std::string_view> {
        std::size_t pos = 0;
        while (pos < uevent.size()) {
            const auto eol = uevent.find('\n', pos);
            const auto line = uevent.substr(pos, eol == std::string_view::npos
                                                       ? std::string_view::npos
                                                       : eol - pos);
            const auto eq = line.find('=');
            if (eq != std::string_view::npos && line.substr(0, eq) == key)
                return line.substr(eq + 1);
            if (eol == std::string_view::npos)
                break;
            pos = eol + 1;
        }
        return std::nullopt;
    };

    const auto type = find_value("POWER_SUPPLY_TYPE");
    if (!type || *type != "Battery")
        return std::nullopt;

    BatteryRow row;
    // The kernel's scope `Device` marks a supply that powers an attached device, not the machine.
    row.peripheral = find_value("POWER_SUPPLY_SCOPE").value_or("") == "Device";
    row.present = find_value("POWER_SUPPLY_PRESENT").value_or("1") != "0";
    if (!row.present) {
        row.state = BatteryState::ac_no_battery;
        return row;
    }

    // The kernel's POWER_SUPPLY_STATUS is a CLOSED set of five values
    // (power_supply.h): Unknown, Charging, Discharging, Not charging, Full.
    // All five are handled, and "Not charging" is one of them — dropping it
    // into `unknown` is the same information loss the Windows and macOS legs
    // carried until PR #4009's review found it on real hardware. Linux states
    // it outright rather than leaving it to be inferred from two booleans, so
    // there is nothing to classify: the kernel already answered.
    const auto status = find_value("POWER_SUPPLY_STATUS").value_or("");
    if (status == "Charging")
        row.state = BatteryState::charging;
    else if (status == "Discharging")
        row.state = BatteryState::discharging;
    else if (status == "Full")
        row.state = BatteryState::full;
    else if (status == "Not charging")
        row.state = BatteryState::not_charging;
    else
        // "Unknown", an absent key, or a value outside the documented set —
        // the only cases where the kernel genuinely has not told us.
        row.state = BatteryState::unknown;

    auto to_int = [](std::string_view s) -> std::optional<int> {
        if (s.empty())
            return std::nullopt;
        int v = 0;
        auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
        // Require the WHOLE field to parse as the integer — from_chars on
        // its own accepts a leading-numeric prefix ("71junk" -> 71), which
        // would silently accept a malformed/truncated sysfs value as a
        // real reading (PH-016).
        if (ec != std::errc{} || ptr != s.data() + s.size())
            return std::nullopt;
        return v;
    };

    if (auto cap = find_value("POWER_SUPPLY_CAPACITY"))
        row.percent = to_int(*cap).value_or(-1);
    if (auto cyc = find_value("POWER_SUPPLY_CYCLE_COUNT"))
        row.cycle_count = to_int(*cyc).value_or(-1);
    // Health = current full-charge capacity / design capacity — only
    // honestly derivable when the driver exposes BOTH keys.
    if (auto full = find_value("POWER_SUPPLY_CHARGE_FULL")) {
        if (auto design = find_value("POWER_SUPPLY_CHARGE_FULL_DESIGN")) {
            auto f = to_int(*full);
            auto d = to_int(*design);
            if (f && d && *d > 0)
                row.health_percent = std::clamp(static_cast<int>(
                    (static_cast<long long>(*f) * 100) / *d), 0, 100);
        }
    }
    if (auto tte = find_value("POWER_SUPPLY_TIME_TO_EMPTY_NOW"))
        row.time_to_empty_min = to_int(*tte).transform([](int secs) { return secs / 60; }).value_or(-1);

    return row;
}

// ── one read, reduced to one power fact ───────────────────────────────────

/// One read of every power source the OS lists. `ok` says the read as a whole answered (power_health maps a
/// false to its failure statuses). `complete` says every power source the OS listed was read; a reader never
/// sets it when `ok` is false.
struct BatteryRead {
    bool ok{false};
    bool complete{false};
    std::vector<BatteryRow> rows;
};

enum class PowerSource { unreadable, no_battery, external, battery };

struct BatteryPower {
    PowerSource source{PowerSource::unreadable};
    int percent{-1}; // meaningful only on `battery`; -1 = unknown
};

/// PURE. A read that failed or was not complete is unreadable: the source that could not be read may be the one
/// discharging, or the one with charge left, so nothing is concluded from the rows that were read. A source that
/// is not present, or is a peripheral's, is not counted; with none left the answer is no_battery. Any counted
/// source discharging is `battery`, with the HIGHEST known percent over all counted sources (a second battery
/// with charge left means the device is not low). Otherwise a counted source that is charging, full or not
/// charging is `external`; all unknown is unreadable.
[[nodiscard]] inline BatteryPower battery_power(const BatteryRead& read) noexcept {
    if (!read.ok || !read.complete)
        return {};
    bool present = false;
    bool discharging = false;
    bool external = false;
    int percent = -1;
    for (const auto& row : read.rows) {
        if (!row.present || row.peripheral)
            continue;
        present = true;
        percent = (std::max)(percent, row.percent);
        discharging = discharging || row.state == BatteryState::discharging;
        external = external || row.state == BatteryState::charging || row.state == BatteryState::full ||
                   row.state == BatteryState::not_charging;
    }
    if (!present)
        return {PowerSource::no_battery, -1};
    if (discharging)
        return {PowerSource::battery, percent};
    return {external ? PowerSource::external : PowerSource::unreadable, -1};
}

} // namespace yuzu::shared
