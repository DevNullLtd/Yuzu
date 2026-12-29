/**
 * bitlocker_linux_parsers.hpp -- the pure part of the bitlocker plugin's Linux leg.
 *
 * Acquisition is agent-core's bounded scan (yuzu/agent/luks_scan_read.hpp), in-process, no
 * subprocess: each device the kernel lists in /sys/class/block is opened and probed with libblkid.
 *
 * Everything past those reads lives here and is testable without root, a block device or a LUKS
 * volume: the AM-12 `encryption|<device>|encrypted|-` row (agents/shared/protection_row_schema.hpp),
 * the row cap, the rule that a refused device is a permission_denied answer, and the rule that any
 * listed device that was not probed is a closed token on the answer, so a scan that missed devices
 * is never a supported one that lists fewer.
 */
#pragma once

#include <cerrno>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <constraint_accumulator.hpp>
#include <protection_row_schema.hpp>

namespace yuzu::bitlocker::linux_dm {

/// The row of one LUKS block device (`sda3`, `dm-0`, `nvme0n1p3`): the device is encrypted, and
/// the schema has no slot for a method, so it is `-`. nullopt when the name is not a volume id
/// the schema accepts.
[[nodiscard]] inline std::optional<std::string> format_state_row(std::string_view dev_name) {
    if (!yuzu::shared::protection_volume_id_ok(dev_name))
        return std::nullopt;
    return "encryption|" + std::string(dev_name) + "|encrypted|-";
}

/// The rows of every LUKS device the schema can carry. A name the schema refuses is skipped and
/// a device past the row cap ends the walk; each records a closed token on `constraint`.
[[nodiscard]] inline std::vector<std::string>
luks_state_rows(const std::vector<std::string>& dev_names,
                yuzu::shared::ConstraintAccumulator& constraint) {
    std::vector<std::string> rows;
    for (const auto& name : dev_names) {
        if (rows.size() >= yuzu::shared::kProtectionMaxVolumes) {
            constraint.add_failure("bitlocker:volume_rows_capped");
            break;
        }
        auto row = format_state_row(name);
        if (!row) {
            constraint.add_failure("bitlocker:volume_id_unreadable");
            continue;
        }
        rows.push_back(std::move(*row));
    }
    return rows;
}

/// Records a closed token for every part of the scan that did not complete: a listing cut short,
/// and each device still listed that was not probed (`unread` holds its errno, 0 when libblkid
/// could not tell). Returns true at the first EACCES or EPERM: the OS refuses the caller, so a scan
/// that found no LUKS device has not shown there is none.
[[nodiscard]] inline bool record_unread(bool listing_failed, const std::vector<int>& unread,
                                        yuzu::shared::ConstraintAccumulator& constraint) {
    if (listing_failed)
        constraint.add_failure("bitlocker:block_listing_failed");
    for (const int err : unread) {
        if (err == EACCES || err == EPERM)
            return true;
        constraint.add_failure(err == 0 ? "bitlocker:blkid_probe_failed"
                                        : "bitlocker:device_open_failed");
    }
    return false;
}

} // namespace yuzu::bitlocker::linux_dm
