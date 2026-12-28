/**
 * bitlocker_linux_parsers.hpp -- the pure part of the bitlocker plugin's Linux leg.
 *
 * Acquisition (bitlocker_plugin.cpp, __linux__ branch) is in-process, no subprocess: libblkid
 * enumerates each block device whose TYPE is "crypto_LUKS", and a read-only open of each device
 * the kernel lists in /sys/class/block tells whether the OS lets the caller read them at all.
 *
 * Everything past those reads lives here and is testable without root, a block device or a LUKS
 * volume: the AM-12 `encryption|<device>|encrypted|-` row (agents/shared/protection_row_schema.hpp),
 * the row cap, and the rule that a refused open is a permission_denied answer.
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

/// Whether the OS refuses the caller a read of any of the block devices that exist.
/// `open_errno(name)` is the errno of a read-only open of the device, or 0 when it opened:
/// EACCES and EPERM are a refusal, any other failure (the node is absent, the device is busy or
/// holds no medium) is not. A refused device cannot be probed, so a probe that found no LUKS
/// device on such a host has not shown there is none.
template <typename OpenErrno>
[[nodiscard]] inline bool devices_refused(const std::vector<std::string>& dev_names,
                                          OpenErrno&& open_errno) {
    for (const auto& name : dev_names) {
        const int err = open_errno(name);
        if (err == EACCES || err == EPERM)
            return true;
    }
    return false;
}

} // namespace yuzu::bitlocker::linux_dm
