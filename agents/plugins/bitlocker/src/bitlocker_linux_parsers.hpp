/**
 * bitlocker_linux_parsers.hpp -- the pure part of the bitlocker plugin's Linux leg.
 *
 * Acquisition (bitlocker_plugin.cpp, __linux__ branch) is in-process, no subprocess: libblkid
 * enumerates each block device whose TYPE is "crypto_LUKS", and a read-only open of each device
 * the kernel lists in /sys/class/block tells whether the OS lets the caller read them at all.
 *
 * Everything past those reads lives here and is testable without root, a block device or a LUKS
 * volume: the AM-12 `encryption|<device>|encrypted|-` row (agents/shared/protection_row_schema.hpp),
 * the row cap, the rule that a refused open is a permission_denied answer, and the rule that any
 * read that did not complete is a closed token on the answer, so a scan that missed devices is
 * never a supported one that lists fewer.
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
/// EACCES and EPERM are a refusal, ENOENT (the node is gone) is nothing, and any other failure
/// (the device is busy or holds no medium) is a device that was not read, recorded on
/// `constraint`. A refused device cannot be probed, so a probe that found no LUKS device on such a
/// host has not shown there is none.
template <typename OpenErrno>
[[nodiscard]] inline bool devices_refused(const std::vector<std::string>& dev_names,
                                          OpenErrno&& open_errno,
                                          yuzu::shared::ConstraintAccumulator& constraint) {
    for (const auto& name : dev_names) {
        const int err = open_errno(name);
        if (err == EACCES || err == EPERM)
            return true;
        if (err != 0 && err != ENOENT)
            constraint.add_failure("bitlocker:device_open_failed");
    }
    return false;
}

/// What the shell found out about its own reads. It only gathers these facts; the rule from each
/// to a closed token is record_scan_failures.
struct ScanFacts {
    bool listing_failed = false; ///< /sys/class/block could not be opened or walked to its end
    bool probe_failed = false;   ///< blkid_probe_all returned non-zero
    bool device_dropped = false; ///< libblkid listed a LUKS device that then had no verified name
};

/// Records a token for every read that did not complete: each one means the device list may be
/// short, which must never read as a supported answer with fewer rows.
inline void record_scan_failures(const ScanFacts& facts,
                                 yuzu::shared::ConstraintAccumulator& constraint) {
    if (facts.listing_failed)
        constraint.add_failure("bitlocker:block_listing_failed");
    if (facts.probe_failed)
        constraint.add_failure("bitlocker:blkid_probe_failed");
    if (facts.device_dropped)
        constraint.add_failure("bitlocker:luks_device_dropped");
}

} // namespace yuzu::bitlocker::linux_dm
