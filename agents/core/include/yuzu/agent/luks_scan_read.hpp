#pragma once

/**
 * luks_scan_read.hpp -- the bounded scan of the Linux block devices for LUKS superblocks: every
 * device the kernel lists in /sys/class/block is opened read-only and probed with libblkid on its
 * own open descriptor. No libblkid cache is read or written.
 *
 * WHY THIS LIVES IN AGENT-CORE (ADR-3008): an open or a read of a device whose storage stopped
 * answering never returns, so bounding the wait needs a detached thread, and a detached thread whose
 * code lives in a plugin is a use-after-unload. The plugin calls the exported function ONLY.
 *
 * One scan in flight, process-wide (bounded_single_flight.hpp). A second caller waits for it inside
 * its own deadline. The answer is plain copied data and is never an empty success: whenever no scan
 * completed, `failure` is set, to one of
 *   luks:timeout       the deadline passed before the scan ended
 *   luks:busy          no scan was started: another one held the slot past this deadline, an earlier
 *                      one is still blocked, or the outstanding-call ceiling refused
 *   luks:unreadable    the scan threw
 *   luks:unsupported   this build has no scan (not Linux)
 * With `failure` set, `devices` says nothing about the host.
 */

#include <chrono>
#include <functional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>

namespace yuzu::agent {

/// What one probe of a listed device found.
enum class LuksProbeResult { unread, not_luks, luks };

struct LuksProbe {
    LuksProbeResult result = LuksProbeResult::unread;
    int error = 0; ///< errno of a failed open or read; 0 when libblkid could not tell
};

struct LuksScan {
    BoundedStatus status = BoundedStatus::Rejected;
    std::string failure;
    bool listing_failed = false; ///< /sys/class/block could not be walked to its end
    std::vector<std::string> devices; ///< names (`sda3`, `dm-0`) that hold a LUKS superblock
    std::vector<int> unread; ///< one LuksProbe::error per device not probed and still listed
};

/// The three OS reads of a scan, for the test seam.
struct LuksScanOps {
    std::function<bool(std::vector<std::string>&)> list; ///< false: the names are incomplete
    std::function<LuksProbe(const std::string&)> probe;
    std::function<bool(const std::string&)> listed; ///< whether the kernel still lists the device
};

/// The longest read_luks_devices_bounded waits, whatever deadline it is given.
inline constexpr std::chrono::milliseconds kLuksScanDeadline{9500};

/// Scans the block devices of this host in one bounded call: the deadline covers the wait for the
/// slot and the scan, which checks it between two devices. Out-of-line (agent-core only).
YUZU_EXPORT LuksScan read_luks_devices_bounded(std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected reads. No default arguments (see
/// keychain_read.hpp).
YUZU_EXPORT LuksScan read_luks_devices_bounded_for_test(std::chrono::milliseconds deadline,
                                                        const LuksScanOps& ops);

} // namespace yuzu::agent
