#pragma once

/**
 * macos_firmlinks_read.hpp -- bounded, abandonable read of the macOS firmlinks the all-volumes and root `/` file
 * searches use to tell which directories of the Data volume the system volume already reaches.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * The read opens /usr/share/firmlinks and takes the device and inode of both sides of each pair, and none of those
 * calls has a deadline of its own. Bounding the WAIT needs a detached thread (`yuzu::shared::bounded_call_ex`), and a
 * detached thread whose code lives in a plugin shared object is killed by dlclose() of that plugin. Same argument, and
 * same answer, as proc_snapshot_read.hpp: the bounded body lives here, in agent-core, which is never unloaded. The
 * plugin calls the exported function ONLY and never instantiates the driver. Of ADR-3008's headers this one includes
 * only bounded_status.hpp (the driver is included by the .cpp), as binary_version_read.hpp does, so a plugin that
 * includes it reaches the driver by no path.
 *
 * ONE READ, ONE THREAD, ONE IN FLIGHT
 * -----------------------------------
 * A process-wide slot admits one read at a time. A call that finds a read in flight waits behind it inside its own
 * deadline (SlotWait::within_deadline, ADR-3008 D2), so a healthy overlap is an answer, never a degraded one, and no
 * second thread is stacked. When the deadline passes first the call answers Busy while the read is healthy and
 * Abandoned when an earlier call hit its deadline and its worker is still blocked; a call that was never admitted
 * starts no read. The slot and the driver are the shared ones (bounded_single_flight.hpp). The worker owns a COPY of
 * the mount points it is given and every descriptor it opens (RAII on the worker); the caller receives copies.
 *
 * WHAT IS READ AND WHAT IS ANSWERED
 * ---------------------------------
 * Nothing is read unless the longest mount point at or above the list's path is `/` (a list that lies on another
 * mount is never opened). Mount paths compare in macos_mount_fold. Then: one no-follow bounded read of /usr/share/firmlinks, parse_firmlinks, the pairs
 * probeable_firmlinks keeps (a side on or under a mount of `pair_mounts` other than `/` and the Data volume is never
 * looked up; the planner leaves a local mount of a searchable type out of that list), and one open of both sides of
 * each kept pair, with no link followed at any hop, whose device and inode must be equal (verified_firmlinks). The answer is
 * the status plus the verified pairs, and `verified` is set ONLY for a Completed read of a list that parsed: a list
 * that was not read, not parsed or not looked up is never an empty verified list. No status but Completed keeps
 * anything. Non-macOS builds answer Completed with no list.
 */

#include <chrono>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <network_fstype.hpp> // yuzu::shared::Firmlink (agents/shared)
#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// The read answers in a fraction of a millisecond on a healthy host; this only bounds a call that never returns.
/// ADR-3008 D6 wants it at least 4x the worst healthy time. Measured (2026-12-14, one macOS 27.2.1 arm64 host under a
/// build load, a debug build, a list of 19 pairs of which 18 verified; a throwaway program, not committed): 96 calls in
/// eight processes, the first call of each included, took 0.111 ms at the fastest, about 0.12 ms at the median and
/// 1.742 ms at the slowest, the first call of one process. Four times that is 7 ms, so 2000 ms stands.
inline constexpr std::chrono::milliseconds kFirmlinksReadDeadline{2000};

struct FirmlinksRead {
    BoundedStatus status = BoundedStatus::Rejected;
    /// The firmlinks whose two sides are one directory, in the list's order. Set only for a Completed read of a list
    /// that parsed; an empty vector is a parsed list none of whose probeable pairs verified.
    std::optional<std::vector<yuzu::shared::Firmlink>> verified;
};

/// Reads the verified firmlinks in ONE bounded call. `mount_points` are the mount points of the host as the caller
/// read them, with both spellings of every share; the list guard judges them all. `pair_mounts` are those the pair
/// filter drops a side by (file_search::firmlink_probe_mounts builds both); the worker copies them. Out-of-line
/// (agent-core only). No default arguments (see keychain_read.hpp).
YUZU_EXPORT FirmlinksRead read_macos_firmlinks(const std::vector<std::string>& mount_points,
                                               const std::vector<std::string>& pair_mounts,
                                               std::chrono::milliseconds deadline);

/// Test seam: same driver and a slot of its own, an injected reader of the whole OS side: it receives the worker's
/// copies of `mount_points` and `pair_mounts` and answers the verified pairs or none.
YUZU_EXPORT FirmlinksRead read_macos_firmlinks_for_test(
    const std::vector<std::string>& mount_points, const std::vector<std::string>& pair_mounts,
    std::chrono::milliseconds deadline,
    const std::function<std::optional<std::vector<yuzu::shared::Firmlink>>(const std::vector<std::string>&,
                                                                           const std::vector<std::string>&)>& reader);

} // namespace yuzu::agent
