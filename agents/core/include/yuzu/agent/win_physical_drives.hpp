#pragma once

/**
 * win_physical_drives.hpp -- bounded read of the bus and seek penalty of the physical drives.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * Opening \\.\PhysicalDrive<n> and asking it for its storage properties (DeviceIoControl) takes no
 * deadline. Bounding the wait needs a detached worker, whose code must not live in a plugin the
 * agent can unload (see bounded_single_flight.hpp). Plugins call the exported functions only.
 *
 * One read of all the drives asked for is in flight process-wide; the worker opens, queries and
 * closes every drive handle itself, and the result owns its data. A second caller waits for a
 * healthy read inside its own deadline; after a deadline hit, callers are answered Abandoned until
 * the blocked worker returns. Only a Completed result carries answers: any other status keeps none
 * (a timed-out worker may have read some drives, and those are discarded).
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

/// What one drive answered: the STORAGE_BUS_TYPE value, and the seek penalty if it said.
struct DriveIdentity {
    std::uint32_t bus_type = 0;
    std::optional<bool> seek_penalty; ///< nullopt: the device did not answer that query
};

struct PhysicalDrives {
    BoundedStatus status = BoundedStatus::Rejected;
    /// One entry per index asked, in order. nullopt: no answer is kept for that drive (no index,
    /// an index at or past kMaxPhysicalDrives, it could not be opened or queried, or the read did
    /// not complete).
    std::vector<std::optional<DriveIdentity>> identities;
};

/// Drive numbers at or past this are not read.
inline constexpr std::uint32_t kMaxPhysicalDrives = 64;

inline constexpr std::chrono::milliseconds kPhysicalDrivesDeadline{5000};

/// Reads every present index below kMaxPhysicalDrives in ONE bounded call. Non-Windows builds
/// answer Completed with no identity kept. Out-of-line (agent-core only).
YUZU_EXPORT PhysicalDrives read_physical_drives(std::chrono::milliseconds deadline,
                                                const std::vector<std::optional<std::uint32_t>>& indices);

/// Test seam: same driver, slot and loop, injected per-drive reader. The reader must own everything
/// it touches. No default arguments (see keychain_read.hpp).
YUZU_EXPORT PhysicalDrives read_physical_drives_for_test(
    std::chrono::milliseconds deadline, const std::vector<std::optional<std::uint32_t>>& indices,
    const std::function<std::optional<DriveIdentity>(std::uint32_t)>& read_drive);

} // namespace yuzu::agent::win
