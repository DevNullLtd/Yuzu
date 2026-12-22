#pragma once

/**
 * win_volumes.hpp -- bounded read of the Windows volumes: their mount points, filesystem and the
 * physical drives behind them.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * Asking a volume which disks back it (IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS on a zero-access
 * handle) is a synchronous DeviceIoControl with no deadline. Bounding the wait needs a detached
 * worker, whose code must not live in a plugin the agent can unload (see bounded_single_flight.hpp
 * and ADR-3008 D1, D3, D5). The disk_actions `volumes` leg calls the exported function only.
 *
 * WHAT THE WORKER OWNS
 * --------------------
 * One walk is in flight process-wide. The worker sets the thread error mode (so a not-ready volume
 * answers an error instead of raising a dialog), owns the FindFirstVolumeW search handle and every
 * volume handle it opens, and closes them on its own thread; the caller receives plain UTF-8 data.
 * The walk has two phases: list every volume name (at most kMaxVolumes), then read each volume's
 * facts, each in its own try/catch so one volume that throws is kept as `unread` and the others
 * still answer.
 *
 * A second caller waits for a healthy walk inside its own deadline; after a deadline hit, callers
 * are answered Abandoned until the blocked worker returns. Only a Completed result carries
 * volumes: any other status keeps none (a timed-out worker may have read some, and those are
 * discarded).
 *
 * THE DEADLINE covers the whole walk, so it is a whole-walk figure, kept inside the device record's
 * section limit (kDeviceCiSectionLimit, 60 s).
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

/// One disk extent of a volume.
struct VolumeExtent {
    std::uint32_t disk_number = 0;
    std::uint64_t length = 0;
};

/// What one volume answered. A per-call error field is SET when that call failed and empty when it
/// succeeded: a failed call whose error code reads 0 is still a failure.
struct VolumeFacts {
    std::string name;                         ///< \\?\Volume{guid}\ in UTF-8
    bool unread = false;                      ///< reading this volume threw: nothing below is kept
    std::vector<std::string> mount_points;    ///< drive letters and folder mounts, UTF-8
    std::optional<std::uint32_t> mounts_error;  ///< either mount-path call failed
    std::string device_name;                  ///< the NT device name (\Device\HarddiskVolume3), empty when none was read
    std::optional<std::uint32_t> device_error;  ///< QueryDosDeviceW failed (the names-only read only)
    std::string fstype;                       ///< empty when none was read
    std::optional<std::uint32_t> fstype_error;  ///< GetVolumeInformationW failed
    std::optional<std::uint32_t> open_error;    ///< the zero-access volume open failed
    std::optional<std::uint32_t> extents_error; ///< the extents ioctl failed
    bool extents_short_reply = false;         ///< the ioctl succeeded but answered less than its header
    std::uint32_t extents_reported = 0;       ///< the extent count the device stated
    std::vector<VolumeExtent> extents;        ///< the extents that fit the reply, at most kMaxVolumeExtents
};

/// How the volume listing ended.
enum class VolumeEnumEnd {
    Complete,    ///< every volume was listed
    FirstFailed, ///< FindFirstVolumeW failed
    NextFailed,  ///< FindNextVolumeW failed with something other than ERROR_NO_MORE_FILES
    Capped,      ///< more than kMaxVolumes volumes exist: the first kMaxVolumes were read
    Threw,       ///< the listing threw
};

struct Volumes {
    BoundedStatus status = BoundedStatus::Rejected;
    VolumeEnumEnd enum_end = VolumeEnumEnd::Complete;
    std::uint32_t enum_error = 0; ///< the Find*VolumeW error for FirstFailed and NextFailed
    std::vector<VolumeFacts> volumes;
};

/// Volumes past this many are not read.
inline constexpr std::size_t kMaxVolumes = 256;

/// Extents kept per volume: the size of the reply buffer.
inline constexpr std::uint32_t kMaxVolumeExtents = 32;

/// The whole-walk deadline: ADR-3008 D6 sets it at no less than four times the worst healthy walk
/// measured on a real host.
inline constexpr std::chrono::milliseconds kVolumesDeadline{15000};

/// The longest the names-only listing is given by its own bound. A caller with less time left passes less. ADR-3008
/// D6 wants it at least 4x the worst healthy time. Measured (2026-12-14, one Windows 11 host, an MSVC debug build,
/// three fixed volumes of which one has a drive letter; a throwaway program, not committed): nine consecutive calls of
/// `read_volume_names` alone, the cold first call included, each answered Completed with all three volumes and took
/// 0.16 ms at the fastest, 0.18 ms at the median and 0.68 ms at the slowest, the first. The bar is 1,250 ms, so 5000 ms
/// stands.
inline constexpr std::chrono::milliseconds kVolumeNamesDeadline{5000};

/// Reads every volume in ONE bounded call. Non-Windows builds answer Completed with no volume.
/// Out-of-line (agent-core only).
YUZU_EXPORT Volumes read_volumes(std::chrono::milliseconds deadline);

/// Lists every volume's name and mount points in ONE bounded call, behind a slot of its own. It opens no volume:
/// no zero-access handle, no extents control and no filesystem query, so a dead volume cannot hold it. The
/// answer is the names, mount points and NT device name (VolumeFacts::name, ::mount_points, ::mounts_error,
/// ::device_name, ::device_error, the last from QueryDosDeviceW, which asks the object manager and opens no
/// volume); more than
/// kMaxVolumes volumes end Capped, a failed listing ends FirstFailed or NextFailed, and any status but Completed
/// keeps no volume. The worker owns the FindFirstVolumeW handle and closes it. Out-of-line (agent-core only);
/// non-Windows builds answer Completed with no volume.
YUZU_EXPORT Volumes read_volume_names(std::chrono::milliseconds deadline);

/// Test seam of read_volumes: same driver, slot and loops, injected listing and per-volume reader. `list` answers
/// the enum end and the names (each in a VolumeFacts::name); more than kMaxVolumes names end Capped.
/// Both must own everything they touch. No default arguments (see keychain_read.hpp).
YUZU_EXPORT Volumes read_volumes_for_test(
    std::chrono::milliseconds deadline, const std::function<Volumes()>& list,
    const std::function<VolumeFacts(const std::string&)>& read);

/// Test seam of read_volume_names: its own slot, the same loops, an injected listing and per-name reader.
YUZU_EXPORT Volumes read_volume_names_for_test(
    std::chrono::milliseconds deadline, const std::function<Volumes()>& list,
    const std::function<VolumeFacts(const std::string&)>& read);

} // namespace yuzu::agent::win
