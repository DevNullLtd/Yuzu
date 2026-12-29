#pragma once

/**
 * luks_scan_read.hpp -- the bounded scan of the Linux block devices for LUKS superblocks: every
 * device the kernel lists in /sys/class/block is opened read-only and read for a LUKS header on its
 * own open descriptor. No cache is consulted, and no library beyond the C library is needed.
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

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <system_error>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>

namespace yuzu::agent {

/// What one probe of a listed device found.
enum class LuksProbeResult { unread, not_luks, luks };

struct LuksProbe {
    LuksProbeResult result = LuksProbeResult::unread;
    int error = 0; ///< errno of a failed open or read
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

namespace detail {

/// Names under @p root (/sys/class/block) that the kernel does not mark hidden. A hidden disk (an
/// NVMe multipath path device, nvmeXcYnZ) has no device node and cannot be opened; lsblk skips it
/// too. Only a `hidden` attribute that reads 1 drops an entry: a partition has none, and one that
/// cannot be read is not hidden. False when the listing failed or was cut short.
inline bool list_sysfs_block(const std::filesystem::path& root, std::vector<std::string>& names) {
    std::error_code ec;
    for (std::filesystem::directory_iterator it{root, ec}, end; !ec && it != end; it.increment(ec)) {
        std::ifstream hidden(it->path() / "hidden");
        if (hidden.get() != '1')
            names.push_back(it->path().filename().string());
    }
    return !ec;
}

/// Bytes of a LUKS2 binary header; a LUKS1 header's magic and version sit at the same place.
inline constexpr std::size_t kLuksHeaderBytes = 512;

/// Where a LUKS2 secondary header can start (util-linux LUKS2_HDR2_OFFSETS).
inline constexpr std::array<std::uint64_t, 9> kLuks2SecondaryOffsets{
    0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000};

/// Whether @p header, read at @p offset, is a LUKS header, by libblkid's rule: the primary magic at
/// offset 0, the LUKS2 secondary magic elsewhere, and a version 2 header must name the offset it
/// sits at (big-endian, byte 256).
inline bool is_luks_header(const std::array<unsigned char, kLuksHeaderBytes>& header,
                           std::uint64_t offset) {
    if (std::memcmp(header.data(), offset == 0 ? "LUKS\xba\xbe" : "SKUL\xba\xbe", 6) != 0)
        return false;
    if (header[6] != 0 || header[7] != 2) // version, big-endian
        return true;
    std::uint64_t named = 0;
    for (std::size_t i = 256; i < 264; ++i)
        named = (named << 8) | header[i];
    return named == offset;
}

/// Looks for a LUKS header at offset 0 and then at each secondary offset. @p read(offset, buffer,
/// size) is pread-shaped: the bytes read, or -errno. A short read is past the end of the device, so
/// nothing is there; a failed read is `unread` with its errno.
template <class Read> LuksProbe probe_luks_signature(Read&& read) {
    std::array<unsigned char, kLuksHeaderBytes> header{};
    for (std::size_t i = 0; i <= kLuks2SecondaryOffsets.size(); ++i) {
        const std::uint64_t offset = i == 0 ? 0 : kLuks2SecondaryOffsets[i - 1];
        const long got = read(offset, header.data(), header.size());
        if (got < 0)
            return {LuksProbeResult::unread, static_cast<int>(-got)};
        if (static_cast<std::size_t>(got) == header.size() && is_luks_header(header, offset))
            return {LuksProbeResult::luks, 0};
    }
    return {LuksProbeResult::not_luks, 0};
}

} // namespace detail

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
