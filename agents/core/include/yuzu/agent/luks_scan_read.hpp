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
 *   luks:deadline_exceeded       the deadline passed before the scan ended, the scan threw, or the
 *                                outstanding-call ceiling refused to start one
 *   luks:call_in_progress        another scan held the slot past this deadline; none was started
 *   luks:abandoned_call_pending  an earlier scan is still blocked; none was started
 *   luks:unsupported             this build has no scan (not Linux)
 * The first three end in a bounded_cause() token, on which the daily sync skips its cycle.
 * With `failure` set, `devices` says nothing about the host.
 */

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>

namespace yuzu::agent {

/// What one probe of a listed device found. `damaged` is a LUKS signature that does not show a
/// volume by itself: no valid primary header (a LUKS2 volume cryptsetup can still open from its
/// second header, or a leftover of one), or a valid one beside another filesystem's signature.
enum class LuksProbeResult { unread, not_luks, luks, damaged };

struct LuksProbe {
    LuksProbeResult result = LuksProbeResult::unread;
    int error = 0; ///< errno of a failed open or read
    std::string md_holder{}; ///< the running md array that holds a device with a LUKS signature
    bool full_header = false; ///< offset 0 gave a full header, so an md array is running
};

struct LuksScan {
    BoundedStatus status = BoundedStatus::Rejected;
    std::string failure;
    bool listing_failed = false; ///< /sys/class/block could not be walked to its end
    std::vector<std::string> devices; ///< names (`sda3`, `dm-0`) that hold a LUKS superblock
    std::vector<std::string> damaged; ///< names whose probe read `damaged`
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

/// Whether @p header carries the LUKS magic of a header at offset 0.
inline bool has_luks_magic(const std::array<unsigned char, kLuksHeaderBytes>& header) {
    return std::memcmp(header.data(), "LUKS\xba\xbe", 6) == 0;
}

/// Whether @p header, read at offset 0, is a valid LUKS header: the magic, version 1, or version 2
/// naming offset 0 (both big-endian; the offset at byte 256). No checksum is verified.
inline bool is_luks_header(const std::array<unsigned char, kLuksHeaderBytes>& header) {
    if (!has_luks_magic(header) || header[6] != 0 || (header[7] != 1 && header[7] != 2))
        return false;
    if (header[7] == 1)
        return true;
    for (std::size_t i = 256; i < 264; ++i)
        if (header[i] != 0)
            return false;
    return true;
}

/// Where a LUKS2 second header can sit: after the first, at the header area sizes the format
/// allows (libblkid's list).
inline constexpr std::array<std::uint64_t, 9> kLuks2SecondaryOffsets{
    0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000};

/// Whether @p header, read at @p offset, is a LUKS2 second header: its own magic, version 2, and
/// it names the offset it was read at, so the copy inside a partition further along does not count.
inline bool is_luks2_secondary(const std::array<unsigned char, kLuksHeaderBytes>& header,
                               std::uint64_t offset) {
    if (std::memcmp(header.data(), "SKUL\xba\xbe", 6) != 0 || header[6] != 0 || header[7] != 2)
        return false;
    std::uint64_t named = 0;
    for (std::size_t i = 256; i < 264; ++i)
        named = named << 8 | header[i];
    return named == offset;
}

/// A signature written past the first 512 bytes by a filesystem that can leave offset 0 as it was.
struct OtherSignature {
    std::uint64_t at;
    std::string_view magic;
};

/// The signatures looked for beside a valid LUKS header. A LUKS header's own bytes at these places
/// are zero: a LUKS1 header ends at byte 592 and its first key slot starts at 4096, and a LUKS2
/// binary header is zero from 512 to 4096.
inline constexpr std::array<OtherSignature, 3> kOtherSignatures{{
    {1024, "\x10\x20\xf5\xf2"}, // F2FS
    {1080, "\x53\xef"},         // ext2, ext3, ext4
    {4086, "SWAPSPACE2"},       // swap made with 4 KiB pages
}};

/// Reads the LUKS header at offset 0 and, where there is none, the places a LUKS2 second header can
/// sit; where there is a valid one, the places of kOtherSignatures. @p read(offset, buffer, size) is
/// pread-shaped: the bytes read, or -errno. A short read is past the end of the device, so nothing
/// is there; a failed read is `unread` with its errno.
template <class Read> LuksProbe probe_luks_signature(Read&& read) {
    std::array<unsigned char, kLuksHeaderBytes> header{};
    long got = read(std::uint64_t{0}, header.data(), header.size());
    if (got < 0)
        return {LuksProbeResult::unread, static_cast<int>(-got)};
    if (static_cast<std::size_t>(got) != header.size())
        return {LuksProbeResult::not_luks, 0};
    if (has_luks_magic(header)) {
        if (!is_luks_header(header))
            return {LuksProbeResult::damaged, 0, {}, true};
        for (const auto& [at, magic] : kOtherSignatures) {
            got = read(at - at % header.size(), header.data(), header.size());
            if (got < 0)
                return {LuksProbeResult::unread, static_cast<int>(-got)};
            if (static_cast<std::size_t>(got) == header.size() &&
                std::memcmp(header.data() + at % header.size(), magic.data(), magic.size()) == 0)
                return {LuksProbeResult::damaged, 0, {}, true};
        }
        return {LuksProbeResult::luks, 0, {}, true};
    }
    for (const std::uint64_t offset : kLuks2SecondaryOffsets) {
        got = read(offset, header.data(), header.size());
        if (got < 0)
            return {LuksProbeResult::unread, static_cast<int>(-got)};
        if (static_cast<std::size_t>(got) != header.size())
            break;
        if (is_luks2_secondary(header, offset))
            return {LuksProbeResult::damaged, 0, {}, true};
    }
    return {LuksProbeResult::not_luks, 0, {}, true};
}

/// The running md array that holds @p name under @p root (/sys/class/block), or empty. A RAID
/// member whose superblock sits at its end shows the array's LUKS header at offset 0; the array is
/// the volume, and the scan drops the member when its probe of the array found it running. An
/// array with size 0 (assembled, not running) shows nothing, so its member answers. A dm holder (an
/// opened LUKS mapping) does not count, and holders or a size that cannot be read leave the device
/// a volume.
inline std::string md_array_holding(const std::filesystem::path& root, const std::string& name) {
    std::error_code ec;
    for (std::filesystem::directory_iterator it{root / name / "holders", ec}, end; !ec && it != end;
         it.increment(ec)) {
        const std::string holder = it->path().filename().string();
        std::ifstream size(root / holder / "size");
        unsigned long long sectors = 0;
        if (holder.starts_with("md") && size >> sectors && sectors != 0)
            return holder;
    }
    return {};
}

/// Whether sysfs under @p root gives @p name the device number @p major_number:@p minor_number,
/// so a node opened by that name is this device. A `dev` attribute that cannot be read is not.
inline bool has_device_number(const std::filesystem::path& root, const std::string& name,
                              unsigned major_number, unsigned minor_number) {
    std::ifstream attribute(root / name / "dev");
    std::string held;
    return attribute >> held &&
           held == std::to_string(major_number) + ':' + std::to_string(minor_number);
}

/// The /dev node of the sysfs name @p name: sysfs writes the '/' of a node name as '!'.
inline std::string device_node(std::string name) {
    std::replace(name.begin(), name.end(), '!', '/');
    return "/dev/" + name;
}

// <errno.h> ENOMEDIUM and <linux/cdrom.h> CDS_*, asserted equal in luks_scan_read.cpp: those
// names exist on Linux only, and the rule below is tested on every host.
inline constexpr int kNoMedium = 123;
inline constexpr int kCdNoDisc = 1;
inline constexpr int kCdTrayOpen = 2;

/// Whether a read that failed with @p error is a drive with no medium, which holds nothing. A CD
/// drive with no disc or an open tray fails the read with EIO; @p drive_status is the
/// CDROM_DRIVE_STATUS answer, -1 where the device is no CD drive.
inline bool is_empty_drive(int error, int drive_status) {
    if (error == kNoMedium)
        return true;
    return error == EIO && (drive_status == kCdNoDisc || drive_status == kCdTrayOpen);
}

/// The verdict on an opened device over its pread-shaped @p read. @p empty_drive(error) says
/// whether a failed read is a drive with no medium, which holds nothing; @p md_holder() the
/// running md array that holds the device, or empty.
template <class Read, class EmptyDrive, class MdHolder>
LuksProbe judge_device(Read&& read, EmptyDrive&& empty_drive, MdHolder&& md_holder) {
    LuksProbe probe = probe_luks_signature(read);
    if (probe.result == LuksProbeResult::unread)
        return empty_drive(probe.error) ? LuksProbe{LuksProbeResult::not_luks, 0} : probe;
    if (probe.result != LuksProbeResult::not_luks)
        probe.md_holder = md_holder();
    return probe;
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
