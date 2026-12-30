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
/// second header, or a leftover of one), or a valid one beside another filesystem's signature or
/// RAID metadata, or on a disk the kernel holds partitions of.
/// `reencrypting` is a LUKS2 header that requires online re-encryption: the data can be part
/// plaintext. `null_cipher` is a header that names the null cipher: the data is plaintext.
enum class LuksProbeResult { unread, not_luks, luks, damaged, reencrypting, null_cipher };

struct LuksProbe {
    LuksProbeResult result = LuksProbeResult::unread;
    int error = 0; ///< errno of a failed open or read
    std::string md_holder{}; ///< the running md array that holds a device with a LUKS signature
    bool full_header = false; ///< offset 0 gave a full header, which an md array does when running
};

struct LuksScan {
    BoundedStatus status = BoundedStatus::Rejected;
    std::string failure;
    bool listing_failed = false; ///< /sys/class/block could not be walked to its end
    std::vector<std::string> devices; ///< names (`sda3`, `dm-0`) that hold a LUKS superblock
    std::vector<std::string> damaged; ///< names whose probe read `damaged`
    std::vector<std::string> reencrypting; ///< names whose probe read `reencrypting`
    std::vector<std::string> null_cipher; ///< names whose probe read `null_cipher`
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

/// The big-endian 64-bit number at @p at of @p header.
inline std::uint64_t big_endian_at(const std::array<unsigned char, kLuksHeaderBytes>& header,
                                   std::size_t at) {
    std::uint64_t value = 0;
    for (std::size_t i = at; i < at + 8; ++i)
        value = value << 8 | header[i];
    return value;
}

/// The LUKS2 header area sizes the format allows (libblkid's list): the binary header and its JSON
/// area. A second header sits straight after the first, so these are also its places.
inline constexpr std::array<std::uint64_t, 9> kLuks2SecondaryOffsets{
    0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000};

/// Whether @p header, read at offset 0, is a valid LUKS header: the magic, version 1, or version 2
/// naming offset 0 (byte 256) and an allowed header size (byte 8). No checksum is verified.
inline bool is_luks_header(const std::array<unsigned char, kLuksHeaderBytes>& header) {
    if (!has_luks_magic(header) || header[6] != 0 || (header[7] != 1 && header[7] != 2))
        return false;
    return header[7] == 1 || (big_endian_at(header, 256) == 0 &&
                              std::ranges::find(kLuks2SecondaryOffsets, big_endian_at(header, 8)) !=
                                  kLuks2SecondaryOffsets.end());
}

/// Whether @p header, read at @p offset, is a LUKS2 second header: its own magic, version 2, and
/// it names the offset it was read at, so the copy inside a partition further along does not count.
inline bool is_luks2_secondary(const std::array<unsigned char, kLuksHeaderBytes>& header,
                               std::uint64_t offset) {
    if (std::memcmp(header.data(), "SKUL\xba\xbe", 6) != 0 || header[6] != 0 || header[7] != 2)
        return false;
    return big_endian_at(header, 256) == offset;
}

/// The signature of a format that can sit on a device without writing over offset 0: any of
/// `magics` at any of `places` (byte offsets; a zero ends the list).
struct OtherSignature {
    std::array<std::uint32_t, 5> places{};
    std::array<std::string_view, 12> magics{};
};

using std::literals::string_view_literals::operator""sv;

/// libblkid's superblock places past the first 512 bytes, and a GPT header. A genuine LUKS header
/// matches none: below 4096 it holds only its own fields, key slot salts and zeros there, and from
/// 4096 on every magic is four bytes or more, against key material or JSON.
inline constexpr OtherSignature kOtherSignatures[]{
    {{512, 1024, 1536}, {"LABELONE"}},                                  // LVM2
    {{512, 4096}, {"EFI PART"}},                                        // GPT
    {{516, 4612}, {"!Stra0tis\x86\xff\x02^\x41rh"}},                    // Stratis
    {{544}, {"BFS1", "1SFB"}},                                          // BeFS
    {{1016, 10232, 16376, 19448}, {"\x20\x7e\x18\xfd", "\xfd\x18\x7e\x20"}}, // SysV
    {{1024}, {"BD", "H+", "HX"}},                                       // HFS, HFS+
    {{1024}, {"\x10\x20\xf5\xf2", "\xe2\xe1\xf5\xe0"}},                // F2FS, EROFS
    {{1030}, {"\x34\x34"}},                                             // NILFS2
    {{1040}, {"\x7f\x13", "\x8f\x13", "\x13\x7f", "\x13\x8f", "\x68\x24", "\x78\x24", "\x24\x68",
              "\x24\x78"}},                                             // minix 1, 2
    {{1048}, {"\x5a\x4d", "\x4d\x5a"}},                                 // minix 3
    {{1080}, {"\x53\xef"}},                                             // ext2, ext3, ext4
    {{1372, 9564, 66908, 263516}, // UFS, both byte orders
     {"\x54\x19\x01\x00"sv, "\x00\x01\x19\x54"sv, "\x19\x01\x54\x19"sv, "\x19\x54\x01\x19"sv,
      "\x12\x56\x19\x00"sv, "\x00\x19\x56\x12"sv, "\x14\x50\x09\x00"sv, "\x00\x09\x50\x14"sv,
      "\x95\x21\x61\x00"sv, "\x00\x61\x21\x95"sv, "\x94\x19\x23\x05"sv, "\x05\x23\x19\x94"sv}},
    {{2048}, {"\x2b\x55\x44", "\x44\x55\x2b"}},                         // Xenix
    {{1024}, {"\xf5\xfc\x01\xa5"}},                                     // VxFS
    {{8192}, {"\xa5\x01\xfc\xf5", "OracleCFS", "\x49\xe8\x95\xf9"}},   // VxFS, OCFS, HPFS
    {{1024, 2048, 4096, 8192}, {"OCFSV2"}},                             // OCFS2
    {{4096}, {"\xfc\x4e\x2b\xa9", "SPB5"}},                             // md 1.2 member, NetWare
    {{4120, 2097176},                                                   // bcache, bcachefs
     {"\xc6\x85\x73\xf6\x4e\x1a\x45\xca\x82\x65\xf5\x7f\x48\xba\x6d\x81",
      "\xc6\x85\x73\xf6\x66\xce\x90\xa9\xd9\x6a\x60\xcf\x80\x3d\xf7\xef"}},
    {{4640}, {"\xf0\x16\x78\x5a", "\xfd\x16\x78\x5a"}},                 // HighPoint RAID
    {{8212, 8244, 65536, 65588}, {"ReIsEr"}},                           // ReiserFS, Reiser4
    {{4086, 8182, 16374, 32758, 65526}, // swap and hibernation, 4 KiB to 64 KiB pages
     {"SWAPSPACE2", "SWAP-SPACE", "S1SUSPEND", "S2SUSPEND", "ULSUSPEND", "LINHIB0001"}},
    {{32768}, {"JFS1"}},                                                // JFS
    {{32769}, {"CD001", "BEA01", "BOOT2", "CDW02", "NSR02", "NSR03", "TEA01"}}, // ISO 9660, UDF
    {{32777}, {"CDROM"}},                                               // High Sierra
    {{65536}, {"\x01\x16\x19\x70"}},                                    // GFS, GFS2
    {{65600}, {"_BHRfS_M"}},                                            // btrfs
    {{1048576}, {"\x0d\xd0\x01\xc0"}},                                  // VMFS volume
    {{2097152}, {"\x5e\xf1\xab\x2f"}},                                  // VMFS
};

/// The bytes read from the front of a device with a valid header: past every place above.
inline constexpr std::size_t kLuksFrontBytes = 0x200000 + 512;

/// Whether @p front, the first bytes of a device, holds a signature of kOtherSignatures or a ZFS
/// uberblock.
inline bool shows_another_format(std::string_view front) {
    for (const auto& [places, magics] : kOtherSignatures)
        for (const std::size_t at : places)
            for (const auto magic : magics)
                if (at != 0 && !magic.empty() && at < front.size() &&
                    front.substr(at).starts_with(magic))
                    return true;
    // ZFS writes its uberblock at the transaction number modulo the slot count, so the newest can
    // be in any slot: the first label's ring is 128 KiB at 128 KiB, in steps of 1 KiB, and the
    // magic 0x00bab10c is held in either byte order.
    for (std::size_t at = 0x20000; at < 0x40000 && at < front.size(); at += 1024)
        if (front.substr(at).starts_with("\x0c\xb1\xba\x00\x00\x00\x00\x00"sv) ||
            front.substr(at).starts_with("\x00\x00\x00\x00\x00\xba\xb1\x0c"sv))
            return true;
    return false;
}

/// RAID metadata kept only at the end of a device, at libblkid's places: any of `magics` at byte
/// `byte` of any of `sectors`, counted in 512-byte sectors back from the end (a zero ends the
/// list).
struct EndSignature {
    std::array<std::uint16_t, 13> sectors{};
    std::uint16_t byte = 0;
    std::array<std::string_view, 2> magics{};
};

/// ponytail: JMicron and VIA mark a member with two bytes, which random ciphertext holds once in
/// 65536 devices, so they are not read; their checksums would tell them apart.
inline constexpr EndSignature kEndSignatures[]{
    {{1, 257}, 0, {"\xde\x11\xde\x11"}},                  // DDF
    {{2, 16}, 0, {"Intel Raid ISM Cfg Sig. "}},          // Intel, 512 B and 4 KiB sectors
    {{2}, 0, {"NVIDIA  "}},                              // NVIDIA
    {{1}, 0, {"$XIDE$"}},                                // LSI
    {{1}, 96, {"\x00\x00\x00\x2f"sv}},                    // Silicon Image
    {{1}, 256, {"DPTM"}},                                // Adaptec
    {{11}, 0, {"\xf3\x16\x78\x5a", "\xfd\x16\x78\x5a"}},  // HighPoint
    {{63, 255, 256, 16, 399, 591, 675, 735, 911, 974, 991, 951, 3087},
     0,
     {"Promise Technology, Inc."}},                      // Promise
};

/// The bytes read from the end of a device with a valid header: past every place above.
inline constexpr std::size_t kLuksTailBytes = 0x200000;

/// Whether @p tail, the last bytes of a device of @p size bytes, holds md 0.90 or 1.0 metadata or
/// a signature of kEndSignatures. A place before the start of the device wraps past its end.
inline bool shows_end_metadata(std::string_view tail, std::uint64_t size) {
    const std::uint64_t start = size - tail.size();
    const auto holds = [&](std::uint64_t at, std::string_view magic) {
        return !magic.empty() && at >= start && at < size &&
               tail.substr(at - start).starts_with(magic);
    };
    // md: version 0.90 (either byte order) is 64 KiB aligned at least 64 KiB from the end,
    // version 1.0 4 KiB aligned at least 8 KiB from it.
    if (holds((size & ~std::uint64_t{0xffff}) - 0x10000, "\xfc\x4e\x2b\xa9") ||
        holds((size & ~std::uint64_t{0xffff}) - 0x10000, "\xa9\x2b\x4e\xfc") ||
        holds((size & ~std::uint64_t{0xfff}) - 0x2000, "\xfc\x4e\x2b\xa9"))
        return true;
    for (const auto& [sectors, byte, magics] : kEndSignatures)
        for (const std::uint64_t back : sectors)
            for (const auto magic : magics)
                if (back != 0 && holds((size / 512 - back) * 512 + byte, magic))
                    return true;
    return false;
}

/// Whether the LUKS2 JSON area @p json requires online re-encryption (any spelling version).
/// ponytail: the text is searched, not parsed, so a token that quotes the word reads the same: the
/// safe side.
inline bool requires_reencryption(std::string_view json) {
    return json.substr(0, json.find('\0')).find("online-reencrypt") != std::string_view::npos;
}

/// Whether the header names the null cipher, which stores plaintext: version 1 in its cipher name
/// (byte 8), version 2 in the JSON area @p json. `null` is cryptsetup's other spelling of it.
/// ponytail: the JSON text is searched, so a key slot that alone names it reads the same: the safe
/// side.
inline bool has_null_cipher(const std::array<unsigned char, kLuksHeaderBytes>& header,
                            std::string_view json) {
    if (header[7] == 1) {
        const std::string_view name{reinterpret_cast<const char*>(header.data()) + 8, 32};
        const std::string_view cipher = name.substr(0, name.find('\0'));
        return cipher == "cipher_null" || cipher == "null";
    }
    const std::string_view text = json.substr(0, json.find('\0'));
    return text.find("cipher_null") != std::string_view::npos ||
           text.find("\"null-") != std::string_view::npos;
}

/// Fills @p out from @p offset, over as many reads as it takes: the bytes read, short only at the
/// end of the device, or -errno.
template <class Read>
long read_full(Read& read, std::uint64_t offset, unsigned char* out, std::size_t size) {
    std::size_t done = 0;
    while (done < size) {
        const long got = read(offset + done, out + done, size - done);
        if (got < 0)
            return got;
        if (got == 0)
            break;
        done += static_cast<std::size_t>(got);
    }
    return static_cast<long>(done);
}

/// Reads the LUKS header at offset 0 and, where there is none, the places a LUKS2 second header can
/// sit; where there is a valid one, the front of the device for kOtherSignatures and the end of
/// its @p device_bytes for metadata kept there.
/// @p read(offset, buffer, size) is pread-shaped: the bytes read, or -errno. A short read of the
/// header is past the end of the device, so nothing is there; a failed read is `unread` with its
/// errno.
template <class Read>
LuksProbe probe_luks_signature(Read&& read, std::uint64_t device_bytes) {
    std::array<unsigned char, kLuksHeaderBytes> header{};
    long got = read(std::uint64_t{0}, header.data(), header.size());
    if (got < 0)
        return {LuksProbeResult::unread, static_cast<int>(-got)};
    if (static_cast<std::size_t>(got) != header.size())
        return {LuksProbeResult::not_luks, 0};
    if (has_luks_magic(header)) {
        if (!is_luks_header(header))
            return {LuksProbeResult::damaged, 0, {}, true};
        // Version 2 has a JSON area from 4096 to hdr_size; in version 1 byte 8 is the cipher name.
        const std::size_t json_end = header[7] == 2 ? big_endian_at(header, 8) : 0;
        std::vector<unsigned char> front(std::max(kLuksFrontBytes, json_end));
        got = read_full(read, 0, front.data(), front.size());
        if (got < 0)
            return {LuksProbeResult::unread, static_cast<int>(-got)};
        // A JSON area that is not all there says nothing about the data.
        if (static_cast<std::size_t>(got) < json_end)
            return {LuksProbeResult::unread, EIO};
        const std::string_view bytes{reinterpret_cast<const char*>(front.data()),
                                     static_cast<std::size_t>(got)};
        if (shows_another_format(bytes))
            return {LuksProbeResult::damaged, 0, {}, true};
        std::vector<unsigned char> tail(std::min<std::uint64_t>(device_bytes, kLuksTailBytes));
        got = read_full(read, device_bytes - tail.size(), tail.data(), tail.size());
        if (got < 0)
            return {LuksProbeResult::unread, static_cast<int>(-got)};
        // An end that is not all there says nothing about the data.
        if (static_cast<std::size_t>(got) != tail.size())
            return {LuksProbeResult::unread, EIO};
        if (shows_end_metadata({reinterpret_cast<const char*>(tail.data()), tail.size()},
                               device_bytes))
            return {LuksProbeResult::damaged, 0, {}, true};
        const std::string_view json =
            json_end != 0 ? bytes.substr(4096, json_end - 4096) : std::string_view{};
        if (requires_reencryption(json))
            return {LuksProbeResult::reencrypting, 0, {}, true};
        if (has_null_cipher(header, json))
            return {LuksProbeResult::null_cipher, 0, {}, true};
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

/// Whether the kernel holds partitions of the device @p name under @p root (/sys/class/block): a
/// child with a `partition` attribute. A whole-disk LUKS volume has none, so beside one a header
/// at offset 0 is left over from before the disk was partitioned. A listing that fails counts as
/// partitioned, so the device reads unknown.
inline bool has_partitions(const std::filesystem::path& root, const std::string& name) {
    std::error_code ec;
    for (std::filesystem::directory_iterator it{root / name, ec}, end; !ec && it != end;
         it.increment(ec)) {
        std::error_code missing;
        if (std::filesystem::exists(it->path() / "partition", missing))
            return true;
    }
    return static_cast<bool>(ec);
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

/// The verdict on an opened device of @p device_bytes over its pread-shaped @p read. @p empty_drive(error) says
/// whether a failed read is a drive with no medium, which holds nothing; @p md_holder() the
/// running md array that holds the device, or empty; @p partitioned() whether the kernel holds
/// partitions of it.
template <class Read, class EmptyDrive, class MdHolder, class Partitioned>
LuksProbe judge_device(Read&& read, std::uint64_t device_bytes, EmptyDrive&& empty_drive,
                       MdHolder&& md_holder, Partitioned&& partitioned) {
    LuksProbe probe = probe_luks_signature(read, device_bytes);
    if (probe.result == LuksProbeResult::unread)
        return empty_drive(probe.error) ? LuksProbe{LuksProbeResult::not_luks, 0} : probe;
    if (probe.result != LuksProbeResult::not_luks) {
        probe.md_holder = md_holder();
        if (partitioned())
            probe.result = LuksProbeResult::damaged;
    }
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
