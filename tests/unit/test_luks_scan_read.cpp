/**
 * test_luks_scan_read.cpp -- yuzu::agent::read_luks_devices_bounded
 * (agents/core/include/yuzu/agent/luks_scan_read.hpp) over its _for_test seam: injected listing,
 * probe and still-listed reads, so no device, filesystem or process is touched.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and on thread creation): a deadline on a
 * detached worker is the property under test. One case waits out one short deadline. Anything an
 * abandonable read touches is captured BY VALUE.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/luks_scan_read.hpp>

#include "test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::LuksProbe;
using yuzu::agent::LuksProbeResult;
using yuzu::agent::LuksScanOps;
using yuzu::agent::read_luks_devices_bounded_for_test;

namespace {

LuksScanOps ops_over(std::vector<std::string> names) {
    return {[names](std::vector<std::string>& out) {
                out = names;
                return true;
            },
            [](const std::string&) { return LuksProbe{LuksProbeResult::not_luks, 0}; },
            [](const std::string&) { return true; }};
}

using Header = std::array<unsigned char, yuzu::agent::detail::kLuksHeaderBytes>;

Header luks_header(unsigned char version, unsigned char named_offset) {
    Header h{};
    std::memcpy(h.data(), "LUKS\xba\xbe", 6);
    h[7] = version;
    if (version == 2)
        h[14] = 0x40; // hdr_size 0x4000, big-endian at byte 8
    h[263] = named_offset; // low byte of the big-endian offset at 256
    return h;
}

Header luks2_secondary(std::uint64_t named_offset) {
    Header h{};
    std::memcpy(h.data(), "SKUL\xba\xbe", 6);
    h[7] = 2;
    for (std::size_t i = 0; i < 8; ++i)
        h[263 - i] = static_cast<unsigned char>(named_offset >> (8 * i));
    return h;
}

/// A device of @p size bytes that holds @p block at @p at and zeros everywhere else.
LuksProbe probe_device(std::size_t size, const Header& block, std::uint64_t at = 0) {
    return yuzu::agent::detail::probe_luks_signature(
        [&](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
            if (offset >= size)
                return 0;
            const std::size_t got = std::min<std::size_t>(n, size - offset);
            std::memset(out, 0, got);
            if (at >= offset && at - offset < got)
                std::memcpy(out + (at - offset), block.data(),
                            std::min<std::size_t>(block.size(), got - (at - offset)));
            return static_cast<long>(got);
        },
        size);
}

/// A device of @p size bytes: @p header at 0, @p bytes at @p at and zeros elsewhere, at most
/// 64 KiB to a read. A read that reaches @p bad fails.
LuksProbe probe_holding(const Header& header, std::uint64_t at, std::string_view bytes,
                        std::size_t size, std::uint64_t bad = 0) {
    return yuzu::agent::detail::probe_luks_signature(
        [&](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
            if (offset >= size)
                return 0;
            const std::size_t got = std::min<std::size_t>(
                {n, size - static_cast<std::size_t>(offset), 0x10000});
            if (bad != 0 && offset + got > bad)
                return -EIO;
            std::memset(out, 0, got);
            if (offset == 0)
                std::memcpy(out, header.data(), std::min(got, header.size()));
            for (std::size_t i = 0; i < bytes.size(); ++i)
                if (at + i >= offset && at + i < offset + got)
                    out[at + i - offset] = static_cast<unsigned char>(bytes[i]);
            return static_cast<long>(got);
        },
        size);
}

/// True once the process-wide slot admits and completes a call again.
bool slot_recovers() {
    return yuzu::test::spin_until([] {
        return read_luks_devices_bounded_for_test(5000ms, ops_over({})).status ==
               BoundedStatus::Completed;
    });
}

} // namespace

TEST_CASE("luks scan: the sysfs listing drops only an entry whose hidden attribute reads 1",
          "[luks_scan_read][agent]") {
    const yuzu::test::TempDir sys{"yuzu_test_sys_block_"};
    for (const char* name : {"sda", "sda1", "nvme0n1", "nvme0c0n1", "odd"})
        std::filesystem::create_directories(sys.path / name);
    std::ofstream(sys.path / "nvme0n1" / "hidden") << "0\n";
    std::ofstream(sys.path / "nvme0c0n1" / "hidden") << "1\n";
    std::filesystem::create_directory(sys.path / "odd" / "hidden"); // cannot be read as a file

    std::vector<std::string> names;
    CHECK(yuzu::agent::detail::list_sysfs_block(sys.path, names));
    std::sort(names.begin(), names.end());
    CHECK(names == std::vector<std::string>{"nvme0n1", "odd", "sda", "sda1"});

    std::vector<std::string> none;
    CHECK_FALSE(yuzu::agent::detail::list_sysfs_block(sys.path / "absent", none));
    CHECK(none.empty());
}

TEST_CASE("luks signature: the header at offset 0", "[luks_scan_read][agent]") {
    const auto is = [](LuksProbe p, LuksProbeResult want) { return p.result == want && p.error == 0; };
    CHECK(is(probe_device(4096, luks_header(1, 9)), LuksProbeResult::luks));
    CHECK(is(probe_device(0x4000, luks_header(2, 0)), LuksProbeResult::luks));
    Header odd_size = luks_header(2, 0);
    odd_size[14] = 0x30; // 0x3000 is no header size
    CHECK(is(probe_device(0x4000, odd_size), LuksProbeResult::damaged));
    CHECK(is(probe_device(4096, Header{}), LuksProbeResult::not_luks));
    // the magic alone is not a volume: another version, or a version 2 header naming another
    // offset, is damaged
    CHECK(is(probe_device(4096, luks_header(0, 0)), LuksProbeResult::damaged));
    CHECK(is(probe_device(4096, luks_header(3, 0)), LuksProbeResult::damaged));
    CHECK(is(probe_device(4096, luks_header(2, 9)), LuksProbeResult::damaged));
    // a short read is past the end of the device: nothing is there
    CHECK(is(probe_device(100, luks_header(1, 0)), LuksProbeResult::not_luks));
}

TEST_CASE("luks signature: a LUKS2 second header with no primary is damaged, never absent",
          "[luks_scan_read][agent]") {
    constexpr std::size_t kDevice = 0x500000;
    for (const std::uint64_t at : {0x4000ull, 0x400000ull}) {
        const LuksProbe probe = probe_device(kDevice, luks2_secondary(at), at);
        CHECK(probe.result == LuksProbeResult::damaged);
        CHECK(probe.error == 0);
    }
    CHECK(probe_device(kDevice, Header{}).full_header);
    CHECK(probe_device(kDevice, luks_header(1, 0)).full_header);
    CHECK(probe_device(kDevice, luks2_secondary(0x4000), 0x4000).full_header);
    CHECK_FALSE(probe_device(100, Header{}).full_header); // an array that is not running reads short
    // one that names another offset belongs to a volume that starts further along
    CHECK(probe_device(kDevice, luks2_secondary(0x4000), 0x8000).result ==
          LuksProbeResult::not_luks);
    // a failed read where the second header can sit is not an absence
    const auto failed = yuzu::agent::detail::probe_luks_signature(
        [](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
            if (offset == 0x8000)
                return -EIO;
            std::memset(out, 0, n);
            return static_cast<long>(n);
        },
        kDevice);
    CHECK(failed.result == LuksProbeResult::unread);
    CHECK(failed.error == EIO);
}

TEST_CASE("luks signature: a header beside another filesystem's signature is damaged",
          "[luks_scan_read][agent]") {
    using std::literals::string_view_literals::operator""sv;
    // libblkid's places and magics, written out again so that a slip in the table shows
    const std::pair<std::vector<std::uint64_t>, std::vector<std::string_view>> others[] = {
        {{512, 1024, 1536}, {"LABELONE"}},
        {{512, 4096}, {"EFI PART"}},
        {{516, 4612}, {"!Stra0tis\x86\xff\x02^\x41rh"}},
        {{544}, {"BFS1", "1SFB"}},
        {{1016, 10232, 16376, 19448}, {"\x20\x7e\x18\xfd", "\xfd\x18\x7e\x20"}},
        {{1024}, {"BD", "H+", "HX", "\x10\x20\xf5\xf2", "\xe2\xe1\xf5\xe0", "\xf5\xfc\x01\xa5"}},
        {{1030}, {"\x34\x34"}},
        {{1040}, {"\x7f\x13", "\x8f\x13", "\x13\x7f", "\x13\x8f", "\x68\x24", "\x78\x24",
                  "\x24\x68", "\x24\x78"}},
        {{1048}, {"\x5a\x4d", "\x4d\x5a"}},
        {{1080}, {"\x53\xef"}},
        {{1372, 9564, 66908, 263516},
         {"\x54\x19\x01\x00"sv, "\x00\x01\x19\x54"sv, "\x19\x01\x54\x19"sv, "\x19\x54\x01\x19"sv,
          "\x12\x56\x19\x00"sv, "\x00\x19\x56\x12"sv, "\x14\x50\x09\x00"sv, "\x00\x09\x50\x14"sv,
          "\x95\x21\x61\x00"sv, "\x00\x61\x21\x95"sv, "\x94\x19\x23\x05"sv, "\x05\x23\x19\x94"sv}},
        {{2048}, {"\x2b\x55\x44", "\x44\x55\x2b"}},
        {{8192}, {"\xa5\x01\xfc\xf5", "OracleCFS", "\x49\xe8\x95\xf9"}},
        {{1024, 2048, 4096, 8192}, {"OCFSV2"}},
        {{4096}, {"\xfc\x4e\x2b\xa9", "SPB5"}},
        {{4120, 2097176},
         {"\xc6\x85\x73\xf6\x4e\x1a\x45\xca\x82\x65\xf5\x7f\x48\xba\x6d\x81",
          "\xc6\x85\x73\xf6\x66\xce\x90\xa9\xd9\x6a\x60\xcf\x80\x3d\xf7\xef"}},
        {{4640}, {"\xf0\x16\x78\x5a", "\xfd\x16\x78\x5a"}},
        {{8212, 8244, 65536, 65588}, {"ReIsEr"}},
        {{4086, 8182, 16374, 32758, 65526},
         {"SWAPSPACE2", "SWAP-SPACE", "S1SUSPEND", "S2SUSPEND", "ULSUSPEND", "LINHIB0001"}},
        {{32768}, {"JFS1"}},
        {{32769}, {"CD001", "BEA01", "BOOT2", "CDW02", "NSR02", "NSR03", "TEA01"}},
        {{32777}, {"CDROM"}},
        {{65536}, {"\x01\x16\x19\x70"}},
        {{65600}, {"_BHRfS_M"}},
        {{1048576}, {"\x0d\xd0\x01\xc0"}},
        {{2097152}, {"\x5e\xf1\xab\x2f"}}};

    constexpr std::size_t kDevice = 0x420000;
    CHECK(probe_holding(luks_header(1, 0), 0, {}, kDevice).result == LuksProbeResult::luks);
    for (const unsigned char version : {1, 2}) {
        for (const auto& [places, magics] : others) {
            for (const std::uint64_t at : places) {
                for (const std::string_view magic : magics) {
                    CAPTURE(int{version}, at, magic);
                    const LuksProbe found =
                        probe_holding(luks_header(version, 0), at, magic, kDevice);
                    REQUIRE(found.result == LuksProbeResult::damaged);
                    REQUIRE(found.full_header);
                    // the same bytes one place along are not that signature
                    REQUIRE(probe_holding(luks_header(version, 0), at + 1, magic, kDevice).result ==
                            LuksProbeResult::luks);
                }
            }
        }
    }
    // ZFS: any slot of the first label's uberblock ring, either byte order
    for (const std::string_view magic : {"\x0c\xb1\xba\x00\x00\x00\x00\x00"sv,
                                         "\x00\x00\x00\x00\x00\xba\xb1\x0c"sv}) {
        for (const std::uint64_t slot : {0, 4, 127}) {
            CAPTURE(slot);
            const std::uint64_t at = 0x20000 + slot * 1024;
            CHECK(probe_holding(luks_header(1, 0), at, magic, kDevice).result ==
                  LuksProbeResult::damaged);
            CHECK(probe_holding(luks_header(1, 0), at + 1, magic, kDevice).result ==
                  LuksProbeResult::luks);
        }
        CHECK(probe_holding(luks_header(1, 0), 0x40000, magic, kDevice).result ==
              LuksProbeResult::luks);
    }
    // a device that ends before the signature's place is a LUKS device still
    CHECK(probe_holding(luks_header(1, 0), 1080, "\x53\xef", 1024).result == LuksProbeResult::luks);
    // a place that cannot be read is not an absence of another filesystem
    const LuksProbe failed = probe_holding(luks_header(1, 0), 1080, "\x53\xef", kDevice, 0x100000);
    CHECK(failed.result == LuksProbeResult::unread);
    CHECK(failed.error == EIO);
}

TEST_CASE("luks signature: a header on a device with RAID metadata at its end is damaged",
          "[luks_scan_read][agent]") {
    using std::literals::string_view_literals::operator""sv;
    constexpr std::size_t kDevice = 0x421200; // neither 64 KiB nor 4 KiB aligned
    const auto at = [](std::uint64_t offset, std::string_view magic) {
        return probe_holding(luks_header(1, 0), offset, magic, kDevice).result;
    };
    // md: 0.90 in either byte order, then 1.0
    const std::pair<std::uint64_t, std::string_view> arrays[] = {
        {0x410000, "\xfc\x4e\x2b\xa9"}, {0x410000, "\xa9\x2b\x4e\xfc"},
        {0x41f000, "\xfc\x4e\x2b\xa9"}};
    for (const auto& [offset, magic] : arrays) {
        CAPTURE(offset);
        CHECK(at(offset, magic) == LuksProbeResult::damaged);
        CHECK(at(offset + 1, magic) == LuksProbeResult::luks);
    }
    // libblkid's places back from the end, written out again so that a slip in the table shows
    struct Member {
        std::vector<std::uint64_t> sectors;
        std::uint64_t byte;
        std::string_view magic;
    };
    const Member members[] = {
        {{1, 257}, 0, "\xde\x11\xde\x11"},
        {{2, 16}, 0, "Intel Raid ISM Cfg Sig. "}, // two sectors of 512 B or 4 KiB
        {{2}, 0, "NVIDIA  "},
        {{1}, 0, "$XIDE$"},
        {{1}, 96, "\x00\x00\x00\x2f"sv},
        {{1}, 256, "DPTM"},
        {{11}, 0, "\xf3\x16\x78\x5a"},
        {{11}, 0, "\xfd\x16\x78\x5a"},
        {{63, 255, 256, 16, 399, 591, 675, 735, 911, 974, 991, 951, 3087}, 0,
         "Promise Technology, Inc."}};
    for (const Member& member : members) {
        for (const std::uint64_t back : member.sectors) {
            CAPTURE(back, member.magic);
            const std::uint64_t offset = kDevice - back * 512 + member.byte;
            CHECK(at(offset, member.magic) == LuksProbeResult::damaged);
            CHECK(at(offset + 1, member.magic) == LuksProbeResult::luks);
        }
    }
    // an end that fails, or that the device does not hold, is not an end without metadata
    const LuksProbe failed = probe_holding(luks_header(1, 0), 0, {}, kDevice, 0x300000);
    CHECK(failed.result == LuksProbeResult::unread);
    CHECK(failed.error == EIO);
    const LuksProbe cut = yuzu::agent::detail::probe_luks_signature(
        [](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
            if (offset >= 4096)
                return 0;
            const std::size_t got = std::min<std::size_t>(n, 4096 - offset);
            std::memset(out, 0, got);
            if (offset == 0)
                std::memcpy(out, luks_header(1, 0).data(), yuzu::agent::detail::kLuksHeaderBytes);
            return static_cast<long>(got);
        },
        8192);
    CHECK(cut.result == LuksProbeResult::unread);
    CHECK(cut.error == EIO);
}

TEST_CASE("luks signature: a header that requires re-encryption is not a plain LUKS device",
          "[luks_scan_read][agent]") {
    using LR = LuksProbeResult;
    constexpr std::size_t kDevice = 0x420000;
    // `cryptsetup reencrypt --encrypt --init-only` writes this requirement
    constexpr std::string_view kRequired =
        R"({"config":{"requirements":{"mandatory":["online-reencrypt-v2"]}}})";
    const LuksProbe found = probe_holding(luks_header(2, 0), 4096, kRequired, kDevice);
    CHECK(found.result == LR::reencrypting);
    CHECK(found.full_header);
    CHECK(probe_holding(luks_header(2, 0), 4096, R"(["online-reencrypt"])", kDevice).result ==
          LR::reencrypting);
    CHECK(probe_holding(luks_header(2, 0), 4096, R"(["offline-reencrypt"])", kDevice).result ==
          LR::luks);
    // version 1 has no JSON area, and a version 2 one ends at its first NUL and at hdr_size
    Header version_1 = luks_header(1, 0);
    std::memcpy(version_1.data() + 8, "aes", 3); // the cipher name, where version 2 has hdr_size
    CHECK(probe_holding(version_1, 4096, kRequired, kDevice).result == LR::luks);
    using std::literals::string_view_literals::operator""sv;
    CHECK(probe_holding(luks_header(2, 0), 4096, "{}\0online-reencrypt"sv, kDevice).result ==
          LR::luks);
    CHECK(probe_holding(luks_header(2, 0), 0x4000, kRequired, kDevice).result == LR::luks);
    // the largest header area is read to its end
    Header large = luks_header(2, 0);
    large[13] = 0x40; // hdr_size 0x400000
    large[14] = 0;
    std::string json(0x3ff000 - 16, ' ');
    json += "online-reencrypt";
    CHECK(probe_holding(large, 4096, json, kDevice).result == LR::reencrypting);
    // a JSON area that fails, or that the device does not hold in full, is not read as one without
    // the requirement
    for (const LuksProbe& unread :
         {probe_holding(luks_header(2, 0), 4096, kRequired, kDevice, 0x2000),
          probe_holding(luks_header(2, 0), 4096, kRequired, 0x3000)}) {
        CHECK(unread.result == LR::unread);
        CHECK(unread.error == EIO);
    }
}

TEST_CASE("luks signature: a header that names the null cipher is not a LUKS device",
          "[luks_scan_read][agent]") {
    using LR = LuksProbeResult;
    constexpr std::size_t kDevice = 0x420000;
    const auto version_1 = [](std::string_view cipher) {
        Header h = luks_header(1, 0);
        std::memcpy(h.data() + 8, cipher.data(), cipher.size());
        return probe_holding(h, 0, {}, kDevice).result;
    };
    CHECK(version_1("cipher_null") == LR::null_cipher);
    CHECK(version_1("null") == LR::null_cipher);
    CHECK(version_1("aes") == LR::luks);
    CHECK(version_1("nullx") == LR::luks);
    const auto version_2 = [](std::string_view json) {
        return probe_holding(luks_header(2, 0), 4096, json, kDevice);
    };
    const LuksProbe found = version_2(R"({"segments":{"0":{"encryption":"cipher_null-ecb"}}})");
    CHECK(found.result == LR::null_cipher);
    CHECK(found.full_header);
    CHECK(version_2(R"({"segments":{"0":{"encryption":"null-ecb"}}})").result == LR::null_cipher);
    CHECK(version_2(R"({"segments":{"0":{"encryption":"aes-xts-plain64"}}})").result == LR::luks);
    using std::literals::string_view_literals::operator""sv;
    CHECK(version_2("{}\0cipher_null"sv).result == LR::luks);
}

TEST_CASE("luks signature: a failed read is unread with its errno", "[luks_scan_read][agent]") {
    const auto probe = yuzu::agent::detail::probe_luks_signature(
        [](std::uint64_t, unsigned char*, std::size_t) -> long { return -EIO; }, 4096);
    CHECK(probe.result == LuksProbeResult::unread);
    CHECK(probe.error == EIO);
}

TEST_CASE("luks scan: only a device an md array holds is a RAID member", "[luks_scan_read][agent]") {
    const yuzu::test::TempDir sys{"yuzu_test_sys_holders_"};
    std::filesystem::create_directories(sys.path / "sda1" / "holders" / "md0");
    std::filesystem::create_directories(sys.path / "sdb1" / "holders" / "dm-0");
    std::filesystem::create_directories(sys.path / "sdc1" / "holders" / "md1");
    std::filesystem::create_directories(sys.path / "md0" / "holders");
    std::filesystem::create_directories(sys.path / "md1");
    std::ofstream(sys.path / "md0" / "size") << "2048\n";
    std::ofstream(sys.path / "md1" / "size") << "0\n"; // assembled, not running

    using yuzu::agent::detail::md_array_holding;
    CHECK(md_array_holding(sys.path, "sda1") == "md0");
    CHECK(md_array_holding(sys.path, "sdb1").empty()); // an opened LUKS volume
    CHECK(md_array_holding(sys.path, "sdc1").empty()); // its array shows nothing
    CHECK(md_array_holding(sys.path, "md0").empty());
    CHECK(md_array_holding(sys.path, "absent").empty());
}

TEST_CASE("luks scan: a header on a disk the kernel holds partitions of is damaged",
          "[luks_scan_read][agent]") {
    const yuzu::test::TempDir sys{"yuzu_test_sys_partitions_"};
    std::filesystem::create_directories(sys.path / "sdb" / "sdb1");
    std::ofstream(sys.path / "sdb" / "sdb1" / "partition") << "1\n";
    std::filesystem::create_directories(sys.path / "sdc" / "holders");
    std::filesystem::create_directories(sys.path / "sdc" / "queue");

    using yuzu::agent::detail::has_partitions;
    CHECK(has_partitions(sys.path, "sdb"));
    CHECK_FALSE(has_partitions(sys.path, "sdc"));
    CHECK(has_partitions(sys.path, "absent")); // the listing fails

    const auto judge = [](const Header& held, bool partitioned) {
        return yuzu::agent::detail::judge_device(
            [&](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
                if (offset >= 4096)
                    return 0;
                const std::size_t got = std::min<std::size_t>(n, 4096 - offset);
                std::memset(out, 0, got);
                if (offset == 0)
                    std::memcpy(out, held.data(), std::min(got, held.size()));
                return static_cast<long>(got);
            },
            4096, [](int) { return false; }, [] { return std::string(); },
            [partitioned] { return partitioned; });
    };
    CHECK(judge(luks_header(1, 0), false).result == LuksProbeResult::luks);
    CHECK(judge(luks_header(1, 0), true).result == LuksProbeResult::damaged);
    CHECK(judge(Header{}, true).result == LuksProbeResult::not_luks);
}

TEST_CASE("luks scan: the node of a listed name", "[luks_scan_read][agent]") {
    CHECK(yuzu::agent::detail::device_node("sda1") == "/dev/sda1");
    CHECK(yuzu::agent::detail::device_node("cciss!c0d0") == "/dev/cciss/c0d0");
}

TEST_CASE("luks scan: a node is the listed device only at the number sysfs gives it",
          "[luks_scan_read][agent]") {
    const yuzu::test::TempDir sys{"yuzu_test_sys_dev_"};
    std::filesystem::create_directories(sys.path / "sda1");
    std::filesystem::create_directories(sys.path / "sdb");
    std::ofstream(sys.path / "sda1" / "dev") << "8:1\n";

    using yuzu::agent::detail::has_device_number;
    CHECK(has_device_number(sys.path, "sda1", 8, 1));
    CHECK_FALSE(has_device_number(sys.path, "sda1", 8, 2));
    CHECK_FALSE(has_device_number(sys.path, "sda1", 9, 1));
    CHECK_FALSE(has_device_number(sys.path, "sdb", 8, 1)); // no attribute to compare with
}

TEST_CASE("luks scan: which failed read is a drive with no medium", "[luks_scan_read][agent]") {
    using yuzu::agent::detail::is_empty_drive;
    using yuzu::agent::detail::kCdNoDisc;
    using yuzu::agent::detail::kCdTrayOpen;
    using yuzu::agent::detail::kNoMedium;
    CHECK(is_empty_drive(kNoMedium, -1));
    CHECK(is_empty_drive(EIO, kCdNoDisc));
    CHECK(is_empty_drive(EIO, kCdTrayOpen));
    CHECK_FALSE(is_empty_drive(EIO, 4)); // a disc is in the drive
    CHECK_FALSE(is_empty_drive(EIO, -1)); // not a CD drive: a failing disk or an empty floppy
    CHECK_FALSE(is_empty_drive(ENXIO, kCdNoDisc));
}

TEST_CASE("luks scan: an empty drive and a running array's member hold nothing",
          "[luks_scan_read][agent]") {
    const auto judge = [](long read_result, bool empty, bool member) {
        const Header header = luks_header(1, 0);
        return yuzu::agent::detail::judge_device(
            [&](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
                if (read_result <= 0 || offset != 0)
                    return offset != 0 && read_result > 0 ? 0 : read_result;
                std::memcpy(out, header.data(), std::min(n, header.size()));
                return read_result;
            },
            yuzu::agent::detail::kLuksHeaderBytes, [empty](int) { return empty; },
            [member] { return std::string(member ? "md0" : ""); },
            [] { return false; });
    };
    constexpr long kFull = yuzu::agent::detail::kLuksHeaderBytes;
    CHECK(judge(kFull, false, false).result == LuksProbeResult::luks);
    CHECK(judge(kFull, false, false).md_holder.empty());
    CHECK(judge(kFull, false, true).md_holder == "md0");
    CHECK(judge(-EIO, true, false).result == LuksProbeResult::not_luks);
    const auto judge_damaged = [](bool member) {
        return yuzu::agent::detail::judge_device(
                   [](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
                       const Header held = offset == 0x4000 ? luks2_secondary(0x4000) : Header{};
                       std::memcpy(out, held.data(), n);
                       return static_cast<long>(n);
                   },
                   0x500000, [](int) { return false; },
                   [member] { return std::string(member ? "md0" : ""); },
                   [] { return false; });
    };
    CHECK(judge_damaged(false).result == LuksProbeResult::damaged);
    CHECK(judge_damaged(true).md_holder == "md0");
    const LuksProbe failed = judge(-EIO, false, true);
    CHECK(failed.result == LuksProbeResult::unread);
    CHECK(failed.error == EIO);
}

TEST_CASE("luks scan: every listed device is probed, and each one not probed is reported",
          "[luks_scan_read][agent]") {
    REQUIRE(slot_recovers());
    auto ops = ops_over({"sda", "sda1", "sdb", "sdc", "gone", "sdd", "dm-0", "gone-luks",
                         "gone-damaged", "sde", "sdf"});
    ops.probe = [](const std::string& name) {
        if (name == "gone-damaged")
            return LuksProbe{LuksProbeResult::damaged, 0};
        if (name == "sda1" || name == "dm-0" || name == "gone-luks")
            return LuksProbe{LuksProbeResult::luks, 0};
        if (name == "sdb")
            return LuksProbe{LuksProbeResult::unread, ENOENT}; // listed, but no /dev node
        if (name == "sdc")
            return LuksProbe{LuksProbeResult::unread, 0};
        if (name == "gone")
            return LuksProbe{LuksProbeResult::unread, ENXIO};
        if (name == "sdd")
            return LuksProbe{LuksProbeResult::damaged, 0};
        if (name == "sde")
            return LuksProbe{LuksProbeResult::reencrypting, 0};
        if (name == "sdf")
            return LuksProbe{LuksProbeResult::null_cipher, 0};
        return LuksProbe{LuksProbeResult::not_luks, 0};
    };
    ops.listed = [](const std::string& name) { return !name.starts_with("gone"); };
    const auto r = read_luks_devices_bounded_for_test(5000ms, ops);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.failure.empty());
    CHECK_FALSE(r.listing_failed);
    CHECK(r.devices == std::vector<std::string>{"sda1", "dm-0"});
    CHECK(r.damaged == std::vector<std::string>{"sdd"});
    CHECK(r.reencrypting == std::vector<std::string>{"sde"});
    CHECK(r.null_cipher == std::vector<std::string>{"sdf"});
    CHECK(r.unread == std::vector<int>{ENOENT, 0}); // the "gone" ones left the list: not counted
}

TEST_CASE("luks scan: a member is dropped only when the scan's probe found its array running",
          "[luks_scan_read][agent]") {
    REQUIRE(slot_recovers());
    // md0 runs; md1 is listed but showed nothing when probed; md2 is not listed; md3 ran when
    // probed and has left the list since
    auto ops = ops_over({"sda1", "sdb1", "sdc1", "sdd1", "sde1", "md0", "md1", "md3"});
    ops.listed = [](const std::string& name) { return name != "md3"; };
    ops.probe = [](const std::string& name) {
        if (name == "sda1")
            return LuksProbe{LuksProbeResult::luks, 0, "md0", true};
        if (name == "sdb1")
            return LuksProbe{LuksProbeResult::luks, 0, "md1", true};
        if (name == "sdc1")
            return LuksProbe{LuksProbeResult::damaged, 0, "md0", true};
        if (name == "sdd1")
            return LuksProbe{LuksProbeResult::luks, 0, "md2", true};
        if (name == "sde1")
            return LuksProbe{LuksProbeResult::luks, 0, "md3", true};
        if (name == "md0" || name == "md3")
            return LuksProbe{LuksProbeResult::not_luks, 0, {}, true}; // running, not LUKS
        return LuksProbe{LuksProbeResult::not_luks, 0};
    };
    const auto r = read_luks_devices_bounded_for_test(5000ms, ops);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.devices == std::vector<std::string>{"sdb1", "sdd1", "sde1"});
    CHECK(r.damaged.empty());
}

TEST_CASE("luks scan: a listing cut short is reported with what was collected",
          "[luks_scan_read][agent]") {
    REQUIRE(slot_recovers());
    auto ops = ops_over({});
    ops.list = [](std::vector<std::string>& out) {
        out = {"sda"};
        return false;
    };
    ops.probe = [](const std::string&) { return LuksProbe{LuksProbeResult::luks, 0}; };
    const auto r = read_luks_devices_bounded_for_test(5000ms, ops);
    CHECK(r.listing_failed);
    CHECK(r.devices == std::vector<std::string>{"sda"});
}

TEST_CASE("luks scan: a throwing read is TimedOut, so the daily sync skips its cycle",
          "[luks_scan_read][agent]") {
    REQUIRE(slot_recovers());
    auto ops = ops_over({"sda"});
    ops.probe = [](const std::string&) -> LuksProbe { throw std::runtime_error("boom"); };
    const auto r = read_luks_devices_bounded_for_test(5000ms, ops);
    CHECK(r.status == BoundedStatus::TimedOut);
    CHECK(r.failure == "luks:deadline_exceeded");
    CHECK(r.devices.empty());
}

TEST_CASE("luks scan: a probe that outlives the deadline is TimedOut, the next call starts nothing, "
          "and the abandoned scan probes no further device",
          "[luks_scan_read][agent]") {
    REQUIRE(slot_recovers());
    auto gate = std::make_shared<std::promise<void>>();
    const std::shared_future<void> opened = gate->get_future().share();
    auto probes = std::make_shared<std::atomic<int>>(0);
    auto ops = ops_over({"sda", "sdb"});
    ops.probe = [opened, probes](const std::string&) {
        probes->fetch_add(1);
        opened.wait();
        return LuksProbe{LuksProbeResult::luks, 0};
    };
    {
        const yuzu::test::ScopeExit release{[gate] { gate->set_value(); }};
        const auto first = read_luks_devices_bounded_for_test(100ms, ops);
        CHECK(first.status == BoundedStatus::TimedOut);
        CHECK(first.failure == "luks:deadline_exceeded");
        CHECK(first.devices.empty());
        ops = {}; // the caller's reads are gone; the abandoned worker runs on its own copy
        CHECK(probes.use_count() > 1);

        const auto second = read_luks_devices_bounded_for_test(100ms, ops_over({}));
        CHECK(second.status == BoundedStatus::Abandoned);
        CHECK(second.failure == "luks:abandoned_call_pending");
    }
    CHECK(slot_recovers());
    CHECK(probes->load() <= 1); // 0 when the worker was not scheduled inside the deadline
}
