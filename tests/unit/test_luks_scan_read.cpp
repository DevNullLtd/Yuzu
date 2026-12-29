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
            const Header held = offset == at ? block : Header{};
            std::memcpy(out, held.data(), got);
            return static_cast<long>(got);
        });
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
    CHECK(is(probe_device(4096, luks_header(2, 0)), LuksProbeResult::luks));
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
    // one that names another offset belongs to a volume that starts further along
    CHECK(probe_device(kDevice, Header{}).full_header);
    CHECK(probe_device(kDevice, luks_header(1, 0)).full_header);
    CHECK(probe_device(kDevice, luks2_secondary(0x4000), 0x4000).full_header);
    CHECK_FALSE(probe_device(100, Header{}).full_header); // an array that is not running reads short
    CHECK(probe_device(kDevice, luks2_secondary(0x4000), 0x104000).result ==
          LuksProbeResult::not_luks);
    CHECK(probe_device(kDevice, luks2_secondary(0x4000), 0x8000).result ==
          LuksProbeResult::not_luks);
    // a failed read where the second header can sit is not an absence
    const auto failed = yuzu::agent::detail::probe_luks_signature(
        [](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
            if (offset == 0x8000)
                return -EIO;
            std::memset(out, 0, n);
            return static_cast<long>(n);
        });
    CHECK(failed.result == LuksProbeResult::unread);
    CHECK(failed.error == EIO);
}

TEST_CASE("luks signature: a header beside another filesystem's signature is damaged",
          "[luks_scan_read][agent]") {
    // a device of `size` bytes: `header` at 0, `magic` at `at`, the sector of `at` failing on demand
    const auto probe = [](const Header& header, std::uint64_t at, std::string_view magic,
                          std::size_t size, bool fails = false) {
        return yuzu::agent::detail::probe_luks_signature(
            [&](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
                if (fails && offset != 0)
                    return -EIO;
                if (offset >= size)
                    return 0;
                const std::size_t got = std::min<std::size_t>(n, size - offset);
                std::memset(out, 0, got);
                if (offset == 0)
                    std::memcpy(out, header.data(), got);
                if (at >= offset && at + magic.size() <= offset + got)
                    std::memcpy(out + (at - offset), magic.data(), magic.size());
                return static_cast<long>(got);
            });
    };
    const std::pair<std::uint64_t, std::string_view> others[] = {
        {1024, "\x10\x20\xf5\xf2"}, {1080, "\x53\xef"}, {4086, "SWAPSPACE2"}};
    for (const unsigned char version : {1, 2}) {
        for (const auto& [at, magic] : others) {
            CAPTURE(int{version}, at);
            const LuksProbe found = probe(luks_header(version, 0), at, magic, 8192);
            CHECK(found.result == LuksProbeResult::damaged);
            CHECK(found.full_header);
            // the same bytes one place along are not that signature
            CHECK(probe(luks_header(version, 0), at - 1, magic, 8192).result ==
                  LuksProbeResult::luks);
        }
    }
    // a device that ends before the signature's place is a LUKS device still
    CHECK(probe(luks_header(1, 0), 1080, "\x53\xef", 1024).result == LuksProbeResult::luks);
    // a place that cannot be read is not an absence of another filesystem
    const LuksProbe failed = probe(luks_header(1, 0), 1080, "\x53\xef", 8192, true);
    CHECK(failed.result == LuksProbeResult::unread);
    CHECK(failed.error == EIO);
}

TEST_CASE("luks signature: a failed read is unread with its errno", "[luks_scan_read][agent]") {
    const auto probe = yuzu::agent::detail::probe_luks_signature(
        [](std::uint64_t, unsigned char*, std::size_t) -> long { return -EIO; });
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
            [&](std::uint64_t, unsigned char* out, std::size_t n) -> long {
                if (read_result > 0)
                    std::memcpy(out, header.data(), n);
                return read_result;
            },
            [empty](int) { return empty; },
            [member] { return std::string(member ? "md0" : ""); });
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
                   [](int) { return false; },
                   [member] { return std::string(member ? "md0" : ""); });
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
                         "gone-damaged"});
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
        return LuksProbe{LuksProbeResult::not_luks, 0};
    };
    ops.listed = [](const std::string& name) { return !name.starts_with("gone"); };
    const auto r = read_luks_devices_bounded_for_test(5000ms, ops);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.failure.empty());
    CHECK_FALSE(r.listing_failed);
    CHECK(r.devices == std::vector<std::string>{"sda1", "dm-0"});
    CHECK(r.damaged == std::vector<std::string>{"sdd"});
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
