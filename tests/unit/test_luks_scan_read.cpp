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
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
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

Header luks_header(const char* magic, unsigned char version, std::uint64_t named_offset) {
    Header h{};
    std::memcpy(h.data(), magic, 6);
    h[7] = version;
    for (int i = 0; i < 8; ++i)
        h[256 + i] = static_cast<unsigned char>(named_offset >> (8 * (7 - i)));
    return h;
}

/// A device of @p size bytes, zero everywhere but the headers given.
LuksProbe probe_device(std::uint64_t size, const std::map<std::uint64_t, Header>& headers) {
    return yuzu::agent::detail::probe_luks_signature(
        [&](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
            const std::uint64_t got = offset >= size ? 0 : std::min<std::uint64_t>(n, size - offset);
            const Header bytes = headers.contains(offset) ? headers.at(offset) : Header{};
            std::memcpy(out, bytes.data(), got);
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

TEST_CASE("luks signature: the primary header, or a LUKS2 secondary where the primary is gone",
          "[luks_scan_read][agent]") {
    constexpr std::uint64_t big = 64 << 20;
    const char* primary = "LUKS\xba\xbe";
    const char* secondary = "SKUL\xba\xbe";
    const auto is = [](LuksProbe p, LuksProbeResult want) { return p.result == want && p.error == 0; };

    CHECK(is(probe_device(big, {{0, luks_header(primary, 1, 0x1234)}}), LuksProbeResult::luks));
    CHECK(is(probe_device(big, {{0, luks_header(primary, 2, 0)}}), LuksProbeResult::luks));
    for (const std::uint64_t at : yuzu::agent::detail::kLuks2SecondaryOffsets) {
        CAPTURE(at);
        CHECK(is(probe_device(big, {{at, luks_header(secondary, 2, at)}}), LuksProbeResult::luks));
    }

    CHECK(is(probe_device(big, {}), LuksProbeResult::not_luks));
    // a version 2 header that names another offset is a copy of one, not one
    CHECK(is(probe_device(big, {{0x4000, luks_header(secondary, 2, 0x8000)}}),
             LuksProbeResult::not_luks));
    // each magic counts only in its own place
    CHECK(is(probe_device(big, {{0, luks_header(secondary, 2, 0)}}), LuksProbeResult::not_luks));
    CHECK(is(probe_device(big, {{0x4000, luks_header(primary, 2, 0x4000)}}),
             LuksProbeResult::not_luks));

    // a short read is past the end of the device: nothing is there
    CHECK(is(probe_device(100, {{0, luks_header(primary, 1, 0)}}), LuksProbeResult::not_luks));
    CHECK(is(probe_device(0x4000 + 100, {{0x4000, luks_header(secondary, 2, 0x4000)}}),
             LuksProbeResult::not_luks));
}

TEST_CASE("luks signature: a failed read is unread with its errno", "[luks_scan_read][agent]") {
    for (const std::uint64_t failing : {std::uint64_t{0}, std::uint64_t{0x8000}}) {
        CAPTURE(failing);
        const auto probe = yuzu::agent::detail::probe_luks_signature(
            [&](std::uint64_t offset, unsigned char* out, std::size_t n) -> long {
                if (offset == failing)
                    return -EIO;
                std::memset(out, 0, n);
                return static_cast<long>(n);
            });
        CHECK(probe.result == LuksProbeResult::unread);
        CHECK(probe.error == EIO);
    }
}

TEST_CASE("luks scan: every listed device is probed, and each one not probed is reported",
          "[luks_scan_read][agent]") {
    REQUIRE(slot_recovers());
    auto ops = ops_over({"sda", "sda1", "sdb", "sdc", "gone", "dm-0"});
    ops.probe = [](const std::string& name) {
        if (name == "sda1" || name == "dm-0")
            return LuksProbe{LuksProbeResult::luks, 0};
        if (name == "sdb")
            return LuksProbe{LuksProbeResult::unread, ENOENT}; // listed, but no /dev node
        if (name == "sdc")
            return LuksProbe{LuksProbeResult::unread, 0};
        if (name == "gone")
            return LuksProbe{LuksProbeResult::unread, ENXIO};
        return LuksProbe{LuksProbeResult::not_luks, 0};
    };
    ops.listed = [](const std::string& name) { return name != "gone"; };
    const auto r = read_luks_devices_bounded_for_test(5000ms, ops);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.failure.empty());
    CHECK_FALSE(r.listing_failed);
    CHECK(r.devices == std::vector<std::string>{"sda1", "dm-0"});
    CHECK(r.unread == std::vector<int>{ENOENT, 0}); // "gone" left the list, so it is not counted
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

TEST_CASE("luks scan: a throwing read is a Completed luks:unreadable failure",
          "[luks_scan_read][agent]") {
    REQUIRE(slot_recovers());
    auto ops = ops_over({"sda"});
    ops.probe = [](const std::string&) -> LuksProbe { throw std::runtime_error("boom"); };
    const auto r = read_luks_devices_bounded_for_test(5000ms, ops);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.failure == "luks:unreadable");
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
        CHECK(first.failure == "luks:timeout");
        CHECK(first.devices.empty());

        const auto second = read_luks_devices_bounded_for_test(100ms, ops_over({}));
        CHECK(second.status == BoundedStatus::Abandoned);
        CHECK(second.failure == "luks:busy");
    }
    CHECK(slot_recovers());
    CHECK(probes->load() == 1);
}
