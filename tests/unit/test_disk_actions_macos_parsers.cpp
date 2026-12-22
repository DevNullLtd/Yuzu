/**
 * test_disk_actions_macos_parsers.cpp -- the pure layer of the macOS `partitions` and `topology`
 * answers (every host), and the plist bridge (Apple only). All identifiers and UUIDs are
 * synthetic.
 */
#include <catch2/catch_test_macros.hpp>

#include "disk_actions_macos_parsers.hpp"
#if defined(__APPLE__)
#include "disk_actions_macos_plist.hpp"
#endif

#include <expected>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::disk_actions;
using macos::ApfsContainer;
using macos::build_partitions_report;
using macos::build_topology_report;
using macos::Partition;
using macos::PhysicalDisk;

namespace {

const std::string kStatusPartitionsOk = "status|partitions|supported|-";
const std::string kStatusTopologyOk = "status|topology|supported|-";
const std::string kUncovered = "macos:topology:apfs_store_uncovered";

Partition part(std::string id, std::string content,
               std::optional<std::uint64_t> size = std::uint64_t{1000}, std::string mount = {}) {
    return Partition{std::move(id), size, std::move(content), std::move(mount)};
}

/// The measured Apple Silicon layout: ISC, main and Recovery stores on one disk.
std::vector<PhysicalDisk> boot_disk() {
    return {{"disk0",
             {part("disk0s1", "Apple_APFS_ISC", 524288000),
              part("disk0s2", "Apple_APFS", 494384795648),
              part("disk0s3", "Apple_APFS_Recovery", 5368664064)}}};
}

std::vector<ApfsContainer> boot_containers() {
    return {{"disk1", "00000000-0000-4000-8000-000000000001", {"disk0s1"}},
            {"disk3", "00000000-0000-4000-8000-000000000003", {"disk0s2"}},
            {"disk2", "00000000-0000-4000-8000-000000000002", {"disk0s3"}}};
}

} // namespace

TEST_CASE("macos partitions: rows in numeric order with source diskutil",
          "[disk_actions][macos_parsers]") {
    const auto r = build_partitions_report(boot_disk(), "");
    CHECK(r.level == partitions::Level::Ok);
    CHECK(r.status_row == kStatusPartitionsOk);
    REQUIRE(r.data_rows.size() == 3);
    CHECK(r.data_rows[0] == "partition|disk0|disk0s1|524288000|Apple_APFS_ISC|-|diskutil");
    CHECK(r.data_rows[1] == "partition|disk0|disk0s2|494384795648|Apple_APFS|-|diskutil");
    CHECK(r.data_rows[2] == "partition|disk0|disk0s3|5368664064|Apple_APFS_Recovery|-|diskutil");
}

TEST_CASE("macos partitions: numbers sort as numbers", "[disk_actions][macos_parsers]") {
    const std::vector<PhysicalDisk> disks{
        {"disk10", {part("disk10s1", "EFI")}},
        {"disk2", {part("disk2s10", "EFI"), part("disk2s2", "EFI")}}};
    const auto r = build_partitions_report(disks, "");
    REQUIRE(r.data_rows.size() == 3);
    CHECK(r.data_rows[0].starts_with("partition|disk2|disk2s2|"));
    CHECK(r.data_rows[1].starts_with("partition|disk2|disk2s10|"));
    CHECK(r.data_rows[2].starts_with("partition|disk10|disk10s1|"));
}

TEST_CASE("macos partitions: an absent size is a dash and never zero",
          "[disk_actions][macos_parsers]") {
    const auto r =
        build_partitions_report({{"disk0", {part("disk0s1", "EFI", std::nullopt)}}}, "");
    REQUIRE(r.data_rows.size() == 1);
    CHECK(r.data_rows[0] == "partition|disk0|disk0s1|-|EFI|-|diskutil");
}

TEST_CASE("macos partitions: a bad identifier is dropped and said", "[disk_actions][macos_parsers]") {
    for (const char* bad : {"", "disk0", "disk0s", "disks1", "disk0s1s1", "sda1", "disk-1s1"}) {
        CAPTURE(bad);
        const auto r = build_partitions_report(
            {{"disk0", {part(bad, "EFI"), part("disk0s2", "Apple_APFS")}}}, "");
        CHECK(r.level == partitions::Level::Constrained);
        CHECK(r.reason == "macos:partitions:row_unparsed");
        REQUIRE(r.data_rows.size() == 1);
        CHECK(r.data_rows[0].starts_with("partition|disk0|disk0s2|"));
    }
}

TEST_CASE("macos partitions: no partitions at all is constrained", "[disk_actions][macos_parsers]") {
    const auto r = build_partitions_report({}, "");
    CHECK(r.level == partitions::Level::Constrained);
    CHECK(r.reason == "macos:partitions:no_rows");
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos partitions: a failed source carries its token and no rows",
          "[disk_actions][macos_parsers]") {
    const auto r = build_partitions_report(boot_disk(), "macos:diskutil_list:exit_1");
    CHECK(r.level == partitions::Level::Constrained);
    CHECK(r.status_row == "status|partitions|constrained|macos:diskutil_list:exit_1");
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos partitions_report: a failed disks read is the exact constrained answer",
          "[disk_actions][macos_parsers]") {
    const auto r = macos::partitions_report(
        []() -> std::expected<std::vector<PhysicalDisk>, std::string> {
            return std::unexpected("macos:diskutil_list:exit_1");
        });
    CHECK(r.level == partitions::Level::Constrained);
    CHECK(r.status_row == "status|partitions|constrained|macos:diskutil_list:exit_1");
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos partitions_report: a read disk list gives the rows of the builder",
          "[disk_actions][macos_parsers]") {
    int reads = 0;
    const auto r = macos::partitions_report(
        [&]() -> std::expected<std::vector<PhysicalDisk>, std::string> {
            ++reads;
            return boot_disk();
        });
    CHECK(reads == 1);
    CHECK(r.status_row == kStatusPartitionsOk);
    CHECK(r.data_rows == build_partitions_report(boot_disk(), "").data_rows);
}

TEST_CASE("macos topology_report: a failed containers read does not read the disks",
          "[disk_actions][macos_parsers]") {
    int container_reads = 0;
    int disk_reads = 0;
    const auto r = macos::topology_report(
        [&]() -> std::expected<std::vector<ApfsContainer>, std::string> {
            ++container_reads;
            return std::unexpected("macos:diskutil_apfs_list:deadline_exceeded");
        },
        [&]() -> std::expected<std::vector<PhysicalDisk>, std::string> {
            ++disk_reads;
            return boot_disk();
        });
    CHECK(container_reads == 1);
    CHECK(disk_reads == 0);
    CHECK(r.status_row == "status|topology|constrained|macos:diskutil_apfs_list:deadline_exceeded");
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos topology_report: a failed disks read after the containers is its own token",
          "[disk_actions][macos_parsers]") {
    int disk_reads = 0;
    const auto r = macos::topology_report(
        []() -> std::expected<std::vector<ApfsContainer>, std::string> {
            return boot_containers();
        },
        [&]() -> std::expected<std::vector<PhysicalDisk>, std::string> {
            ++disk_reads;
            return std::unexpected("macos:diskutil_list:exit_1");
        });
    CHECK(disk_reads == 1);
    CHECK(r.status_row == "status|topology|constrained|macos:diskutil_list:exit_1");
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos topology_report: containers then disks give the rows of the boot layout",
          "[disk_actions][macos_parsers]") {
    std::vector<int> order;
    const auto r = macos::topology_report(
        [&]() -> std::expected<std::vector<ApfsContainer>, std::string> {
            order.push_back(0);
            return boot_containers();
        },
        [&]() -> std::expected<std::vector<PhysicalDisk>, std::string> {
            order.push_back(1);
            return boot_disk();
        });
    CHECK(order == std::vector<int>{0, 1});
    CHECK(r.status_row == kStatusTopologyOk);
    REQUIRE(r.data_rows.size() == 3);
    CHECK(r.data_rows[0] == "topology|apfs_container|disk1|00000000-0000-4000-8000-000000000001|"
                            "disk0s1|diskutil");
    CHECK(r.data_rows[1] == "topology|apfs_container|disk2|00000000-0000-4000-8000-000000000002|"
                            "disk0s3|diskutil");
    CHECK(r.data_rows[2] == "topology|apfs_container|disk3|00000000-0000-4000-8000-000000000003|"
                            "disk0s2|diskutil");
}

TEST_CASE("macos partitions: a pipe in the type is escaped once", "[disk_actions][macos_parsers]") {
    const auto r = build_partitions_report({{"disk0", {part("disk0s1", "a|b\\c")}}}, "");
    REQUIRE(r.data_rows.size() == 1);
    const std::string want = "partition|disk0|disk0s1|1000|a\\|b/c|-|diskutil";
    CHECK(r.data_rows[0] == want);
}

TEST_CASE("macos partitions: a volume label appears only in the mount column",
          "[disk_actions][macos_parsers]") {
    const auto r = build_partitions_report(
        {{"disk0", {part("disk0s1", "Apple_HFS", 1000, "/Volumes/Jordans Files")}}}, "");
    REQUIRE(r.data_rows.size() == 1);
    CHECK(r.data_rows[0] ==
          "partition|disk0|disk0s1|1000|Apple_HFS|/Volumes/Jordans Files|diskutil");
}

TEST_CASE("macos partitions: a row fits the daily record budget", "[disk_actions][macos_parsers]") {
    // device_ci_kinds.hpp: partition row_budget 120.
    for (const auto& row : build_partitions_report(boot_disk(), "").data_rows)
        CHECK(row.size() + 1 <= 120);
}

TEST_CASE("macos topology: one container on one store", "[disk_actions][macos_parsers]") {
    const auto r = build_topology_report({boot_containers()[1]},
                                         {{"disk0", {part("disk0s2", "Apple_APFS")}}}, "");
    CHECK(r.level == partitions::Level::Ok);
    CHECK(r.status_row == kStatusTopologyOk);
    REQUIRE(r.data_rows.size() == 1);
    CHECK(r.data_rows[0] == "topology|apfs_container|disk3|00000000-0000-4000-8000-000000000003|"
                            "disk0s2|diskutil");
}

TEST_CASE("macos topology: two stores are sorted and comma joined",
          "[disk_actions][macos_parsers]") {
    const auto r = build_topology_report(
        {{"disk3", "U", {"disk0s10", "disk0s2"}}},
        {{"disk0", {part("disk0s2", "Apple_APFS"), part("disk0s10", "Apple_APFS")}}}, "");
    CHECK(r.level == partitions::Level::Ok);
    REQUIRE(r.data_rows.size() == 1);
    CHECK(r.data_rows[0] == "topology|apfs_container|disk3|U|disk0s2,disk0s10|diskutil");
}

TEST_CASE("macos topology: a container off the listed disks is dropped",
          "[disk_actions][macos_parsers]") {
    auto containers = boot_containers();
    containers.push_back({"disk5", "IMAGE", {"disk4s1"}}); // a disk image or simulator runtime
    containers.push_back({"disk7", "NONE", {}});
    const auto r = build_topology_report(containers, boot_disk(), "");
    CHECK(r.level == partitions::Level::Ok);
    CHECK(r.data_rows.size() == 3);
}

TEST_CASE("macos topology: containers come out in numeric order", "[disk_actions][macos_parsers]") {
    const auto r = build_topology_report(
        {{"disk10", "B", {"disk0s2"}}, {"disk2", "A", {"disk0s1"}}},
        {{"disk0", {part("disk0s1", "Apple_APFS"), part("disk0s2", "Apple_APFS")}}}, "");
    REQUIRE(r.data_rows.size() == 2);
    CHECK(r.data_rows[0].starts_with("topology|apfs_container|disk2|"));
    CHECK(r.data_rows[1].starts_with("topology|apfs_container|disk10|"));
}

TEST_CASE("macos topology: the measured layout is ok with three rows",
          "[disk_actions][macos_parsers]") {
    const auto r = build_topology_report(boot_containers(), boot_disk(), "");
    CHECK(r.level == partitions::Level::Ok);
    CHECK(r.data_rows.size() == 3);
    for (const auto& row : r.data_rows)
        CHECK(row.size() + 1 <= 144); // device_ci_kinds.hpp: topology row_budget
}

TEST_CASE("macos topology: no container and no APFS partition is ok and empty",
          "[disk_actions][macos_parsers]") {
    const auto r = build_topology_report({}, {{"disk0", {part("disk0s1", "EFI")}}}, "");
    CHECK(r.level == partitions::Level::Ok);
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos topology: an APFS partition no container claims is uncovered",
          "[disk_actions][macos_parsers]") {
    for (const char* content : {"Apple_APFS", "Apple_APFS_ISC", "Apple_APFS_Recovery"}) {
        CAPTURE(content);
        const auto r = build_topology_report({}, {{"disk0", {part("disk0s2", content)}}}, "");
        CHECK(r.level == partitions::Level::Constrained);
        CHECK(r.reason == kUncovered);
        CHECK(r.data_rows.empty());
    }
}

TEST_CASE("macos topology: no partitions and an uncovered store give both tokens in order",
          "[disk_actions][macos_parsers]") {
    // A disk with no partition at all, and a container whose store is that whole disk.
    const auto r = build_topology_report({{"disk3", "U", {"disk0"}}}, {{"disk0", {}}}, "");
    CHECK(r.level == partitions::Level::Constrained);
    CHECK(r.reason == "macos:topology:no_partitions," + kUncovered);
    CHECK(r.status_row == "status|topology|constrained|macos:topology:no_partitions," + kUncovered);
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos topology: one visible container cannot hide a missing one",
          "[disk_actions][macos_parsers]") {
    const auto r = build_topology_report({boot_containers()[1]}, boot_disk(), "");
    CHECK(r.level == partitions::Level::Constrained);
    CHECK(r.reason == kUncovered);
    CHECK(r.data_rows.size() == 1);
}

TEST_CASE("macos topology: a container half off the listed disks leaves its store uncovered",
          "[disk_actions][macos_parsers]") {
    const auto r = build_topology_report({{"disk3", "U", {"disk0s2", "disk4s1"}}},
                                         {{"disk0", {part("disk0s2", "Apple_APFS")}}}, "");
    CHECK(r.reason == kUncovered);
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos topology: a container on a whole listed disk is uncovered",
          "[disk_actions][macos_parsers]") {
    auto disks = boot_disk();
    disks.push_back({"disk4", {}}); // an APFS container written straight to the disk
    auto containers = boot_containers();
    containers.push_back({"disk5", "WHOLE", {"disk4"}});
    const auto r = build_topology_report(containers, disks, "");
    CHECK(r.level == partitions::Level::Constrained);
    CHECK(r.reason == kUncovered);
    CHECK(r.data_rows.size() == 3); // the boot containers, and no row for disk5
}

TEST_CASE("macos topology: a disk list with no partition is constrained",
          "[disk_actions][macos_parsers]") {
    for (const auto& containers :
         {std::vector<ApfsContainer>{}, std::vector<ApfsContainer>{boot_containers()[1]}}) {
        CAPTURE(containers.size());
        const auto r = build_topology_report(containers, {}, "");
        CHECK(r.level == partitions::Level::Constrained);
        CHECK(r.reason == "macos:topology:no_partitions");
        CHECK(r.data_rows.empty());
    }
}

TEST_CASE("macos topology: RAID and CoreStorage partitions are declared unread",
          "[disk_actions][macos_parsers]") {
    for (const char* content : {"Apple_RAID", "Apple_RAID_Offline", "Apple_CoreStorage"}) {
        CAPTURE(content);
        const auto r = build_topology_report({}, {{"disk0", {part("disk0s2", content)}}}, "");
        CHECK(r.level == partitions::Level::Constrained);
        CHECK(r.reason == "macos:topology:non_apfs_set_unread");
    }
}

TEST_CASE("macos topology: a failed source carries its token and claims nothing else",
          "[disk_actions][macos_parsers]") {
    for (const std::string token :
         {"macos:diskutil_apfs_list:exit_1", "macos:diskutil_list:spawn_error"}) {
        CAPTURE(token);
        const auto r = build_topology_report({}, boot_disk(), token);
        CHECK(r.level == partitions::Level::Constrained);
        CHECK(r.reason == token);
        CHECK(r.data_rows.empty());
    }
}

TEST_CASE("macos disk tokens: a finished run maps to a value or the whole token",
          "[disk_actions][macos_parsers]") {
    using yuzu::agent::carries_bounded_cause;
    using yuzu::agent::SubprocessResult;
    using yuzu::agent::TerminationReason;
    struct Case {
        const char* name;
        TerminationReason why;
        bool tool_ran;   ///< the convenience flags are deliberately free of the reason
        bool timed_out;  ///< (the cause follows termination_reason alone)
        int exit_code;
        bool truncated;
        const char* cause; ///< what follows the prefix; empty for a parsed run
        bool parses;       ///< whether the parse is reached
    };
    constexpr TerminationReason kExit = TerminationReason::exited;
    for (const Case c : {
             Case{"deadline", TerminationReason::deadline, true, true, -1, false,
                  "deadline_exceeded", false},
             Case{"cancelled", TerminationReason::cancelled, true, true, -1, false,
                  "deadline_exceeded", false},
             Case{"deadline before the tool ran", TerminationReason::deadline, false, true, -1,
                  false, "deadline_exceeded", false},
             Case{"deadline with both flags clear", TerminationReason::deadline, false, false, -1,
                  false, "deadline_exceeded", false},
             Case{"spawn error", TerminationReason::spawn_error, false, false, -1, false,
                  "spawn_error", false},
             Case{"spawn error with both flags set", TerminationReason::spawn_error, true, true,
                  -1, false, "spawn_error", false},
             Case{"signalled", TerminationReason::signaled, true, false, -1, false, "terminated",
                  false},
             Case{"line limit", TerminationReason::line_limit, true, false, -1, false,
                  "terminated", false},
             Case{"non-zero exit", kExit, true, false, 1, false, "exit_1", false},
             Case{"clean exit with timed_out set", kExit, true, true, 0, false,
                  "shape_unrecognised", true},
             Case{"truncated", kExit, true, false, 0, true, "output_truncated", false},
             Case{"parse error", kExit, true, false, 0, false, "shape_unrecognised", true},
             Case{"parsed", kExit, true, false, 0, false, "", true},
         }) {
        CAPTURE(c.name);
        SubprocessResult r;
        r.termination_reason = c.why;
        r.tool_ran = c.tool_ran;
        r.timed_out = c.timed_out;
        r.exit_code = c.exit_code;
        r.output_truncated = c.truncated;
        r.output = "bytes";
        const std::string want{c.cause};
        int parsed = 0;
        const auto got = macos::diskutil_run_result(
            r, "macos:diskutil_list:",
            [&](std::string_view bytes) -> std::expected<std::string, std::string_view> {
                ++parsed;
                if (!want.empty())
                    return std::unexpected("shape_unrecognised");
                return std::string{bytes};
            });
        CHECK(parsed == (c.parses ? 1 : 0));
        if (want.empty()) {
            REQUIRE(got.has_value());
            CHECK(*got == "bytes");
            continue;
        }
        REQUIRE_FALSE(got.has_value());
        CHECK(got.error() == "macos:diskutil_list:" + want);
        CHECK(carries_bounded_cause(got.error()) == (want == "deadline_exceeded"));
    }
}

TEST_CASE("macos disk reports: the status row agrees with the typed status",
          "[disk_actions][macos_parsers]") {
    for (const auto& r : {build_partitions_report(boot_disk(), ""),
                          build_partitions_report({}, "macos:diskutil_list:exit_1"),
                          build_topology_report(boot_containers(), boot_disk(), ""),
                          build_topology_report({}, boot_disk(), "")}) {
        CAPTURE(r.status_row);
        const auto typed = partitions::typed_status(r.level);
        CHECK(typed.declare == (r.level != partitions::Level::Ok));
        CHECK((r.status_row.find("|supported|") != std::string::npos) == !typed.declare);
        if (typed.declare)
            CHECK(typed.status == YUZU_RESULT_STATUS_CONSTRAINED);
    }
}

#if defined(__APPLE__)
namespace {

// The shape `diskutil list -plist internal physical` answers on Apple Silicon.
const char* const kListPlist = R"(<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>AllDisks</key><array><string>disk0</string><string>disk0s1</string></array>
  <key>AllDisksAndPartitions</key><array><dict>
    <key>Content</key><string>GUID_partition_scheme</string>
    <key>DeviceIdentifier</key><string>disk0</string>
    <key>Partitions</key><array>
      <dict>
        <key>Content</key><string>Apple_APFS_ISC</string>
        <key>DeviceIdentifier</key><string>disk0s1</string>
        <key>DiskUUID</key><string>00000000-0000-4000-8000-0000000000A1</string>
        <key>Size</key><integer>524288000</integer>
      </dict>
      <dict>
        <key>Content</key><string>EFI</string>
        <key>DeviceIdentifier</key><string>disk0s2</string>
        <key>MountPoint</key><string>/Volumes/EFI</string>
        <key>VolumeName</key><string>Jordans Files</string>
      </dict>
    </array>
    <key>Size</key><integer>500277792768</integer>
  </dict></array>
  <key>WholeDisks</key><array><string>disk0</string></array>
</dict></plist>)";

// The shape `diskutil apfs list -plist` answers.
const char* const kApfsPlist = R"(<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Containers</key><array><dict>
    <key>APFSContainerUUID</key><string>00000000-0000-4000-8000-000000000001</string>
    <key>ContainerReference</key><string>disk1</string>
    <key>DesignatedPhysicalStore</key><string>disk0s1</string>
    <key>PhysicalStores</key><array><dict>
      <key>DeviceIdentifier</key><string>disk0s1</string>
      <key>DiskUUID</key><string>00000000-0000-4000-8000-0000000000A1</string>
    </dict></array>
    <key>Volumes</key><array><dict>
      <key>APFSVolumeUUID</key><string>00000000-0000-4000-8000-0000000000B1</string>
      <key>DeviceIdentifier</key><string>disk1s1</string>
      <key>Name</key><string>Jordans Files</string>
    </dict></array>
  </dict></array>
</dict></plist>)";

const char* const kTruncatedPlist = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>";
const char* const kNoListPlist = "<plist version=\"1.0\"><dict/></plist>";
const char* const kArrayRootPlist = "<plist version=\"1.0\"><array/></plist>";
const char* const kListNotArray =
    "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><string>x</string>"
    "<key>Containers</key><string>x</string></dict></plist>";
const char* const kEntryNotDict =
    "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><array><string>x</string></array>"
    "<key>Containers</key><array><string>x</string></array></dict></plist>";
const char* const kNegativeSize =
    "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><array><dict>"
    "<key>Partitions</key><array><dict><key>Size</key><integer>-1</integer></dict></array>"
    "</dict></array></dict></plist>";
const char* const kTextSize =
    "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><array><dict>"
    "<key>Partitions</key><array><dict><key>Size</key><string>1</string></dict></array>"
    "</dict></array></dict></plist>";
const char* const kNumberStore =
    "<plist version=\"1.0\"><dict><key>Containers</key><array><dict>"
    "<key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><integer>1</integer>"
    "</dict></array></dict></array></dict></plist>";

} // namespace

TEST_CASE("macos plist: the physical disk list", "[disk_actions][macos_plist]") {
    const auto disks = macos::parse_physical_disks(kListPlist);
    REQUIRE(disks.has_value());
    REQUIRE(disks->size() == 1);
    CHECK((*disks)[0].id == "disk0");
    const auto& p = (*disks)[0].partitions;
    REQUIRE(p.size() == 2);
    CHECK(p[0].id == "disk0s1");
    CHECK(p[0].content == "Apple_APFS_ISC");
    CHECK(p[0].size == 524288000u);
    CHECK(p[0].mount_point.empty());
    CHECK_FALSE(p[1].size.has_value());
    CHECK(p[1].mount_point == "/Volumes/EFI");
}

TEST_CASE("macos plist: containers carry no volume name or volume UUID",
          "[disk_actions][macos_plist]") {
    const auto containers = macos::parse_apfs_containers(kApfsPlist);
    REQUIRE(containers.has_value());
    REQUIRE(containers->size() == 1);
    CHECK((*containers)[0].reference == "disk1");
    CHECK((*containers)[0].stores == std::vector<std::string>{"disk0s1"});

    const auto disks = macos::parse_physical_disks(kListPlist);
    REQUIRE(disks.has_value());
    const auto topo = build_topology_report(*containers, *disks, "");
    const auto parts = build_partitions_report(*disks, "");
    REQUIRE(topo.data_rows.size() == 1);
    for (const auto* rows : {&topo.data_rows, &parts.data_rows}) {
        for (const auto& row : *rows) {
            CHECK(row.find("Jordans") == std::string::npos);
            CHECK(row.find("0000000000B1") == std::string::npos);
        }
    }
}

TEST_CASE("macos plist: bytes that are not a property list", "[disk_actions][macos_plist]") {
    for (const char* bytes : {"", kTruncatedPlist}) {
        const auto disks = macos::parse_physical_disks(bytes);
        REQUIRE_FALSE(disks.has_value());
        CHECK(disks.error() == "plist_unparseable");
        const auto containers = macos::parse_apfs_containers(bytes);
        REQUIRE_FALSE(containers.has_value());
        CHECK(containers.error() == "plist_unparseable");
    }
}

TEST_CASE("macos plist: a document of the wrong shape", "[disk_actions][macos_plist]") {
    for (const char* bytes : {kNoListPlist, kArrayRootPlist, kListNotArray, kEntryNotDict}) {
        CAPTURE(bytes);
        const auto disks = macos::parse_physical_disks(bytes);
        REQUIRE_FALSE(disks.has_value());
        CHECK(disks.error() == "shape_unrecognised");
        const auto containers = macos::parse_apfs_containers(bytes);
        REQUIRE_FALSE(containers.has_value());
        CHECK(containers.error() == "shape_unrecognised");
    }
    for (const char* bytes : {kNegativeSize, kTextSize}) {
        CAPTURE(bytes);
        const auto disks = macos::parse_physical_disks(bytes);
        REQUIRE_FALSE(disks.has_value());
        CHECK(disks.error() == "shape_unrecognised");
    }
    const auto containers = macos::parse_apfs_containers(kNumberStore);
    REQUIRE_FALSE(containers.has_value());
    CHECK(containers.error() == "shape_unrecognised");
}
namespace {

/// A one-disk list whose single partition holds `member`, and a one-disk list whose disk holds
/// `disk_member` in place of its Partitions array.
std::string list_with_partition(std::string_view member) {
    return "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><array><dict>"
           "<key>DeviceIdentifier</key><string>disk0</string><key>Partitions</key><array><dict>" +
           std::string{member} + "</dict></array></dict></array></dict></plist>";
}

std::string list_with_disk_member(std::string_view disk_member) {
    return "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><array><dict>"
           "<key>DeviceIdentifier</key><string>disk0</string>" +
           std::string{disk_member} + "</dict></array></dict></plist>";
}

} // namespace

TEST_CASE("macos plist: each wrong-typed member of a partition rejects the document",
          "[disk_actions][macos_plist]") {
    struct Case {
        const char* name;
        std::string bytes;
    };
    const Case cases[] = {
        {"DeviceIdentifier not a string", list_with_partition("<key>DeviceIdentifier</key><integer>1</integer>")},
        {"Content not a string", list_with_partition("<key>Content</key><array/>")},
        {"MountPoint not a string", list_with_partition("<key>MountPoint</key><true/>")},
        {"Size is a string", list_with_partition("<key>Size</key><string>1</string>")},
        {"Size is negative", list_with_partition("<key>Size</key><integer>-1</integer>")},
        {"Size is not integral", list_with_partition("<key>Size</key><real>1.5</real>")},
        {"Partitions not an array", list_with_disk_member("<key>Partitions</key><string>x</string>")},
        {"a Partitions entry not a dict", list_with_disk_member("<key>Partitions</key><array><string>x</string></array>")},
        {"disk DeviceIdentifier not a string", "<plist version=\"1.0\"><dict><key>AllDisksAndPartitions</key><array><dict><key>DeviceIdentifier</key><integer>1</integer></dict></array></dict></plist>"},
    };
    for (const auto& c : cases) {
        CAPTURE(c.name);
        const auto disks = macos::parse_physical_disks(c.bytes);
        REQUIRE_FALSE(disks.has_value());
        CHECK(disks.error() == "shape_unrecognised");
    }
}

TEST_CASE("macos plist: a disk with no Partitions key is a disk with no partitions",
          "[disk_actions][macos_plist]") {
    const auto disks = macos::parse_physical_disks(list_with_disk_member(""));
    REQUIRE(disks.has_value());
    REQUIRE(disks->size() == 1);
    CHECK((*disks)[0].id == "disk0");
    CHECK((*disks)[0].partitions.empty());
}

TEST_CASE("macos plist: a size at the top of the signed range is read, one past it is refused",
          "[disk_actions][macos_plist]") {
    const auto at_limit = macos::parse_physical_disks(
        list_with_partition("<key>Size</key><integer>9223372036854775807</integer>"));
    REQUIRE(at_limit.has_value());
    CHECK((*at_limit)[0].partitions[0].size == 9223372036854775807ULL);
    const auto past = macos::parse_physical_disks(
        list_with_partition("<key>Size</key><integer>9223372036854775808</integer>"));
    REQUIRE_FALSE(past.has_value());
    CHECK(past.error() == "shape_unrecognised");
}

TEST_CASE("macos plist: the fixture bytes through the runner mapping give the exact rows",
          "[disk_actions][macos_plist]") {
    yuzu::agent::SubprocessResult run;
    run.termination_reason = yuzu::agent::TerminationReason::exited;
    run.tool_ran = true;
    run.exit_code = 0;
    run.output = kListPlist;
    const auto disks = macos::diskutil_run_result(run, "macos:diskutil_list:",
                                                  macos::parse_physical_disks);
    REQUIRE(disks.has_value());
    const auto r = build_partitions_report(*disks, "");
    CHECK(r.status_row == kStatusPartitionsOk);
    REQUIRE(r.data_rows.size() == 2);
    CHECK(r.data_rows[0] == "partition|disk0|disk0s1|524288000|Apple_APFS_ISC|-|diskutil");
    CHECK(r.data_rows[1] == "partition|disk0|disk0s2|-|EFI|/Volumes/EFI|diskutil");
}

TEST_CASE("macos plist: a deadline run never reaches the parser and gives the bounded token",
          "[disk_actions][macos_plist]") {
    yuzu::agent::SubprocessResult run;
    run.termination_reason = yuzu::agent::TerminationReason::deadline;
    run.output = kListPlist;
    int parsed = 0;
    const auto disks = macos::diskutil_run_result(
        run, "macos:diskutil_list:",
        [&](std::string_view bytes) {
            ++parsed;
            return macos::parse_physical_disks(bytes);
        });
    REQUIRE_FALSE(disks.has_value());
    CHECK(disks.error() == "macos:diskutil_list:deadline_exceeded");
    CHECK(parsed == 0);
}
namespace {

std::string apfs_with_container(std::string_view member) {
    return "<plist version=\"1.0\"><dict><key>Containers</key><array><dict>" + std::string{member} +
           "</dict></array></dict></plist>";
}

} // namespace

TEST_CASE("macos plist: each wrong-typed member of a container rejects the document",
          "[disk_actions][macos_plist]") {
    struct Case {
        const char* name;
        std::string bytes;
    };
    const Case cases[] = {
        {"ContainerReference not a string", apfs_with_container("<key>ContainerReference</key><integer>1</integer>")},
        {"APFSContainerUUID not a string", apfs_with_container("<key>APFSContainerUUID</key><true/>")},
        {"PhysicalStores not an array", apfs_with_container("<key>PhysicalStores</key><string>x</string>")},
        {"a PhysicalStores entry not a dict", apfs_with_container("<key>PhysicalStores</key><array><string>x</string></array>")},
        {"a store DeviceIdentifier not a string", apfs_with_container("<key>PhysicalStores</key><array><dict><key>DeviceIdentifier</key><array/></dict></array>")},
    };
    for (const auto& c : cases) {
        CAPTURE(c.name);
        const auto containers = macos::parse_apfs_containers(c.bytes);
        REQUIRE_FALSE(containers.has_value());
        CHECK(containers.error() == "shape_unrecognised");
    }
}

TEST_CASE("macos plist: a container with no PhysicalStores has no stores and is not reported",
          "[disk_actions][macos_plist]") {
    const auto containers = macos::parse_apfs_containers(apfs_with_container(
        "<key>ContainerReference</key><string>disk7</string>"));
    REQUIRE(containers.has_value());
    REQUIRE(containers->size() == 1);
    CHECK((*containers)[0].reference == "disk7");
    CHECK((*containers)[0].stores.empty());
    const auto r = build_topology_report(*containers, boot_disk(), "");
    CHECK(r.level == partitions::Level::Constrained); // boot_disk's APFS stores have no container
    CHECK(r.data_rows.empty());
}

TEST_CASE("macos plist: the apfs fixture through the runner mapping and the composition",
          "[disk_actions][macos_plist]") {
    const auto run_of = [](const char* bytes) {
        yuzu::agent::SubprocessResult run;
        run.termination_reason = yuzu::agent::TerminationReason::exited;
        run.tool_ran = true;
        run.exit_code = 0;
        run.output = bytes;
        return run;
    };
    const auto r = macos::topology_report(
        [&] {
            return macos::diskutil_run_result(run_of(kApfsPlist), "macos:diskutil_apfs_list:",
                                              macos::parse_apfs_containers);
        },
        [&] {
            return macos::diskutil_run_result(run_of(kListPlist), "macos:diskutil_list:",
                                              macos::parse_physical_disks);
        });
    // disk0s2 is the fixture's EFI partition, so no APFS store is left uncovered.
    CHECK(r.status_row == kStatusTopologyOk);
    REQUIRE(r.data_rows.size() == 1);
    CHECK(r.data_rows[0] == "topology|apfs_container|disk1|00000000-0000-4000-8000-000000000001|"
                            "disk0s1|diskutil");
}
#endif // __APPLE__
