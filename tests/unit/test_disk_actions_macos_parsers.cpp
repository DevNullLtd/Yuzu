/**
 * test_disk_actions_macos_parsers.cpp -- the pure layer of the macOS `partitions` and `topology`
 * answers (every host). All identifiers and UUIDs are synthetic.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/bounded_status.hpp>

#include <subprocess_degradation.hpp>

#include "disk_actions_macos_parsers.hpp"

#include <string>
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

TEST_CASE("macos disk tokens: only the timeout is a bounded cause",
          "[disk_actions][macos_parsers]") {
    using yuzu::agent::bounded_cause;
    using yuzu::agent::BoundedStatus;
    using yuzu::agent::carries_bounded_cause;
    const std::string prefix = "macos:diskutil_list:";
    const auto timed_out = yuzu::shared::subprocess_failure_cause(
        false, true, false, -1, false, bounded_cause(BoundedStatus::TimedOut));
    CHECK(carries_bounded_cause(build_partitions_report({}, prefix + timed_out).reason));
    for (const char* cause : {"spawn_error", "exit_1", "terminated", "output_truncated",
                              "plist_unparseable", "shape_unrecognised"}) {
        CAPTURE(cause);
        CHECK_FALSE(carries_bounded_cause(build_partitions_report({}, prefix + cause).reason));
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
