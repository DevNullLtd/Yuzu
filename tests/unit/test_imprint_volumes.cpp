/**
 * test_imprint_volumes.cpp -- which volumes the baseline indexes (ADR-3019 D6): the POSIX plan over a mount
 * table, the key a volume is kept under, and what an incomplete read may and may not change. Pure: every case
 * feeds a mount table parsed from text, none touches a filesystem.
 */
#include <catch2/catch_test_macros.hpp>

#include "file_search_test_support.hpp"
#include "imprint_volumes.hpp"

#include <algorithm>
#include <string>
#include <vector>

using namespace yuzu::imprint;
using yuzu::file_search_test::Mounts;

namespace {

using Strs = std::vector<std::string>;

Strs mount_paths(const ImprintPlan& p) {
    Strs out;
    for (const auto& u : p.units)
        out.push_back(u.mount_path);
    return out;
}

Strs keys(const ImprintPlan& p) {
    Strs out;
    for (const auto& u : p.units)
        out.push_back(u.volume_key);
    return out;
}

std::string reason_of(const ImprintPlan& p, const std::string& scope) {
    for (const auto& r : p.refusals)
        if (r.scope == scope)
            return r.reason;
    return "";
}

} // namespace

TEST_CASE("imprint volumes: a Linux table plans the local volumes and refuses the rest with their reasons",
          "[imprint][volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1")
        .add("/mnt/share", "nfs4", "0:40", "/", "srv:/export")
        .add("/mnt/share/inner", "ext4", "8:9") // behind the network mount
        .add("/proc", "proc", "0:5")
        .add("/run", "tmpfs", "0:24")
        .add("/home", "xfs", "8:2");
    const ImprintPlan p = plan_posix(m.table(), Os::linux_os);
    REQUIRE(p.ok);
    CHECK(p.inventory_complete);
    CHECK_FALSE(p.partial);
    CHECK(mount_paths(p) == Strs{"/", "/home"});
    CHECK(p.units[0].walk_root == "/");
    CHECK(p.units[0].fs_type == "ext4");
    CHECK(p.units[0].prune == Strs{"/home", "/mnt/share", "/mnt/share/inner", "/proc", "/run"});
    CHECK(p.units[1].walk_root == "/home");
    CHECK(p.units[1].prune.empty());
    CHECK(reason_of(p, "/mnt/share") == "network_mount");
    CHECK(reason_of(p, "/mnt/share/inner") == "behind_network_mount");
    CHECK(reason_of(p, "/proc") == "fstype_not_allowed");
    CHECK(reason_of(p, "/run") == "fstype_not_allowed");
    CHECK(p.unsupported.empty());
}

TEST_CASE("imprint volumes: the key does not depend on the device numbers a boot hands out",
          "[imprint][volumes]") {
    Mounts first;
    first.add("/", "ext4", "8:1").add("/home", "xfs", "8:2").add("/srv", "btrfs", "0:44", "/@srv");
    Mounts later; // the same volumes under other device numbers
    later.add("/", "ext4", "259:3").add("/home", "xfs", "259:7").add("/srv", "btrfs", "0:97", "/@srv");
    const auto a = plan_posix(first.table(), Os::linux_os);
    const auto b = plan_posix(later.table(), Os::linux_os);
    REQUIRE(a.ok);
    REQUIRE(b.ok);
    CHECK(keys(a) == keys(b));
    CHECK(keys(a).size() == 3);
    // the key names the type, the root field and the mount point: two mounts of one type differ
    const Strs k = keys(a);
    CHECK(k[0] != k[1]);
    CHECK(std::ranges::find(k, std::string{"btrfs\x1f/@srv\x1f/srv"}) != k.end());
    // and it does not begin with the device label
    for (const auto& key : k)
        CHECK(key.find("8:") != 0);
}

TEST_CASE("imprint volumes: a macOS table keeps the system volume, refuses its data volume and its twin",
          "[imprint][volumes]") {
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add("/System/Volumes/Data", "apfs", "1:2", "/", "/dev/disk3s5")
        .add("/System/Volumes/Update/mnt1", "apfs", "1:1", "/", "/dev/disk3s1s1") // the same volume again
        .add("/dev", "devfs", "1:9", "/", "devfs");
    const ImprintPlan p = plan_posix(m.table(), Os::macos);
    REQUIRE(p.ok);
    CHECK(mount_paths(p) == Strs{"/"});
    CHECK(reason_of(p, "/System/Volumes/Data") == "firmlinks_only");
    CHECK(reason_of(p, "/System/Volumes/Update/mnt1") == "duplicate_mount");
    CHECK(reason_of(p, "/dev") == "fstype_not_allowed");
    CHECK(p.units[0].prune ==
          Strs{"/System/Volumes/Data", "/System/Volumes/Update/mnt1", "/dev"});
}

TEST_CASE("imprint volumes: a volume with unstable file ids is named, not indexed", "[imprint][volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/mnt/card", "exFAT", "8:17");
    const ImprintPlan p = plan_posix(m.table(), Os::linux_os);
    REQUIRE(p.ok);
    CHECK(mount_paths(p) == Strs{"/"});
    REQUIRE(p.unsupported.size() == 1);
    CHECK(p.unsupported[0].mount_path == "/mnt/card");
    CHECK(p.unsupported[0].fs_type == "exFAT");
    CHECK(p.unsupported[0].reason == "no_stable_file_id");
    CHECK(p.unsupported[0].volume_key == "exFAT\x1f/\x1f/mnt/card");
    // the walk of the volume that contains it still never enters it
    CHECK(p.units[0].prune == Strs{"/mnt/card"});
}

TEST_CASE("imprint volumes: a malformed row keeps the rest and says the plan is partial", "[imprint][volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/home", "xfs", "8:2");
    m.text += "this is not a mountinfo row\n";
    const auto table = m.table();
    REQUIRE(table.malformed == 1);
    const ImprintPlan p = plan_posix(table, Os::linux_os);
    REQUIRE(p.ok);
    CHECK(mount_paths(p) == Strs{"/", "/home"});
    CHECK(p.partial);
    CHECK_FALSE(p.inventory_complete);
}

TEST_CASE("imprint volumes: more volumes than the plan holds keeps the first and says it is partial",
          "[imprint][volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1");
    for (int i = 0; i < 70; ++i)
        m.add("/vol" + std::to_string(i), "xfs", "9:" + std::to_string(i));
    const ImprintPlan p = plan_posix(m.table(), Os::linux_os);
    REQUIRE(p.ok);
    CHECK(p.units.size() == yuzu::shared::file_search::kMaxVolumes);
    CHECK(p.partial);
    CHECK_FALSE(p.inventory_complete);
}

TEST_CASE("imprint volumes: a failed read, or a table that does not describe the root, is not a plan",
          "[imprint][volumes]") {
    const ImprintPlan failed = plan_posix(std::nullopt, Os::linux_os);
    CHECK_FALSE(failed.ok);
    CHECK_FALSE(failed.inventory_complete);
    CHECK(failed.units.empty());

    Mounts none; // no mount contains "/"
    none.add("/home", "ext4", "8:2");
    const ImprintPlan p = plan_posix(none.table(), Os::linux_os);
    CHECK_FALSE(p.ok);
    CHECK_FALSE(p.inventory_complete);
    CHECK(p.units.empty());
    CHECK(p.refusals.empty());
}
