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
    CHECK(reason_of(p, "/System/Volumes/Update/mnt1") == "snapshot"); // disk3s1s1 names a snapshot
    CHECK(reason_of(p, "/dev") == "fstype_not_allowed");
    CHECK(p.units[0].prune ==
          Strs{"/System/Volumes/Data", "/System/Volumes/Update/mnt1", "/dev"});
}

TEST_CASE("imprint volumes: a share spelling the plan gives no row of its own is still refused", "[imprint][volumes]") {
    // A local volume listed under the Data volume, and a share listed root-relative inside it.
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add("/System/Volumes/Data/mnt", "apfs", "9:9", "/", "/dev/disk9s1")
        .add("/mnt/x", "nfs4", "0:9", "/", "server:/x");
    const ImprintPlan p = plan_posix(m.table(), Os::macos);
    REQUIRE(p.ok);
    CHECK(mount_paths(p) == Strs{"/", "/System/Volumes/Data/mnt"});
    CHECK(reason_of(p, "/System/Volumes/Data/mnt/x") == "network_mount");
}

TEST_CASE("imprint volumes: re-spelled share refusals past the volume cap leave the plan partial",
          "[imprint][volumes]") {
    // 40 shares, each with its own refusal and a re-spelled entry in the volume under the Data volume.
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add("/System/Volumes/Data/mnt", "apfs", "9:9", "/", "/dev/disk9s1");
    for (int i = 0; i < 40; ++i)
        m.add("/mnt/x" + std::to_string(i), "nfs4", "0:" + std::to_string(100 + i), "/", "server:/x");
    const ImprintPlan p = plan_posix(m.table(), Os::macos);
    REQUIRE(p.ok);
    CHECK(p.units.size() + p.refusals.size() == yuzu::shared::file_search::kMaxVolumes);
    CHECK(p.partial);
    CHECK_FALSE(p.inventory_complete);
}

TEST_CASE("imprint volumes: a removable macOS volume is indexed", "[imprint][volumes]") {
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/Volumes/card", "apfs", "1:3", "/", "/dev/disk5s1");
    auto table = m.table();
    for (auto& entry : table.entries)
        entry.removable = entry.mount_point == "/Volumes/card";
    const ImprintPlan p = plan_posix(table, Os::macos);
    REQUIRE(p.ok);
    CHECK(mount_paths(p) == Strs{"/", "/Volumes/card"});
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

TEST_CASE("imprint volumes: every spelling of a FAT volume is named, not indexed", "[imprint][volumes]") {
    for (const char* spelling : {"FAT", "FAT32", "exFAT", "vfat", "VFAT", "msdos", "MSDOS", "exfat", "Fat32"})
        CHECK(is_fat_family(spelling));
    for (const char* other : {"ext4", "ntfs", "apfs", "fuseblk", "", "fat64", "vfat2"})
        CHECK_FALSE(is_fat_family(other));

    Mounts m;
    m.add("/", "ext4", "8:1").add("/mnt/card", "vfat", "8:17").add("/mnt/disk", "exfat", "8:33");
    const ImprintPlan p = plan_posix(m.table(), Os::linux_os);
    REQUIRE(p.ok);
    CHECK(mount_paths(p) == Strs{"/"});
    REQUIRE(p.unsupported.size() == 2);
    for (const auto& entry : p.unsupported)
        CHECK(entry.reason == "no_stable_file_id");
    CHECK(p.unsupported[0].volume_key == "vfat\x1f/\x1f/mnt/card");
    CHECK(p.refusals.empty());
    // the walk of the volume that contains them still never enters them
    CHECK(p.units[0].prune == Strs{"/mnt/card", "/mnt/disk"});
}

TEST_CASE("imprint volumes: a unit the store directory covers is named, not opened", "[imprint][volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/var/lib/yuzu", "ext4", "8:17").add("/var/lib/yuzu/deep", "ext4", "8:33");
    ImprintPlan p = plan_posix(m.table(), Os::linux_os);
    REQUIRE(p.ok);
    REQUIRE(mount_paths(p) == Strs{"/", "/var/lib/yuzu", "/var/lib/yuzu/deep"});

    const ExclusionPolicy policy{{}, {"/var/lib/yuzu"}, fold_for(Os::linux_os)};
    plan_out_own_store(p, policy);
    // the volume holding the directory and one below it are covered; the root volume that contains it is walked
    CHECK(mount_paths(p) == Strs{"/"});
    REQUIRE(p.unsupported.size() == 2);
    CHECK(p.unsupported[0].mount_path == "/var/lib/yuzu");
    CHECK(p.unsupported[0].reason == "own_store");
    CHECK(p.unsupported[0].volume_key == "ext4\x1f/\x1f/var/lib/yuzu");
    CHECK(p.unsupported[1].mount_path == "/var/lib/yuzu/deep");
    CHECK(p.unsupported[1].reason == "own_store");
    // a plan with no store directory changes nothing
    ImprintPlan whole = plan_posix(m.table(), Os::linux_os);
    plan_out_own_store(whole, ExclusionPolicy{{}, {}, fold_for(Os::linux_os)});
    CHECK(mount_paths(whole) == Strs{"/", "/var/lib/yuzu", "/var/lib/yuzu/deep"});
    CHECK(whole.unsupported.empty());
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

TEST_CASE("imprint volumes: a planning the stop ended, or one past the step bound, is not a plan",
          "[imprint][volumes]") {
    Mounts m;
    m.add("/", "overlay", "0:50").add("/home", "ext4", "8:2");
    auto table = m.table();
    table.entries[0].super_options = "rw,lowerdir=/l,upperdir=/u,workdir=/w";
    const ImprintPlan stopped = plan_posix(table, Os::linux_os, [] { return true; });
    CHECK_FALSE(stopped.ok);
    CHECK(stopped.units.empty());
    const ImprintPlan past = plan_posix(table, Os::linux_os, {}, 1);
    CHECK_FALSE(past.ok);
    CHECK_FALSE(past.inventory_complete);
    CHECK(past.units.empty());
    // the control: the same table on the production bound is a plan
    const ImprintPlan p = plan_posix(table, Os::linux_os, [] { return false; });
    REQUIRE(p.ok);
    CHECK(mount_paths(p) == Strs{"/", "/home"});
}

// ---- Windows ----

namespace {

namespace win = yuzu::agent::win;
namespace fsw = yuzu::shared::fs_walk;

win::VolumeFacts volume(std::string name, std::vector<std::string> mounts, std::string fstype) {
    win::VolumeFacts v;
    v.name = std::move(name);
    v.mount_points = std::move(mounts);
    v.fstype = std::move(fstype);
    return v;
}

win::Volumes read_of(std::vector<win::VolumeFacts> volumes,
                     win::VolumeEnumEnd end = win::VolumeEnumEnd::Complete,
                     yuzu::agent::BoundedStatus status = yuzu::agent::BoundedStatus::Completed) {
    win::Volumes r;
    r.status = status;
    r.enum_end = end;
    r.volumes = std::move(volumes);
    return r;
}

// C: and D: are fixed disks, E: is removable, a network drive is not fixed.
fsw::DriveClass drives(char letter) {
    return letter == 'E' || letter == 'Z' ? fsw::DriveClass::not_fixed
           : letter == 'Q'                  ? fsw::DriveClass::unknown
                                            : fsw::DriveClass::fixed;
}

const char* kC = R"(\\?\Volume{c0c0c0c0-0000-0000-0000-000000000001}\)";
const char* kD = R"(\\?\Volume{d0d0d0d0-0000-0000-0000-000000000002}\)";
const char* kE = R"(\\?\Volume{e0e0e0e0-0000-0000-0000-000000000003}\)";
const char* kData = R"(\\?\Volume{a1a1a1a1-0000-0000-0000-000000000004}\)";

std::string unsupported_reason(const ImprintPlan& p, const std::string& mount_path) {
    for (const auto& u : p.unsupported)
        if (u.mount_path == mount_path)
            return u.reason;
    return "";
}

} // namespace

TEST_CASE("imprint volumes: a Windows plan keeps fixed NTFS drives as units and names the rest",
          "[imprint][volumes]") {
    const ImprintPlan p = plan_windows(
        read_of({volume(kC, {R"(C:\)"}, "NTFS"), volume(kD, {R"(D:\)"}, "FAT32"),
                 volume(kE, {R"(E:\)"}, "NTFS"), volume(kData, {R"(C:\mnt\data\)"}, "NTFS")}),
        drives);
    REQUIRE(p.ok);
    CHECK(p.inventory_complete);
    CHECK_FALSE(p.partial);
    REQUIRE(p.units.size() == 1);
    CHECK(p.units[0].volume_key == kC);
    CHECK(p.units[0].mount_path == "C:/");
    CHECK(p.units[0].walk_root == "C:/");
    CHECK(p.units[0].fs_type == "NTFS");
    CHECK(unsupported_reason(p, "D:/") == "no_stable_file_id");
    CHECK(unsupported_reason(p, "E:/") == "not_fixed");
    // a volume reached only through a folder is a refusal for the walk of the volume that holds the folder
    REQUIRE(p.refusals.size() == 1);
    CHECK(p.refusals[0].scope == "C:/mnt/data");
    CHECK(p.refusals[0].reason == "mounted_folder");
}

TEST_CASE("imprint volumes: the key of a Windows volume is its name, not its drive letter", "[imprint][volumes]") {
    const auto before = plan_windows(read_of({volume(kC, {R"(C:\)"}, "NTFS")}), drives);
    const auto moved = plan_windows(read_of({volume(kC, {R"(F:\)"}, "NTFS")}), drives);
    REQUIRE(before.units.size() == 1);
    REQUIRE(moved.units.size() == 1);
    CHECK(before.units[0].volume_key == moved.units[0].volume_key);
    CHECK(moved.units[0].mount_path == "F:/");
}

TEST_CASE("imprint volumes: a Windows read that did not complete is not a plan", "[imprint][volumes]") {
    using yuzu::agent::BoundedStatus;
    for (const BoundedStatus s : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                                  BoundedStatus::Rejected}) {
        const auto p = plan_windows(read_of({volume(kC, {R"(C:\)"}, "NTFS")}, win::VolumeEnumEnd::Complete, s),
                                    drives);
        CHECK_FALSE(p.ok);
        CHECK(p.units.empty());
    }
    for (const auto end : {win::VolumeEnumEnd::FirstFailed, win::VolumeEnumEnd::Threw}) {
        const auto p = plan_windows(read_of({volume(kC, {R"(C:\)"}, "NTFS")}, end), drives);
        CHECK_FALSE(p.ok);
        CHECK_FALSE(p.inventory_complete);
        CHECK(p.units.empty());
    }
}

TEST_CASE("imprint volumes: a listing cut short keeps the volumes it read and detaches nothing",
          "[imprint][volumes]") {
    for (const auto end : {win::VolumeEnumEnd::NextFailed, win::VolumeEnumEnd::Capped}) {
        const auto p = plan_windows(read_of({volume(kC, {R"(C:\)"}, "NTFS")}, end), drives);
        REQUIRE(p.ok);
        CHECK(p.units.size() == 1);
        CHECK(p.partial);
        CHECK_FALSE(p.inventory_complete);
    }
}

TEST_CASE("imprint volumes: a Windows volume that could not be read is neither a unit nor unsupported",
          "[imprint][volumes]") {
    win::VolumeFacts unread = volume(kD, {}, "");
    unread.unread = true;
    win::VolumeFacts no_mounts = volume(kD, {R"(D:\)"}, "NTFS");
    no_mounts.mounts_error = 5;
    win::VolumeFacts no_type = volume(kD, {R"(D:\)"}, "");
    no_type.fstype_error = 5; // access denied: not known what it is
    for (const auto& bad : {unread, no_mounts, no_type}) {
        const auto p = plan_windows(read_of({volume(kC, {R"(C:\)"}, "NTFS"), bad}), drives);
        REQUIRE(p.ok);
        CHECK(mount_paths(p) == Strs{"C:/"});
        CHECK(p.unsupported.empty());
        CHECK(p.partial);
        CHECK_FALSE(p.inventory_complete);
    }
    // a drive the OS cannot class is not known either
    const auto unknown = plan_windows(read_of({volume(kC, {R"(Q:\)"}, "NTFS")}), drives);
    REQUIRE(unknown.ok);
    CHECK(unknown.units.empty());
    CHECK(unknown.unsupported.empty());
    CHECK_FALSE(unknown.inventory_complete);
}

TEST_CASE("imprint volumes: an empty slot or an unformatted volume is a state, not a failed read",
          "[imprint][volumes]") {
    win::VolumeFacts slot = volume(kE, {R"(E:\)"}, "");
    slot.fstype_error = kErrNotReady;
    win::VolumeFacts raw = volume(kD, {R"(D:\)"}, "");
    raw.fstype_error = kErrUnrecognizedVolume;
    const auto p = plan_windows(read_of({volume(kC, {R"(C:\)"}, "NTFS"), slot, raw}), drives);
    REQUIRE(p.ok);
    CHECK(p.inventory_complete);
    CHECK(mount_paths(p) == Strs{"C:/"});
    CHECK(unsupported_reason(p, "E:/") == "not_fixed");
    CHECK(unsupported_reason(p, "D:/") == "no_stable_file_id");
}

TEST_CASE("imprint volumes: a Windows volume with no mount point is not reported", "[imprint][volumes]") {
    const auto p = plan_windows(read_of({volume(kC, {R"(C:\)"}, "NTFS"), volume(kD, {}, "NTFS")}), drives);
    REQUIRE(p.ok);
    CHECK(p.inventory_complete);
    CHECK(mount_paths(p) == Strs{"C:/"});
    CHECK(p.unsupported.empty());
    CHECK(p.refusals.empty());
}
