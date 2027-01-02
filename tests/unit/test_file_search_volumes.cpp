/**
 * test_file_search_volumes.cpp -- the volume plan, the fsv1 cursor and its transition rule of the
 * on-demand file search plugin. The plan lives in agents/shared/file_search_volume_plan.hpp and the
 * plugin header (agents/plugins/files/src/file_search_volumes.hpp) re-exports it. Pure: a mount
 * table is parsed from text and planned; nothing opens a path.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - order: sorting units any other way, or not putting the mount that contains the root first, fails the
 *    first case; the walk root of the containing unit being its mount point (not the root) fails the
 *    below-its-mount case.
 *  - prune sets: including an ancestor, omitting a nested mount, or a prefix test that is not on a
 *    component boundary (/home2 under /home) fails the nested and boundary cases.
 *  - refusals: a fstype reason mapped to the wrong token, or a refused type becoming a unit, fails the
 *    refusal table.
 *  - identity: comparing the label alone (btrfs subvolumes, a self-bind) makes a second unit a duplicate
 *    and fails those cases; comparing the root alone, or never deduplicating, fails the duplicate case;
 *    keeping the first twin instead of the one that contains the root fails the second duplicate case.
 *  - behind a network mount: a unit beneath a network mount becoming a unit, or a unit beneath a tmpfs
 *    becoming a refused row, fails the pair.
 *  - private /tmp: not recognising the service manager's per-service directory fails the private case;
 *    reading a fixed prefix of the root (instead of its last two components) fails the own-partition and
 *    subvolume cases; matching a mount point other than /tmp and /var/tmp, or a root that does not end in
 *    `tmp`, fails the negatives.
 *  - macOS: reporting the data volume as a duplicate instead of firmlinks_only, or applying the rule to a
 *    root below "/", fails the macOS cases.
 *  - caps: dropping units without counting them, or leaving a dropped mount out of a prune set, fails the
 *    cap case.
 *  - hashes: the units hash covering a refused row, or the refused hash ignoring one, fails the hash case.
 *  - fsv1: accepting a non-canonical spelling (leading zero, sign, uppercase or short hash, an index of
 *    kMaxVolumes, a dot in the inner token, a mac that is not 32 lowercase hex digits) fails the refusal
 *    table; decoding without the query check fails the foreign-query refusal.
 *  - fsv1 mac: not checking it, checking only part of the token, or comparing it under another key fails
 *    the forgery cases (an edited index, either hash, the gap count or the inner token under the old mac;
 *    every one-character edit of a token; a wrong key); a mac that is not HMAC-SHA-256 of the rest of the
 *    token truncated to 16 bytes fails the pinned-vector case. (The compare's lack of an early exit and
 *    the order of the mac check before the inner decode are not observable from a pure function.)
 *  - fsv1 seal: issuing the fs1 body in plain base64, sealing under a keystream the key does not define, or
 *    sharing one keystream between two cursors fails the seal case (no walked name in the token or its
 *    base64-decoded fifth field; the independent seal of the same mac); accepting a token whose body is
 *    unsealed fails the same case; checking the mac over the sealed spelling instead of the plaintext
 *    fails the pinned-vector case.
 *  - volume_advances: accepting a skipped index, a changed units hash, a backward sequence, a stale
 *    position or a changed generation on the move to the next unit fails the transition table; refusing a
 *    changed refused hash fails the accepting case.
 */
#include <catch2/catch_test_macros.hpp>

#include "file_search_test_support.hpp"
#include "file_search_volumes.hpp"

#include <base64.hpp>
#include <file_search_cursor.hpp>
#include <hmac_sha256.hpp>
#include <mount_table_read.hpp>
#include <network_fstype.hpp>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::file_search;
using yuzu::file_search_test::Mounts;
namespace fsr = yuzu::shared::file_search;

namespace {

std::vector<std::string> mount_points(const VolumePlan& p) {
    std::vector<std::string> v;
    for (const Unit* t : trees(p))
        v.push_back(t->mount_point);
    return v;
}

using Strs = std::vector<std::string>;
using Rows = std::vector<std::pair<std::string, fsr::Reason>>;

const Refused* refused_at(const VolumePlan& p, const std::string& mp) {
    for (const auto& r : p.refused)
        if (r.mount_point == mp)
            return &r;
    return nullptr;
}

fsr::Reason reason_at(const VolumePlan& p, const std::string& mp) {
    const Refused* r = refused_at(p, mp);
    REQUIRE(r != nullptr);
    return r->reason;
}

/// Every refused row as (mount point, reason), for an exact comparison.
std::vector<std::pair<std::string, fsr::Reason>> rows_of(const VolumePlan& p) {
    std::vector<std::pair<std::string, fsr::Reason>> out;
    for (const auto& r : p.refused)
        out.emplace_back(r.mount_point, r.reason);
    return out;
}

const Unit& unit_at(const VolumePlan& p, const std::string& mp) {
    for (const Unit* t : trees(p))
        if (t->mount_point == mp)
            return *t;
    FAIL("no unit at " << mp);
    return p.units.front();
}

#if !defined(_WIN32)
/// `m` as a search of `root` reads it: streamed through the reader's keep rule (fsr::kept_for_plan).
std::optional<yuzu::shared::MountTable> read_kept(const Mounts& m, const std::string& root, Os os) {
    std::size_t at = 0;
    return yuzu::shared::fs_walk::read_mount_entries_stream(
        [&](char* buf, std::size_t len) {
            const std::size_t n = m.text.copy(buf, len, at);
            at += n;
            return static_cast<ssize_t>(n);
        },
        [&](const yuzu::shared::MountEntry& e) { return fsr::kept_for_plan(e, root, os); });
}
#endif

/// `m` as the hand-built table and, off Windows, as a search of `root` reads it (read_kept), so that a row the reader's
/// keep rule drops cannot hide behind the full table. `links`, when given, goes on both as the verified firmlinks.
std::vector<yuzu::shared::MountTable> tables_of(const Mounts& m, const std::string& root, Os os,
                                                const std::optional<std::vector<yuzu::shared::Firmlink>>& links = std::nullopt) {
    std::vector<yuzu::shared::MountTable> tables{m.table()};
#if !defined(_WIN32)
    auto kept = read_kept(m, root, os);
    REQUIRE(kept);
    tables.push_back(std::move(*kept));
#endif
    for (auto& t : tables)
        t.firmlinks = links;
    return tables;
}

} // namespace

TEST_CASE("file_search volumes: allow-listed mounts become units in byte order, the mount containing the root first",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/home", "ext4", "8:2").add("/", "ext4", "8:1").add("/data", "xfs", "8:3");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    REQUIRE(p.valid);
    CHECK(mount_points(p) == Strs{"/", "/data", "/home"});
    CHECK(p.units[0].walk_root == "/");
    CHECK(p.units[1].walk_root == "/data"); // another unit is walked from its own mount point
    CHECK(p.refused.empty());
    CHECK(p.volumes_dropped == 0);
    CHECK(p.units_hash.size() == 16);

    // a root deep below a mount: the mount containing it is the only unit, whatever else is mounted
    Mounts n;
    n.add("/a", "ext4", "8:2").add("/", "ext4", "8:1").add("/b/c", "ext4", "8:3");
    const VolumePlan q = build_plan(n.table(), "/b/c/sub", Os::linux_os);
    CHECK(mount_points(q) == Strs{"/b/c"});
}

TEST_CASE("file_search volumes: a root below its mount point is one unit walked from the root, no ancestor pruned",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/home", "ext4", "8:2");
    const VolumePlan p = build_plan(m.table(), "/home/u", Os::linux_os);
    REQUIRE(p.valid);
    REQUIRE(p.units.size() == 1);
    CHECK(p.units[0].mount_point == "/home");
    CHECK(p.units[0].walk_root == "/home/u");
    CHECK(p.units[0].prune.empty()); // "/" and "/home" are ancestors: never in a prune set
    CHECK(p.refused.empty());        // an ancestor that is not the containing mount is not reported
}

TEST_CASE("file_search volumes: nested units are three units, each pruning only what is below it",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/home", "ext4", "8:2").add("/home/u/data", "ext4", "8:3");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    REQUIRE(p.units.size() == 3);
    CHECK(unit_at(p, "/").prune == Strs{"/home", "/home/u/data"});
    CHECK(unit_at(p, "/home").prune == Strs{"/home/u/data"});
    CHECK(unit_at(p, "/home/u/data").prune.empty());
}

TEST_CASE("file_search volumes: a prefix test is on a component boundary in the plan, the prune set and the join",
          "[file_search][file_search_volumes]") {
    CHECK(under("/home/x", "/home"));
    CHECK(under("/home", "/home"));
    CHECK_FALSE(under("/home2", "/home"));
    CHECK_FALSE(under("/home2/x", "/home"));
    CHECK(under("/anything", "/"));
    CHECK_FALSE(strictly_under("/home", "/home"));

    Mounts m;
    m.add("/", "ext4", "8:1").add("/home", "ext4", "8:2").add("/home2", "ext4", "8:3");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    REQUIRE(p.units.size() == 3);
    CHECK(unit_at(p, "/home").prune.empty()); // /home2 is not below /home
    CHECK(unit_at(p, "/").prune == Strs{"/home", "/home2"});
    const auto idx = [&](const std::string& mp) {
        for (std::size_t i = 0; i < p.units.size(); ++i)
            if (p.units[i].mount_point == mp)
                return i;
        return std::size_t{999};
    };
    CHECK(volume_for(p, "/home2/f") == idx("/home2"));
    CHECK(volume_for(p, "/home/f") == idx("/home"));  // personal-data-ok: synthetic test path
    CHECK(volume_for(p, "/homeX") == idx("/")); // a name that merely starts with a mount point
    CHECK(volume_for(p, "/home") == idx("/home"));

    // a root /home does not take /home2 into scope
    const VolumePlan q = build_plan(m.table(), "/home", Os::linux_os);
    CHECK(mount_points(q) == Strs{"/home"});
    CHECK(q.refused.empty());
}

TEST_CASE("file_search volumes: network, pseudo, overlay, tmpfs and vfat mounts are refused with the right reason",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1")
        .add("/mnt/nfs", "nfs4", "0:40", "/", "srv:/x")
        .add("/mnt/ssh", "fuse.sshfs", "0:41", "/", "u@h:/")
        .add("/proc", "proc", "0:5", "/", "proc")
        .add("/mnt/ov", "overlay", "0:6", "/", "overlay")
        .add("/mnt/tmp", "tmpfs", "0:7", "/", "tmpfs")
        .add("/mnt/usb", "vfat", "8:9", "/", "/dev/sdb1");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    CHECK(mount_points(p) == Strs{"/"});
    REQUIRE(p.refused.size() == 6);
    CHECK(reason_at(p, "/mnt/nfs") == fsr::Reason::network_mount);
    CHECK(reason_at(p, "/mnt/ssh") == fsr::Reason::network_mount);
    CHECK(reason_at(p, "/proc") == fsr::Reason::fstype_not_allowed);
    CHECK(reason_at(p, "/mnt/ov") == fsr::Reason::fstype_not_allowed);
    CHECK(reason_at(p, "/mnt/tmp") == fsr::Reason::fstype_not_allowed);
    CHECK(reason_at(p, "/mnt/usb") == fsr::Reason::fstype_not_allowed);
    CHECK(refused_at(p, "/mnt/usb")->fstype == "vfat");
    // every refused mount is still pruned from the unit that contains it
    CHECK(unit_at(p, "/").prune.size() == 6);
    // refused rows are in mount-point byte order
    CHECK(std::ranges::is_sorted(p.refused, {}, &Refused::mount_point));
}

TEST_CASE("file_search volumes: btrfs subvolume mounts share a label and are two units",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "btrfs", "0:30", "/@").add("/home", "btrfs", "0:30", "/@home");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    CHECK(mount_points(p) == Strs{"/", "/home"});
    CHECK(p.refused.empty()); // no duplicate_mount: the roots differ
}

TEST_CASE("file_search volumes: a self-bind is its own unit and sits in its parent's prune set",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1", "/").add("/srv/data", "ext4", "8:1", "/srv/data");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    CHECK(mount_points(p) == Strs{"/", "/srv/data"});
    CHECK(unit_at(p, "/").prune == Strs{"/srv/data"});
    CHECK(p.refused.empty());
}

TEST_CASE("file_search volumes: equal label and root at two mount points is one unit and one duplicate_mount",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/mnt/a", "ext4", "8:5").add("/mnt/b", "ext4", "8:5");
    const VolumePlan p = build_plan(m.table(), "/mnt", Os::linux_os);
    CHECK(mount_points(p) == Strs{"/", "/mnt/a"}); // the first of the twins by mount point stays
    CHECK(reason_at(p, "/mnt/b") == fsr::Reason::duplicate_mount);
    // the duplicate is still pruned: it is a mount, and reported once
    CHECK(unit_at(p, "/").prune == Strs{"/mnt/a", "/mnt/b"});

    // the mount containing the root is the one kept
    const VolumePlan q = build_plan(m.table(), "/mnt/b/x", Os::linux_os);
    CHECK(mount_points(q) == Strs{"/mnt/b"});
    CHECK(q.units[0].walk_root == "/mnt/b/x");
    CHECK(q.refused.empty()); // /mnt/a is not in scope of /mnt/b/x
    const VolumePlan r = build_plan(m.table(), "/mnt/b", Os::linux_os);
    CHECK(mount_points(r) == Strs{"/mnt/b"});
    const VolumePlan s = build_plan(m.table(), "/mnt", Os::linux_os);
    CHECK(s.refused.size() == 1);
}

TEST_CASE("file_search volumes: a disk beneath a network mount is behind it, one beneath a tmpfs is a unit",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1")
        .add("/mnt/nfs", "nfs4", "0:40", "/", "srv:/x")
        .add("/mnt/nfs/disk", "ext4", "8:2")
        .add("/mnt/t", "tmpfs", "0:7", "/", "tmpfs")
        .add("/mnt/t/disk", "ext4", "8:3");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    CHECK(mount_points(p) == Strs{"/", "/mnt/t/disk"});
    CHECK(reason_at(p, "/mnt/nfs") == fsr::Reason::network_mount);
    CHECK(reason_at(p, "/mnt/nfs/disk") == fsr::Reason::behind_network_mount);
    CHECK(reason_at(p, "/mnt/t") == fsr::Reason::fstype_not_allowed);
    // the tmpfs is an ancestor of the disk, never in the disk's prune set: the walk can cross it
    CHECK(unit_at(p, "/mnt/t/disk").prune.empty());
    CHECK(unit_at(p, "/").prune.size() == 4);

    // the root's own filesystem is behind a network mount
    Mounts n;
    n.add("/", "ext4", "8:1").add("/mnt/nfs", "nfs4", "0:40", "/", "srv:/x").add("/mnt/nfs/disk", "ext4", "8:2");
    const VolumePlan q = build_plan(n.table(), "/mnt/nfs/disk/x", Os::linux_os);
    CHECK(q.units.empty());
    CHECK(reason_at(q, "/mnt/nfs/disk") == fsr::Reason::behind_network_mount);
}

TEST_CASE("file_search volumes: a /tmp bind from a private namespace is refused as private_namespace",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1")
        .add("/tmp", "ext4", "8:1", "/tmp/systemd-private-abc-foo.service-xyz/tmp")
        .add("/var/tmp", "ext4", "8:1", "/var/tmp/systemd-private-abc-foo.service-xyz/tmp");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    CHECK(mount_points(p) == Strs{"/"});
    CHECK(reason_at(p, "/tmp") == fsr::Reason::private_namespace);
    CHECK(reason_at(p, "/var/tmp") == fsr::Reason::private_namespace);

    // an ordinary separate /tmp filesystem is a unit
    Mounts n;
    n.add("/", "ext4", "8:1").add("/tmp", "ext4", "8:4");
    CHECK(mount_points(build_plan(n.table(), "/", Os::linux_os)) == Strs{"/", "/tmp"});
}

TEST_CASE("file_search volumes: a private tmp bind is recognised by its last two root components, whatever "
          "precedes them",
          "[file_search][file_search_volumes]") {
    // /tmp and /var/tmp as their OWN partitions: the root field is relative to that partition, so it has no
    // /tmp/ prefix (what systemd binds in for PrivateTmp=true on such a host)
    Mounts own;
    own.add("/", "ext4", "8:1")
        .add("/tmp", "ext4", "8:2", "/systemd-private-abc-foo.service-xyz/tmp")
        .add("/var/tmp", "ext4", "8:3", "/systemd-private-abc-foo.service-xyz/tmp");
    const VolumePlan a = build_plan(own.table(), "/", Os::linux_os);
    CHECK(mount_points(a) == Strs{"/"});
    CHECK(reason_at(a, "/tmp") == fsr::Reason::private_namespace);
    CHECK(reason_at(a, "/var/tmp") == fsr::Reason::private_namespace);

    // a subvolume prefix, and /var/tmp inside a partition that holds all of /var
    Mounts sub;
    sub.add("/", "btrfs", "0:30", "/@")
        .add("/tmp", "btrfs", "0:30", "/@/tmp/systemd-private-abc-foo.service-xyz/tmp")
        .add("/var/tmp", "btrfs", "0:31", "/root/var/tmp/systemd-private-abc-foo.service-xyz/tmp");
    const VolumePlan s = build_plan(sub.table(), "/", Os::linux_os);
    CHECK(mount_points(s) == Strs{"/"});
    CHECK(reason_at(s, "/tmp") == fsr::Reason::private_namespace);
    CHECK(reason_at(s, "/var/tmp") == fsr::Reason::private_namespace);

    // a tmpfs /tmp bound the same way, the default layout of current distributions: private_namespace, not
    // fstype_not_allowed, because the private rule is decided before the allow-list
    Mounts tmp;
    tmp.add("/", "ext4", "8:1").add("/tmp", "tmpfs", "0:40", "/systemd-private-abc-foo.service-xyz/tmp");
    const VolumePlan t = build_plan(tmp.table(), "/", Os::linux_os);
    CHECK(mount_points(t) == Strs{"/"});
    CHECK(reason_at(t, "/tmp") == fsr::Reason::private_namespace);

    // NEGATIVES: an ordinary own-partition /tmp (root "/") stays a unit, and the same private root on any
    // other mount point is not matched (the rule names the two mount points)
    Mounts neg;
    neg.add("/", "ext4", "8:1")
        .add("/tmp", "ext4", "8:2")
        .add("/mnt/scratch", "ext4", "8:5", "/systemd-private-abc-foo.service-xyz/tmp");
    const VolumePlan g = build_plan(neg.table(), "/", Os::linux_os);
    CHECK(mount_points(g) == Strs{"/", "/mnt/scratch", "/tmp"});

    // the root's last component must be `tmp` and the one before it must carry the marker
    Mounts shape;
    shape.add("/", "ext4", "8:1")
        .add("/tmp", "ext4", "8:2", "/systemd-private-abc-foo.service-xyz/var")
        .add("/var/tmp", "ext4", "8:3", "/data/tmp");
    const VolumePlan h = build_plan(shape.table(), "/", Os::linux_os);
    CHECK(mount_points(h) == Strs{"/", "/tmp", "/var/tmp"});
}

TEST_CASE("file_search volumes: macOS prunes the data volume under '/' as firmlinks_only, a root below is one unit",
          "[file_search][file_search_volumes]") {
    // the data volume also reads as a twin of the system volume here, to prove firmlinks_only comes first
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add("/System/Volumes/Data", "apfs", "1:1", "/", "/dev/disk3s5")
        .add("/dev", "devfs", "1:9", "/", "devfs");
    const VolumePlan p = build_plan(m.table(), "/", Os::macos);
    CHECK(mount_points(p) == Strs{"/"});
    CHECK(reason_at(p, "/System/Volumes/Data") == fsr::Reason::firmlinks_only);
    CHECK(reason_at(p, "/dev") == fsr::Reason::fstype_not_allowed);
    CHECK(unit_at(p, "/").prune == Strs{"/System/Volumes/Data", "/dev"});

    const VolumePlan home = build_plan(m.table(), "/Users/alex", Os::macos);
    CHECK(mount_points(home) == Strs{"/"});
    CHECK(home.units[0].walk_root == "/Users/alex");
    CHECK(home.refused.empty());

    // the data volume is searched from its own mount point when the root contains it
    const VolumePlan data = build_plan(m.table(), "/System/Volumes/Data/Users", Os::macos);
    CHECK(mount_points(data) == Strs{"/System/Volumes/Data"});
    CHECK(data.refused.empty());

    // Below "/" but not at "/": no firmlink reaches the data volume from such a root, so it is searched
    // from its own mount point like any other mount.
    Mounts real;
    real.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/System/Volumes/Data", "apfs", "1:2", "/", "/dev/disk3s5");
    const VolumePlan sys = build_plan(real.table(), "/System", Os::macos);
    CHECK(mount_points(sys) == Strs{"/", "/System/Volumes/Data"});
    CHECK(sys.refused.empty());
    // and from "/" with a distinct label it is still firmlinks_only
    const VolumePlan whole = build_plan(real.table(), "/", Os::macos);
    CHECK(mount_points(whole) == Strs{"/"});
    CHECK(reason_at(whole, "/System/Volumes/Data") == fsr::Reason::firmlinks_only);
    // Linux has no such rule
    CHECK(mount_points(build_plan(real.table(), "/", Os::linux_os)) == Strs{"/", "/System/Volumes/Data"});
}

namespace {

using yuzu::shared::Firmlink;

/// `m` as a table that also carries the verified firmlinks, as the macOS shell sets them.
yuzu::shared::MountTable with_firmlinks(const Mounts& m, std::vector<Firmlink> links) {
    auto t = m.table();
    t.firmlinks = std::move(links);
    return t;
}

Mounts boot_container() {
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add("/System/Volumes/Data", "apfs", "1:5", "/", "/dev/disk3s5")
        .add("/System/Volumes/VM", "apfs", "1:6", "/", "/dev/disk3s6");
    return m;
}

const std::vector<Firmlink> kLinks{{"/usr/local", "usr/local"}, {"/Users", "Users"}, {"/Applications", "Applications"}};

} // namespace

TEST_CASE("file_search volumes: verified firmlinks make the data volume a tree whose firmlink directories are left to '/'",
          "[file_search][file_search_volumes][firmlinks]") {
    const Mounts m = boot_container();
    for (const char* root : {"/", "*"}) {
        CAPTURE(root);
        const VolumePlan p = build_plan(with_firmlinks(m, kLinks), root, Os::macos);
        REQUIRE(p.valid);
        REQUIRE(p.units.size() == 1); // the whole container is one unit
        CHECK(mount_points(p) == Strs{"/", "/System/Volumes/Data", "/System/Volumes/VM"});
        CHECK(p.refused.empty()); // no firmlinks_only row
        const Unit& data = unit_at(p, "/System/Volumes/Data");
        CHECK(data.walk_root == "/System/Volumes/Data");
        // byte order, each path below the Data volume's mount point
        const Strs expected{"/System/Volumes/Data/Applications", "/System/Volumes/Data/Users",
                            "/System/Volumes/Data/usr/local"};
        CHECK(data.firmlink_prune == expected);
        CHECK(data.prune == expected); // the walk prunes them
        // the system volume reaches them through the firmlinks and never lists the data volume itself
        CHECK(unit_at(p, "/").prune == Strs{"/System/Volumes/Data", "/System/Volumes/VM"});
        CHECK(unit_at(p, "/").firmlink_prune.empty());
    }
}

TEST_CASE("file_search volumes: no firmlink probe when the mount at '/' or at the Data volume is not a local one",
          "[file_search][file_search_volumes][firmlinks]") {
    const std::string data = "/System/Volumes/Data";
    for (const std::string root : {std::string{"/"}, std::string{"*"}, data + "/Users"}) {
        CAPTURE(root);
        for (const auto& table : tables_of(boot_container(), root, Os::macos))
            CHECK(fsr::firmlink_probe_for(root, table) == fsr::firmlink_probe_mounts(table));
    }
    CHECK_FALSE(fsr::firmlink_probe_for("/Users", boot_container().table())); // the plan of this root reads no list

    for (const std::string& point : {data, std::string{"/system/volumes/DATA/"}}) {
        CAPTURE(point);
        Mounts shared_data = boot_container();
        shared_data.add(point, "nfs4", "9:9", "/", "server:/share");
        for (const auto& table : tables_of(shared_data, "/", Os::macos)) {
            // the pair filter alone keeps pairs: it places a side by the mount point, whatever the type there
            CHECK_FALSE(yuzu::shared::probeable_firmlinks(kLinks, fsr::firmlink_probe_mounts(table).pairs).empty());
            CHECK_FALSE(fsr::firmlink_probe_for("/", table));
        }
    }
    Mounts root_share;
    root_share.add("/", "nfs4", "9:9", "/", "server:/root").add(data, "apfs", "1:5", "/", "/dev/disk3s5");
    for (const auto& table : tables_of(root_share, "/", Os::macos))
        CHECK_FALSE(fsr::firmlink_probe_for("/", table));
    Mounts no_data;
    no_data.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1");
    for (const auto& table : tables_of(no_data, "/", Os::macos))
        CHECK_FALSE(fsr::firmlink_probe_for("/", table));
}

TEST_CASE("file_search volumes: a share at the Data volume's mount point closes every walk of the system volume",
          "[file_search][file_search_volumes][firmlinks]") {
    using fsr::Reason;
    using Rows = std::vector<std::pair<std::string, Reason>>;
    const std::string data = "/System/Volumes/Data";
    const std::string vm = "/System/Volumes/VM";
    for (const std::string point : {data, std::string{"/system/volumes/DATA/"}}) {
        CAPTURE(point);
        Mounts m;
        m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
            .add(point, "nfs4", "9:9", "/", "server:/share")
            .add(vm, "apfs", "1:6", "/", "/dev/disk3s6");
        const std::string share = point == data ? data : "/system/volumes/DATA";
        const Rows all = point == data
                             ? Rows{{"/", Reason::behind_network_mount}, {share, Reason::network_mount},
                                    {vm, Reason::behind_network_mount}}
                             : Rows{{"/", Reason::behind_network_mount}, {vm, Reason::behind_network_mount},
                                    {share, Reason::network_mount}};
        for (const auto& links : {std::optional<std::vector<Firmlink>>{}, std::optional{std::vector{kLinks[1]}},
                                  std::optional{kLinks}}) {
            CAPTURE(links.has_value());
            const auto expect = [&](const std::string& root, const Rows& rows) {
                CAPTURE(root);
                for (const auto& table : tables_of(m, root, Os::macos, links)) {
                    const VolumePlan p = build_plan(table, root, Os::macos);
                    REQUIRE(p.valid);
                    CHECK(p.units.empty());
                    CHECK(rows_of(p) == rows);
                }
            };
            expect("/", all);
            expect("*", all);
            expect("/Users", Rows{{"/", Reason::behind_network_mount}});
            expect(data, Rows{{share, Reason::network_mount}});
            expect(data + "/Users", Rows{{share, Reason::network_mount}});
        }
    }
}

TEST_CASE("file_search volumes: with no verified pair the data tree leaves out the Data spelling of a refused local mount",
          "[file_search][file_search_volumes][firmlinks]") {
    const std::string data = "/System/Volumes/Data";
    Mounts m = boot_container();
    m.add("/usr/local/disk", "exfat", "9:9", "/", "/dev/disk9s1").add("/mnt/apfs", "apfs", "9:8", "/", "/dev/disk8s1");
    const std::string alias = data + "/usr/local/disk";
    for (const std::string& root : {data, data + "/usr", std::string{"/System/Volumes"}, std::string{"/system/volumes/data/usr"}}) {
        for (const auto& links : {std::optional<std::vector<Firmlink>>{}, std::optional{std::vector<Firmlink>{}}}) {
            for (const auto& table : tables_of(m, root, Os::macos, links)) {
                CAPTURE(root, table.firmlinks.has_value());
                const std::string walked = root.starts_with("/system") ? root + "/local/disk" : alias;
                const VolumePlan p = build_plan(table, root, Os::macos);
                REQUIRE(p.valid);
                const Unit& tree = unit_at(p, data);
                CHECK(std::ranges::count(tree.prune, walked) == 1);
                CHECK(std::ranges::count(tree.respelled, walked) == 1);
                // a volume a search enters keeps its Data directory
                CHECK(std::ranges::count(tree.prune, data + "/mnt/apfs") == 0);
                CHECK(refused_at(p, "/usr/local/disk") == nullptr); // no row of its own
            }
        }
    }
    // a verified list, partial or full, keeps its own rule: pruned only on a verified pair, never as a gap
    const Unit partial_tree = unit_at(build_plan(with_firmlinks(m, {kLinks[1]}), data, Os::macos), data);
    CHECK(std::ranges::count(partial_tree.prune, alias) == 0);
    CHECK(partial_tree.respelled.empty());
    const Unit full_tree = unit_at(build_plan(with_firmlinks(m, kLinks), data, Os::macos), data);
    CHECK(std::ranges::count(full_tree.prune, alias) == 1);
    CHECK(full_tree.respelled.empty());
}

// On the row rule itself: no mount table found gives one point two reasons.
TEST_CASE("file_search volumes: two reasons at one mount point both keep their row", "[file_search][file_search_volumes]") {
    std::vector<fsr::Refused> rows{{"/mnt", "nfs4", fsr::Reason::network_mount},
                                   {"/mnt", "tmpfs", fsr::Reason::fstype_not_allowed},
                                   {"/mnt", "cifs", fsr::Reason::network_mount}};
    fsr::detail::one_row_per_point_and_reason(rows);
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].reason != rows[1].reason);
}

TEST_CASE("file_search volumes: a root typed in another case answers only for the mounts the type rules admit",
          "[file_search][file_search_volumes]") {
    Mounts m = boot_container();
    m.add("/Volumes/T/disk", "apfs", "9:9", "/", "/dev/disk9s1")
        .add("/Volumes/T/twin", "apfs", "9:9", "/", "/dev/disk9s1") // one volume twice
        .add("/Volumes/T/usb", "exfat", "9:8", "/", "/dev/disk8s1")
        .add("/Volumes/T/nas", "nfs4", "0:9", "/", "server:/x");
    for (const auto& table : tables_of(m, "/volumes/t", Os::macos)) {
        const VolumePlan p = build_plan(table, "/volumes/t", Os::macos);
        REQUIRE(p.valid);
        const Unit& tree = p.units.front();
        CHECK(tree.respelled == Strs{"/volumes/t/disk", "/volumes/t/nas", "/volumes/t/twin", "/volumes/t/usb"});
        CHECK(tree.answered == Strs{"/volumes/t/disk", "/volumes/t/twin"});
    }
    // a volume the cap drops is still one a search enters
    for (std::size_t i = 0; i < fsr::kMaxVolumes; ++i)
        m.add("/Volumes/T/x" + std::to_string(i), "apfs", "10:" + std::to_string(i), "/",
              "/dev/disk10s" + std::to_string(i + 1));
    const VolumePlan many = build_plan(m.table(), "/volumes/t", Os::macos);
    CHECK(many.volumes_dropped > 0);
    CHECK(many.units.front().answered.size() == fsr::kMaxVolumes + 2);
}

TEST_CASE("file_search volumes: a mount under /System/Volumes is not left out of the Data tree by its Data spelling",
          "[file_search][file_search_volumes][firmlinks]") {
    const std::string data = "/System/Volumes/Data";
    Mounts m = boot_container();
    m.add("/System/Volumes/disk", "exfat", "9:9", "/", "/dev/disk9s1").add("/mnt/disk", "exfat", "9:8", "/", "/dev/disk8s1");
    for (const auto& table : tables_of(m, data, Os::macos)) {
        const Unit tree = unit_at(build_plan(table, data, Os::macos), data);
        CHECK(std::ranges::count(tree.prune, data + "/mnt/disk") == 1); // the rule the exception is from
        CHECK(std::ranges::count(tree.prune, data + "/System/Volumes/disk") == 0);
    }
}

TEST_CASE("file_search volumes: a share differing only in case from a local mount is not a case twin",
          "[file_search][file_search_volumes]") {
    Mounts m = boot_container();
    m.add("/Volumes/nas", "apfs", "9:9", "/", "/dev/disk9s1").add("/Volumes/NAS", "nfs4", "0:9", "/", "server:/x");
    // a third spelling of the name is still the local mount (no twin decides by bytes), and behind the share
    const VolumePlan p = build_plan(m.table(), "/volumes/Nas", Os::macos);
    CHECK(p.units.empty());
    CHECK(reason_at(p, "/Volumes/nas") == fsr::Reason::behind_network_mount);
}

TEST_CASE("file_search volumes: a network mount on a firmlinked directory is pruned from the data tree under its data spelling",
          "[file_search][file_search_volumes][firmlinks]") {
    Mounts m = boot_container();
    m.add("/usr/local", "nfs4", "9:9", "/", "server:/share");
    const VolumePlan p = build_plan(with_firmlinks(m, kLinks), "/", Os::macos);
    REQUIRE(p.valid);
    const Unit& data = unit_at(p, "/System/Volumes/Data");
    // the share is reached through the data tree at its data spelling, so that spelling is pruned
    CHECK(std::ranges::find(data.prune, "/System/Volumes/Data/usr/local") != data.prune.end());
    // every verified pair stays pruned alongside it
    CHECK(std::ranges::find(data.prune, "/System/Volumes/Data/Users") != data.prune.end());
    CHECK(std::ranges::find(data.prune, "/System/Volumes/Data/Applications") != data.prune.end());
    // the sibling volumes are not tree paths of the data volume
    CHECK(std::ranges::find(data.prune, "/System/Volumes/Data/System/Volumes/VM") == data.prune.end());
}

TEST_CASE("file_search volumes: a share on a firmlinked directory stays pruned from the data tree when its pair did not verify, whatever the root",
          "[file_search][file_search_volumes][firmlinks]") {
    Mounts m = boot_container();
    m.add("/usr/local", "nfs4", "9:9", "/", "server:/share");
    std::vector<std::string> points;
    for (const auto& e : m.table().entries)
        points.push_back(e.mount_point);
    // the production filter drops the pair at the share; the unrelated pairs stay, so the Data tree exists
    const std::vector<Firmlink> probed = yuzu::shared::probeable_firmlinks(kLinks, points);
    REQUIRE(probed.size() == 2);
    const auto table = with_firmlinks(m, probed);
    for (const char* root : {"/", "/System/Volumes/Data", "/System/Volumes/Data/usr"}) {
        CAPTURE(root);
        const VolumePlan p = build_plan(table, root, Os::macos);
        REQUIRE(p.valid);
        const Unit& data = unit_at(p, "/System/Volumes/Data");
        CHECK(std::ranges::find(data.prune, "/System/Volumes/Data/usr/local") != data.prune.end());
    }
}

TEST_CASE("file_search volumes: a share listed with a trailing slash or in another case is judged as the same mount on macOS",
          "[file_search][file_search_volumes][firmlinks]") {
    Mounts m = boot_container();
    m.add("/Usr/Local/", "nfs4", "9:9", "/", "server:/share");
    m.add("/System/Volumes/Data/MNT/share", "smbfs", "9:8", "/", "//host/share");
    const VolumePlan p = build_plan(with_firmlinks(m, {kLinks[1], kLinks[2]}), "/", Os::macos);
    REQUIRE(p.valid);
    const Unit& data = unit_at(p, "/System/Volumes/Data");
    const auto pruned = [&](const char* part) {
        return std::ranges::any_of(data.prune, [&](const std::string& s) { return s.find(part) != std::string::npos; });
    };
    CHECK(pruned("/System/Volumes/Data/Usr/Local")); // the Data spelling of the share
    CHECK(std::ranges::none_of(data.prune, [](const std::string& s) { return s.size() > 1 && s.back() == '/'; }));
    CHECK(pruned("/System/Volumes/Data/MNT/share")); // listed under the Data volume: pruned as listed
    // a root typed in another case reaches the same Data volume and prunes the same share
    const VolumePlan named = build_plan(with_firmlinks(m, {kLinks[1], kLinks[2]}), "/system/volumes/data/usr", Os::macos);
    REQUIRE(named.valid);
    REQUIRE_FALSE(named.units.empty());
    const bool share_pruned = std::ranges::any_of(named.units, [](const Unit& u) {
        // spelled as the walk of the typed root builds it: the root as typed, then the share's further names
        return std::ranges::find(u.prune, "/system/volumes/data/usr/Local") != u.prune.end();
    });
    CHECK(share_pruned);
}

TEST_CASE("file_search volumes: a mount listed under two spellings is judged by the network entry on macOS",
          "[file_search][file_search_volumes][firmlinks]") {
    Mounts m = boot_container();
    m.add("/Volumes/NAS", "apfs", "9:9", "/", "/dev/disk9s1");
    m.add("/volumes/nas/", "nfs4", "9:9", "/", "server:/share");
    const auto nas_searched = [](const VolumePlan& plan) {
        return std::ranges::any_of(trees(plan), [](const Unit* u) {
            return fsr::detail::plan_spelling(Os::macos, u->mount_point) == "/volumes/nas";
        });
    };
    const VolumePlan p = build_plan(m.table(), "/", Os::macos);
    REQUIRE(p.valid);
    CHECK_FALSE(nas_searched(p)); // neither spelling is searched
    CHECK(reason_at(p, "/volumes/nas") == fsr::Reason::network_mount);
    CHECK(reason_at(p, "/Volumes/NAS") == fsr::Reason::behind_network_mount);
    // the local-typed entry listed later does not displace the network one either
    Mounts r = boot_container();
    r.add("/volumes/nas/", "nfs4", "9:9", "/", "server:/share");
    r.add("/Volumes/NAS", "apfs", "9:9", "/", "/dev/disk9s1");
    const VolumePlan q = build_plan(r.table(), "/", Os::macos);
    REQUIRE(q.valid);
    CHECK_FALSE(nas_searched(q));
}

TEST_CASE("file_search volumes: two local mounts that differ only in case are two units",
          "[file_search][file_search_volumes]") {
    Mounts m = boot_container();
    m.add("/Volumes/NAS", "apfs", "9:8", "/", "/dev/disk8s1").add("/Volumes/nas", "apfs", "9:9", "/", "/dev/disk9s1");
    for (const auto& table : tables_of(m, "/", Os::macos)) {
        const VolumePlan p = build_plan(table, "/", Os::macos);
        CHECK(unit_at(p, "/Volumes/NAS").mount_point == "/Volumes/NAS");
        CHECK(unit_at(p, "/Volumes/nas").mount_point == "/Volumes/nas");
    }
    // a named root is walked on the volume spelled as it is, and on no other
    for (const auto& table : tables_of(m, "/Volumes/nas", Os::macos))
        CHECK(mount_points(build_plan(table, "/Volumes/nas", Os::macos)) == Strs{"/Volumes/nas"});
}

TEST_CASE("file_search volumes: a named root on one case twin neither plans nor prunes the other's mounts",
          "[file_search][file_search_volumes]") {
    Mounts m = boot_container();
    m.add("/Volumes/nas", "apfs", "9:9", "/", "/dev/disk9s1")
        .add("/Volumes/NAS", "apfs", "9:8", "/", "/dev/disk8s1")
        .add("/Volumes/NAS/disk", "apfs", "9:7", "/", "/dev/disk7s1");
    for (const auto& table : tables_of(m, "/Volumes/nas", Os::macos)) {
        const VolumePlan lower = build_plan(table, "/Volumes/nas", Os::macos);
        CHECK(mount_points(lower) == Strs{"/Volumes/nas"});
        CHECK(unit_at(lower, "/Volumes/nas").prune.empty());
        CHECK(lower.refused.empty());
    }
    for (const auto& table : tables_of(m, "/Volumes/NAS/disk", Os::macos)) {
        const VolumePlan below = build_plan(table, "/Volumes/NAS/disk", Os::macos);
        CHECK(mount_points(below) == Strs{"/Volumes/NAS/disk"});
        CHECK(below.refused.empty());
    }

    for (const auto& table : tables_of(m, "/", Os::macos)) {
        const VolumePlan all = build_plan(table, "/", Os::macos);
        CHECK(unit_at(all, "/Volumes/nas").prune.empty());
        CHECK(unit_at(all, "/Volumes/NAS").prune == Strs{"/Volumes/NAS/disk"});
    }

    // one listed spelling only: a root typed in another case is placed by the fold
    Mounts one = boot_container();
    one.add("/Volumes/NAS", "apfs", "9:8", "/", "/dev/disk8s1").add("/Volumes/NAS/disk", "apfs", "9:7", "/", "/dev/disk7s1");
    for (const auto& table : tables_of(one, "/volumes/nas", Os::macos))
        CHECK(mount_points(build_plan(table, "/volumes/nas", Os::macos)) ==
              Strs{"/Volumes/NAS", "/Volumes/NAS/disk"});
}

TEST_CASE("file_search volumes: a case twin's bytes decide only from the component its listed spellings differ in",
          "[file_search][file_search_volumes]") {
    // the twins differ in their second component: another case of `Volumes` folds
    Mounts m = boot_container();
    m.add("/Volumes/nas", "apfs", "9:9", "/", "/dev/disk9s1").add("/Volumes/NAS", "apfs", "9:8", "/", "/dev/disk8s1");
    for (const auto& table : tables_of(m, "/volumes/NAS", Os::macos)) {
        const VolumePlan p = build_plan(table, "/volumes/NAS", Os::macos);
        CHECK(mount_points(p) == Strs{"/Volumes/NAS"});
        CHECK(unit_at(p, "/Volumes/NAS").walk_root == "/volumes/NAS");
    }
    // a twin below a twin: each pair decides its own component
    m.add("/Volumes/NAS/x", "apfs", "9:7", "/", "/dev/disk7s1").add("/Volumes/NAS/X", "apfs", "9:6", "/", "/dev/disk6s1");
    for (const auto& table : tables_of(m, "/volumes/NAS/X", Os::macos))
        CHECK(mount_points(build_plan(table, "/volumes/NAS/X", Os::macos)) == Strs{"/Volumes/NAS/X"});
    for (const auto& table : tables_of(m, "/volumes/nas/X", Os::macos))
        CHECK(mount_points(build_plan(table, "/volumes/nas/X", Os::macos)) == Strs{"/Volumes/nas"});

    // twins that differ in the first component: its bytes decide too
    Mounts up = boot_container();
    up.add("/Volumes/nas", "apfs", "9:9", "/", "/dev/disk9s1").add("/volumes/nas", "apfs", "9:8", "/", "/dev/disk8s1");
    for (const std::string point : {"/Volumes/nas", "/volumes/nas"})
        for (const auto& table : tables_of(up, point, Os::macos))
            CHECK(mount_points(build_plan(table, point, Os::macos)) == Strs{point});
    for (const auto& table : tables_of(up, "/VOLUMES/nas", Os::macos))
        CHECK(mount_points(build_plan(table, "/VOLUMES/nas", Os::macos)) == Strs{"/"});
}

TEST_CASE("file_search volumes: a refused mount that only the twin rule keeps from holding the root refuses it",
          "[file_search][file_search_volumes]") {
    Mounts m = boot_container();
    m.add("/Volumes/A", "apfs", "9:9", "/", "/dev/disk9s1")
        .add("/Volumes/a", "apfs", "9:8", "/", "/dev/disk8s1")
        .add("/Volumes/A/EFI", "msdos", "9:7", "/", "/dev/disk7s1")
        .add("/Volumes/a/EFI", "apfs", "9:6", "/", "/dev/disk6s1");
    // on a volume that ignores case /Volumes/A/efi is the msdos mount, so it is refused as on a whole-disk search
    const Rows efi{{"/Volumes/A/EFI", fsr::Reason::fstype_not_allowed}};
    const std::string data = "/System/Volumes/Data"; // the same three, and each spelled through the Data volume
    for (const std::string& root : {std::string{"/Volumes/A/efi"}, std::string{"/Volumes/A/efi/"},
                                    std::string{"/Volumes/A/efi/sub"}, data + "/Volumes/A/efi",
                                    data + "/Volumes/A/efi/", data + "/Volumes/A/efi/sub"}) {
        for (const auto& table : tables_of(m, root, Os::macos)) {
            CAPTURE(root);
            const VolumePlan p = build_plan(table, root, Os::macos);
            REQUIRE(p.valid);
            CHECK(p.units.empty());
            CHECK(rows_of(p) == efi);
        }
    }
    CHECK(reason_at(build_plan(m.table(), "/", Os::macos), "/Volumes/A/EFI") == fsr::Reason::fstype_not_allowed);
    // the other twin's side holds an APFS volume there, which the msdos mount says nothing about
    const VolumePlan other = build_plan(m.table(), "/Volumes/a/efi", Os::macos);
    CHECK(mount_points(other) == Strs{"/Volumes/a"});
    CHECK(other.refused.empty());
}

TEST_CASE("file_search volumes: of two refused spellings of one length the row names the root's, else the first",
          "[file_search][file_search_volumes]") {
    const std::string data = "/System/Volumes/Data";
    for (const bool upper_first : {false, true}) {
        CAPTURE(upper_first);
        Mounts m = boot_container();
        m.add(upper_first ? "/mnt/X" : "/mnt/x", "exfat", "9:8", "/", "/dev/disk8s1")
            .add(upper_first ? "/mnt/x" : "/mnt/X", "exfat", "9:9", "/", "/dev/disk9s1")
            .add("/Volumes/T", "apfs", "9:1", "/", "/dev/disk1s1")
            .add("/Volumes/t", "apfs", "9:2", "/", "/dev/disk2s1")
            .add(upper_first ? "/Volumes/T/EFI" : "/Volumes/T/Efi", "msdos", "9:3", "/", "/dev/disk3s1")
            .add(upper_first ? "/Volumes/T/Efi" : "/Volumes/T/EFI", "msdos", "9:4", "/", "/dev/disk4s1");
        const auto row = [&m](const std::string& root) { return rows_of(build_plan(m.table(), root, Os::macos)); };
        CHECK(row(data + "/mnt/x") == Rows{{"/mnt/x", fsr::Reason::fstype_not_allowed}});
        CHECK(row(data + "/mnt/X/sub") == Rows{{"/mnt/X", fsr::Reason::fstype_not_allowed}});
        CHECK(row("/Volumes/T/efi") == Rows{{"/Volumes/T/EFI", fsr::Reason::fstype_not_allowed}});
        CHECK(row(data + "/mnt/X/") == Rows{{"/mnt/X", fsr::Reason::fstype_not_allowed}});
        CHECK(row("/Volumes/T/efi/") == Rows{{"/Volumes/T/EFI", fsr::Reason::fstype_not_allowed}});
    }
#if defined(__APPLE__)
    // a decomposed root is neither listed spelling byte for byte: the first in byte order is named
    Mounts m = boot_container();
    m.add("/mnt/\xC3\xA9", "exfat", "9:8", "/", "/dev/disk8s1").add("/mnt/\xC3\x89", "exfat", "9:9", "/", "/dev/disk9s1");
    const std::string nfd = data + "/mnt/e\xCC\x81";
    CHECK(rows_of(build_plan(m.table(), nfd, Os::macos)) ==
          Rows{{"/mnt/\xC3\x89", fsr::Reason::fstype_not_allowed}});
#endif
}

#if defined(__APPLE__)
TEST_CASE("file_search volumes: twins whose folded spelling differs in length are placed by their own components",
          "[file_search][file_search_volumes]") {
    // composed and decomposed forms of one name are one folded name of another byte length than at least one of them
    const std::string nfc = "/Volumes/Caf\xC3\xA9";
    const std::string nfd = "/Volumes/Cafe\xCC\x81";
    for (const std::string& other : {nfd, std::string{"/Volumes/caf\xC3\xA9"}, std::string{"/Volumes/CAFE\xCC\x81"}}) {
        Mounts m = boot_container();
        m.add(nfc, "apfs", "9:9", "/", "/dev/disk9s1")
            .add(other, "apfs", "9:8", "/", "/dev/disk8s1")
            .add(nfc + "/disk", "apfs", "9:7", "/", "/dev/disk7s1")
            .add(other + "/usb", "exfat", "9:6", "/", "/dev/disk6s1");
        for (const auto& [mine, mounts, rows] :
             {std::tuple{nfc, Strs{nfc, nfc + "/disk"}, Rows{}},
              std::tuple{other, Strs{other}, Rows{{other + "/usb", fsr::Reason::fstype_not_allowed}}}}) {
            // the components before the differing one fold: another case of `Volumes` changes nothing
            for (const std::string root : {mine, mine + "/", "/volumes" + mine.substr(8)}) {
                for (const auto& table : tables_of(m, root, Os::macos)) {
                    CAPTURE(other, root);
                    const VolumePlan p = build_plan(table, root, Os::macos);
                    CHECK(mount_points(p) == mounts);
                    CHECK(rows_of(p) == rows);
                }
            }
        }
    }
}
#endif

TEST_CASE("file_search volumes: case twins leave every comparison outside their own subtree folded",
          "[file_search][file_search_volumes]") {
    Mounts plain = boot_container();
    plain.add("/Volumes/Backup", "apfs", "9:6", "/", "/dev/disk6s1")
        .add("/Volumes/Backup/usb", "exfat", "9:5", "/", "/dev/disk5s1")
        .add("/Volumes/Backup/disk", "apfs", "9:4", "/", "/dev/disk4s1");
    Mounts twinned = plain;
    twinned.add("/Volumes/nas", "apfs", "9:9", "/", "/dev/disk9s1").add("/Volumes/NAS", "apfs", "9:8", "/", "/dev/disk8s1");

    // a root typed in another case outside the twins: the plan the table gives without them
    const VolumePlan with = build_plan(twinned.table(), "/volumes/Backup", Os::macos);
    const VolumePlan without = build_plan(plain.table(), "/volumes/Backup", Os::macos);
    CHECK(mount_points(with) == Strs{"/Volumes/Backup", "/Volumes/Backup/disk"});
    CHECK(mount_points(with) == mount_points(without));
    CHECK(rows_of(with) == rows_of(without));
    CHECK(unit_at(with, "/Volumes/Backup").prune == unit_at(without, "/Volumes/Backup").prune);
    CHECK(unit_at(with, "/Volumes/Backup").respelled == unit_at(without, "/Volumes/Backup").respelled);
    CHECK_FALSE(unit_at(with, "/Volumes/Backup").respelled.empty());

    // a root above the twins typed in another case: each twin is its own unit
    const VolumePlan above = build_plan(twinned.table(), "/volumes", Os::macos);
    CHECK(unit_at(above, "/Volumes/nas").mount_point == "/Volumes/nas");
    CHECK(unit_at(above, "/Volumes/NAS").mount_point == "/Volumes/NAS");

    // a root typed as neither twin is on the containing volume, with neither twin a unit or a prune
    const VolumePlan neither = build_plan(twinned.table(), "/Volumes/Nas", Os::macos);
    CHECK(mount_points(neither) == Strs{"/"});
    CHECK(unit_at(neither, "/").prune.empty());
    CHECK(neither.refused.empty());
}

TEST_CASE("file_search volumes: a local mount outside every firmlink keeps its own directory in the data tree",
          "[file_search][file_search_volumes][firmlinks]") {
    Mounts m = boot_container();
    m.add("/mnt", "apfs", "9:9", "/", "/dev/disk4s1");
    const VolumePlan p = build_plan(with_firmlinks(m, kLinks), "/", Os::macos);
    REQUIRE(p.valid);
    const Unit& data = unit_at(p, "/System/Volumes/Data");
    CHECK(std::ranges::find(data.prune, "/System/Volumes/Data/mnt") == data.prune.end());
}

TEST_CASE("file_search volumes: no verified firmlinks leaves the data volume firmlinks_only",
          "[file_search][file_search_volumes][firmlinks]") {
    const Mounts m = boot_container();
    // never read (what the shell returns when the bounded read does not complete) and read with no pair verified
    for (const auto& table : {m.table(), with_firmlinks(m, {})}) {
        const VolumePlan p = build_plan(table, "/", Os::macos);
        REQUIRE(p.valid);
        CHECK(mount_points(p) == Strs{"/", "/System/Volumes/VM"});
        CHECK(reason_at(p, "/System/Volumes/Data") == fsr::Reason::firmlinks_only);
        CHECK(unit_at(p, "/").prune == Strs{"/System/Volumes/Data", "/System/Volumes/VM"});
    }
}

TEST_CASE("file_search volumes: a root of the data volume, or below '/', or on another OS prunes nothing",
          "[file_search][file_search_volumes][firmlinks]") {
    const Mounts m = boot_container();
    const auto table = with_firmlinks(m, kLinks);

    const VolumePlan data = build_plan(table, "/System/Volumes/Data", Os::macos);
    REQUIRE(data.valid);
    REQUIRE(data.units.size() == 1);
    CHECK(data.units[0].mount_point == "/System/Volumes/Data");
    CHECK(data.units[0].firmlink_prune.empty());
    CHECK(data.units[0].prune.empty());

    const VolumePlan home = build_plan(table, "/Users/alex", Os::macos);
    REQUIRE(home.valid);
    CHECK(mount_points(home) == Strs{"/"});
    CHECK(home.units[0].firmlink_prune.empty());

    // a path of the list that is not one of its own (Linux) is no rule there
    const VolumePlan linux = build_plan(table, "/", Os::linux_os);
    for (const Unit* t : trees(linux))
        CHECK(t->firmlink_prune.empty());
}

TEST_CASE("file_search volumes: the firmlink set is part of the macOS plan's hash, whatever order it was read in",
          "[file_search][file_search_volumes][firmlinks]") {
    const Mounts m = boot_container();
    const std::string base = build_plan(with_firmlinks(m, kLinks), "/", Os::macos).units_hash;
    // the same pairs in another order, and a repeated pair, are the same plan
    CHECK(build_plan(with_firmlinks(m, {kLinks[2], kLinks[0], kLinks[1]}), "/", Os::macos).units_hash == base);
    CHECK(build_plan(with_firmlinks(m, {kLinks[0], kLinks[1], kLinks[2], kLinks[1]}), "/", Os::macos).units_hash == base);
    // one pair lost, one pair gained and the list lost each move it
    CHECK(build_plan(with_firmlinks(m, {kLinks[0], kLinks[1]}), "/", Os::macos).units_hash != base);
    auto more = kLinks;
    more.push_back({"/opt", "opt"});
    CHECK(build_plan(with_firmlinks(m, more), "/", Os::macos).units_hash != base);
    CHECK(build_plan(m.table(), "/", Os::macos).units_hash != base);
    // the data volume's own refused row is what separates the refused hashes
    CHECK(build_plan(with_firmlinks(m, kLinks), "/", Os::macos).refused_hash != build_plan(m.table(), "/", Os::macos).refused_hash);
}

namespace {

/// `m` with an overlay mounted at `mount_point`, carrying `options` as its super-options.
Mounts& add_overlay(Mounts& m, const std::string& mount_point, const std::string& options, const std::string& label = "0:50") {
    m.text += std::to_string(m.id++) + " 1 " + label + " / " + mount_point + " rw - overlay overlay " + options + "\n";
    return m;
}

const std::string kLocalLayers =
    "rw,lowerdir=/var/lib/docker/overlay2/l/A:/var/lib/docker/overlay2/l/B,upperdir=/var/lib/docker/overlay2/x/diff,"
    "workdir=/var/lib/docker/overlay2/x/work";

/// What a container sees: the overlay root, the pseudo filesystems and three single-file binds.
Mounts container_table(const std::string& root_options) {
    Mounts m;
    add_overlay(m, "/", root_options);
    m.add("/proc", "proc", "0:51", "/", "proc")
        .add("/sys", "sysfs", "0:52", "/", "sysfs")
        .add("/dev", "tmpfs", "0:53", "/", "tmpfs")
        .add("/etc/resolv.conf", "ext4", "8:1", "/var/lib/docker/containers/c/resolv.conf", "/dev/sda1")
        .add("/etc/hostname", "ext4", "8:1", "/var/lib/docker/containers/c/hostname", "/dev/sda1")
        .add("/etc/hosts", "ext4", "8:1", "/var/lib/docker/containers/c/hosts", "/dev/sda1");
    return m;
}

} // namespace

TEST_CASE("file_search volumes: the overlay root of a container is a unit when its layers are local",
          "[file_search][file_search_volumes][overlay]") {
    for (const char* root : {"/", "*"}) {
        CAPTURE(root);
        const VolumePlan p = build_plan(container_table(kLocalLayers).table(), root, Os::linux_os);
        REQUIRE(p.valid);
        REQUIRE_FALSE(p.units.empty());
        CHECK(p.units[0].mount_point == "/");
        CHECK(p.units[0].fstype == "overlay");
        CHECK(p.units[0].walk_root == "/");
        CHECK(reason_at(p, "/proc") == fsr::Reason::fstype_not_allowed);
        CHECK(reason_at(p, "/sys") == fsr::Reason::fstype_not_allowed);
        CHECK(reason_at(p, "/dev") == fsr::Reason::fstype_not_allowed);
        // every other mount is pruned from the walk of `/`, units and refused rows alike
        CHECK(unit_at(p, "/").prune == Strs{"/dev", "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/proc", "/sys"});
    }
    // a read-only root has a lowerdir and nothing else
    const VolumePlan ro = build_plan(container_table("ro,lowerdir=/var/lib/c/rootfs").table(), "/", Os::linux_os);
    REQUIRE_FALSE(ro.units.empty());
    CHECK(ro.units[0].mount_point == "/");
}

TEST_CASE("file_search volumes: an overlay root over a network mount is network_mount, one that cannot be judged is fstype_not_allowed",
          "[file_search][file_search_volumes][overlay]") {
    Mounts nfs = container_table("rw,lowerdir=/mnt/nfs/lower:/ro,upperdir=/u,workdir=/w");
    nfs.add("/mnt/nfs", "nfs4", "0:60", "/", "srv:/e");
    const VolumePlan over = build_plan(nfs.table(), "/", Os::linux_os);
    REQUIRE(over.valid);
    CHECK(reason_at(over, "/") == fsr::Reason::network_mount);
    CHECK(std::ranges::none_of(mount_points(over), [](const std::string& mp) { return mp == "/"; }));

    for (const char* options : {"rw", "rw,upperdir=/u,workdir=/w", "rw,lowerdir=lower", "rw,lowerdir=/a/../b"}) {
        CAPTURE(options);
        const VolumePlan unjudged = build_plan(container_table(options).table(), "/", Os::linux_os);
        REQUIRE(unjudged.valid);
        CHECK(reason_at(unjudged, "/") == fsr::Reason::fstype_not_allowed);
    }
    // a kept entry whose options a reader dropped is unjudged, never local
    auto bare = container_table(kLocalLayers).table();
    bare.entries.front().super_options.clear();
    CHECK(reason_at(build_plan(bare, "/", Os::linux_os), "/") == fsr::Reason::fstype_not_allowed);
}

TEST_CASE("file_search volumes: an overlay root whose lower layer is a cifs or fuse.sshfs mount is network_mount",
          "[file_search][file_search_volumes][overlay]") {
    for (const char* fstype : {"cifs", "fuse.sshfs"}) {
        CAPTURE(fstype);
        Mounts m = container_table("rw,lowerdir=/mnt/net/lower:/ro,upperdir=/u,workdir=/w");
        m.add("/mnt/net", fstype, "0:61", "/", "srv:/e");
        const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
        REQUIRE(p.valid);
        CHECK(reason_at(p, "/") == fsr::Reason::network_mount);
    }
}

TEST_CASE("file_search volumes: a local mount under a network-backed overlay root is behind_network_mount",
          "[file_search][file_search_volumes][overlay]") {
    Mounts m = container_table("rw,lowerdir=/mnt/nfs/lower:/ro,upperdir=/u,workdir=/w");
    m.add("/mnt/nfs", "nfs4", "0:60", "/", "srv:/e").add("/data", "ext4", "8:2", "/", "/dev/sda2");
    for (const auto& table : tables_of(m, "/", Os::linux_os)) {
        const VolumePlan p = build_plan(table, "/", Os::linux_os);
        REQUIRE(p.valid);
        CHECK(reason_at(p, "/") == fsr::Reason::network_mount);
        CHECK(reason_at(p, "/data") == fsr::Reason::behind_network_mount);
    }
}

TEST_CASE("file_search volumes: a local mount under a bare or unlisted fuse mount is behind_network_mount",
          "[file_search][file_search_volumes][overlay]") {
    Mounts m;
    m.add("/", "ext4", "8:1")
        .add("/mnt/f", "fuse.unlisted", "0:70", "/", "unlisted")
        .add("/mnt/f/disk", "ext4", "8:2")
        .add("/mnt/l", "fuse.lxcfs", "0:71", "/", "lxcfs")
        .add("/mnt/l/disk", "ext4", "8:3");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    CHECK(reason_at(p, "/mnt/f/disk") == fsr::Reason::behind_network_mount);
    // a known-local fuse suffix is no network mount: its disk stays a unit
    CHECK(mount_points(p) == Strs{"/", "/mnt/l/disk"});
}

namespace {

/// An ext4 root, a share at /mnt/net and an overlay at /o whose lower layer is `lower`.
Mounts overlay_at_o(const std::string& lower, const std::string& share_type = "nfs4") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/mnt/net", share_type, "0:61", "/", "srv:/e");
    add_overlay(m, "/o", "rw,lowerdir=" + lower + ",upperdir=/u,workdir=/w", "0:70");
    return m;
}

} // namespace

TEST_CASE("file_search volumes: a mount below any network-backed overlay is behind_network_mount",
          "[file_search][file_search_volumes][overlay]") {
    using fsr::Reason;
    using Rows = std::vector<std::pair<std::string, Reason>>;
    const Rows refused{{"/mnt/net", Reason::network_mount},
                       {"/o", Reason::fstype_not_allowed},
                       {"/o/disk", Reason::behind_network_mount},
                       {"/o/disk2", Reason::behind_network_mount}};
    for (const char* share : {"nfs4", "cifs", "fuse.sshfs"}) {
        CAPTURE(share);
        Mounts m = overlay_at_o("/mnt/net/lower", share);
        m.add("/o/disk", "ext4", "8:2").add("/o/disk2", "ext4", "8:3");
        for (const auto& table : tables_of(m, "/", Os::linux_os)) {
            const VolumePlan p = build_plan(table, "/", Os::linux_os);
            CHECK(mount_points(p) == Strs{"/"});
            CHECK(rows_of(p) == refused);
        }
    }
    Mounts stacked = overlay_at_o("/s/lower"); // the overlay at /o rests on the one at /s, which rests on the share
    add_overlay(stacked, "/s", "rw,lowerdir=/mnt/net/lower,upperdir=/u2,workdir=/w2", "0:71");
    stacked.add("/o/disk", "ext4", "8:2").add("/o/disk2", "ext4", "8:3");
    Rows with_s = refused;
    with_s.emplace_back("/s", Reason::fstype_not_allowed);
    for (const auto& table : tables_of(stacked, "/", Os::linux_os)) {
        const VolumePlan over = build_plan(table, "/", Os::linux_os);
        CHECK(mount_points(over) == Strs{"/"});
        CHECK(rows_of(over) == with_s);
    }

    for (const char* lower : {"/var/l", "relative"}) { // local, and unjudged: neither refuses what is below it
        CAPTURE(lower);
        Mounts m = overlay_at_o(lower);
        m.add("/o/disk", "ext4", "8:2");
        for (const auto& table : tables_of(m, "/", Os::linux_os))
            CHECK(mount_points(build_plan(table, "/", Os::linux_os)) == Strs{"/", "/o/disk"});
    }
}

TEST_CASE("file_search volumes: the plan judges an overlay once and is invalid one step short of that",
          "[file_search][file_search_volumes][overlay]") {
    using yuzu::shared::OverlayJudgeBudget;
    Mounts m;
    add_overlay(m, "/", "rw,lowerdir=/a:/b,upperdir=/u,workdir=/w");
    m.add("/data", "ext4", "8:2");
    // S = 4 option reads of under 1,024 bytes, E = 2 entries, no covered or network point, P = L = 4 plain layers:
    // S + (E + C) + P + L*N + L*E
    constexpr std::uint64_t kOne = 4 + 2 + 4 + 0 + 4 * 2;
    OverlayJudgeBudget exact{.steps_left = kOne};
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os, exact);
    REQUIRE(p.valid);
    CHECK(mount_points(p) == Strs{"/", "/data"});
    CHECK(exact.steps_left == 0);
    OverlayJudgeBudget less{.steps_left = kOne - 1};
    const VolumePlan cut = build_plan(m.table(), "/", Os::linux_os, less);
    CHECK_FALSE(cut.valid);
    CHECK(cut.units.empty());
    CHECK(cut.refused.empty());
}

TEST_CASE("file_search volumes: a cut budget never admits a mount below a network-backed overlay",
          "[file_search][file_search_volumes][overlay]") {
    using yuzu::shared::OverlayJudgeBudget;
    Mounts m = overlay_at_o("/mnt/net/lower");
    m.add("/o/disk", "ext4", "8:2");
    for (const auto& table : tables_of(m, "/", Os::linux_os)) {
        OverlayJudgeBudget spare;
        const VolumePlan whole = build_plan(table, "/", Os::linux_os, spare);
        REQUIRE(whole.valid);
        CHECK(reason_at(whole, "/o/disk") == fsr::Reason::behind_network_mount); // positive control
        const std::uint64_t used = yuzu::shared::kMaxOverlayJudgeSteps - spare.steps_left;
        REQUIRE(used > 0);
        for (std::uint64_t steps = 0; steps < used; ++steps) {
            CAPTURE(steps);
            OverlayJudgeBudget budget{.steps_left = steps};
            const VolumePlan p = build_plan(table, "/", Os::linux_os, budget);
            CHECK_FALSE(p.valid);
            CHECK(p.units.empty());
        }
    }
}

TEST_CASE("file_search volumes: a stop set while the plan is built gives an invalid plan",
          "[file_search][file_search_volumes][overlay]") {
    Mounts m;
    add_overlay(m, "/", "rw,lowerdir=/a,upperdir=/u,workdir=/w");
    m.add("/data", "ext4", "8:2");
    const VolumePlan stopped = build_plan(m.table(), "/", Os::linux_os, [] { return true; });
    CHECK_FALSE(stopped.valid);
    CHECK(stopped.units.empty());
    const VolumePlan running = build_plan(m.table(), "/", Os::linux_os, [] { return false; }); // positive control
    REQUIRE(running.valid);
    CHECK(mount_points(running) == Strs{"/", "/data"});

    Mounts plain; // no overlay: the only polls are the one per mount point
    plain.add("/", "ext4", "8:1").add("/a", "ext4", "8:2").add("/b", "ext4", "8:3").add("/c", "ext4", "8:4");
    int polls = 0;
    const VolumePlan third = build_plan(plain.table(), "/", Os::linux_os, [&polls] { return ++polls >= 3; });
    CHECK_FALSE(third.valid);
    CHECK(polls == 3);

    // four mount points and then four units: a stop set at the second unit ends the plan there
    polls = 0;
    const VolumePlan unit = build_plan(plain.table(), "/", Os::linux_os, [&polls] { return ++polls >= 6; });
    CHECK_FALSE(unit.valid);
    CHECK(unit.units.empty());
    CHECK(polls == 6);
    polls = 0;
    CHECK(build_plan(plain.table(), "/", Os::linux_os, [&polls] { return ++polls > 8; }).valid);
    CHECK(polls == 8);
}

#if !defined(_WIN32)
TEST_CASE("file_search volumes: a named root below a network-backed overlay plans no unit, as the reader keeps it",
          "[file_search][file_search_volumes][overlay]") {
    Mounts m = overlay_at_o("/mnt/net/lower");
    m.add("/o/disk", "ext4", "8:2");
    for (const std::string root : {std::string{"/o/disk"}, std::string{"/o/disk/sub"}}) {
        CAPTURE(root);
        const auto table = read_kept(m, root, Os::linux_os);
        REQUIRE(table);
        const VolumePlan p = build_plan(*table, root, Os::linux_os);
        REQUIRE(p.valid);
        CHECK(p.units.empty());
        CHECK(rows_of(p) == std::vector<std::pair<std::string, fsr::Reason>>{{"/o/disk", fsr::Reason::behind_network_mount}});
    }
}
#endif

TEST_CASE("file_search volumes: an overlay that is not the root, and the overlay root on another OS, stay fstype_not_allowed",
          "[file_search][file_search_volumes][overlay]") {
    // a host with its own ext4 root and a container's merged directory under /var/lib/docker, bound twice
    Mounts host;
    host.add("/", "ext4", "8:1");
    add_overlay(host, "/var/lib/docker/overlay2/x/merged", kLocalLayers, "0:70");
    add_overlay(host, "/mnt/bind-of-the-merged-dir", kLocalLayers, "0:70");
    const VolumePlan p = build_plan(host.table(), "/", Os::linux_os);
    REQUIRE(p.valid);
    CHECK(mount_points(p) == Strs{"/"});
    CHECK(reason_at(p, "/var/lib/docker/overlay2/x/merged") == fsr::Reason::fstype_not_allowed);
    CHECK(reason_at(p, "/mnt/bind-of-the-merged-dir") == fsr::Reason::fstype_not_allowed);

    // the same overlay at `/` is not searched on macOS and Windows tables
    for (const Os os : {Os::macos, Os::windows}) {
        const VolumePlan other = build_plan(container_table(kLocalLayers).table(), "/", os);
        for (const Unit* t : trees(other))
            CHECK(t->mount_point != "/");
    }
    CHECK_FALSE(yuzu::shared::is_searchable_local_fstype("overlay")); // overlay is not on the allow-list itself
}

TEST_CASE("file_search volumes: an APFS snapshot away from the root is declined and its base volume is searched once",
          "[file_search][file_search_volumes]") {
    // the system snapshot at `/`, its base volume mounted elsewhere under another device label, and a named snapshot
    // of the data volume
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add("/System/Volumes/Update/mnt1", "apfs", "1:9", "/", "/dev/disk3s1")
        .add("/Volumes/snap", "apfs", "1:7", "/", "com.apple.TimeMachine.2026-12-01@/dev/disk3s5")
        .add("/Volumes/ext", "apfs", "1:3", "/", "/dev/disk4s2");
    const VolumePlan p = build_plan(m.table(), "/", Os::macos);
    CHECK(mount_points(p) == Strs{"/", "/Volumes/ext"});
    CHECK(reason_at(p, "/System/Volumes/Update/mnt1") == fsr::Reason::duplicate_mount); // the snapshot's own volume
    CHECK(reason_at(p, "/Volumes/snap") == fsr::Reason::snapshot);
    CHECK(std::string(fsr::to_token(fsr::Reason::snapshot)) == "snapshot");

    // the system snapshot mounted at `/` contains the root `/` and `*`, so it is a unit
    Mounts root_snapshot;
    root_snapshot.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1");
    CHECK(mount_points(build_plan(root_snapshot.table(), "/", Os::macos)) == Strs{"/"});
    CHECK(mount_points(build_plan(root_snapshot.table(), "*", Os::macos)) == Strs{"/"});

    // a root that names the snapshot mount is searched: the snapshot contains it
    const VolumePlan named = build_plan(m.table(), "/Volumes/snap/Users", Os::macos);
    CHECK(mount_points(named) == Strs{"/Volumes/snap"});
    CHECK(named.units[0].walk_root == "/Volumes/snap/Users");
    CHECK(named.refused.empty());

    // an unreadable device part after the `@` is a snapshot with no identity: declined, never searched
    Mounts odd;
    odd.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/Volumes/odd", "apfs", "1:8", "/", "snap@garbage");
    const VolumePlan o = build_plan(odd.table(), "/", Os::macos);
    CHECK(mount_points(o) == Strs{"/"});
    CHECK(reason_at(o, "/Volumes/odd") == fsr::Reason::snapshot);
}

TEST_CASE("file_search volumes: an APFS source that does not parse keeps the device label as its identity",
          "[file_search][file_search_volumes]") {
    // equal label and root are one subtree mounted twice; a different label is another volume; neither reads the
    // mount point
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "odd-source")
        .add("/Volumes/twin", "apfs", "1:1", "/", "odd-source")
        .add("/Volumes/other", "apfs", "1:2", "/", "/dev/disk3s1");
    const VolumePlan p = build_plan(m.table(), "/", Os::macos);
    CHECK(mount_points(p) == Strs{"/", "/Volumes/other"});
    CHECK(reason_at(p, "/Volumes/twin") == fsr::Reason::duplicate_mount);

    // only macOS reads the source of an APFS mount: the same table plans by label elsewhere
    Mounts same_source;
    same_source.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/x", "apfs", "1:2", "/", "/dev/disk3s1");
    CHECK(mount_points(build_plan(same_source.table(), "/", Os::linux_os)) == Strs{"/", "/x"});
    CHECK(mount_points(build_plan(same_source.table(), "/", Os::macos)) == Strs{"/"});
}

TEST_CASE("file_search volumes: no mount containing the root is not a plan", "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/home", "ext4", "8:2");
    const VolumePlan p = build_plan(m.table(), "/srv", Os::linux_os);
    CHECK_FALSE(p.valid);
    CHECK(p.units.empty());
    // entries with a relative or empty mount point are ignored
    Mounts n;
    n.add("relative", "ext4");
    CHECK_FALSE(build_plan(n.table(), "/", Os::linux_os).valid);
}

TEST_CASE("file_search volumes: past kMaxVolumes the rest are counted and still pruned",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1");
    for (int i = 0; i < 70; ++i)
        m.add("/m/" + std::string(i < 10 ? "0" : "") + std::to_string(i), "ext4", "9:" + std::to_string(i));
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    CHECK(p.units.size() == kMaxVolumes);
    CHECK(p.volumes_dropped == 1 + 70 - kMaxVolumes);
    CHECK(unit_at(p, "/").prune.size() == 70); // a dropped mount is never walked through its parent

    // units first, then refused rows: the refused rows that do not fit are counted
    Mounts n;
    n.add("/", "ext4", "8:1").add("/a", "ext4", "8:2").add("/b", "ext4", "8:3");
    for (int i = 0; i < 70; ++i)
        n.add("/t/" + std::string(i < 10 ? "0" : "") + std::to_string(i), "tmpfs", "0:" + std::to_string(100 + i), "/", "tmpfs");
    const VolumePlan q = build_plan(n.table(), "/", Os::linux_os);
    CHECK(q.units.size() == 3);
    CHECK(q.refused.size() == kMaxVolumes - 3);
    CHECK(q.volumes_dropped == 70 - (kMaxVolumes - 3));
    CHECK(unit_at(q, "/").prune.size() == 72);

    // a mount point too long to be a row is counted, never a row
    Mounts r;
    r.add("/", "ext4", "8:1").add("/" + std::string(kMaxVolumePathBytes, 'x'), "ext4", "8:2");
    const VolumePlan s = build_plan(r.table(), "/", Os::linux_os);
    CHECK(s.units.size() == 1);
    CHECK(s.volumes_dropped == 1);
}

TEST_CASE("file_search volumes: a long fstype is cut in its refused row", "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/x", std::string(500, 'f'), "8:2");
    const VolumePlan p = build_plan(m.table(), "/", Os::linux_os);
    REQUIRE(p.refused.size() == 1);
    CHECK(p.refused[0].fstype.size() == kMaxFstypeBytes);
}

TEST_CASE("file_search volumes: the units hash ignores refused rows and the refused hash follows them",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/data", "ext4", "8:2");
    const VolumePlan base = build_plan(m.table(), "/", Os::linux_os);

    Mounts with_tmp = m;
    with_tmp.add("/mnt/t", "tmpfs", "0:7", "/", "tmpfs");
    const VolumePlan more = build_plan(with_tmp.table(), "/", Os::linux_os);
    CHECK(more.units_hash == base.units_hash);
    CHECK(more.refused_hash != base.refused_hash);

    Mounts other_reason = m;
    other_reason.add("/mnt/t", "nfs4", "0:7", "/", "srv:/x"); // same mount point, another reason
    CHECK(build_plan(other_reason.table(), "/", Os::linux_os).refused_hash != more.refused_hash);

    Mounts another_unit = m;
    another_unit.add("/more", "ext4", "8:9");
    const VolumePlan changed = build_plan(another_unit.table(), "/", Os::linux_os);
    CHECK(changed.units_hash != base.units_hash);
    CHECK(changed.refused_hash == base.refused_hash);

    // each field of a unit counts
    Mounts relabel;
    relabel.add("/", "ext4", "8:1").add("/data", "ext4", "8:3");
    CHECK(build_plan(relabel.table(), "/", Os::linux_os).units_hash != base.units_hash);
    Mounts reroot;
    reroot.add("/", "ext4", "8:1").add("/data", "ext4", "8:2", "/sub");
    CHECK(build_plan(reroot.table(), "/", Os::linux_os).units_hash != base.units_hash);
    Mounts refs;
    refs.add("/", "ext4", "8:1").add("/data", "xfs", "8:2");
    CHECK(build_plan(refs.table(), "/", Os::linux_os).units_hash != base.units_hash);

    // later entry for a mount point covers the earlier one
    Mounts over;
    over.add("/", "ext4", "8:1").add("/data", "tmpfs", "0:7", "/", "tmpfs").add("/data", "ext4", "8:2");
    CHECK(build_plan(over.table(), "/", Os::linux_os).units_hash == base.units_hash);
}

namespace {

fsr::QueryHash hash_of(std::uint8_t b) {
    fsr::QueryHash h{};
    h.fill(b);
    return h;
}

/// The fixed key the cases sign with; `fill` makes another.
CursorKey test_key(unsigned char fill = 0x42) {
    CursorKey k{};
    k.fill(fill);
    return k;
}
const CursorKey kKey = test_key();

/// The seal, from the primitive and not by the codec: the fs1 body XORed against HMAC-SHA-256 blocks, block n
/// under HMAC(key, label) over "<mac>.<n>". Self-inverse. Empty when `inner` is not `fs1:` and strict base64.
std::string seal_inner(const CursorKey& key, const std::string& mac, const std::string& inner) {
    if (!inner.starts_with("fs1:"))
        return {};
    auto body = yuzu::shared::base64_decode(std::string_view(inner).substr(4));
    if (!body)
        return {};
    const std::string_view k(reinterpret_cast<const char*>(key.data()), key.size());
    const auto seal_key = yuzu::shared::hmac_sha256_raw(k, "yuzu.file_search.cursor.seal");
    const std::string_view sk(reinterpret_cast<const char*>(seal_key.data()), seal_key.size());
    for (std::size_t at = 0; at < body->size(); at += 32) {
        const auto pad = yuzu::shared::hmac_sha256_raw(sk, mac + "." + std::to_string(at / 32));
        for (std::size_t i = 0; i < 32 && at + i < body->size(); ++i)
            (*body)[at + i] = static_cast<char>(static_cast<unsigned char>((*body)[at + i]) ^ pad[i]);
    }
    return "fs1:" + yuzu::shared::base64_encode(*body);
}

/// The [start, end) of the sixth dot-separated field of `token`; npos start when there are fewer than five dots.
std::pair<std::size_t, std::size_t> inner_field(const std::string& token) {
    std::size_t start = 0;
    for (int i = 0; i < 5; ++i) {
        start = token.find('.', start);
        if (start == std::string::npos)
            return {std::string::npos, std::string::npos};
        ++start;
    }
    return {start, std::min(token.find('.', start), token.size())};
}

/// plaintext + "." + mac, the way the codec issues a token: the mac is the 16 leading bytes of HMAC-SHA-256 of
/// the PLAINTEXT as hex, and the sixth field (the fs1 token) is sealed under it. A body with no sealable sixth
/// field is signed as it is.
std::string signed_with(const CursorKey& key, const std::string& plain) {
    const std::string_view k(reinterpret_cast<const char*>(key.data()), key.size());
    const std::string mac = yuzu::shared::hmac_sha256_hex(k, plain).substr(0, 32);
    const auto [start, end] = inner_field(plain);
    if (start != std::string::npos) {
        const std::string sealed = seal_inner(key, mac, plain.substr(start, end - start));
        if (!sealed.empty())
            return plain.substr(0, start) + sealed + plain.substr(end) + "." + mac;
    }
    return plain + "." + mac;
}

/// The plaintext token (no mac) an issued token seals: the inverse of signed_with.
std::string plaintext_of(const CursorKey& key, const std::string& token) {
    const std::string mac = token.substr(token.rfind('.') + 1);
    const std::string body = token.substr(0, token.rfind('.'));
    const auto [start, end] = inner_field(body);
    return body.substr(0, start) + seal_inner(key, mac, body.substr(start, end - start)) + body.substr(end);
}

VolumeCursor cursor_at(std::size_t index, std::uint64_t sequence, std::uint32_t generation = 0,
                       std::uint32_t prior_gaps = 0, fsr::Position pos = {}, std::uint8_t q = 7) {
    VolumeCursor c;
    c.index = index;
    c.units_hash = "0123456789abcdef";
    c.refused_hash = "fedcba9876543210";
    c.inner.query_hash = hash_of(q);
    c.inner.sequence = sequence;
    c.inner.generation = generation;
    c.inner.prior_gaps = prior_gaps;
    c.inner.position = std::move(pos);
    return c;
}

fsr::Position pos_in(std::string dir, std::string after) {
    fsr::Position p;
    p.root_dev = 1;
    p.root_file_id = 2;
    p.dirs.push_back({std::move(dir), 3, 4});
    p.after = std::move(after);
    return p;
}

} // namespace

TEST_CASE("file_search volumes: the fsv1 cursor round-trips through its seven fields",
          "[file_search][file_search_volumes]") {
    VolumeCursor c = cursor_at(3, 12, 1, 4, pos_in("a", "b"));
    c.volumes_dropped = 9;
    const std::string token = encode_volume_cursor(c, kKey);
    REQUIRE_FALSE(token.empty());
    CHECK(token.starts_with("fsv1.3.0123456789abcdef.fedcba9876543210.9.fs1:"));
    const auto back = decode_volume_cursor(token, hash_of(7), kKey);
    REQUIRE(back.has_value());
    CHECK(*back == c);
    CHECK(encode_volume_cursor(*back, kKey) == token);

    const auto fields = split_volume_cursor(token);
    REQUIRE(fields.has_value());
    CHECK(fields->index == 3);
    CHECK(fields->units_hash == "0123456789abcdef");
    CHECK(fields->volumes_dropped == 9);
    CHECK(fields->inner.starts_with("fs1:"));
    CHECK(fields->mac.size() == 32);
    CHECK(token.ends_with("." + fields->mac));

    // the first volume, the last volume
    for (const std::size_t i : {std::size_t{0}, kMaxVolumes - 1})
        CHECK(decode_volume_cursor(encode_volume_cursor(cursor_at(i, 1), kKey), hash_of(7), kKey).has_value());

    // the framing around the inner token, at its widest, stays inside the slack the splitter and the
    // definition's maxLength allow beyond the fs1 bound
    VolumeCursor wide = cursor_at(kMaxVolumes - 1, 1);
    wide.volumes_dropped = (std::numeric_limits<std::uint32_t>::max)();
    const std::string widest = encode_volume_cursor(wide, kKey);
    CHECK(decode_volume_cursor(widest, hash_of(7), kKey) == wide);
    const auto widest_fields = split_volume_cursor(widest);
    REQUIRE(widest_fields.has_value());
    CHECK(widest.size() - widest_fields->inner.size() <= 128);
}

TEST_CASE("file_search volumes: the mac is HMAC-SHA-256 of the plaintext token, 16 bytes of it, as hex",
          "[file_search][file_search_volumes]") {
    const std::string token = encode_volume_cursor(cursor_at(2, 5, 0, 1, pos_in("a", "b")), kKey);
    const std::string plain = plaintext_of(kKey, token);
    CHECK(token == signed_with(kKey, plain));
    // the mac covers the plaintext, not the sealed spelling the token carries
    CHECK(token.substr(token.rfind('.') + 1) ==
          yuzu::shared::hmac_sha256_hex(std::string_view(reinterpret_cast<const char*>(kKey.data()), kKey.size()), plain)
              .substr(0, 32));
    // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
    CHECK(yuzu::shared::hmac_sha256_hex("Jefe", "what do ya want for nothing?").starts_with("5bdcc146bf60754e6a042426089575c7"));
    // a different key makes a different mac over the same plaintext
    CHECK(signed_with(test_key(0x43), plain) != token);
}

TEST_CASE("file_search volumes: the issued token carries no name the walk visited, and only this key reads it",
          "[file_search][file_search_volumes]") {
    fsr::Position pos;
    pos.root_dev = 1;
    pos.root_file_id = 2;
    pos.dirs.push_back({"home", 3, 4});
    pos.dirs.push_back({"alice-smith", 5, 6});
    pos.after = "tax-return-2025.pdf";
    const VolumeCursor c = cursor_at(1, 9, 0, 2, pos);
    const std::vector<std::string> names = {"home", "alice-smith", "tax-return-2025.pdf"};

    const std::string token = encode_volume_cursor(c, kKey);
    REQUIRE_FALSE(token.empty());
    const auto fields = split_volume_cursor(token);
    REQUIRE(fields.has_value());
    const std::string plain_inner = fsr::encode_cursor(c.inner);
    const auto plain_body = yuzu::shared::base64_decode(std::string_view(plain_inner).substr(4));
    const auto sealed_body = yuzu::shared::base64_decode(std::string_view(fields->inner).substr(4));
    REQUIRE(plain_body.has_value());
    REQUIRE(sealed_body.has_value());
    for (const auto& name : names) {
        INFO(name);
        CHECK(plain_body->find(name) != std::string::npos); // the names are there to be hidden
        CHECK(token.find(name) == std::string::npos);
        CHECK(sealed_body->find(name) == std::string::npos); // nor in the fifth field once base64-decoded
    }
    // the same length, the same `fs1:` spelling: every size bound the plaintext met still holds
    CHECK(fields->inner.size() == plain_inner.size());
    CHECK(sealed_body->size() == plain_body->size());
    CHECK(fields->inner.starts_with("fs1:"));
    // what the codec seals is what the keystream defined above says it is
    CHECK(fields->inner == seal_inner(kKey, fields->mac, plain_inner));
    CHECK(seal_inner(kKey, fields->mac, fields->inner) == plain_inner);

    // it still round-trips, and equal cursors give equal tokens
    const auto back = decode_volume_cursor(token, hash_of(7), kKey);
    REQUIRE(back.has_value());
    CHECK(*back == c);
    CHECK(encode_volume_cursor(c, kKey) == token);

    // only the issuing key reads or accepts it
    CHECK_FALSE(decode_volume_cursor(token, hash_of(7), test_key(0x43)).has_value());

    // a token that carries its fs1 body UNSEALED is refused even under a mac over exactly that token
    const std::string plain = plaintext_of(kKey, token);
    const std::string_view k(reinterpret_cast<const char*>(kKey.data()), kKey.size());
    CHECK_FALSE(decode_volume_cursor(plain + "." + yuzu::shared::hmac_sha256_hex(k, plain).substr(0, 32), hash_of(7), kKey)
                    .has_value());

    // distinct cursors never share a keystream: the same names under another gap count seal differently
    VolumeCursor other = c;
    other.inner.prior_gaps = 3;
    const auto other_fields = split_volume_cursor(encode_volume_cursor(other, kKey));
    REQUIRE(other_fields.has_value());
    const auto other_sealed = yuzu::shared::base64_decode(std::string_view(other_fields->inner).substr(4));
    REQUIRE(other_sealed.has_value());
    constexpr std::size_t kFixedHeader = 50; // version, query hash, sequence, generation, gaps, root ids, ndirs
    CHECK(sealed_body->substr(kFixedHeader) != other_sealed->substr(kFixedHeader));
    CHECK(sealed_body->size() == other_sealed->size());
}

TEST_CASE("file_search volumes: every non-canonical spelling is refused even when it is signed",
          "[file_search][file_search_volumes]") {
    const VolumeCursor c = cursor_at(3, 12);
    const std::string good = encode_volume_cursor(c, kKey);
    REQUIRE(decode_volume_cursor(good, hash_of(7), kKey).has_value());
    const std::string plain_good = plaintext_of(kKey, good);
    const std::size_t fs1_at = plain_good.find("fs1:");
    const std::string inner = plain_good.substr(fs1_at); // the plaintext fs1 token, which signed_with seals
    const std::string uh = "0123456789abcdef";
    const std::string rh = "fedcba9876543210";

    // every body is signed with the agent's key, so only its spelling can refuse it
    const std::vector<std::string> bodies = {
        "",
        "fsv1",
        "fsv2.3." + uh + "." + rh + ".0." + inner,           // another version
        "FSV1.3." + uh + "." + rh + ".0." + inner,
        "fsv1.03." + uh + "." + rh + ".0." + inner,          // leading zero
        "fsv1.+3." + uh + "." + rh + ".0." + inner,          // sign
        "fsv1.-3." + uh + "." + rh + ".0." + inner,
        "fsv1..." + uh + "." + rh + ".0." + inner,           // empty index
        "fsv1.64." + uh + "." + rh + ".0." + inner,          // an index of kMaxVolumes
        "fsv1.100." + uh + "." + rh + ".0." + inner,
        "fsv1.3.0123456789ABCDEF." + rh + ".0." + inner,     // uppercase hash
        "fsv1.3.0123456789abcde." + rh + ".0." + inner,      // short hash
        "fsv1.3." + uh + "0." + rh + ".0." + inner,          // long hash
        "fsv1.3." + uh + "." + rh + "x.0." + inner,
        "fsv1.3." + uh + "." + rh + ".0." + "xs1:" + inner.substr(4),
        "fsv1.3." + uh + "." + rh + ".0." + inner + ".",      // a seventh field
        "fsv1.3." + uh + "." + rh + ".0." + inner + ".x",
        "fsv1.3." + uh + "." + rh + ".0." + inner + "\n",
        "fsv1.3." + uh + "." + rh + ".0",                   // no inner token
        "fsv1.3." + uh + "." + rh + ".0.",
        "fsv1.3." + uh + "." + rh + ".0.fs1:",              // an inner token with no body
        "fsv1.3." + uh + "." + rh + "." + inner,            // no dropped count
        "fsv1.3." + uh + "." + rh + ".." + inner,           // an empty one
        "fsv1.3." + uh + "." + rh + ".01." + inner,         // leading zero
        "fsv1.3." + uh + "." + rh + ".-1." + inner,         // sign
        "fsv1.3." + uh + "." + rh + ".1x." + inner,
        "fsv1.3." + uh + "." + rh + ".4294967296." + inner, // above the field's width
    };
    for (const auto& body : bodies) {
        const std::string t = signed_with(kKey, body);
        INFO(t);
        CHECK_FALSE(decode_volume_cursor(t, hash_of(7), kKey).has_value());
    }
    // a mac that is not 32 lowercase hex digits, however the rest is spelled
    const std::string body = good.substr(0, good.rfind('.'));
    const std::string mac = good.substr(good.rfind('.') + 1);
    std::string upper = mac;
    std::ranges::transform(upper, upper.begin(),
                           [](char ch) { return ch >= 'a' && ch <= 'f' ? static_cast<char>(ch - 32) : ch; });
    std::vector<std::string> bad = {
        "",
        " " + good,
        good + " ",
        body,                              // no mac
        body + ".",                        // an empty mac
        body + "." + mac.substr(1),        // 31 digits
        body + "." + mac + "0",            // 33 digits
        body + "." + mac.substr(0, 31) + "g",
    };
    if (upper != mac) // a mac of digits only has no uppercase spelling
        bad.push_back(body + "." + upper);
    for (const auto& t : bad) {
        INFO(t);
        CHECK_FALSE(decode_volume_cursor(t, hash_of(7), kKey).has_value());
    }
    // an inner token of another query, and a hostile one, never decode
    CHECK_FALSE(decode_volume_cursor(good, hash_of(8), kKey).has_value());
    CHECK_FALSE(decode_volume_cursor(std::string(100000, 'f'), hash_of(7), kKey).has_value());
    CHECK_FALSE(split_volume_cursor(std::string(100000, '.')).has_value());

    // a value the encoder cannot spell is no token
    VolumeCursor oversized = c;
    oversized.index = kMaxVolumes;
    CHECK(encode_volume_cursor(oversized, kKey).empty());
    VolumeCursor bad_hash = c;
    bad_hash.units_hash = "nothex";
    CHECK(encode_volume_cursor(bad_hash, kKey).empty());
    VolumeCursor bad_pos = c;
    bad_pos.inner.position.after = std::string(fsr::kMaxNameBytes + 1, 'a'); // not a position fs1 can spell
    CHECK(encode_volume_cursor(bad_pos, kKey).empty());
}

TEST_CASE("file_search volumes: a token edited under its old mac, or signed under another key, is refused",
          "[file_search][file_search_volumes]") {
    const VolumeCursor c = cursor_at(2, 5, 0, 7, pos_in("a", "b"));
    const std::string good = encode_volume_cursor(c, kKey);
    REQUIRE(decode_volume_cursor(good, hash_of(7), kKey).has_value());
    const std::string old_mac = good.substr(good.rfind('.') + 1);

    // Each edit is a token the encoder spells correctly; the old mac is the only thing it carries over.
    VolumeCursor index = c;
    index.index = 3; // skip a unit
    VolumeCursor units = c;
    units.units_hash = "ffffffffffffffff";
    VolumeCursor refused = c;
    refused.refused_hash = "ffffffffffffffff";
    VolumeCursor gaps = c;
    gaps.inner.prior_gaps = 0; // forget the gaps an earlier slice reported
    VolumeCursor inner = c;
    inner.inner.position = pos_in("a", "c");
    for (const VolumeCursor* edit : {&index, &units, &refused, &gaps, &inner}) {
        const std::string own = encode_volume_cursor(*edit, kKey);
        REQUIRE(decode_volume_cursor(own, hash_of(7), kKey).has_value()); // spelled right and signed right
        const std::string spliced = own.substr(0, own.rfind('.') + 1) + old_mac;
        INFO(spliced);
        CHECK_FALSE(decode_volume_cursor(spliced, hash_of(7), kKey).has_value());
    }

    // another process's key, and a key of the same length that differs in one byte
    CHECK_FALSE(decode_volume_cursor(good, hash_of(7), test_key(0x43)).has_value());
    CHECK_FALSE(decode_volume_cursor(encode_volume_cursor(c, test_key(0x43)), hash_of(7), kKey).has_value());
    CursorKey near_key = kKey;
    near_key.back() ^= 1;
    CHECK_FALSE(decode_volume_cursor(good, hash_of(7), near_key).has_value());

    // no single-character edit of the token, anywhere, is accepted
    for (std::size_t i = 0; i < good.size(); ++i) {
        std::string t = good;
        t[i] = t[i] == 'a' ? 'b' : 'a';
        INFO("position " << i);
        CHECK_FALSE(decode_volume_cursor(t, hash_of(7), kKey).has_value());
    }
}

TEST_CASE("file_search volumes: volume_advances accepts exactly the two transitions",
          "[file_search][file_search_volumes]") {
    const VolumeCursor prev = cursor_at(1, 5, 0, 2, pos_in("a", "b"));

    SECTION("a step of the same unit's walk") {
        CHECK(volume_advances(prev, cursor_at(1, 6, 0, 2, pos_in("a", "c"))));
        CHECK(volume_advances(prev, cursor_at(1, 6, 0, 3, pos_in("a", "c")))); // gaps found
        CHECK_FALSE(volume_advances(prev, cursor_at(1, 6, 0, 2, pos_in("a", "b")))); // no progress
        CHECK_FALSE(volume_advances(prev, cursor_at(1, 6, 0, 2, pos_in("a", "a")))); // backward
        CHECK_FALSE(volume_advances(prev, cursor_at(1, 5, 0, 2, pos_in("a", "c")))); // sequence repeated
        CHECK_FALSE(volume_advances(prev, cursor_at(1, 4, 0, 2, pos_in("a", "c")))); // sequence backward
        CHECK_FALSE(volume_advances(prev, cursor_at(1, 7, 0, 2, pos_in("a", "c")))); // sequence skipped
        // a restart (generation + 1) may go back, as the fs1 rule allows
        CHECK(volume_advances(prev, cursor_at(1, 6, 1, 2, pos_in("a", "a"))));
    }
    SECTION("the move to the next unit") {
        CHECK(volume_advances(prev, cursor_at(2, 6, 0, 2)));
        CHECK(volume_advances(prev, cursor_at(2, 6, 0, 9)));
        CHECK_FALSE(volume_advances(prev, cursor_at(3, 6, 0, 2)));                  // a skipped index
        CHECK_FALSE(volume_advances(prev, cursor_at(0, 6, 0, 2)));                  // backward
        CHECK_FALSE(volume_advances(prev, cursor_at(2, 5, 0, 2)));                  // sequence repeated
        CHECK_FALSE(volume_advances(prev, cursor_at(2, 4, 0, 2)));                  // sequence backward
        CHECK_FALSE(volume_advances(prev, cursor_at(2, 7, 0, 2)));                  // sequence skipped
        CHECK_FALSE(volume_advances(prev, cursor_at(2, 6, 0, 1)));                  // gaps forgotten
        CHECK_FALSE(volume_advances(prev, cursor_at(2, 6, 1, 2)));                  // generation moved
        CHECK_FALSE(volume_advances(prev, cursor_at(2, 6, 0, 2, pos_in("a", "b")))); // a stale position
        CHECK_FALSE(volume_advances(prev, cursor_at(2, 6, 0, 2, {}, 8)));           // another query
    }
    SECTION("the dropped count is kept or grows, never falls") {
        VolumeCursor from = prev;
        from.volumes_dropped = 3;
        VolumeCursor move = cursor_at(2, 6, 0, 2);
        move.volumes_dropped = 3;
        CHECK(volume_advances(from, move));
        move.volumes_dropped = 5;
        CHECK(volume_advances(from, move));
        move.volumes_dropped = 2;
        CHECK_FALSE(volume_advances(from, move));
    }
    SECTION("a changed units hash ends it, a changed refused hash does not") {
        VolumeCursor next = cursor_at(1, 6, 0, 2, pos_in("a", "c"));
        next.units_hash = "ffffffffffffffff";
        CHECK_FALSE(volume_advances(prev, next));
        VolumeCursor move = cursor_at(2, 6, 0, 2);
        move.units_hash = "ffffffffffffffff";
        CHECK_FALSE(volume_advances(prev, move));

        VolumeCursor refused = cursor_at(1, 6, 0, 2, pos_in("a", "c"));
        refused.refused_hash = "ffffffffffffffff";
        CHECK(volume_advances(prev, refused));
        VolumeCursor refused_move = cursor_at(2, 6, 0, 2);
        refused_move.refused_hash = "ffffffffffffffff";
        CHECK(volume_advances(prev, refused_move));
    }
    SECTION("the sequence cannot wrap") {
        CHECK_FALSE(volume_advances(cursor_at(0, ~std::uint64_t{0}), cursor_at(1, 0)));
    }
}

TEST_CASE("file_search volumes: a walk's stop and a sticky health become the reason a row states",
          "[file_search][file_search_volumes]") {
    using yuzu::shared::fs_walk::Stop;
    CHECK(reason_for(Stop::complete, fsr::Health::ok) == fsr::Reason::none);
    CHECK(reason_for(Stop::budget_entries, fsr::Health::ok) == fsr::Reason::budget_entries);
    CHECK(reason_for(Stop::budget_time, fsr::Health::ok) == fsr::Reason::budget_time);
    CHECK(reason_for(Stop::section_rows, fsr::Health::ok) == fsr::Reason::budget_rows);
    CHECK(reason_for(Stop::depth, fsr::Health::ok) == fsr::Reason::unsupported);
    // health wins over the stop
    CHECK(reason_for(Stop::budget_time, fsr::Health::stalled) == fsr::Reason::stalled);
    CHECK(reason_for(Stop::section_rows, fsr::Health::unstable) == fsr::Reason::unstable);
}

// ---- Windows: one volume, refused drive types ----

TEST_CASE("file_search volumes: one fixed NTFS volume is one unit walked from the root on Windows",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/C:", "NTFS", "0:7");
    const VolumePlan p = build_plan(m.table(), "/C:/Users/x", Os::windows);
    REQUIRE(p.valid);
    REQUIRE(p.units.size() == 1);
    CHECK(p.units[0].mount_point == "/C:");
    CHECK(p.units[0].walk_root == "/C:/Users/x");
    CHECK(p.units[0].prune.empty());
    CHECK(p.refused.empty());
    for (const char* fs : {"ReFS", "FAT", "FAT32", "exFAT"}) {
        Mounts other;
        other.add("/C:", fs, "0:7");
        CHECK(build_plan(other.table(), "/C:", Os::windows).units.size() == 1);
    }
}

TEST_CASE("file_search volumes: a drive type that is not a fixed volume is refused fstype_not_allowed",
          "[file_search][file_search_volumes]") {
    for (const char* token : {"removable", "cdrom", "ramdisk", "no_volume", "not_a_volume", "unknown"}) {
        INFO(token);
        Mounts m;
        m.add("/D:", token, "0:7");
        const VolumePlan p = build_plan(m.table(), "/D:", Os::windows);
        REQUIRE(p.valid);
        CHECK(p.units.empty());
        CHECK(reason_at(p, "/D:") == fsr::Reason::fstype_not_allowed);
    }
}

TEST_CASE("file_search volumes: a Windows volume that did not answer is volume_unreadable, the others stay units",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/C:", "NTFS", "0:5").add("/D:", std::string(fsr::kUnreadableVolume), "0:0").add("/E:", "NTFS", "0:6");
    const VolumePlan p = build_plan(m.table(), std::string(fsr::kAllVolumesRoot), Os::windows);
    REQUIRE(p.valid);
    CHECK(mount_points(p) == Strs{"/C:", "/E:"});
    CHECK(reason_at(p, "/D:") == fsr::Reason::volume_unreadable);
    CHECK(refused_at(p, "/D:")->fstype == "unreadable");
    // the token means nothing off Windows: it is just a filesystem that is not on the allow-list
    Mounts lin;
    lin.add("/", "ext4", "8:1").add("/mnt/d", std::string(fsr::kUnreadableVolume), "0:7");
    CHECK(reason_at(build_plan(lin.table(), "/mnt/d", Os::linux_os), "/mnt/d") == fsr::Reason::fstype_not_allowed);
}

TEST_CASE("file_search volumes: a network drive is network_mount on Windows and not allowed elsewhere",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/Z:", std::string(kWindowsRemoteDrive), "0:7");
    const VolumePlan win = build_plan(m.table(), "/Z:", Os::windows);
    REQUIRE(win.valid);
    CHECK(win.units.empty());
    CHECK(reason_at(win, "/Z:") == fsr::Reason::network_mount);
    // the token means nothing off Windows: it is just a filesystem that is not on the allow-list
    Mounts lin;
    lin.add("/", "ext4", "8:1").add("/mnt/z", std::string(kWindowsRemoteDrive), "0:7");
    const VolumePlan linux_plan = build_plan(lin.table(), "/mnt/z", Os::linux_os);
    REQUIRE(linux_plan.valid);
    CHECK(reason_at(linux_plan, "/mnt/z") == fsr::Reason::fstype_not_allowed);
}

TEST_CASE("file_search volumes: a changed volume GUID path moves the units hash",
          "[file_search][file_search_volumes]") {
    const auto hash_for = [](const char* guid_root) {
        Mounts m;
        m.add("/C:", "NTFS", "0:7", guid_root);
        return build_plan(m.table(), "/C:", Os::windows).units_hash;
    };
    // a drive letter re-pointed at another volume between slices ends the search (mount_table_changed)
    CHECK(hash_for("/Volume{0f1e2d3c-1111-2222-3333-44445555aaaa}") != hash_for("/Volume{0f1e2d3c-1111-2222-3333-44445555bbbb}"));
    CHECK(hash_for("/Volume{0f1e2d3c-1111-2222-3333-44445555aaaa}") == hash_for("/Volume{0f1e2d3c-1111-2222-3333-44445555aaaa}"));
}

TEST_CASE("file_search volumes: a unit takes the NTFS source on Windows only, and only that source changes its hash and key",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/C:", "NTFS", "0:5", "guid", std::string(kNtfsEnumSource));
    const VolumePlan chosen = build_plan(m.table(), "/C:", Os::windows);
    REQUIRE(chosen.units.size() == 1);
    CHECK(chosen.units[0].source == UnitSource::ntfs_enum);
    Mounts walked;
    walked.add("/C:", "NTFS", "0:5", "guid", "guid");
    const VolumePlan walk = build_plan(walked.table(), "/C:", Os::windows);
    REQUIRE(walk.units.size() == 1);
    CHECK(walk.units[0].source == UnitSource::walk);
    CHECK(walk.units_hash != chosen.units_hash); // a cursor is bound to the source that issued it
    CHECK(walk.units[0].key() != chosen.units[0].key());
    // on POSIX the source column is the mounted device, whatever it is called
    Mounts posix;
    posix.add("/", "ext4", "8:1", "/", std::string(kNtfsEnumSource));
    CHECK(build_plan(posix.table(), "/", Os::linux_os).units.at(0).source == UnitSource::walk);
    CHECK(build_plan(posix.table(), "/", Os::macos).units.at(0).source == UnitSource::walk);

    // a walked unit hashes and keys exactly as before there was a second source (pinned from that formula)
    Unit u;
    u.mount_point = "/C:";
    u.label = "0:5";
    u.root_field = "\\\\?\\Volume{0f1e2d3c-1111-2222-3333-444455556666}\\";
    u.fstype = "NTFS";
    CHECK(units_hash({u}) == "1d6d1ecb6abf7d0a");
    CHECK(u.key() == u.label + '\x1f' + u.root_field + '\x1f' + u.fstype);
    u.source = UnitSource::ntfs_enum;
    CHECK(units_hash({u}) == "db6f6df351ce15c0"); // the same fields, then the source
}

// ---- a unit of several trees ----

namespace {

Unit tree_of(const std::string& mount_point, const std::string& label) {
    Unit u;
    u.mount_point = mount_point;
    u.fstype = "apfs";
    u.label = label;
    u.root_field = "/";
    u.walk_root = mount_point;
    return u;
}

} // namespace

TEST_CASE("file_search volumes: the units hash of single-tree units with no firmlink prune is pinned",
          "[file_search][file_search_volumes]") {
    // a Linux plan and a Windows plan, each unit one tree, pinned to the hash formula
    Mounts lin;
    lin.add("/", "ext4", "8:1").add("/home", "xfs", "8:2").add("/srv", "btrfs", "0:44", "/@srv");
    CHECK(build_plan(lin.table(), "/", Os::linux_os).units_hash == "6fc97467aab72146");
    Mounts win;
    win.add("/C:", "NTFS", "0:5", "\\?\\Volume{0f1e2d3c-1111-2222-3333-444455556666}\\")
        .add("/D:", "NTFS", "0:6", "\\?\\Volume{0f1e2d3c-1111-2222-3333-444455556677}\\", std::string(kNtfsEnumSource));
    CHECK(build_plan(win.table(), std::string(fsr::kAllVolumesRoot), Os::windows).units_hash == "29d7cb43ce381f29");

    // the same plan read through its trees: one tree per unit, in order
    const VolumePlan p = build_plan(lin.table(), "/", Os::linux_os);
    const auto flat = trees(p);
    REQUIRE(flat.size() == p.units.size());
    for (std::size_t i = 0; i < flat.size(); ++i)
        CHECK(flat[i] == &p.units[i]);
    CHECK(tree_count(p.units) == p.units.size());
}

TEST_CASE("file_search volumes: a unit's further trees are walked in order and each is in the units hash",
          "[file_search][file_search_volumes]") {
    Unit one = tree_of("/", "1:1");
    one.container = "3";
    Unit more_a = tree_of("/System/Volumes/Data", "1:5");
    more_a.container = "3";
    Unit more_b = tree_of("/System/Volumes/VM", "1:6");
    more_b.container = "3";
    Unit whole = one;
    whole.more = {more_a, more_b};

    VolumePlan p;
    p.valid = true;
    p.units = {whole, tree_of("/Volumes/x", "1:9")};
    const auto flat = trees(p);
    REQUIRE(flat.size() == 4);
    CHECK(flat[0]->mount_point == "/");
    CHECK(flat[1]->mount_point == "/System/Volumes/Data");
    CHECK(flat[2]->mount_point == "/System/Volumes/VM");
    CHECK(flat[3]->mount_point == "/Volumes/x");
    CHECK(tree_count(p.units) == 4);

    // every tree of a container shares the container's key; a tree of no container keys by its own identity
    CHECK(flat[0]->key() == flat[1]->key());
    CHECK(flat[1]->key() == flat[2]->key());
    CHECK(flat[2]->key() != flat[3]->key());
    CHECK(flat[3]->key() == flat[3]->label + '\x1f' + flat[3]->root_field + '\x1f' + flat[3]->fstype);

    // the hash covers the trees: dropping or adding one, or reordering them, moves it
    const std::string full = units_hash(p.units);
    VolumePlan fewer = p;
    fewer.units[0].more.pop_back();
    CHECK(units_hash(fewer.units) != full);
    VolumePlan swapped = p;
    std::swap(swapped.units[0].more[0], swapped.units[0].more[1]);
    CHECK(units_hash(swapped.units) != full);
    // and the same trees listed as units of their own hash as one unit's trees do: grouping is not searched content
    VolumePlan split;
    split.units = {one, more_a, more_b, tree_of("/Volumes/x", "1:9")};
    CHECK(units_hash(split.units) == full);
    CHECK(other_source_hash(p.units) != full); // every tree's source is flipped
}

TEST_CASE("file_search volumes: a firmlink prune is part of the tree's hash, in order and by count",
          "[file_search][file_search_volumes]") {
    const Unit plain = tree_of("/System/Volumes/Data", "1:5");
    Unit pruned = plain;
    pruned.firmlink_prune = {"/System/Volumes/Data/Users"};
    Unit more = plain;
    more.firmlink_prune = {"/System/Volumes/Data/Users", "/System/Volumes/Data/opt"};
    Unit reordered = plain;
    reordered.firmlink_prune = {"/System/Volumes/Data/opt", "/System/Volumes/Data/Users"};
    // one path more, a different path and a different order each move the hash; an empty prune adds nothing
    const std::string h0 = units_hash({plain});
    const std::string h1 = units_hash({pruned});
    const std::string h2 = units_hash({more});
    CHECK(h0 != h1);
    CHECK(h1 != h2);
    CHECK(h0 != h2);
    CHECK(units_hash({reordered}) != h2);
}

// ---- one unit per disk container ----

TEST_CASE("file_search volumes: the mounts of one APFS container are one unit of several trees, in mount-point order",
          "[file_search][file_search_volumes]") {
    // the boot container (disk3) with its sibling mounts, the other container (disk1) and an hfs image
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add("/System/Volumes/VM", "apfs", "1:6", "/", "/dev/disk3s6")
        .add("/System/Volumes/Preboot", "apfs", "1:2", "/", "/dev/disk3s2")
        .add("/System/Volumes/Update", "apfs", "1:4", "/", "/dev/disk3s4")
        .add("/System/Volumes/xarts", "apfs", "1:12", "/", "/dev/disk1s2")
        .add("/Volumes/img", "hfs", "1:20", "/", "/dev/disk5s1");
    const VolumePlan p = build_plan(m.table(), "/", Os::macos);
    REQUIRE(p.valid);
    REQUIRE(p.units.size() == 3);
    CHECK(p.units[0].mount_point == "/"); // the mount containing the root keeps its place and leads its container
    REQUIRE(p.units[0].more.size() == 3);
    CHECK(p.units[0].more[0].mount_point == "/System/Volumes/Preboot");
    CHECK(p.units[0].more[1].mount_point == "/System/Volumes/Update");
    CHECK(p.units[0].more[2].mount_point == "/System/Volumes/VM");
    CHECK(p.units[1].mount_point == "/System/Volumes/xarts"); // another container
    CHECK(p.units[1].more.empty());
    CHECK(p.units[2].mount_point == "/Volumes/img"); // not APFS: a unit of its own, keyed by its own identity
    CHECK(p.units[2].container.empty());
    CHECK(tree_count(p.units) == 6);
    CHECK(mount_points(p) == Strs{"/", "/System/Volumes/Preboot", "/System/Volumes/Update", "/System/Volumes/VM",
                                  "/System/Volumes/xarts", "/Volumes/img"});

    // each tree is walked from its own mount point, and prunes what lies below it
    CHECK(p.units[0].walk_root == "/");
    CHECK(p.units[0].more[1].walk_root == "/System/Volumes/Update");
    CHECK(p.units[0].prune == Strs{"/System/Volumes/Preboot", "/System/Volumes/Update", "/System/Volumes/VM",
                                   "/System/Volumes/xarts", "/Volumes/img"});
    // one key for the container, whichever tree a worker was abandoned in
    CHECK(p.units[0].key() == p.units[0].more[2].key());
    CHECK(p.units[0].key() != p.units[1].key());

    // a root below the system volume names one unit with the one tree that contains it
    const VolumePlan below = build_plan(m.table(), "/System/Volumes/Update/x", Os::macos);
    REQUIRE(below.units.size() == 1);
    CHECK(below.units[0].mount_point == "/System/Volumes/Update");
    CHECK(below.units[0].more.empty());

    // another OS never groups
    Mounts lin;
    lin.add("/", "ext4", "8:1").add("/data", "ext4", "8:2");
    for (const auto& u : build_plan(lin.table(), "/", Os::linux_os).units)
        CHECK(u.more.empty());
}

namespace {

/// `table` with the kernel's removable and do-not-browse marks set on the entry at `mount_point`.
yuzu::shared::MountTable marked(yuzu::shared::MountTable table, const std::string& mount_point, bool removable, bool hidden) {
    for (auto& e : table.entries)
        if (e.mount_point == mount_point) {
            e.removable = removable;
            e.hidden = hidden;
        }
    return table;
}

} // namespace

TEST_CASE("file_search volumes: a macOS volume that is not a fixed disk is refused, and the mount that holds the root never is",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add("/System/Volumes/VM", "apfs", "1:6", "/", "/dev/disk3s6")
        .add("/System/Volumes/xarts", "apfs", "1:12", "/", "/dev/disk1s2")
        .add("/Volumes/data2", "apfs", "1:13", "/", "/dev/disk7s1")
        .add("/Volumes/img", "apfs", "1:20", "/", "/dev/disk6s1");
    auto t = marked(m.table(), "/System/Volumes/VM", false, true);
    t = marked(std::move(t), "/System/Volumes/xarts", false, true);
    t = marked(std::move(t), "/Volumes/img", true, false);

    const VolumePlan p = build_plan(t, "/", Os::macos);
    REQUIRE(p.valid);
    // the hidden volume of the root's container is a tree of its unit, a browsable volume of another container is a
    // unit of its own, and the other two are refused rows that name why in their fstype column
    CHECK(mount_points(p) == Strs{"/", "/System/Volumes/VM", "/Volumes/data2"});
    REQUIRE(p.units.size() == 2);
    CHECK(reason_at(p, "/System/Volumes/xarts") == fsr::Reason::fstype_not_allowed);
    CHECK(refused_at(p, "/System/Volumes/xarts")->fstype == "nobrowse");
    CHECK(reason_at(p, "/Volumes/img") == fsr::Reason::fstype_not_allowed);
    CHECK(refused_at(p, "/Volumes/img")->fstype == "removable");
    CHECK(p.refused.size() == 2);
    CHECK(build_plan(t, std::string(fsr::kAllVolumesRoot), Os::macos).units_hash == p.units_hash);

    // a root named on a refused volume is searched: that mount is the one that holds it
    const VolumePlan on_image = build_plan(t, "/Volumes/img/work", Os::macos);
    REQUIRE(on_image.units.size() == 1);
    CHECK(on_image.units[0].mount_point == "/Volumes/img");
    CHECK(on_image.refused.empty());
    const VolumePlan on_hidden = build_plan(t, "/System/Volumes/xarts", Os::macos);
    REQUIRE(on_hidden.units.size() == 1);
    CHECK(on_hidden.units[0].mount_point == "/System/Volumes/xarts");

    // a hidden volume whose source does not name an APFS container belongs to no container the root holds
    Mounts odd;
    odd.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/Volumes/odd", "apfs", "1:2", "/", "odd-source");
    const VolumePlan o = build_plan(marked(odd.table(), "/Volumes/odd", false, true), "/", Os::macos);
    CHECK(mount_points(o) == Strs{"/"});
    CHECK(refused_at(o, "/Volumes/odd")->fstype == "nobrowse");

    // the hidden-volume refusal is about APFS containers: a hidden volume of another type is not one of them
    Mounts hfs;
    hfs.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/Volumes/hfs", "hfs", "1:3", "/", "/dev/disk9s1");
    const VolumePlan h = build_plan(marked(hfs.table(), "/Volumes/hfs", false, true), "/", Os::macos);
    CHECK(mount_points(h) == Strs{"/", "/Volumes/hfs"});
    CHECK(h.refused.empty());

    // another OS reads neither mark
    Mounts lin;
    lin.add("/", "ext4", "8:1").add("/data", "ext4", "8:2");
    const VolumePlan l = build_plan(marked(marked(lin.table(), "/data", true, true), "/", false, true), "/", Os::linux_os);
    CHECK(mount_points(l) == Strs{"/", "/data"});
}

TEST_CASE("file_search volumes: the volume cap counts trees, so a container does not hide extra volumes behind itself",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1");
    for (int i = 0; i < static_cast<int>(fsr::kMaxVolumes) + 5; ++i)
        m.add("/Volumes/v" + std::to_string(1000 + i), "apfs", "2:" + std::to_string(i), "/",
              "/dev/disk3s" + std::to_string(10 + i));
    const VolumePlan p = build_plan(m.table(), "/", Os::macos);
    REQUIRE(p.valid);
    CHECK(tree_count(p.units) == fsr::kMaxVolumes);
    CHECK(p.units.size() == 1); // all one container
    CHECK(p.volumes_dropped == 6); // the mounts over the cap are counted, each a tree
}

// ---- the all-volumes root ----

TEST_CASE("file_search volumes: the all-volumes root plans on Linux and macOS exactly as the root `/`",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/data", "xfs", "8:3").add("/proc", "proc", "0:5", "/", "proc").add("/mnt/nfs", "nfs4", "0:40");
    for (const Os os : {Os::linux_os, Os::macos}) {
        const VolumePlan all = build_plan(m.table(), std::string(fsr::kAllVolumesRoot), os);
        const VolumePlan slash = build_plan(m.table(), "/", os);
        REQUIRE(all.valid);
        CHECK(mount_points(all) == mount_points(slash));
        CHECK(all.units[0].walk_root == "/");
        CHECK(all.units_hash == slash.units_hash);
        CHECK(all.refused_hash == slash.refused_hash);
        CHECK(all.refused.size() == slash.refused.size());
    }
    Mounts none;
    none.add("/data", "xfs", "8:3");
    CHECK_FALSE(build_plan(none.table(), std::string(fsr::kAllVolumesRoot), Os::linux_os).valid);
}

TEST_CASE("file_search volumes: on Windows every listed volume is a unit walked from its own mount point",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/Volume{0f1e2d3c-1111-2222-3333-44445555aaaa}", "NTFS", "0:9").add("/D:", "NTFS", "0:8").add("/C:", "NTFS", "0:7")
        .add("/E:", "removable", "0:10");
    const VolumePlan p = build_plan(m.table(), std::string(fsr::kAllVolumesRoot), Os::windows);
    REQUIRE(p.valid);
    CHECK(mount_points(p) == Strs{"/C:", "/D:", "/Volume{0f1e2d3c-1111-2222-3333-44445555aaaa}"});
    for (const auto& u : p.units) {
        CHECK(u.walk_root == u.mount_point); // no mount contains the root: each volume is its own root
        CHECK(u.prune.empty());
    }
    CHECK(reason_at(p, "/E:") == fsr::Reason::fstype_not_allowed);

    // a table with no volume does not describe the search
    const Mounts empty;
    CHECK_FALSE(build_plan(empty.table(), std::string(fsr::kAllVolumesRoot), Os::windows).valid);
}

TEST_CASE("file_search volumes: past kMaxVolumes an all-volumes plan keeps units before refused rows",
          "[file_search][file_search_volumes]") {
    const auto volume = [](int i) { return "/Volume{" + std::string(i < 10 ? "0" : "") + std::to_string(i) + "}"; };
    Mounts many;
    for (int i = 0; i < 70; ++i)
        many.add(volume(i), "NTFS", "0:" + std::to_string(100 + i));
    many.add("/X:", "removable", "0:300").add("/Y:", "cdrom", "0:301");
    const VolumePlan a = build_plan(many.table(), std::string(fsr::kAllVolumesRoot), Os::windows);
    CHECK(a.units.size() == kMaxVolumes);
    CHECK(a.refused.empty());
    CHECK(a.volumes_dropped == 70 - kMaxVolumes + 2); // the dropped units and both refused rows are counted

    Mounts fewer;
    for (int i = 0; i < 60; ++i)
        fewer.add(volume(i), "NTFS", "0:" + std::to_string(100 + i));
    for (int i = 0; i < 10; ++i)
        fewer.add("/R" + std::to_string(i) + ":", "removable", "0:" + std::to_string(300 + i));
    const VolumePlan b = build_plan(fewer.table(), std::string(fsr::kAllVolumesRoot), Os::windows);
    CHECK(b.units.size() == 60);
    CHECK(b.refused.size() == kMaxVolumes - 60);
    CHECK(b.volumes_dropped == 10 - (kMaxVolumes - 60));
}

TEST_CASE("file_search volumes: the keep rule reads the mounts in scope, every mount for the all-volumes root and every network mount",
          "[file_search][file_search_volumes]") {
    Mounts m;
    m.add("/", "ext4", "8:1").add("/home", "ext4", "8:2").add("/home2", "ext4", "8:3").add("/srv/nfs", "nfs4", "0:40")
        .add("/proc", "proc", "0:5", "/", "proc");
    const auto kept = [&](std::string_view root) {
        Strs out;
        for (const auto& e : m.table().entries)
            if (fsr::kept_for_plan(e, root, fsr::Os::linux_os))
                out.push_back(e.mount_point);
        return out;
    };
    // at or under the root, or containing it, on a component boundary; the network mount is kept wherever it is
    CHECK(kept("/home") == Strs{"/", "/home", "/srv/nfs"});
    CHECK(kept("/home/user") == Strs{"/", "/home", "/srv/nfs"});
    CHECK(kept("/srv") == Strs{"/", "/srv/nfs"});
    CHECK(kept("/") == Strs{"/", "/home", "/home2", "/srv/nfs", "/proc"});
    CHECK(kept(fsr::kAllVolumesRoot) == Strs{"/", "/home", "/home2", "/srv/nfs", "/proc"});
    // a network mount kept out of scope never changes the plan of a root it does not touch
    CHECK(mount_points(build_plan(m.table(), "/home", Os::linux_os)) == Strs{"/home"});
}

TEST_CASE("file_search volumes: an unlisted fuse mount is kept out of scope, so an overlay root resting on it refuses a path root's mounts",
          "[file_search][file_search_volumes]") {
    Mounts m;
    add_overlay(m, "/", "rw,lowerdir=/mnt/f/lower,upperdir=/u,workdir=/w");
    m.add("/home", "ext4", "8:2").add("/mnt/f", "fuse.unlisted", "0:60");
    const auto kept = [&](std::string_view root) {
        Strs out;
        for (const auto& e : m.table().entries)
            if (fsr::kept_for_plan(e, root, fsr::Os::linux_os))
                out.push_back(e.mount_point);
        return out;
    };
    CHECK(kept("/home") == Strs{"/", "/home", "/mnt/f"});
    // the planner is fed the kept table, as the shell feeds it: the overlay judgement sees the fuse mount, the root
    // rests on it, so /home is refused behind it
    auto filtered = m.table();
    std::erase_if(filtered.entries, [](const auto& e) { return !fsr::kept_for_plan(e, "/home", fsr::Os::linux_os); });
    const VolumePlan plan = build_plan(filtered, "/home", Os::linux_os);
    CHECK(plan.units.empty());
}

TEST_CASE("file_search volumes: a network share listed only under the Data volume is pruned from the root unit by its root-relative spelling",
          "[file_search][file_search_volumes][firmlinks]") {
    Mounts m = boot_container();
    m.add("/System/Volumes/Data/home", "nfs4", "9:9", "/", "server:/home");
    const VolumePlan p = build_plan(with_firmlinks(m, {kLinks[1], kLinks[2]}), "/", Os::macos);
    REQUIRE(p.valid);
    const Unit& root = unit_at(p, "/");
    CHECK(std::ranges::find(root.prune, "/home") != root.prune.end());
}

TEST_CASE("file_search volumes: a root above, at or below a share is judged by both spellings of the share on macOS",
          "[file_search][file_search_volumes][firmlinks]") {
    const std::string data = "/System/Volumes/Data";
    // the last one spells the Data volume in another case
    for (const std::string listed : {std::string{"/usr/local"}, data + "/usr/local", std::string{"/system/volumes/data/usr/local"}}) {
        Mounts m = boot_container();
        m.add(listed, "nfs4", "9:9", "/", "server:/share");
        const auto probed = yuzu::shared::probeable_firmlinks(kLinks, fsr::firmlink_probe_mounts(m.table()).pairs);
        CHECK(std::ranges::none_of(probed, [](const Firmlink& l) { return l.system == "/usr/local"; }));
        const auto table = with_firmlinks(m, probed);
        for (const std::string& spelling : {std::string{}, data}) {
            CAPTURE(listed, spelling);
            const VolumePlan above = build_plan(table, spelling + "/usr", Os::macos);
            REQUIRE(above.units.size() == 1);
            const Unit& u = above.units[0];
            CHECK(std::ranges::find(u.prune, spelling + "/usr/local") != u.prune.end());
            CHECK(std::ranges::any_of(u.network, [&](const std::string& n) {
                return fsr::detail::plan_spelling(Os::macos, n) == fsr::detail::plan_spelling(Os::macos, spelling + "/usr/local");
            }));
            for (const char* rest : {"/usr/local", "/usr/local/sub"}) {
                CAPTURE(rest);
                const VolumePlan p = build_plan(table, spelling + rest, Os::macos);
                REQUIRE(p.valid);
                CHECK(p.units.empty()); // no walk starts on the share
                REQUIRE_FALSE(p.refused.empty());
                for (const Refused& r : p.refused)
                    CHECK((r.reason == fsr::Reason::network_mount || r.reason == fsr::Reason::behind_network_mount));
            }
        }
    }
}

TEST_CASE("file_search volumes: a local mount on the system side of a firmlink keeps its pair and the Data tree skips it",
          "[file_search][file_search_volumes][firmlinks]") {
    const std::string data = "/System/Volumes/Data";
    Mounts m = boot_container();
    m.add("/Users", "apfs", "9:9", "/", "/dev/disk9s1").add("/Applications", "exfat", "9:8", "/", "/dev/disk8s1");
    const auto probe = fsr::firmlink_probe_for("/", m.table());
    REQUIRE(probe.has_value());
    CHECK(std::ranges::count(probe->mounts, "/Users") == 1); // the list guard judges every mount
    CHECK(std::ranges::count(probe->pairs, "/Users") == 0);
    CHECK(std::ranges::count(probe->pairs, "/Applications") == 1); // a type no search enters is never looked up
    CHECK(std::ranges::count(probe->pairs, data) == 1);
    // a reader that finds every pair it is asked about to be one directory
    const auto verified = yuzu::shared::probeable_firmlinks(kLinks, probe->pairs);
    CHECK(verified.size() == 2);
    const VolumePlan p = build_plan(with_firmlinks(m, verified), "/", Os::macos);
    CHECK(std::ranges::count(unit_at(p, data).prune, data + "/Users") == 1);
    CHECK(unit_at(p, "/Users").walk_root == "/Users");
}

TEST_CASE("file_search volumes: the firmlink read is given both spellings of every share",
          "[file_search][file_search_volumes][firmlinks]") {
    // a share over the list's directory, listed only under the Data volume
    Mounts m = boot_container();
    m.add("/System/Volumes/Data/usr/share", "nfs4", "9:9", "/", "server:/share");
    const Strs probe = fsr::firmlink_probe_mounts(m.table()).mounts;
    CHECK(std::ranges::find(probe, "/usr/share") != probe.end());
    CHECK(std::ranges::find(probe, "/System/Volumes/Data/usr/share") != probe.end());
    CHECK_FALSE(yuzu::shared::firmlink_list_on_root(probe, &yuzu::shared::macos_mount_spelling));
}

#if !defined(_WIN32)
TEST_CASE("file_search volumes: an overlay over NFS that an overlay root rests on survives the production keep rule",
          "[file_search][file_search_volumes][overlay]") {
    Mounts m;
    add_overlay(m, "/", "rw,lowerdir=/var/c/merged/lower,upperdir=/u,workdir=/w");
    m.add("/home", "ext4", "8:2");
    add_overlay(m, "/var/c/merged", "rw,lowerdir=/mnt/nfs/lower,upperdir=/u2,workdir=/w2", "0:41");
    m.add("/mnt/nfs", "nfs4", "0:60", "/", "srv:/e");
    for (const std::string root : {std::string{"/"}, std::string{"/home"}}) {
        CAPTURE(root);
        const auto table = read_kept(m, root, Os::linux_os);
        REQUIRE(table);
        const VolumePlan p = build_plan(*table, root, Os::linux_os);
        REQUIRE(p.valid);
        CHECK(p.units.empty());
        CHECK(reason_at(p, root) ==
              (root == "/" ? fsr::Reason::network_mount : fsr::Reason::behind_network_mount));
    }
}
#endif

#if !defined(_WIN32)
TEST_CASE("file_search volumes: a share covered by a local mount still makes the overlay resting on it network",
          "[file_search][file_search_volumes][overlay]") {
    Mounts m;
    add_overlay(m, "/", "rw,lowerdir=/mnt/n/lower,upperdir=/u,workdir=/w");
    m.add("/home", "ext4", "8:2").add("/mnt/n", "nfs4", "0:60", "/", "srv:/e").add("/mnt/n", "ext4", "8:3");
    // `/` keeps the covering entry (it replaces the share's); `/home` refuses it (the share's entry is removed)
    for (const std::string root : {std::string{"/"}, std::string{"/home"}}) {
        CAPTURE(root);
        const auto table = read_kept(m, root, Os::linux_os);
        REQUIRE(table);
        const VolumePlan p = build_plan(*table, root, Os::linux_os);
        REQUIRE(p.valid);
        CHECK(p.units.empty());
        using fsr::Reason;
        const auto expected = root == "/"
                                  ? std::vector<std::pair<std::string, Reason>>{{"/", Reason::network_mount},
                                                                                {"/home", Reason::behind_network_mount},
                                                                                {"/mnt/n", Reason::behind_network_mount}}
                                  : std::vector<std::pair<std::string, Reason>>{{"/home", Reason::behind_network_mount}};
        CHECK(rows_of(p) == expected);
    }
}
#endif

#if !defined(_WIN32)
TEST_CASE("file_search volumes: an overlay layer on a local disk mounted over an autofs trigger stays local",
          "[file_search][file_search_volumes][overlay]") {
    Mounts m;
    add_overlay(m, "/", "rw,lowerdir=/mnt/a/lower,upperdir=/u,workdir=/w");
    m.add("/mnt/a", "autofs", "0:60", "/", "auto.map").add("/mnt/a", "ext4", "8:3");
    const auto table = read_kept(m, "/", Os::linux_os);
    REQUIRE(table);
    const VolumePlan p = build_plan(*table, "/", Os::linux_os);
    REQUIRE(p.valid);
    CHECK(mount_points(p) == Strs{"/", "/mnt/a"});
    CHECK(p.refused.empty());
}
#endif

#if !defined(_WIN32)
TEST_CASE("file_search volumes: an overlay layer below a mount point where an overlay was covered is not local",
          "[file_search][file_search_volumes][overlay]") {
    using fsr::Reason;
    Mounts m;
    add_overlay(m, "/", "rw,lowerdir=/mnt/o/lower,upperdir=/u,workdir=/w");
    m.add("/home", "ext4", "8:2");
    add_overlay(m, "/mnt/o", kLocalLayers, "0:42");
    m.add("/mnt/o", "ext4", "8:3");
    // `/` keeps the covering entry; `/home` refuses it
    for (const std::string root : {std::string{"/"}, std::string{"/home"}}) {
        CAPTURE(root);
        const auto table = read_kept(m, root, Os::linux_os);
        REQUIRE(table);
        const VolumePlan p = build_plan(*table, root, Os::linux_os);
        REQUIRE(p.valid);
        CHECK(p.units.empty());
        CHECK(reason_at(p, root) == (root == "/" ? Reason::network_mount : Reason::behind_network_mount));
    }
}
#endif

TEST_CASE("file_search volumes: a named Data root has a row for a refused volume mounted on a firmlinked directory",
          "[file_search][file_search_volumes][firmlinks]") {
    Mounts m = boot_container();
    m.add("/usr/local/disk", "exfat", "9:9", "/", "/dev/disk9s1");
    CHECK(fsr::plan_reads_firmlinks("/system/volumes/data/usr"));
    CHECK_FALSE(fsr::plan_reads_firmlinks("/usr"));
    for (const std::string root : {std::string{"/System/Volumes/Data"}, std::string{"/System/Volumes/Data/usr"}}) {
        CAPTURE(root);
        auto table = with_firmlinks(m, kLinks);
        std::erase_if(table.entries, [&](const auto& e) { return !fsr::kept_for_plan(e, root, Os::macos); });
        const VolumePlan p = build_plan(table, root, Os::macos);
        REQUIRE(p.valid);
        CHECK(reason_at(p, "/usr/local/disk") == fsr::Reason::fstype_not_allowed);
        const Unit& data = unit_at(p, "/System/Volumes/Data");
        CHECK(std::ranges::find(data.prune, "/System/Volumes/Data/usr/local/disk") != data.prune.end());
    }
    // at or below the volume, spelled through the Data volume: refused as it is when named as listed
    // the table as the reader keeps it, with every firmlink pair verified, with the volume's own pair not verified
    // and with none
    for (const char* rest : {"/usr/local/disk", "/usr/local/disk/sub"}) {
        const std::string root = std::string{"/System/Volumes/Data"} + rest;
        for (const auto& table_as_read : {with_firmlinks(m, kLinks), with_firmlinks(m, {{"/Users", "Users"}}), m.table()}) {
            CAPTURE(rest, table_as_read.firmlinks.has_value());
            auto table = table_as_read;
            std::erase_if(table.entries, [&](const auto& e) { return !fsr::kept_for_plan(e, root, Os::macos); });
            const VolumePlan p = build_plan(table, root, Os::macos);
            CHECK(p.units.empty());
            CHECK(reason_at(p, "/usr/local/disk") == fsr::Reason::fstype_not_allowed);
        }
    }
}

TEST_CASE("file_search volumes: a root below nested refused volumes on the Data volume is refused by the innermost",
          "[file_search][file_search_volumes][firmlinks]") {
    const std::string root = "/System/Volumes/Data/mnt/outer/inner/sub";
    for (const bool inner_first : {false, true}) {
        CAPTURE(inner_first);
        Mounts m = boot_container();
        m.add(inner_first ? "/mnt/outer/inner" : "/mnt/outer", "exfat", "9:8", "/", "/dev/disk8s1")
            .add(inner_first ? "/mnt/outer" : "/mnt/outer/inner", "exfat", "9:9", "/", "/dev/disk9s1");
        for (const auto& table : tables_of(m, root, Os::macos)) {
            const VolumePlan p = build_plan(table, root, Os::macos);
            CHECK(p.units.empty());
            CHECK(rows_of(p) == std::vector<std::pair<std::string, fsr::Reason>>{
                                    {"/mnt/outer/inner", fsr::Reason::fstype_not_allowed}});
        }
    }
}

TEST_CASE("file_search volumes: a skipped other spelling that the share's row does not stand for is a gap where it is listed",
          "[file_search][file_search_volumes][firmlinks]") {
    const std::string data = "/System/Volumes/Data";
    Mounts m = boot_container();
    m.add("/mnt/share", "smbfs", "9:8", "/", "//host/share").add("/Users/jsmith/share", "nfs4", "9:9", "/", "srv:/e");
    const VolumePlan p = build_plan(with_firmlinks(m, kLinks), "/", Os::macos);
    REQUIRE(p.valid);
    // /mnt is on no firmlink: the Data volume's mnt/share may be its own directory, and it is not searched. The walk
    // names it where it lists it, so the plan states no row for a spelling that may name nothing
    CHECK(refused_at(p, data + "/mnt/share") == nullptr);
    CHECK(std::ranges::count(unit_at(p, data).respelled, data + "/mnt/share") == 1);
    CHECK(refused_at(p, data + "/Users/jsmith/share") == nullptr); // one directory with /Users/jsmith/share, which has its row
    CHECK(std::ranges::count(unit_at(p, data).respelled, data + "/Users/jsmith/share") == 0);
    // a share listed outside the root: the root-relative spelling the root unit skips is named
    Mounts listed = boot_container();
    listed.add(data + "/Users/jsmith/share", "nfs4", "9:9", "/", "srv:/e");
    const VolumePlan users = build_plan(with_firmlinks(listed, kLinks), "/Users", Os::macos);
    REQUIRE(users.valid);
    CHECK(refused_at(users, "/Users/jsmith/share") == nullptr);
    CHECK(std::ranges::count(unit_at(users, "/").respelled, "/Users/jsmith/share") == 1);
}

TEST_CASE("file_search volumes: the rows added for re-spelled entries take only the room the cap leaves",
          "[file_search][file_search_volumes]") {
    // shares under a local volume's root-relative path: each has its own row and an entry in that volume's tree
    const auto table_of = [](std::size_t shares) {
        Mounts m;
        m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
            .add("/System/Volumes/Data/mnt", "apfs", "9:9", "/", "/dev/disk9s1");
        for (std::size_t i = 0; i < shares; ++i)
            m.add("/mnt/x" + std::to_string(i), "nfs4", "0:" + std::to_string(100 + i), "/", "server:/x");
        return m.table();
    };
    const VolumePlan room = build_plan(table_of(40), "/", Os::macos);
    REQUIRE(room.valid);
    REQUIRE(room.refused.size() == 40);
    const auto partly = fsr::refused_with_respelled(room);
    CHECK(tree_count(room.units) + partly.rows.size() == kMaxVolumes);
    CHECK(partly.volumes_dropped == tree_count(room.units) + 40 + 40 - kMaxVolumes);
    CHECK(partly.rows.back().mount_point.starts_with("/System/Volumes/Data/mnt/x"));
    // a plan the cap already cut has no room: a share whose own row was dropped gets none either, and each is counted
    const VolumePlan capped = build_plan(table_of(70), "/", Os::macos);
    REQUIRE(capped.volumes_dropped == tree_count(capped.units) + 70 - kMaxVolumes);
    const auto none = fsr::refused_with_respelled(capped);
    CHECK(none.rows.size() == capped.refused.size());
    CHECK(none.volumes_dropped == capped.volumes_dropped + 70);
}

#if !defined(_WIN32)
TEST_CASE("file_search volumes: under the production keep rule a local mount over a kept share removes its entry",
          "[file_search][file_search_volumes]") {
    // the share is kept out of scope because it is a share; the tmpfs mounted over it is not kept, so it uncovers
    // nothing and the share's entry goes (keep_mounts's removal)
    Mounts m;
    m.add("/", "ext4", "8:1").add("/mnt/a", "nfs4", "0:40").add("/mnt/a", "tmpfs", "0:41", "/", "tmpfs");
    yuzu::shared::fs_walk::KeptMounts kept;
    REQUIRE(yuzu::shared::fs_walk::keep_mounts(
        kept, m.table(), [](const auto& e) { return fsr::kept_for_plan(e, "/home", fsr::Os::linux_os); }, 16));
    REQUIRE(kept.table.entries.size() == 1);
    CHECK(kept.table.entries[0].mount_point == "/");
}
#endif

TEST_CASE("file_search volumes: a mount below a root typed in another case is pruned as the walk spells it",
          "[file_search][file_search_volumes]") {
    Mounts m = boot_container();
    m.add("/Users/Shared/usb", "exfat", "9:9", "/", "/dev/disk9s1").add("/Users/Shared/disk", "apfs", "9:8", "/", "/dev/disk8s1");
    const VolumePlan p = build_plan(m.table(), "/users/shared", Os::macos);
    REQUIRE(p.valid);
    CHECK(reason_at(p, "/Users/Shared/usb") == fsr::Reason::fstype_not_allowed);
    const Unit& named = unit_at(p, "/");
    CHECK(named.walk_root == "/users/shared");
    CHECK(named.prune == Strs{"/users/shared/disk", "/users/shared/usb"});
    CHECK(named.respelled == named.prune);
}

TEST_CASE("file_search volumes: a tree walked from the table's own spelling is not respelled",
          "[file_search][file_search_volumes]") {
    // NAS/disk lies under the mount at nas only when case is folded: a case-sensitive volume also has nas/disk
    Mounts m = boot_container();
    m.add("/Users/Shared/nas", "apfs", "9:8", "/", "/dev/disk8s1").add("/Users/Shared/NAS/disk", "apfs", "9:9", "/", "/dev/disk9s1");
    const VolumePlan p = build_plan(m.table(), "/", Os::macos);
    REQUIRE(p.valid);
    const Unit& named = unit_at(p, "/Users/Shared/nas");
    CHECK(std::ranges::find(named.prune, "/Users/Shared/nas/disk") == named.prune.end());
    CHECK(named.respelled.empty());
}
