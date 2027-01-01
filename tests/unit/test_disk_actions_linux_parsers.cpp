// Pure layer of the Linux disk_actions `volumes`, `partitions` and `topology` legs
// (disk_actions_linux_parsers.hpp). No OS call: the snapshot is built from fixture text and plain
// structs. The layout is a generic virtual machine (one system disk, one data disk); no LVM, md or
// multipath capture exists, so those inputs are constructed from the documented sysfs shapes.

#include <catch2/catch_test_macros.hpp>

#include "disk_actions_linux_parsers.hpp"

#include "mount_table_fixtures.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ll = yuzu::disk_actions::linuxleg;
namespace dp = yuzu::disk_actions::partitions;

namespace {

ll::Attr ok(std::string text) { return {ll::Read::ok, std::move(text)}; }
ll::Attr unread() { return {ll::Read::unread, {}}; }
ll::Attr absent() { return {ll::Read::absent, {}}; }

ll::BlockDev disk(const char* name, const char* devno, const char* sectors) {
    ll::BlockDev d;
    d.name = name;
    d.dev = ok(std::string{devno} + "\n");
    d.size = ok(std::string{sectors} + "\n");
    d.slaves_read = ll::Read::ok;
    return d;
}

ll::BlockDev part(const char* name, const char* devno, const char* sectors, const char* number,
                  const char* parent) {
    ll::BlockDev d = disk(name, devno, sectors);
    d.partition = ok(number);
    d.parent = ok(parent);
    return d;
}

ll::BlockDev dm(const char* name, const char* devno, const char* sectors, const char* dm_name,
                const std::string& dm_uuid, std::vector<std::string> slaves) {
    ll::BlockDev d = disk(name, devno, sectors);
    d.dm_name = ok(dm_name);
    d.dm_uuid = ok(dm_uuid);
    d.slaves = std::move(slaves);
    return d;
}

constexpr const char* kMountinfo =
    "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
    "23 22 8:2 / /data rw,relatime - xfs /dev/sda2 rw\n"
    "24 22 0:21 / /proc rw - proc proc rw\n"
    "25 22 0:30 / /srv rw - nfs4 nas:/export rw\n"
    "26 22 7:0 / /snap/core rw - squashfs /dev/loop0 ro\n";

ll::Snapshot plain() {
    ll::Snapshot s;
    s.mounts = yuzu::shared::mount_entries(kMountinfo);
    s.devs = {disk("sda", "8:0", "20971520"), part("sda1", "8:1", "2048", "1", "sda"),
              part("sda2", "8:2", "4096", "2", "sda"), disk("loop0", "7:0", "128")};
    return s;
}

std::vector<std::string> cols(const std::string& row) {
    std::vector<std::string> out{std::string{}};
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            out.back() += "\\|";
            ++i;
        } else if (row[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += row[i];
        }
    }
    return out;
}

bool has_token(const dp::Report& r, const std::string& t) {
    return r.reason.find(t) != std::string::npos;
}

/// A reader over fixture text: no file, directory or link is opened. A read with no entry is
/// `missing`; a listing with no entry is `absent`.
struct FakeReader {
    std::map<std::string, ll::RawRead> files; ///< "<name>/<rel>"
    std::map<std::string, ll::RawRead> links; ///< "<name>"
    std::map<std::string, ll::Listing> slave_lists;
    std::optional<yuzu::shared::MountTable> mount_table{yuzu::shared::MountTable{}};
    ll::Listing block_list{ll::Read::ok, {}, false};

    std::optional<yuzu::shared::MountTable> mounts() const { return mount_table; }
    ll::Listing blocks(std::size_t limit) const {
        ll::Listing out = block_list;
        if (out.names.size() > limit)
            out.names.resize(limit);
        return out;
    }
    ll::RawRead attr(const std::string& name, std::string_view rel) const {
        const auto it = files.find(name + "/" + std::string{rel});
        return it == files.end() ? ll::RawRead{} : it->second;
    }
    ll::RawRead link(const std::string& name) const {
        const auto it = links.find(name);
        return it == links.end() ? ll::RawRead{} : it->second;
    }
    ll::Listing slaves(const std::string& name, std::size_t limit) const {
        const auto it = slave_lists.find(name);
        if (it == slave_lists.end())
            return {};
        ll::Listing out = it->second;
        if (out.names.size() > limit)
            out.names.resize(limit);
        return out;
    }

    void put(const std::string& key, std::string text) {
        files[key] = {ll::RawRead::Kind::ok, std::move(text)};
    }
    void put_kind(const std::string& key, ll::RawRead::Kind kind) { files[key] = {kind, {}}; }
    void add_disk(const std::string& name, const char* devno, const char* sectors) {
        put(name + "/dev", std::string{devno} + "\n");
        put(name + "/size", std::string{sectors} + "\n");
    }
    void add_part(const std::string& name, const char* devno, const char* sectors, const char* number,
                  const std::string& disk) {
        add_disk(name, devno, sectors);
        put(name + "/partition", std::string{number} + "\n");
        links[name] = {ll::RawRead::Kind::ok, "../../devices/pci0000:00/block/" + disk + "/" + name};
    }
};

std::vector<std::string> numbered(const char* prefix, std::size_t n) {
    std::vector<std::string> out;
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(prefix + std::to_string(i));
    return out;
}

} // namespace

TEST_CASE("linux volumes: a plain disk with two mounted partitions gives two rows",
          "[disk_actions_linux]") {
    const auto rep = ll::build_volumes(plain());
    REQUIRE(rep.data_rows.size() == 2);
    CHECK(rep.level == dp::Level::Ok);
    CHECK(rep.reason.empty());
    CHECK(rep.data_rows[0] == "volume|sda1|/|sda|ext4|1048576|sysfs");
    CHECK(rep.data_rows[1] == "volume|sda2|/data|sda|xfs|2097152|sysfs");
}

TEST_CASE("linux volumes: one device mounted at several points gives one row",
          "[disk_actions_linux]") {
    auto s = plain();
    s.mounts = yuzu::shared::mount_entries(
        "22 1 8:1 / /b rw - ext4 /dev/sda1 rw\n23 1 8:1 /x /a rw - ext4 /dev/sda1 rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(cols(rep.data_rows[0])[2] == "/a,/b");
}

TEST_CASE("linux volumes: a logical volume resolves through slaves to its whole disks",
          "[disk_actions_linux]") {
    auto s = plain();
    s.devs.push_back(part("sdb1", "8:17", "2048", "1", "sdb"));
    s.devs.push_back(disk("sdb", "8:16", "2048"));
    s.devs.push_back(dm("dm-0", "253:0", "4096", "vg0-root",
                        "LVM-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        {"sda2", "sdb1"}));
    s.mounts = yuzu::shared::mount_entries("30 1 253:0 / /lv rw - ext4 /dev/mapper/vg0-root rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "volume|dm-0|/lv|sda,sdb|ext4|2097152|sysfs");
    CHECK(rep.level == dp::Level::Ok);
}

TEST_CASE("linux volumes: an anonymous device number resolves by the /dev source basename",
          "[disk_actions_linux]") {
    auto s = plain();
    s.devs.push_back(dm("dm-0", "253:0", "4096", "vg0-root", "x", {"sda2"}));
    s.mounts = yuzu::shared::mount_entries(
        "30 1 0:40 /sub /data rw - btrfs /dev/sda1 rw\n31 1 0:41 / /lv rw - btrfs /dev/mapper/vg0-root rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 2);
    CHECK(rep.data_rows[0].rfind("volume|dm-0|/lv|sda|btrfs|", 0) == 0);
    CHECK(rep.data_rows[1].rfind("volume|sda1|/data|sda|btrfs|", 0) == 0);
}

TEST_CASE("linux volumes: network, pseudo and loop-backed entries produce no row",
          "[disk_actions_linux]") {
    auto s = plain();
    s.mounts = yuzu::shared::mount_entries(
        "24 1 0:21 / /proc rw - proc proc rw\n25 1 0:30 / /srv rw - nfs4 nas:/export rw\n"
        "26 1 7:0 / /snap/core rw - squashfs /dev/loop0 ro\n");
    const auto rep = ll::build_volumes(s);
    CHECK(rep.data_rows.empty());
    CHECK(rep.level == dp::Level::Ok);
}

TEST_CASE("linux volumes: a zfs entry sets constrained with zfs_unlisted", "[disk_actions_linux]") {
    auto s = plain();
    s.mounts = yuzu::shared::mount_entries("30 1 0:50 / /tank rw - zfs tank rw\n");
    const auto rep = ll::build_volumes(s);
    CHECK(rep.level == dp::Level::Constrained);
    CHECK(rep.reason == "linux:volumes:zfs_unlisted");
}

TEST_CASE("linux volumes: malformed mountinfo gives unavailable with no rows",
          "[disk_actions_linux]") {
    auto s = plain();
    s.mounts = yuzu::shared::mount_entries("this is not a mount line\n");
    const auto rep = ll::build_volumes(s);
    CHECK(rep.level == dp::Level::Unavailable);
    CHECK(rep.reason == "linux:volumes:mountinfo_unread");
    CHECK(rep.data_rows.empty());
}

TEST_CASE("linux: an unreadable source gives unavailable for each action", "[disk_actions_linux]") {
    auto s = plain();
    s.mountinfo_unread = true;
    CHECK(ll::build_partitions(s).level == dp::Level::Unavailable);
    CHECK(ll::build_topology(s).level == dp::Level::Ok); // topology does not use the mount table
    s.sysfs_unread = true;
    const auto rep = ll::build_topology(s);
    CHECK(rep.level == dp::Level::Unavailable);
    CHECK(rep.reason == "linux:topology:sysfs_unread");
    CHECK(rep.status_row == "status|topology|unsupported|linux:topology:sysfs_unread");
}

TEST_CASE("linux partitions: status row first, mounted and unmounted partitions",
          "[disk_actions_linux]") {
    auto s = plain();
    s.devs.push_back(part("sda3", "8:3", "100", "3", "sda"));
    const auto rep = ll::build_partitions(s);
    CHECK(rep.status_row == "status|partitions|supported|-");
    REQUIRE(rep.data_rows.size() == 3);
    CHECK(rep.data_rows[0] == "partition|sda|sda1|1048576|ext4|/|sysfs");
    CHECK(rep.data_rows[1] == "partition|sda|sda2|2097152|xfs|/data|sysfs");
    CHECK(rep.data_rows[2] == "partition|sda|sda3|51200|-|-|sysfs");
}

TEST_CASE("linux partitions: an empty block list on a readable host is supported with no rows",
          "[disk_actions_linux]") {
    ll::Snapshot s;
    const auto rep = ll::build_partitions(s);
    CHECK(rep.level == dp::Level::Ok);
    CHECK(rep.data_rows.empty());
}

TEST_CASE("linux topology: LVM uuids give lvm_lv rows and one lvm_vg per group",
          "[disk_actions_linux]") {
    ll::Snapshot s = plain();
    const std::string vg = "VGVGVGVGVGVGVGVGVGVGVGVGVGVGVGVG";
    s.devs.push_back(dm("dm-0", "253:0", "4096", "my--vg-root", "LVM-" + vg + "LV1LV1LV1LV1LV1LV1LV1LV1LV1LV1LV", {"sda1"}));
    s.devs.push_back(dm("dm-1", "253:1", "4096", "my--vg-swap", "LVM-" + vg + "LV2LV2LV2LV2LV2LV2LV2LV2LV2LV2LV", {"sda2"}));
    s.devs.push_back(dm("dm-2", "253:2", "4096", "x", "CRYPT-LUKS2-abc-x", {"sda"}));
    const auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 3);
    CHECK(rep.data_rows[0] == "topology|lvm_lv|root|LV1LV1LV1LV1LV1LV1LV1LV1LV1LV1LV|sda1|vg=my-vg");
    CHECK(rep.data_rows[1] == "topology|lvm_lv|swap|LV2LV2LV2LV2LV2LV2LV2LV2LV2LV2LV|sda2|vg=my-vg");
    CHECK(rep.data_rows[2] == "topology|lvm_vg|my-vg|" + vg + "|sda1,sda2|-");
}

TEST_CASE("linux topology: a thin pool lists the thin volume and not the pool layers",
          "[disk_actions_linux]") {
    ll::Snapshot s = plain();
    const std::string vg = "VGVGVGVGVGVGVGVGVGVGVGVGVGVGVGVG";
    const std::string pool = "POOLPOOLPOOLPOOLPOOLPOOLPOOLPOOL";
    s.devs.push_back(dm("dm-0", "253:0", "4096", "vg-pool_tmeta", "LVM-" + vg + pool + "-tmeta", {"sda1"}));
    s.devs.push_back(dm("dm-1", "253:1", "4096", "vg-pool_tdata", "LVM-" + vg + pool + "-tdata", {"sda2"}));
    s.devs.push_back(dm("dm-2", "253:2", "4096", "vg-pool-tpool", "LVM-" + vg + pool + "-tpool", {"dm-0", "dm-1"}));
    s.devs.push_back(dm("dm-3", "253:3", "4096", "vg-thin1", "LVM-" + vg + "THINTHINTHINTHINTHINTHINTHINTHIN", {"dm-2"}));
    const auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 2);
    CHECK(cols(rep.data_rows[0])[1] == "lvm_lv");
    CHECK(cols(rep.data_rows[0])[2] == "thin1");
    CHECK(cols(rep.data_rows[1])[1] == "lvm_vg");
    CHECK(rep.level == dp::Level::Constrained);
}

TEST_CASE("linux topology: only suffixed LVM layers answer constrained with no row",
          "[disk_actions_linux]") {
    ll::Snapshot s = plain();
    const std::string uuid = "LVM-VGVGVGVGVGVGVGVGVGVGVGVGVGVGVGVGLVLVLVLVLVLVLVLVLVLVLVLVLVLVLVL";
    s.devs.push_back(dm("dm-0", "253:0", "4096", "vg-lv-real", uuid + "-real", {"sda1"}));
    s.devs.push_back(dm("dm-1", "253:1", "4096", "vg-snap-cow", uuid + "-cow", {"sda2"}));
    const auto rep = ll::build_topology(s);
    CHECK(rep.data_rows.empty());
    CHECK(rep.level == dp::Level::Constrained);
    CHECK(rep.reason == "linux:topology:uncaptured_layout");
}

TEST_CASE("linux topology: an mpath uuid gives multipath with the WWID and path members",
          "[disk_actions_linux]") {
    ll::Snapshot s = plain();
    s.devs.push_back(dm("dm-3", "253:3", "4096", "mpatha", "mpath-3600a0b80001234", {"sda", "sdb"}));
    s.devs.push_back(disk("sdb", "8:16", "10"));
    const auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "topology|multipath|mpatha|3600a0b80001234|sda,sdb|-");
}

TEST_CASE("linux topology: an md device gives md with its level, uuid dashed when absent",
          "[disk_actions_linux]") {
    ll::Snapshot s = plain();
    auto md = disk("md0", "9:0", "4096");
    md.md_level = ok("raid1\n");
    md.slaves = {"sda1", "sda2"};
    s.devs.push_back(md);
    auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "topology|md|md0|-|sda1,sda2|level=raid1");
    s.devs.back().md_uuid = ok("6b2c1e0a-9d4f-4e1b-8a3c-0f5d2e7b9c41\n");
    rep = ll::build_topology(s);
    CHECK(rep.data_rows[0] ==
          "topology|md|md0|6b2c1e0a-9d4f-4e1b-8a3c-0f5d2e7b9c41|sda1,sda2|level=raid1");
}

TEST_CASE("linux topology: any row is constrained, none is supported", "[disk_actions_linux]") {
    auto none = ll::build_topology(plain());
    CHECK(none.level == dp::Level::Ok);
    CHECK(none.data_rows.empty());
    CHECK(none.status_row == "status|topology|supported|-");
    ll::Snapshot s = plain();
    auto md = disk("md0", "9:0", "4096");
    md.md_level = ok("raid0");
    s.devs.push_back(md);
    const auto rep = ll::build_topology(s);
    CHECK(rep.level == dp::Level::Constrained);
    CHECK(rep.reason == "linux:topology:uncaptured_layout");
}

TEST_CASE("linux partial read: enumeration_incomplete keeps rows and constrains each action",
          "[disk_actions_linux]") {
    auto s = plain();
    s.enumeration_incomplete = true;
    const auto v = ll::build_volumes(s);
    CHECK(v.data_rows.size() == 2);
    CHECK(v.level == dp::Level::Constrained);
    CHECK(has_token(v, "linux:volumes:enumeration_incomplete"));
    const auto p = ll::build_partitions(s);
    CHECK(p.data_rows.size() == 2);
    CHECK(p.level == dp::Level::Constrained);
    CHECK(has_token(p, "linux:partitions:enumeration_incomplete"));
    auto md = disk("md0", "9:0", "4096");
    md.md_level = ok("raid0");
    s.devs.push_back(md);
    const auto t = ll::build_topology(s);
    CHECK(t.data_rows.size() == 1);
    CHECK(t.level == dp::Level::Constrained);
    CHECK(has_token(t, "linux:topology:enumeration_incomplete"));
    s.devs.pop_back();
    ll::Snapshot empty;
    empty.enumeration_incomplete = true;
    CHECK(ll::build_volumes(empty).level == dp::Level::Constrained);
    CHECK(ll::build_partitions(empty).level == dp::Level::Constrained);
    CHECK(ll::build_topology(empty).level == dp::Level::Constrained);
}

TEST_CASE("linux partial read: an unread or non-numeric dev or size yields no row",
          "[disk_actions_linux]") {
    auto s = plain();
    s.devs[1].size = ok("not a number");
    s.devs[2].dev = unread();
    for (const auto& rep : {ll::build_volumes(s), ll::build_partitions(s)}) {
        CHECK(rep.data_rows.empty());
        CHECK(rep.level == dp::Level::Constrained);
    }
    CHECK(ll::build_volumes(s).reason.find("attr_unread") != std::string::npos);
    CHECK(has_token(ll::build_topology(s), "linux:topology:attr_unread"));
    s.devs[1].size = ok("99999999999999999999999999");
    CHECK(ll::build_partitions(s).data_rows.empty());
}

TEST_CASE("linux partial read: an unread attribute never answers ok, an absent one does not constrain",
          "[disk_actions_linux]") {
    for (auto field : {&ll::BlockDev::partition, &ll::BlockDev::parent, &ll::BlockDev::dm_name,
                       &ll::BlockDev::dm_uuid, &ll::BlockDev::md_level, &ll::BlockDev::md_uuid}) {
        auto s = plain();
        s.devs[0].*field = unread();
        CHECK(ll::build_volumes(s).level == dp::Level::Constrained);
        CHECK(ll::build_partitions(s).level == dp::Level::Constrained);
        CHECK(ll::build_topology(s).level == dp::Level::Constrained);
    }
    auto s = plain();
    s.devs[0].slaves_read = ll::Read::unread;
    CHECK(ll::build_volumes(s).level == dp::Level::Constrained);
    // the plain snapshot has absent partition, dm and md attributes on the whole disk
    CHECK(ll::build_volumes(plain()).level == dp::Level::Ok);
    CHECK(ll::build_topology(plain()).level == dp::Level::Ok);
}

TEST_CASE("linux partial read: a name missing from the snapshot keeps the row with what resolved",
          "[disk_actions_linux]") {
    auto s = plain();
    s.devs[1].parent = ok("sdz"); // sda1's parent is gone
    auto v = ll::build_volumes(s);
    REQUIRE(v.data_rows.size() == 2);
    CHECK(cols(v.data_rows[0])[3] == "-");
    CHECK(has_token(v, "linux:volumes:unresolved_member"));
    const auto p = ll::build_partitions(s);
    CHECK(p.data_rows[0].rfind("partition|-|sda1|", 0) == 0);
    CHECK(has_token(p, "linux:partitions:unresolved_member"));

    ll::Snapshot t = plain();
    t.devs.push_back(dm("dm-0", "253:0", "10", "mpatha", "mpath-w", {"sda", "gone"}));
    const auto topo = ll::build_topology(t);
    REQUIRE(topo.data_rows.size() == 1);
    CHECK(topo.data_rows[0] == "topology|multipath|mpatha|w|sda|-");
    CHECK(has_token(topo, "linux:topology:unresolved_member"));
}

TEST_CASE("linux volumes: a /dev source matching no block device gives no row and constrains",
          "[disk_actions_linux]") {
    auto s = plain();
    s.mounts = yuzu::shared::mount_entries("30 1 0:60 / /x rw - ext4 /dev/disk/by-uuid/abcd rw\n");
    const auto rep = ll::build_volumes(s);
    CHECK(rep.data_rows.empty());
    CHECK(rep.reason == "linux:volumes:unresolved_device");
    const auto parts = ll::build_partitions(s);
    CHECK(parts.level == dp::Level::Constrained);
    CHECK(has_token(parts, "linux:partitions:unresolved_device"));
}

TEST_CASE("linux volumes: a FUSE mount with the /dev/fuse source is a pseudo filesystem",
          "[disk_actions_linux]") {
    auto s = plain();
    s.mounts = yuzu::shared::mount_entries("30 1 0:61 / /mnt/fuse rw - fuse /dev/fuse rw\n");
    const auto vol = ll::build_volumes(s);
    CHECK(vol.data_rows.empty());
    CHECK(vol.level == dp::Level::Ok);
    const auto parts = ll::build_partitions(s);
    CHECK(parts.level == dp::Level::Ok);
    CHECK(parts.reason.empty());
}

TEST_CASE("linux rows: a pipe or newline in a partition or topology field is escaped",
          "[disk_actions_linux]") {
    auto s = plain();
    s.mounts = yuzu::shared::mount_entries("22 1 8:1 / /a\\174b\\012c rw - ext4 /dev/sda1 rw\n");
    const auto p = ll::build_partitions(s);
    REQUIRE(p.data_rows.size() == 2);
    CHECK(p.data_rows[0].find("/a\\|b c") != std::string::npos);
    for (const std::string& row : p.data_rows) {
        CHECK(row.find('\n') == std::string::npos);
        CHECK(cols(row).size() == 7);
    }
    ll::Snapshot t;
    t.devs.push_back(dm("dm-0", "253:0", "10", "mpa|th\na", "mpath-w", {}));
    const auto topo = ll::build_topology(t);
    REQUIRE(topo.data_rows.size() == 1);
    CHECK(topo.data_rows[0].find("mpa\\|th a") != std::string::npos);
    CHECK(topo.data_rows[0].find('\n') == std::string::npos);
    CHECK(cols(topo.data_rows[0]).size() == 6);
}

TEST_CASE("linux rows: a pipe or newline in a mount point is escaped", "[disk_actions_linux]") {
    auto s = plain();
    s.mounts = yuzu::shared::mount_entries("22 1 8:1 / /a\\174b\\012c rw - ext4 /dev/sda1 rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0].find("/a\\|b c") != std::string::npos);
    CHECK(rep.data_rows[0].find('\n') == std::string::npos);
    CHECK(cols(rep.data_rows[0]).size() == 7);
}

TEST_CASE("linux partial read: an absent dev or size yields no row and constrains",
          "[disk_actions_linux]") {
    for (auto field : {&ll::BlockDev::dev, &ll::BlockDev::size}) {
        auto s = plain();
        s.devs[1].*field = absent();
        const auto v = ll::build_volumes(s);
        REQUIRE(v.data_rows.size() == 1);
        CHECK(v.data_rows[0].rfind("volume|sda2|", 0) == 0);
        CHECK(has_token(v, "linux:volumes:attr_unread"));
        const auto p = ll::build_partitions(s);
        REQUIRE(p.data_rows.size() == 1);
        CHECK(p.data_rows[0].rfind("partition|sda|sda2|", 0) == 0);
        CHECK(has_token(p, "linux:partitions:attr_unread"));
        CHECK(has_token(ll::build_topology(s), "linux:topology:attr_unread"));
    }
}

TEST_CASE("linux: an unlistable block directory is unavailable for volumes and partitions",
          "[disk_actions_linux]") {
    auto s = plain();
    s.sysfs_unread = true;
    for (const auto& rep : {ll::build_volumes(s), ll::build_partitions(s)}) {
        CHECK(rep.level == dp::Level::Unavailable);
        CHECK(rep.data_rows.empty());
    }
    CHECK(ll::build_volumes(s).reason == "linux:volumes:sysfs_unread");
    CHECK(ll::build_partitions(s).reason == "linux:partitions:sysfs_unread");
}

TEST_CASE("linux partial read: a size whose bytes overflow gives no row", "[disk_actions_linux]") {
    auto s = plain();
    s.devs[1].size = ok("36028797018963968"); // 2^55 sectors of 512 bytes: 2^64 bytes
    CHECK(ll::build_volumes(s).data_rows.size() == 1);
    CHECK(ll::build_partitions(s).data_rows.size() == 1);
    CHECK(has_token(ll::build_partitions(s), "linux:partitions:attr_unread"));
    s.devs[1].size = ok("36028797018963967"); // the largest size that fits
    CHECK(ll::build_partitions(s).data_rows.size() == 2);
    CHECK(ll::build_partitions(s).level == dp::Level::Ok);
}

TEST_CASE("linux loop devices: a loop device and its partitions are never listed and never constrain",
          "[disk_actions_linux]") {
    auto s = plain();
    s.devs.push_back(part("loop0p1", "259:1", "64", "1", "loop0"));
    s.devs[3].size = unread();        // loop0
    s.devs.back().slaves_read = ll::Read::unread;
    const auto p = ll::build_partitions(s);
    CHECK(p.data_rows.size() == 2); // sda1 and sda2 only
    CHECK(p.level == dp::Level::Ok);
    CHECK(ll::build_volumes(s).level == dp::Level::Ok);
    CHECK(ll::build_topology(s).level == dp::Level::Ok);
}

TEST_CASE("linux volumes: a logical volume on an md array on partitions resolves to the whole disks",
          "[disk_actions_linux]") {
    auto s = plain();
    s.devs.push_back(disk("sdb", "8:16", "2048"));
    s.devs.push_back(disk("sdc", "8:32", "2048"));
    s.devs.push_back(part("sdb1", "8:17", "1024", "1", "sdb"));
    s.devs.push_back(part("sdc1", "8:33", "1024", "1", "sdc"));
    auto md = disk("md0", "9:0", "1024");
    md.slaves = {"sdb1", "sdc1"};
    s.devs.push_back(md);
    s.devs.push_back(dm("dm-0", "253:0", "512", "vg0-data", "x", {"md0"}));
    s.mounts = yuzu::shared::mount_entries("30 1 253:0 / /lv rw - ext4 /dev/mapper/vg0-data rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "volume|dm-0|/lv|sdb,sdc|ext4|262144|sysfs");
    CHECK(rep.level == dp::Level::Ok);
}

TEST_CASE("linux volumes: a slaves cycle with no disk keeps the row and constrains",
          "[disk_actions_linux]") {
    auto s = plain();
    s.devs.push_back(dm("dm-0", "253:0", "512", "a", "x", {"dm-1"}));
    s.devs.push_back(dm("dm-1", "253:1", "512", "b", "x", {"dm-0"}));
    s.mounts = yuzu::shared::mount_entries("30 1 253:0 / /lv rw - ext4 /dev/mapper/a rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "volume|dm-0|/lv|-|ext4|262144|sysfs");
    CHECK(rep.level == dp::Level::Constrained);
    CHECK(rep.reason == "linux:volumes:unresolved_member");
}

TEST_CASE("linux topology: an md array with an unresolved member keeps the row and constrains",
          "[disk_actions_linux]") {
    auto s = plain();
    auto md = disk("md0", "9:0", "4096");
    md.md_level = ok("raid1\n");
    md.slaves = {"sda1", "gone"};
    s.devs.push_back(md);
    const auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "topology|md|md0|-|sda1|level=raid1");
    CHECK(has_token(rep, "linux:topology:unresolved_member"));
}

TEST_CASE("linux assemble_device: a plain disk reads dev and size and nothing else",
          "[disk_actions_linux]") {
    FakeReader rd;
    rd.add_disk("sda", "8:0", "20971520");
    const auto d = ll::assemble_device(rd, "sda");
    CHECK(d.name == "sda");
    CHECK(d.dev.read == ll::Read::ok);
    CHECK(d.size.read == ll::Read::ok);
    CHECK(d.partition.read == ll::Read::absent);
    CHECK(d.parent.read == ll::Read::absent);
    CHECK(d.dm_name.read == ll::Read::absent);
    CHECK(d.md_level.read == ll::Read::absent);
    CHECK(d.slaves_read == ll::Read::absent);
}

TEST_CASE("linux assemble_device: a partition's parent is the disk its link target sits under",
          "[disk_actions_linux]") {
    FakeReader rd;
    rd.add_part("sda1", "8:1", "2048", "1", "sda");
    const auto d = ll::assemble_device(rd, "sda1");
    CHECK(d.parent.read == ll::Read::ok);
    CHECK(d.parent.text == "sda");
}

TEST_CASE("linux assemble_device: a failed read is unread and constrains each action",
          "[disk_actions_linux]") {
    for (const auto kind : {ll::RawRead::Kind::failed, ll::RawRead::Kind::over_cap}) {
        FakeReader rd;
        rd.add_disk("sda", "8:0", "20971520");
        rd.add_part("sda1", "8:1", "2048", "1", "sda");
        rd.put_kind("sda1/size", kind);
        ll::Snapshot s;
        s.mounts = yuzu::shared::mount_entries("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n");
        s.devs = {ll::assemble_device(rd, "sda"), ll::assemble_device(rd, "sda1")};
        CHECK(s.devs[1].size.read == ll::Read::unread); // never absent
        for (const auto& rep : {ll::build_volumes(s), ll::build_partitions(s), ll::build_topology(s)}) {
            CAPTURE(rep.reason);
            CHECK(rep.level == dp::Level::Constrained);
            CHECK(rep.data_rows.empty()); // a device without a usable size has no row
        }
        CHECK(ll::build_partitions(s).reason == "linux:partitions:attr_unread");
    }
}

TEST_CASE("linux assemble_device: a listed device whose dev vanished has no row and constrains",
          "[disk_actions_linux]") {
    FakeReader rd;
    rd.add_disk("sda", "8:0", "20971520");
    rd.files.erase("sda/dev"); // gone between the listing and the read
    ll::Snapshot s;
    s.devs = {ll::assemble_device(rd, "sda")};
    CHECK(s.devs[0].dev.read == ll::Read::absent);
    const auto rep = ll::build_topology(s);
    CHECK(rep.level == dp::Level::Constrained);
    CHECK(rep.reason == "linux:topology:attr_unread");
}

TEST_CASE("linux assemble_device: a failed or parentless link target leaves the disk unnamed",
          "[disk_actions_linux]") {
    struct Case {
        const char* name;
        ll::RawRead link;
    };
    for (const auto& c : {Case{"link read failed", {ll::RawRead::Kind::failed, {}}},
                          Case{"link target has no parent", {ll::RawRead::Kind::ok, "sda1"}}}) {
        CAPTURE(c.name);
        FakeReader rd;
        rd.add_part("sda1", "8:1", "2048", "1", "sda");
        rd.links["sda1"] = c.link;
        ll::Snapshot s;
        s.devs = {ll::assemble_device(rd, "sda1")};
        CHECK(s.devs[0].parent.read == ll::Read::unread);
        const auto rep = ll::build_partitions(s);
        REQUIRE(rep.data_rows.size() == 1);
        CHECK(rep.data_rows[0] == "partition|-|sda1|1048576|-|-|sysfs");
        CHECK(rep.level == dp::Level::Constrained);
        CHECK(rep.reason == "linux:partitions:attr_unread,linux:partitions:unresolved_member");
    }
}

TEST_CASE("linux assemble_device: dm and md attributes are read for those names alone",
          "[disk_actions_linux]") {
    FakeReader rd;
    rd.add_disk("sda", "8:0", "2048");
    rd.put("sda/dm/name", "never-read\n");
    rd.put("sda/md/level", "never-read\n");
    CHECK(ll::assemble_device(rd, "sda").dm_name.read == ll::Read::absent);
    CHECK(ll::assemble_device(rd, "sda").md_level.read == ll::Read::absent);

    rd.add_disk("dm-0", "253:0", "2048");
    rd.put("dm-0/dm/name", "vg0-root\n");
    rd.put("dm-0/dm/uuid", "LVM-x\n");
    const auto dm0 = ll::assemble_device(rd, "dm-0");
    CHECK(dm0.dm_name.text == "vg0-root\n");
    CHECK(dm0.dm_uuid.text == "LVM-x\n");

    rd.add_disk("md0", "9:0", "2048");
    rd.put("md0/md/level", "raid1\n");
    rd.put("md0/md/uuid", "u\n");
    const auto md0 = ll::assemble_device(rd, "md0");
    CHECK(md0.md_level.text == "raid1\n");
    CHECK(md0.md_uuid.text == "u\n");

    rd.add_disk("md1", "9:1", "2048");
    rd.put_kind("md1/md/level", ll::RawRead::Kind::failed);
    rd.put("md1/md/uuid", "u\n");
    const auto md1 = ll::assemble_device(rd, "md1");
    CHECK(md1.md_level.read == ll::Read::unread);
    CHECK(md1.md_uuid.read == ll::Read::absent); // the uuid is read only after the level
}

TEST_CASE("linux assemble_device: slaves at 255, 256 and 257 entries", "[disk_actions_linux]") {
    struct Case {
        std::size_t n;
        ll::Read read;
        std::size_t kept;
    };
    for (const Case c : {Case{ll::kMaxSlaves - 1, ll::Read::ok, ll::kMaxSlaves - 1},
                         Case{ll::kMaxSlaves, ll::Read::ok, ll::kMaxSlaves},
                         Case{ll::kMaxSlaves + 1, ll::Read::unread, ll::kMaxSlaves}}) {
        CAPTURE(c.n);
        FakeReader rd;
        rd.add_disk("dm-0", "253:0", "2048");
        rd.slave_lists["dm-0"] = {ll::Read::ok, numbered("sd", c.n), false};
        const auto d = ll::assemble_device(rd, "dm-0");
        CHECK(d.slaves_read == c.read);
        CHECK(d.slaves.size() == c.kept);
    }
}

TEST_CASE("linux assemble_device: a failed slaves listing is unread", "[disk_actions_linux]") {
    FakeReader rd;
    rd.add_disk("dm-0", "253:0", "2048");
    rd.slave_lists["dm-0"] = {ll::Read::ok, {"sda"}, true}; // the iteration failed part-way
    CHECK(ll::assemble_device(rd, "dm-0").slaves_read == ll::Read::unread);
    rd.slave_lists["dm-0"] = {ll::Read::unread, {}, false};
    CHECK(ll::assemble_device(rd, "dm-0").slaves_read == ll::Read::unread);
}

TEST_CASE("linux assemble_snapshot: the mount table and every listed device are read",
          "[disk_actions_linux]") {
    FakeReader rd;
    rd.mount_table = yuzu::shared::mount_entries("22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                                                 "23 22 8:2 / /data rw,relatime - xfs /dev/sda2 rw\n"
                                                 "24 22 0:21 / /proc rw - proc proc rw\n");
    rd.add_disk("sda", "8:0", "20971520");
    rd.add_part("sda1", "8:1", "2048", "1", "sda");
    rd.add_part("sda2", "8:2", "4096", "2", "sda");
    rd.block_list = {ll::Read::ok, {"sda", "sda1", "sda2"}, false};
    const auto s = ll::assemble_snapshot(rd);
    CHECK_FALSE(s.mountinfo_unread);
    CHECK_FALSE(s.sysfs_unread);
    CHECK_FALSE(s.enumeration_incomplete);
    REQUIRE(s.devs.size() == 3);
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 2);
    CHECK(rep.level == dp::Level::Ok);
    CHECK(rep.data_rows[0] == "volume|sda1|/|sda|ext4|1048576|sysfs");
    CHECK(rep.data_rows[1] == "volume|sda2|/data|sda|xfs|2097152|sysfs");
}

TEST_CASE("linux assemble_snapshot: 4095, 4096 and 4097 block names", "[disk_actions_linux]") {
    struct Case {
        std::size_t n;
        bool incomplete;
        std::size_t kept;
    };
    for (const Case c : {Case{ll::kMaxBlockDevices - 1, false, ll::kMaxBlockDevices - 1},
                         Case{ll::kMaxBlockDevices, false, ll::kMaxBlockDevices},
                         Case{ll::kMaxBlockDevices + 1, true, ll::kMaxBlockDevices}}) {
        CAPTURE(c.n);
        FakeReader rd;
        rd.block_list = {ll::Read::ok, numbered("zz", c.n), false};
        const auto s = ll::assemble_snapshot(rd);
        CHECK(s.enumeration_incomplete == c.incomplete);
        CHECK(s.devs.size() == c.kept);
        CHECK_FALSE(s.sysfs_unread);
    }
}

TEST_CASE("linux assemble_snapshot: a listing that fails part-way keeps the names read",
          "[disk_actions_linux]") {
    FakeReader rd;
    rd.add_disk("sda", "8:0", "2048");
    rd.block_list = {ll::Read::ok, {"sda"}, true};
    const auto s = ll::assemble_snapshot(rd);
    CHECK(s.enumeration_incomplete);
    CHECK(s.devs.size() == 1);
    for (const auto& rep : {ll::build_partitions(s), ll::build_topology(s)}) {
        CHECK(rep.level == dp::Level::Constrained);
    }
    CHECK(ll::build_topology(s).reason == "linux:topology:enumeration_incomplete");
}

TEST_CASE("linux assemble_snapshot: an unlistable block directory is unavailable for volumes and "
          "partitions",
          "[disk_actions_linux]") {
    for (const auto read : {ll::Read::absent, ll::Read::unread}) {
        FakeReader rd;
        rd.mount_table = yuzu::shared::mount_entries(kMountinfo);
        rd.block_list = {read, {}, false};
        const auto s = ll::assemble_snapshot(rd);
        CHECK(s.sysfs_unread);
        CHECK(s.devs.empty());
        const auto vol = ll::build_volumes(s);
        CHECK(vol.level == dp::Level::Unavailable);
        CHECK(vol.reason == "linux:volumes:sysfs_unread");
        const auto part = ll::build_partitions(s);
        CHECK(part.level == dp::Level::Unavailable);
        CHECK(part.reason == "linux:partitions:sysfs_unread");
    }
}

TEST_CASE("linux assemble_snapshot: an unread mount table leaves topology unaffected",
          "[disk_actions_linux]") {
    // nullopt: the table could not be had in full. A table with a line the parser refused is kept and read as
    // unread by the builders, so both end in the same token.
    for (const bool refused_line : {false, true}) {
        FakeReader rd;
        rd.mount_table = refused_line ? std::optional{yuzu::shared::mount_entries("not a mount line\n")}
                                      : std::nullopt;
        rd.add_disk("sda", "8:0", "2048");
        rd.block_list = {ll::Read::ok, {"sda"}, false};
        const auto s = ll::assemble_snapshot(rd);
        CHECK(s.mountinfo_unread == !refused_line);
        const auto topo = ll::build_topology(s);
        CHECK(topo.level == dp::Level::Ok);
        CHECK(topo.data_rows.empty());
        const auto vol = ll::build_volumes(s);
        CHECK(vol.level == dp::Level::Unavailable);
        CHECK(vol.reason == "linux:volumes:mountinfo_unread");
        CHECK(ll::build_partitions(s).reason == "linux:partitions:mountinfo_unread");
    }
}

#if !defined(_WIN32)

namespace {

/// A table served in reads of at most `slice` bytes, then end of table or a failed read with errno = err.
yuzu::shared::fs_walk::ReadChunk served(std::string table, std::size_t slice, int err = 0) {
    return [table = std::move(table), pos = std::size_t{0}, slice, err](char* buf, std::size_t len) mutable -> ssize_t {
        if (pos >= table.size()) {
            if (err == 0)
                return 0;
            errno = err;
            return -1;
        }
        const std::size_t n = std::min({slice, len, table.size() - pos});
        std::memcpy(buf, table.data() + pos, n);
        pos += n;
        return static_cast<ssize_t>(n);
    };
}

} // namespace

TEST_CASE("linux assemble_snapshot: more than 16,384 distinct mount points is an unread table",
          "[disk_actions_linux]") {
    namespace fw = yuzu::shared::fs_walk;
    for (const std::size_t count : {fw::kMaxKeptMounts, fw::kMaxKeptMounts + 1}) {
        CAPTURE(count);
        FakeReader rd;
        rd.mount_table = fw::read_mount_entries_stream(served(yuzu::test::network_mount_lines(count), 4096), {});
        rd.block_list = {ll::Read::ok, {}, false};
        CHECK(ll::assemble_snapshot(rd).mountinfo_unread == (count > fw::kMaxKeptMounts));
    }
}

TEST_CASE("linux assemble_snapshot: a read error after the first chunk is an unread table", "[disk_actions_linux]") {
    namespace fw = yuzu::shared::fs_walk;
    FakeReader rd;
    rd.mount_table = fw::read_mount_entries_stream(served(kMountinfo, 16, EIO), {});
    rd.block_list = {ll::Read::ok, {}, false};
    CHECK(ll::assemble_snapshot(rd).mountinfo_unread);
}

TEST_CASE("linux volumes: two entries at one mount point list only the later device as mounted",
          "[disk_actions_linux]") {
    namespace fw = yuzu::shared::fs_walk;
    FakeReader rd;
    rd.mount_table = fw::read_mount_entries_stream(
        served("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
               "23 22 8:2 / /data rw - xfs /dev/sda2 rw\n"
               "24 22 8:3 / /data rw - xfs /dev/sda3 rw\n",
               7),
        {});
    rd.add_disk("sda", "8:0", "20971520");
    rd.add_part("sda1", "8:1", "2048", "1", "sda");
    rd.add_part("sda2", "8:2", "4096", "2", "sda");
    rd.add_part("sda3", "8:3", "4096", "3", "sda");
    rd.block_list = {ll::Read::ok, {"sda", "sda1", "sda2", "sda3"}, false};
    const auto rep = ll::build_volumes(ll::assemble_snapshot(rd));
    REQUIRE(rep.data_rows.size() == 2);
    CHECK(rep.data_rows[0] == "volume|sda1|/|sda|ext4|1048576|sysfs");
    CHECK(rep.data_rows[1] == "volume|sda3|/data|sda|xfs|2097152|sysfs");
}

#endif

namespace {

const std::string kVgUuid(32, 'V');

/// A listed LVM uuid (`LVM-<vg><lv>`, 68 characters) and a hidden layer of that volume (a longer
/// uuid with a layer suffix, which topology does not list).
std::string lvm_uuid(char lv) { return "LVM-" + kVgUuid + std::string(32, lv); }
std::string lvm_layer(char lv, const char* suffix) { return lvm_uuid(lv) + "-" + suffix; }

ll::Snapshot sda_with_two_partitions() {
    ll::Snapshot s;
    s.devs = {disk("sda", "8:0", "20971520"), part("sda1", "8:1", "2048", "1", "sda"),
              part("sda2", "8:2", "4096", "2", "sda")};
    return s;
}

/// `n` devices on one path: n - 1 device-mapper devices stacked over one whole disk. The top is
/// `dm-0`.
ll::Snapshot volume_chain(std::size_t n) {
    ll::Snapshot s;
    s.devs.push_back(disk("sda", "8:0", "20971520"));
    for (std::size_t i = 0; i + 1 < n; ++i) {
        const std::string below = i + 2 < n ? "dm-" + std::to_string(i + 1) : "sda";
        s.devs.push_back(dm(("dm-" + std::to_string(i)).c_str(), "253:0", "2048", "x", "x", {below}));
    }
    s.mounts = yuzu::shared::mount_entries("30 1 253:0 / /lv rw - ext4 /dev/mapper/x rw\n");
    return s;
}

/// `r` over `x` over `y` over the whole disk `sda`, and over a chain of kMaxLayerDepth - 2 devices
/// that ends in `x`: by the chain `x` is at depth kMaxLayerDepth and `y` one past it, by `r` directly
/// `x` is at depth 2. `deep_first` lists the chain before `x` among `r`'s slaves. Every device
/// carries `uuid`.
ll::Snapshot deep_and_short_paths(bool deep_first, const std::string& uuid) {
    ll::Snapshot s;
    s.devs.push_back(disk("sda", "8:0", "20971520"));
    s.devs.push_back(dm("y", "253:1", "2048", "y", uuid, {"sda"}));
    s.devs.push_back(dm("x", "253:2", "2048", "x", uuid, {"y"}));
    const std::size_t chain = ll::kMaxLayerDepth - 2;
    for (std::size_t i = 1; i <= chain; ++i) {
        const std::string name = "c" + std::to_string(i);
        const std::string below = i < chain ? "c" + std::to_string(i + 1) : "x";
        s.devs.push_back(dm(name.c_str(), "253:3", "2048", name.c_str(), uuid, {below}));
    }
    s.devs.push_back(dm("r", "253:0", "2048", "r", uuid,
                        deep_first ? std::vector<std::string>{"c1", "x"}
                                   : std::vector<std::string>{"x", "c1"}));
    return s;
}

} // namespace

TEST_CASE("linux topology: a thin volume lists the pool's physical volumes", "[disk_actions_linux]") {
    auto s = sda_with_two_partitions();
    s.devs.push_back(dm("dm-0", "253:0", "4096", "vg0-pool-tpool", lvm_layer('P', "tpool"),
                        {"dm-1", "dm-2"}));
    s.devs.push_back(dm("dm-1", "253:1", "4096", "vg0-pool_tdata", lvm_layer('P', "tdata"), {"sda1"}));
    s.devs.push_back(dm("dm-2", "253:2", "4096", "vg0-pool_tmeta", lvm_layer('P', "tmeta"), {"sda2"}));
    s.devs.push_back(dm("dm-3", "253:3", "4096", "vg0-thin", lvm_uuid('T'), {"dm-0"}));
    const auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 2);
    CHECK(rep.data_rows[0] == "topology|lvm_lv|thin|" + std::string(32, 'T') + "|sda1,sda2|vg=vg0");
    CHECK(rep.data_rows[1] == "topology|lvm_vg|vg0|" + kVgUuid + "|sda1,sda2|-");
    CHECK(rep.level == dp::Level::Constrained);
    CHECK(rep.reason == "linux:topology:uncaptured_layout");
}

TEST_CASE("linux topology: a snapshot's hidden layers lead to the same physical volume",
          "[disk_actions_linux]") {
    auto s = sda_with_two_partitions();
    s.devs.push_back(dm("dm-0", "253:0", "4096", "vg0-root-real", lvm_layer('R', "real"), {"sda1"}));
    s.devs.push_back(dm("dm-1", "253:1", "4096", "vg0-root", lvm_uuid('R'), {"dm-0"}));
    const auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 2);
    CHECK(rep.data_rows[0] == "topology|lvm_lv|root|" + std::string(32, 'R') + "|sda1|vg=vg0");
}

TEST_CASE("linux topology: a slaves cycle ends the walk with unresolved_member",
          "[disk_actions_linux]") {
    auto s = sda_with_two_partitions();
    s.devs.push_back(dm("dm-0", "253:0", "512", "vg0-a", lvm_uuid('A'), {"dm-1"}));
    s.devs.push_back(dm("dm-1", "253:1", "512", "vg0-b", lvm_uuid('B'), {"dm-0"}));
    const auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 3);
    CHECK(rep.data_rows[0] == "topology|lvm_lv|a|" + std::string(32, 'A') + "|-|vg=vg0");
    CHECK(rep.data_rows[1] == "topology|lvm_lv|b|" + std::string(32, 'B') + "|-|vg=vg0");
    CHECK(rep.level == dp::Level::Constrained);
    CHECK(rep.reason == "linux:topology:unresolved_member,linux:topology:uncaptured_layout");
}

TEST_CASE("linux volumes: a cycle beside a valid disk keeps the disk and constrains",
          "[disk_actions_linux]") {
    auto s = sda_with_two_partitions();
    s.devs.push_back(dm("dm-0", "253:0", "2048", "x", "x", {"dm-1", "sda"}));
    s.devs.push_back(dm("dm-1", "253:1", "2048", "y", "y", {"dm-0"}));
    s.mounts = yuzu::shared::mount_entries("30 1 253:0 / /lv rw - ext4 /dev/mapper/x rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "volume|dm-0|/lv|sda|ext4|1048576|sysfs");
    CHECK(rep.level == dp::Level::Constrained);
    CHECK(rep.reason == "linux:volumes:unresolved_member");
}

TEST_CASE("linux volumes: a shared descendant is walked once and is not a cycle",
          "[disk_actions_linux]") {
    auto s = sda_with_two_partitions();
    s.devs.push_back(dm("dm-0", "253:0", "2048", "a", "a", {"sda"}));
    s.devs.push_back(dm("dm-1", "253:1", "2048", "b", "b", {"sda"}));
    s.devs.push_back(dm("dm-2", "253:2", "2048", "c", "c", {"dm-0", "dm-1"}));
    s.mounts = yuzu::shared::mount_entries("30 1 253:2 / /lv rw - ext4 /dev/mapper/c rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "volume|dm-2|/lv|sda|ext4|1048576|sysfs");
    CHECK(rep.level == dp::Level::Ok);
    CHECK(rep.reason.empty());
}

TEST_CASE("linux topology: the member walk tells a cycle from a shared descendant",
          "[disk_actions_linux]") {
    SECTION("a cycle beside a physical volume keeps the volume and constrains") {
        auto s = sda_with_two_partitions();
        s.devs.push_back(dm("dm-0", "253:0", "512", "vg0-a", lvm_uuid('A'), {"dm-1", "sda1"}));
        s.devs.push_back(dm("dm-1", "253:1", "512", "vg0-a-hid", lvm_layer('A', "hid"), {"dm-0"}));
        const auto rep = ll::build_topology(s);
        REQUIRE_FALSE(rep.data_rows.empty());
        CHECK(rep.data_rows[0] == "topology|lvm_lv|a|" + std::string(32, 'A') + "|sda1|vg=vg0");
        CHECK(has_token(rep, "linux:topology:unresolved_member"));
    }
    SECTION("a diamond lists the physical volume once and raises no token") {
        auto s = sda_with_two_partitions();
        s.devs.push_back(dm("dm-0", "253:0", "512", "vg0-x", lvm_layer('D', "x"), {"sda1"}));
        s.devs.push_back(dm("dm-1", "253:1", "512", "vg0-y", lvm_layer('D', "y"), {"sda1"}));
        s.devs.push_back(dm("dm-2", "253:2", "512", "vg0-d", lvm_uuid('D'), {"dm-0", "dm-1"}));
        const auto rep = ll::build_topology(s);
        REQUIRE_FALSE(rep.data_rows.empty());
        CHECK(rep.data_rows[0] == "topology|lvm_lv|d|" + std::string(32, 'D') + "|sda1|vg=vg0");
        CHECK(rep.reason == "linux:topology:uncaptured_layout");
    }
}

TEST_CASE("linux volumes: a chain of 31, 32 and 33 devices", "[disk_actions_linux]") {
    for (const std::size_t n : {ll::kMaxLayerDepth - 1, ll::kMaxLayerDepth, ll::kMaxLayerDepth + 1}) {
        CAPTURE(n);
        const auto rep = ll::build_volumes(volume_chain(n));
        REQUIRE(rep.data_rows.size() == 1);
        if (n <= ll::kMaxLayerDepth) {
            CHECK(rep.data_rows[0] == "volume|dm-0|/lv|sda|ext4|1048576|sysfs");
            CHECK(rep.level == dp::Level::Ok);
        } else {
            CHECK(rep.data_rows[0] == "volume|dm-0|/lv|-|ext4|1048576|sysfs");
            CHECK(rep.reason == "linux:volumes:unresolved_member");
        }
    }
}

TEST_CASE("linux topology: a chain of 31, 32 and 33 devices", "[disk_actions_linux]") {
    for (const std::size_t n : {ll::kMaxLayerDepth - 1, ll::kMaxLayerDepth, ll::kMaxLayerDepth + 1}) {
        CAPTURE(n);
        auto s = sda_with_two_partitions();
        // The top logical volume, n - 2 hidden layers, and the partition sda1: n devices.
        for (std::size_t i = 0; i + 2 < n; ++i) {
            const std::string below = i + 3 < n ? "dm-" + std::to_string(i + 2) : "sda1";
            s.devs.push_back(dm(("dm-" + std::to_string(i + 1)).c_str(), "253:1", "2048",
                                ("l" + std::to_string(i)).c_str(),
                                lvm_layer('C', ("l" + std::to_string(i)).c_str()), {below}));
        }
        s.devs.push_back(dm("dm-0", "253:0", "2048", "vg0-top", lvm_uuid('C'), {n > 2 ? "dm-1" : "sda1"}));
        const auto rep = ll::build_topology(s);
        REQUIRE(rep.data_rows.size() == 2);
        CHECK(has_token(rep, "linux:topology:unresolved_member") == (n > ll::kMaxLayerDepth));
        CHECK(rep.data_rows[0] == "topology|lvm_lv|top|" + std::string(32, 'C') + "|" +
                                      (n > ll::kMaxLayerDepth ? "-" : "sda1") + "|vg=vg0");
    }
}

TEST_CASE("linux walker: a device met by a deep path and a short one gives one answer in either order",
          "[disk_actions_linux]") {
    // Reached by the short path the disk is found and the answer is whole; the deep path runs past the
    // cap whichever is listed first, so the answer keeps the disk and constrains in both orders.
    for (const bool deep_first : {true, false}) {
        CAPTURE(deep_first);
        {
            const auto s = deep_and_short_paths(deep_first, "dm");
            const ll::impl::Index ix{s.devs};
            std::set<std::string> disks;
            CHECK(ll::impl::whole_disks(*ix.find("r"), ix, disks));
            CHECK(disks == std::set<std::string>{"sda"});
        }
        {
            const auto s = deep_and_short_paths(deep_first, lvm_uuid('Z'));
            const ll::impl::Index ix{s.devs};
            std::set<std::string> members;
            CHECK(ll::impl::lvm_members(*ix.find("r"), ix, members));
            CHECK(members == std::set<std::string>{"sda"});
        }
    }
}

TEST_CASE("linux walker: a two-wide ladder deeper than the cap is walked once per device",
          "[disk_actions_linux]") {
    // `top` over the two devices of layer 0, each device over both devices of the next layer, for
    // kMaxLayerDepth + 2 layers, the last over `sda`. Every path to a device has the same length, so
    // no device is walked twice; a walk that forgot a device would make 2^kMaxLayerDepth calls.
    const std::size_t layers = ll::kMaxLayerDepth + 2;
    const auto name = [](std::size_t layer, int side) {
        return "l" + std::to_string(layer) + "s" + std::to_string(side);
    };
    ll::Snapshot s;
    s.devs.push_back(disk("sda", "8:0", "20971520"));
    for (std::size_t layer = 0; layer < layers; ++layer) {
        const std::vector<std::string> below =
            layer + 1 < layers ? std::vector<std::string>{name(layer + 1, 0), name(layer + 1, 1)}
                               : std::vector<std::string>{"sda"};
        for (const int side : {0, 1})
            s.devs.push_back(dm(name(layer, side).c_str(), "253:1", "2048", "l", "l", below));
    }
    s.devs.push_back(dm("top", "253:0", "2048", "top", "top", {name(0, 0), name(0, 1)}));
    const ll::impl::Index ix{s.devs};

    // Devices within the cap: `top`, and two per layer for the kMaxLayerDepth - 1 layers at depth 2
    // to kMaxLayerDepth. Past the bound `children` ends the walk, so a failing run still returns.
    const std::size_t within_cap = 1 + 2 * (ll::kMaxLayerDepth - 1);
    std::size_t calls = 0;
    auto children = [&](const ll::BlockDev& d) -> std::optional<std::vector<std::string>> {
        if (++calls > within_cap || d.slaves.empty())
            return std::nullopt;
        return d.slaves;
    };
    ll::impl::WalkState st;
    std::set<std::string> out;
    (void)ll::impl::walk_layers(*ix.find("top"), ix, children, out, st);
    CHECK(calls == within_cap);
    CHECK(st.unresolved);
    CHECK(out.empty());
}

TEST_CASE("linux topology: volume groups are keyed by uuid, whatever order they arrive in",
          "[disk_actions_linux]") {
    const auto build = [](bool a_first) {
        auto s = sda_with_two_partitions();
        // Two groups whose volume names cannot be split: neither has a parsed name.
        const std::string uuid_a = "LVM-" + std::string(32, 'A') + std::string(32, '1');
        const std::string uuid_b = "LVM-" + std::string(32, 'B') + std::string(32, '2');
        auto lv_a = dm("dm-0", "253:0", "512", "unsplittable", uuid_a, {"sda1"});
        auto lv_b = dm("dm-1", "253:1", "512", "unsplittable", uuid_b, {"sda2"});
        if (a_first) {
            s.devs.push_back(lv_a);
            s.devs.push_back(lv_b);
        } else {
            s.devs.push_back(lv_b);
            s.devs.push_back(lv_a);
        }
        return ll::build_topology(s);
    };
    const auto forward = build(true);
    const auto reverse = build(false);
    REQUIRE(forward.data_rows.size() == 4);
    CHECK(forward.data_rows == reverse.data_rows);
    const auto has = [&](const std::string& row) {
        return std::find(forward.data_rows.begin(), forward.data_rows.end(), row) !=
               forward.data_rows.end();
    };
    CHECK(has("topology|lvm_vg|-|" + std::string(32, 'A') + "|sda1|-"));
    CHECK(has("topology|lvm_vg|-|" + std::string(32, 'B') + "|sda2|-"));
}

TEST_CASE("linux topology: a group's row name is the smallest name its volumes carry",
          "[disk_actions_linux]") {
    auto s = sda_with_two_partitions();
    s.devs.push_back(dm("dm-0", "253:0", "512", "zeta-one", lvm_uuid('1'), {"sda1"}));
    s.devs.push_back(dm("dm-1", "253:1", "512", "alpha-two", lvm_uuid('2'), {"sda2"}));
    const auto rep = ll::build_topology(s);
    REQUIRE(rep.data_rows.size() == 3);
    CHECK(rep.data_rows.back() == "topology|lvm_vg|alpha|" + kVgUuid + "|sda1,sda2|-");
}

TEST_CASE("linux partitions: a device-mapper partition map is a partition of its one slave",
          "[disk_actions_linux]") {
    ll::Snapshot s;
    s.devs.push_back(disk("sda", "8:0", "20971520"));
    s.devs.push_back(dm("dm-0", "253:0", "20971520", "mpatha", "mpath-3600a0980", {"sda"}));
    s.devs.push_back(dm("dm-1", "253:1", "2048", "mpatha1", "part1-mpath-3600a0980", {"dm-0"}));
    s.devs.push_back(dm("dm-2", "253:2", "4096", "mpatha2", "part2-mpath-3600a0980", {"dm-0"}));
    s.mounts = yuzu::shared::mount_entries("30 1 253:1 / /boot rw - xfs /dev/mapper/mpatha1 rw\n");
    const auto rep = ll::build_partitions(s);
    REQUIRE(rep.data_rows.size() == 2);
    CHECK(rep.data_rows[0] == "partition|dm-0|dm-1|1048576|xfs|/boot|sysfs");
    CHECK(rep.data_rows[1] == "partition|dm-0|dm-2|2097152|-|-|sysfs");
    CHECK(rep.level == dp::Level::Ok);
}

TEST_CASE("linux partitions: a partition map without exactly one slave constrains",
          "[disk_actions_linux]") {
    for (const auto& slaves : std::vector<std::vector<std::string>>{{}, {"sda", "sdb"}, {"gone"}}) {
        CAPTURE(slaves.size());
        ll::Snapshot s;
        s.devs.push_back(disk("sda", "8:0", "20971520"));
        s.devs.push_back(disk("sdb", "8:16", "20971520"));
        s.devs.push_back(dm("dm-1", "253:1", "2048", "p1", "part1-mpath-x", slaves));
        const auto rep = ll::build_partitions(s);
        REQUIRE(rep.data_rows.size() == 1);
        CHECK(rep.data_rows[0] == "partition|-|dm-1|1048576|-|-|sysfs");
        CHECK(rep.level == dp::Level::Constrained);
        CHECK(rep.reason == "linux:partitions:unresolved_member");
    }
}

TEST_CASE("linux partitions: only a part<N>- uuid makes a device-mapper device a partition",
          "[disk_actions_linux]") {
    ll::Snapshot s;
    s.devs.push_back(disk("sda", "8:0", "20971520"));
    for (const char* uuid : {"partx-mpath-x", "part-mpath-x", "part1", "mpath-part1-x", "LVM-part1-"})
        s.devs.push_back(dm("dm-0", "253:0", "2048", "n", uuid, {"sda"}));
    CHECK(ll::build_partitions(s).data_rows.empty());
}

namespace {

/// sda1 mounted at `n` places, /m00 up to /m<n-1>.
ll::Snapshot sda1_mounted(std::size_t n) {
    ll::Snapshot s = sda_with_two_partitions();
    std::string table;
    for (std::size_t i = 0; i < n; ++i) {
        char point[8];
        std::snprintf(point, sizeof point, "/m%02zu", i);
        table += std::to_string(30 + i) + " 1 8:1 / " + point + " rw - ext4 /dev/sda1 rw\n";
    }
    s.mounts = yuzu::shared::mount_entries(table);
    return s;
}

std::string first_points(std::size_t n) {
    std::string out;
    for (std::size_t i = 0; i < n; ++i) {
        char point[8];
        std::snprintf(point, sizeof point, "/m%02zu", i);
        out += (i ? "," : "") + std::string{point};
    }
    return out;
}

} // namespace

TEST_CASE("linux volumes and partitions: the mount_points field holds at most 32 entries",
          "[disk_actions_linux]") {
    for (const std::size_t n : {31u, 32u, 33u}) {
        CAPTURE(n);
        const bool capped = n > 32;
        const auto s = sda1_mounted(n);
        const auto vol = ll::build_volumes(s);
        REQUIRE(vol.data_rows.size() == 1);
        CHECK(vol.data_rows[0] == "volume|sda1|" + first_points(std::min<std::size_t>(n, 32)) +
                                      "|sda|ext4|1048576|sysfs");
        const auto part = ll::build_partitions(s);
        REQUIRE(part.data_rows.size() == 2);
        CHECK(part.data_rows[0] == "partition|sda|sda1|1048576|ext4|" +
                                       first_points(std::min<std::size_t>(n, 32)) + "|sysfs");
        CHECK(vol.level == (capped ? dp::Level::Constrained : dp::Level::Ok));
        CHECK(part.level == (capped ? dp::Level::Constrained : dp::Level::Ok));
        CHECK(vol.reason == (capped ? "linux:volumes:mount_points_capped" : ""));
        CHECK(part.reason == (capped ? "linux:partitions:mount_points_capped" : ""));
    }
}

TEST_CASE("linux rows: control and non-UTF-8 bytes in a name read as '?'", "[disk_actions_linux]") {
    const std::string bad_name = std::string{"v\x01"} + "g-l\xFFv";
    SECTION("topology") {
        auto s = sda_with_two_partitions();
        s.devs.push_back(dm("dm-0", "253:0", "512", bad_name.c_str(), lvm_uuid('A'), {"sda1"}));
        const auto rep = ll::build_topology(s);
        REQUIRE(rep.data_rows.size() == 2);
        CHECK(rep.data_rows[0] == "topology|lvm_lv|l?v|" + std::string(32, 'A') + "|sda1|vg=v?g");
    }
    SECTION("volumes") {
        auto s = sda_with_two_partitions();
        s.mounts = yuzu::shared::mount_entries(std::string{"30 1 8:1 / /m\x7f"} + "p\xC3 rw - ex\x02t4 /dev/sda1 rw\n");
        const auto rep = ll::build_volumes(s);
        REQUIRE(rep.data_rows.size() == 1);
        CHECK(rep.data_rows[0] == "volume|sda1|/m?p?|sda|ex?t4|1048576|sysfs");
    }
}

TEST_CASE("linux volumes: a mount whose name holds a comma is listed verbatim",
          "[disk_actions_linux]") {
    auto s = sda_with_two_partitions();
    s.mounts = yuzu::shared::mount_entries("30 1 8:1 / /media/alice/My,Disk rw - ext4 /dev/sda1 rw\n");
    const auto rep = ll::build_volumes(s);
    REQUIRE(rep.data_rows.size() == 1);
    CHECK(rep.data_rows[0] == "volume|sda1|/media/alice/My,Disk|sda|ext4|1048576|sysfs");
    CHECK(rep.level == dp::Level::Ok);
}
