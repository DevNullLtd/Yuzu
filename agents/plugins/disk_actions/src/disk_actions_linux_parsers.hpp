/**
 * disk_actions_linux_parsers.hpp -- the pure layer of the Linux `volumes`, `partitions` and
 * `topology` legs.
 *
 * No OS call, no I/O. The Linux TU (disk_actions_linux.cpp) reads /proc/self/mountinfo once and
 * /sys/class/block once into a Snapshot; the three builders below turn it into rows and the same
 * outcome (partitions::Report / partitions::Level) the Windows partitions leg uses, so every rule
 * is unit-tested on every host. Nothing under a mount point is opened, stat'ed or statvfs'ed:
 * sizes come from sysfs only.
 *
 * READER. The shell supplies a Reader (disk_actions_linux.cpp: SysfsReader) and assemble_device
 * turns what it answers into a BlockDev, so which read fault means what is decided here and tested
 * with a fake. A Reader answers:
 *   RawRead attr(name, rel)             /sys/class/block/<name>/<rel>, at most the shell's byte cap
 *   RawRead link(name)                  the target of /sys/class/block/<name>
 *   Listing slaves(name, limit)         the entry names of <name>/slaves, at most `limit` of them
 *   Listing blocks(limit)               the entry names of /sys/class/block, at most `limit` of them
 *   RawRead mountinfo()                 /proc/self/mountinfo, at most the shell's byte cap
 * A device name is a directory entry, never a path, and `rel` is one of the fixed attribute names
 * below.
 *
 * PARTIAL READS. A failed read is never an empty or a reduced success (the contract at
 * disk_actions_partitions.hpp). Each block-device attribute is `absent` (ENOENT: the attribute
 * does not exist for this device, such as `partition` on a whole disk) or `unread` (any other
 * errno, an over-cap read, or text that does not parse); the two are never merged. The snapshot
 * also says whether the /sys/class/block listing was cut short. Per action, with ConstraintAccumulator
 * tokens `linux:<action>:<token>`:
 *   mountinfo_unread / sysfs_unread   the source could not be read: UNAVAILABLE, no rows. A mount
 *                                     table with a line that does not parse is unread; topology
 *                                     does not use the mount table and never emits mountinfo_unread.
 *   enumeration_incomplete            the listing was cut short: rows read are kept, CONSTRAINED.
 *   attr_unread                       a device attribute is unread, or its dev or size is absent or
 *                                     does not parse: CONSTRAINED; a device without a usable dev and
 *                                     size has no row.
 *   unresolved_member                 a parent or slave name names no device in the snapshot (the
 *                                     layout changed between the listing and the reads), the layer
 *                                     graph holds a cycle, or a path runs past kMaxLayerDepth
 *                                     devices: the row keeps the members that resolved, '-' when
 *                                     none; CONSTRAINED. A device reached twice by different
 *                                     paths (a shared descendant) is not a cycle.
 *   unresolved_device (volumes,       a mounted /dev source matches no block device: no row, and a
 *     partitions)                     partition's mount join is incomplete; CONSTRAINED.
 *   mount_points_capped (volumes,     a device is mounted at more than kMaxMountPointsPerRow places:
 *     partitions)                     its row lists the first 32 in sort order; CONSTRAINED.
 *   zfs_unlisted (volumes)            a zfs mount is present and is not listed; CONSTRAINED.
 *   uncaptured_layout (topology)      at least one row, or an LVM layer that is not listed (a
 *                                     device-mapper uuid `LVM-` that is not the plain two-uuid
 *                                     form): no LVM, md or multipath layout has been captured on
 *                                     real hardware, so the leg is CONSTRAINED, with no row too.
 * Each level also applies with zero rows: an action answers ok only when the snapshot carries no
 * read fault.
 *
 * NOT LISTED, by design: network mounts, pseudo filesystems (no block device), loop-backed image
 * mounts (name loop*) and the partitions of a loop device, device-mapper targets other than LVM,
 * multipath and partition maps (a map is listed by `partitions` only), the internal layers of an
 * LVM thin pool, snapshot or cache (their uuid carries a layer suffix; they constrain topology
 * instead), zfs datasets, and a physical volume with no active
 * logical volume (sysfs has no volume-group object). A loop device is never listed, so an attribute
 * of its own that cannot be read does not constrain any action.
 *
 *   volume|<volume>|<mount_points>|<device>|<fstype>|<total_bytes>|<detail>
 *   partition|<disk>|<partition>|<size_bytes>|<type>|<mount_points>|<detail>
 *   topology|<kind>|<name>|<uuid>|<members>|<detail>
 */
#pragma once

#include "disk_actions_partitions.hpp"

#include <network_fstype.hpp>
#include <wire_utf8.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <initializer_list>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::disk_actions::linuxleg {

/// Whether a sysfs attribute exists (`ok`), does not exist (`absent`, ENOENT) or could not be read.
enum class Read { absent, unread, ok };

struct Attr {
    Read read = Read::absent;
    std::string text; ///< file content, unparsed; meaningful only when read == ok
};

/// One /sys/class/block entry. `parent` is the whole disk a partition sits under (set by the shell
/// when `partition` is ok); `slaves` are the names under slaves/.
struct BlockDev {
    std::string name;
    Attr dev;       ///< "major:minor"
    Attr size;      ///< 512-byte sectors
    Attr partition; ///< partition number, present on partitions only
    Attr parent;
    Attr dm_name;
    Attr dm_uuid;
    Attr md_level;
    Attr md_uuid;
    Read slaves_read = Read::absent;
    std::vector<std::string> slaves;
};

/// The outcome of one raw read: `missing` is ENOENT, `failed` any other error, `over_cap` a value
/// past the read's byte cap. Only `ok` carries text.
struct RawRead {
    enum class Kind { ok, missing, failed, over_cap };
    Kind kind = Kind::missing;
    std::string text;
};

/// A directory listing: `read` as for an attribute, `incomplete` when the iteration failed part-way.
/// `names` holds at most the limit the caller asked for.
struct Listing {
    Read read = Read::absent;
    std::vector<std::string> names;
    bool incomplete = false;
};

/// Most entries read from a device's slaves/ directory; one past it is `unread`, never a partial list.
inline constexpr std::size_t kMaxSlaves = 256;
/// Most devices read from /sys/class/block; one past it keeps these and sets enumeration_incomplete.
inline constexpr std::size_t kMaxBlockDevices = 4096;
/// Most devices on one path of the layer graph, the starting device included; a deeper path is
/// unresolved.
inline constexpr std::size_t kMaxLayerDepth = 32;
/// Most mount points in one volume or partition row; the rest are dropped in sort order and the
/// answer is constrained (`mount_points_capped`).
inline constexpr std::size_t kMaxMountPointsPerRow = 32;

struct Snapshot {
    yuzu::shared::MountTable mounts;
    bool mountinfo_unread = false;        ///< /proc/self/mountinfo unreadable or over its cap
    bool sysfs_unread = false;            ///< /sys/class/block could not be listed at all
    bool enumeration_incomplete = false;  ///< the listing errored part-way or reached its entry cap
    std::vector<BlockDev> devs;
};

namespace impl {

using DevNo = std::pair<std::uint32_t, std::uint32_t>;

[[nodiscard]] inline std::string_view trim(std::string_view s) noexcept {
    const auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; };
    while (!s.empty() && ws(s.front()))
        s.remove_prefix(1);
    while (!s.empty() && ws(s.back()))
        s.remove_suffix(1);
    return s;
}

[[nodiscard]] inline std::optional<std::uint64_t> number(const Attr& a) noexcept {
    return a.read == Read::ok ? partitions::impl::parse_u64(trim(a.text)) : std::nullopt;
}

/// Sectors, as bytes; nullopt when the text does not parse or the product would overflow.
[[nodiscard]] inline std::optional<std::uint64_t> size_bytes(const BlockDev& d) noexcept {
    const auto sectors = number(d.size);
    if (!sectors || *sectors > UINT64_MAX / 512)
        return std::nullopt;
    return *sectors * 512;
}

[[nodiscard]] inline std::optional<DevNo> devno(const BlockDev& d) noexcept {
    if (d.dev.read != Read::ok)
        return std::nullopt;
    const std::string_view t = trim(d.dev.text);
    const auto colon = t.find(':');
    if (colon == std::string_view::npos)
        return std::nullopt;
    const auto maj = partitions::impl::parse_u64(t.substr(0, colon));
    const auto min = partitions::impl::parse_u64(t.substr(colon + 1));
    if (!maj || !min || *maj > UINT32_MAX || *min > UINT32_MAX)
        return std::nullopt;
    return DevNo{static_cast<std::uint32_t>(*maj), static_cast<std::uint32_t>(*min)};
}

[[nodiscard]] inline bool is_loop(const BlockDev& d) noexcept {
    return d.name.compare(0, 4, "loop") == 0;
}

[[nodiscard]] inline bool is_partition(const BlockDev& d) noexcept {
    return number(d.partition).has_value();
}

/// The partition number of a device-mapper partition map (kpartx and multipath name its uuid
/// `part<N>-<parent uuid>`), nullopt for any other device. Sysfs has no `partition` file for it.
[[nodiscard]] inline std::optional<std::uint64_t> dm_partition_number(const BlockDev& d) noexcept {
    if (d.dm_uuid.read != Read::ok)
        return std::nullopt;
    std::string_view u = trim(d.dm_uuid.text);
    constexpr std::string_view kPart = "part";
    if (!u.starts_with(kPart))
        return std::nullopt;
    u.remove_prefix(kPart.size());
    const auto dash = u.find('-');
    if (dash == std::string_view::npos || dash == 0)
        return std::nullopt;
    return partitions::impl::parse_u64(u.substr(0, dash));
}

/// True when any attribute the builders rely on is unread, or dev/size/partition does not parse.
/// An absent attribute is not a fault, except dev and size, which every block device has.
[[nodiscard]] inline bool has_fault(const BlockDev& d) noexcept {
    const auto unread = [](const Attr& a) { return a.read == Read::unread; };
    return !devno(d) || !size_bytes(d) ||
           (d.partition.read == Read::ok && !number(d.partition)) || unread(d.partition) ||
           unread(d.parent) || unread(d.dm_name) || unread(d.dm_uuid) || unread(d.md_level) ||
           unread(d.md_uuid) || d.slaves_read == Read::unread;
}

[[nodiscard]] inline std::string token(std::string_view action, std::string_view what) {
    std::string t = "linux:";
    t += action;
    t += ':';
    t += what;
    return t;
}

[[nodiscard]] inline std::string join(const std::set<std::string>& names) {
    std::string out;
    for (const std::string& n : names) {
        if (!out.empty())
            out += ',';
        out += n;
    }
    return out.empty() ? std::string{"-"} : out;
}

/// The mount points of `entries` in sort order, at most kMaxMountPointsPerRow of them; `capped`
/// is set when any was dropped, so a field never grows with the host's mount table.
template <typename Entries>
[[nodiscard]] std::set<std::string> capped_mount_points(const Entries& entries, bool& capped) {
    std::set<std::string> all;
    for (const auto* e : entries)
        all.insert(e->mount_point);
    if (all.size() <= kMaxMountPointsPerRow)
        return all;
    capped = true;
    return {all.begin(), std::next(all.begin(), static_cast<std::ptrdiff_t>(kMaxMountPointsPerRow))};
}

/// A field as it may reach the wire: bytes that are not well-formed UTF-8 (a device-mapper name or a
/// mount point is whatever the kernel holds) and control bytes (C0 and DEL) read as '?'. CR and LF
/// stay for safe_output_field, which folds them to a space.
[[nodiscard]] inline std::string clean(std::string_view f) {
    std::string out{f};
    yuzu::shared::scrub_wire_bytes(out);
    for (char& c : out)
        if (c != '\r' && c != '\n' &&
            (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) == 0x7F))
            c = '?';
    return out;
}

[[nodiscard]] inline std::string row(std::string_view kind,
                                     std::initializer_list<std::string_view> fields) {
    std::string out{kind};
    for (const std::string_view f : fields) {
        out += '|';
        out += f.empty() ? std::string{"-"} : yuzu::util::safe_output_field(clean(f));
    }
    return out;
}

/// Name, device-number and dm-name lookups over the snapshot.
struct Index {
    std::map<std::string, const BlockDev*, std::less<>> by_name;
    std::map<DevNo, const BlockDev*> by_devno;
    std::map<std::string, const BlockDev*, std::less<>> by_dm_name;

    explicit Index(const std::vector<BlockDev>& devs) {
        for (const BlockDev& d : devs) {
            by_name.emplace(d.name, &d);
            if (const auto n = devno(d))
                by_devno.emplace(*n, &d);
            if (d.dm_name.read == Read::ok)
                by_dm_name.emplace(std::string{trim(d.dm_name.text)}, &d);
        }
    }

    [[nodiscard]] const BlockDev* find(std::string_view name) const {
        const auto it = by_name.find(name);
        return it == by_name.end() ? nullptr : it->second;
    }
};

/// Mounted block devices: block name -> its mount entries, in table order.
struct Mounted {
    std::map<std::string, std::vector<const yuzu::shared::MountEntry*>> by_dev;
    bool unresolved_device = false;
    bool zfs = false;
};

[[nodiscard]] inline Mounted mounted_devices(const yuzu::shared::MountTable& table, const Index& ix) {
    Mounted out;
    for (const yuzu::shared::MountEntry& e : table.entries) {
        if (e.fstype == "zfs") {
            out.zfs = true;
            continue;
        }
        if (yuzu::shared::is_network_fstype(e.fstype))
            continue;
        const BlockDev* dev = nullptr;
        if (const auto it = ix.by_devno.find({e.dev_major, e.dev_minor}); it != ix.by_devno.end())
            dev = it->second;
        if (dev == nullptr && e.source.compare(0, 5, "/dev/") == 0) {
            if (e.source == "/dev/fuse")
                continue; // a FUSE daemon that set no source name: a character device, never a disk
            // A filesystem that reports an anonymous device number (btrfs subvolumes, fuseblk):
            // resolve by the /dev source's basename, as a kernel block name or a dm name.
            const std::string_view base = std::string_view{e.source}.substr(e.source.rfind('/') + 1);
            dev = ix.find(base);
            if (dev == nullptr) {
                if (const auto it = ix.by_dm_name.find(base); it != ix.by_dm_name.end())
                    dev = it->second;
            }
            if (dev == nullptr) {
                out.unresolved_device = true;
                continue;
            }
        }
        if (dev == nullptr || is_loop(*dev))
            continue; // a pseudo filesystem, or a loop-backed image mount
        out.by_dev[dev->name].push_back(&e);
    }
    return out;
}

/// What a finished walk of one device found below it.
struct Reach {
    std::size_t height = 0; ///< devices on the longest path below, the device included
    bool cut = false;       ///< the depth cap stopped a path in this subtree
};

struct WalkState {
    struct Walked {
        std::size_t depth; ///< the depth the device was last walked at
        Reach reach;
    };
    std::set<std::string> active;
    std::map<std::string, Walked> done;
    bool unresolved = false;
};

/// Layer graph walk, the ONE walker behind the whole-disk resolution and the LVM member walk.
/// `children(d)` gives the names to follow from `d`, or nullopt when `d` ends this walk (a leaf,
/// added to `out`). A cycle, a name that is not in the snapshot and a path deeper than the cap
/// (kMaxLayerDepth, in devices from `d`, which is depth 1) set `unresolved`, even when another
/// branch resolved a leaf, and the answer does not depend on the order `children` lists names in.
/// State: the ACTIVE path (a device met again while on it is a cycle) and, for each COMPLETED
/// device, the depth it was walked at and the Reach of its subtree. A completed device met again is
/// a shared descendant: its leaves are already in `out`, so it is not walked again. Two cases
/// differ. A subtree that was walked whole is checked against the depth it is met at, because a
/// path to its deepest device that runs past the cap constrains however the device was first
/// reached. A subtree that the cap cut is walked again only at a strictly smaller depth, where it
/// may reach further, so a device is walked at most kMaxLayerDepth times.
template <class Children>
Reach walk_layers(const BlockDev& d, const Index& ix, Children& children,
                  std::set<std::string>& out, WalkState& st, std::size_t depth = 1) {
    if (st.active.contains(d.name)) {
        st.unresolved = true;
        return {};
    }
    if (depth > kMaxLayerDepth) {
        st.unresolved = true;
        return {0, true};
    }
    if (const auto it = st.done.find(d.name); it != st.done.end()) {
        const WalkState::Walked& seen = it->second;
        if (!seen.reach.cut) {
            const bool too_deep = depth + seen.reach.height - 1 > kMaxLayerDepth;
            st.unresolved = st.unresolved || too_deep;
            return {seen.reach.height, too_deep};
        }
        if (depth >= seen.depth)
            return seen.reach; // cut at this depth or a shallower one: `unresolved` is already set
    }
    st.active.insert(d.name);
    Reach reach{1, false};
    if (const std::optional<std::vector<std::string>> next = children(d)) {
        for (const std::string& name : *next) {
            if (const BlockDev* n = ix.find(name)) {
                const Reach below = walk_layers(*n, ix, children, out, st, depth + 1);
                reach.height = std::max(reach.height, below.height + 1);
                reach.cut = reach.cut || below.cut;
            } else {
                st.unresolved = true;
            }
        }
    } else {
        out.insert(d.name);
    }
    st.active.erase(d.name);
    st.done.insert_or_assign(d.name, WalkState::Walked{depth, reach});
    return reach;
}

/// The whole disks under `d`: the parent of a partition, the slaves of a dm or md device, walked
/// transitively; a plain disk is its own. True when the walk is not whole: a cycle, a parent or
/// slave that names no device in the snapshot, or too many layers.
[[nodiscard]] inline bool whole_disks(const BlockDev& d, const Index& ix,
                                      std::set<std::string>& out) {
    WalkState st;
    auto children = [](const BlockDev& x) -> std::optional<std::vector<std::string>> {
        if (is_partition(x))
            return std::vector<std::string>{std::string{trim(x.parent.text)}};
        if (!x.slaves.empty())
            return x.slaves;
        return std::nullopt;
    };
    (void)walk_layers(d, ix, children, out, st);
    return st.unresolved || out.empty(); // a walk that reaches no disk never reads as a clean answer
}

[[nodiscard]] inline bool is_lvm_layer(const BlockDev& d) noexcept {
    return d.dm_uuid.read == Read::ok && trim(d.dm_uuid.text).starts_with("LVM-");
}

/// The members of a logical volume: the devices its slaves lead to, descending through every
/// `LVM-` device-mapper layer (the hidden pool, data, metadata, cache and snapshot devices) and
/// stopping at the first device that is not one. `lv` itself is never a member. True when the walk
/// is not whole, as for whole_disks.
[[nodiscard]] inline bool lvm_members(const BlockDev& lv, const Index& ix,
                                      std::set<std::string>& out) {
    WalkState st;
    auto children = [](const BlockDev& x) -> std::optional<std::vector<std::string>> {
        if (is_lvm_layer(x) && !x.slaves.empty())
            return x.slaves;
        return std::nullopt;
    };
    (void)walk_layers(lv, ix, children, out, st);
    out.erase(lv.name);
    return st.unresolved;
}

[[nodiscard]] inline Attr to_attr(const RawRead& r) {
    switch (r.kind) {
    case RawRead::Kind::ok:
        return {Read::ok, r.text};
    case RawRead::Kind::missing:
        return {Read::absent, {}};
    case RawRead::Kind::failed:
    case RawRead::Kind::over_cap:
        break;
    }
    return {Read::unread, {}};
}

/// The whole disk a partition sits under: the second-to-last component of its /sys/class/block link
/// target (.../block/<disk>/<partition>). A failed read, or a target with no such component, is
/// `unread`.
[[nodiscard]] inline Attr parent_of(const RawRead& link) {
    if (link.kind != RawRead::Kind::ok)
        return {Read::unread, {}};
    const std::string parent =
        std::filesystem::path{link.text}.parent_path().filename().string();
    return parent.empty() ? Attr{Read::unread, {}} : Attr{Read::ok, parent};
}

} // namespace impl

/// One /sys/class/block entry read through `rd`. `dm/` and `md/` exist only on those device kinds,
/// so they are read for those names alone; the md uuid only when the level was read. A slaves/
/// listing that fails part-way or holds more than kMaxSlaves entries is `unread`.
template <class Reader>
[[nodiscard]] BlockDev assemble_device(Reader& rd, const std::string& name) {
    BlockDev d;
    d.name = name;
    d.dev = impl::to_attr(rd.attr(name, "dev"));
    d.size = impl::to_attr(rd.attr(name, "size"));
    d.partition = impl::to_attr(rd.attr(name, "partition"));
    if (d.partition.read == Read::ok)
        d.parent = impl::parent_of(rd.link(name));
    if (name.compare(0, 3, "dm-") == 0) {
        d.dm_name = impl::to_attr(rd.attr(name, "dm/name"));
        d.dm_uuid = impl::to_attr(rd.attr(name, "dm/uuid"));
    }
    if (name.compare(0, 2, "md") == 0) {
        d.md_level = impl::to_attr(rd.attr(name, "md/level"));
        if (d.md_level.read == Read::ok)
            d.md_uuid = impl::to_attr(rd.attr(name, "md/uuid"));
    }
    Listing slaves = rd.slaves(name, kMaxSlaves + 1);
    d.slaves_read = slaves.read;
    if (slaves.read == Read::ok) {
        if (slaves.incomplete || slaves.names.size() > kMaxSlaves)
            d.slaves_read = Read::unread;
        if (slaves.names.size() > kMaxSlaves)
            slaves.names.resize(kMaxSlaves);
        d.slaves = std::move(slaves.names);
    }
    return d;
}

/// The snapshot through `rd`: the mount table once, the device listing once, then each device. An
/// unreadable mount table sets mountinfo_unread; a block directory that cannot be listed sets
/// sysfs_unread and reads no device; a listing that fails part-way or holds more than
/// kMaxBlockDevices names sets enumeration_incomplete and keeps the first kMaxBlockDevices.
template <class Reader>
[[nodiscard]] Snapshot assemble_snapshot(Reader& rd) {
    Snapshot s;
    const RawRead mountinfo = rd.mountinfo();
    if (mountinfo.kind == RawRead::Kind::ok)
        s.mounts = yuzu::shared::mount_entries(mountinfo.text);
    else
        s.mountinfo_unread = true;

    Listing blocks = rd.blocks(kMaxBlockDevices + 1);
    if (blocks.read != Read::ok) {
        s.sysfs_unread = true;
        return s;
    }
    if (blocks.incomplete || blocks.names.size() > kMaxBlockDevices)
        s.enumeration_incomplete = true;
    if (blocks.names.size() > kMaxBlockDevices)
        blocks.names.resize(kMaxBlockDevices);
    for (const std::string& name : blocks.names)
        s.devs.push_back(assemble_device(rd, name));
    return s;
}

namespace impl {

/// Opens the report: the source tokens, then the per-device read faults. True when the action
/// cannot answer at all (a source is unreadable).
[[nodiscard]] inline bool begin(yuzu::shared::ConstraintAccumulator& acc, std::string_view action,
                                const Snapshot& s, bool needs_mounts) {
    const bool mountinfo = needs_mounts && (s.mountinfo_unread || s.mounts.malformed != 0);
    if (mountinfo)
        acc.add_failure(token(action, "mountinfo_unread"));
    if (s.sysfs_unread)
        acc.add_failure(token(action, "sysfs_unread"));
    if (mountinfo || s.sysfs_unread)
        return true;
    if (s.enumeration_incomplete) {
        acc.add_failure(token(action, "enumeration_incomplete"));
        acc.mark_incomplete();
    }
    for (const BlockDev& d : s.devs) {
        if (!is_loop(d) && has_fault(d)) {
            acc.add_failure(token(action, "attr_unread"));
            break;
        }
    }
    return false;
}

inline void conclude(partitions::Report& rep, const yuzu::shared::ConstraintAccumulator& acc,
                  std::string_view action, bool unavailable) {
    partitions::impl::finalize(rep, acc,
                               unavailable ? partitions::Level::Unavailable
                               : (acc.any_failure() || acc.incomplete()) ? partitions::Level::Constrained
                                                                         : partitions::Level::Ok,
                               action);
}

} // namespace impl

/// `volume|...` rows (no status row: the typed result status carries the level), one per mounted
/// block device. `rep.status_row` is built but the volumes leg does not write it.
[[nodiscard]] inline partitions::Report build_volumes(const Snapshot& s) {
    partitions::Report rep;
    yuzu::shared::ConstraintAccumulator acc;
    const bool unavailable = impl::begin(acc, "volumes", s, true);
    if (!unavailable) {
        const impl::Index ix{s.devs};
        const impl::Mounted mounted = impl::mounted_devices(s.mounts, ix);
        if (mounted.zfs)
            acc.add_failure(impl::token("volumes", "zfs_unlisted"));
        if (mounted.unresolved_device)
            acc.add_failure(impl::token("volumes", "unresolved_device"));
        bool unresolved = false;
        bool capped = false;
        for (const auto& [name, entries] : mounted.by_dev) {
            const BlockDev* dev = ix.find(name);
            const auto bytes = impl::size_bytes(*dev);
            if (!bytes || !impl::devno(*dev))
                continue; // no capacity or device number, no row (attr_unread already says so)
            const std::set<std::string> mount_points = impl::capped_mount_points(entries, capped);
            std::set<std::string> disks;
            unresolved = impl::whole_disks(*dev, ix, disks) || unresolved;
            rep.data_rows.push_back(format_volume_row(impl::clean(name),
                                                      impl::clean(impl::join(mount_points)),
                                                      impl::clean(impl::join(disks)),
                                                      impl::clean(entries.front()->fstype),
                                                      bytes, "sysfs"));
        }
        if (unresolved)
            acc.add_failure(impl::token("volumes", "unresolved_member"));
        if (capped)
            acc.add_failure(impl::token("volumes", "mount_points_capped"));
    }
    impl::conclude(rep, acc, "volumes", unavailable);
    return rep;
}

/// One `partition|...` row per block device that carries a partition number: a sysfs `partition`
/// attribute, or a device-mapper partition map (uuid `part<N>-`), which lists its one slave as the
/// disk. A partition map with no slave, several slaves or a slave outside the snapshot has disk
/// '-' and constrains the answer. Both columns are kernel names (`dm-N` for a map).
[[nodiscard]] inline partitions::Report build_partitions(const Snapshot& s) {
    partitions::Report rep;
    yuzu::shared::ConstraintAccumulator acc;
    const bool unavailable = impl::begin(acc, "partitions", s, true);
    if (!unavailable) {
        const impl::Index ix{s.devs};
        const impl::Mounted mounted = impl::mounted_devices(s.mounts, ix);
        if (mounted.unresolved_device)
            acc.add_failure(impl::token("partitions", "unresolved_device"));
        bool unresolved = false;
        bool capped = false;
        for (const BlockDev& d : s.devs) {
            const auto bytes = impl::size_bytes(d);
            const bool dm_map = impl::dm_partition_number(d).has_value();
            if (impl::is_loop(d) || !(impl::is_partition(d) || dm_map) || !bytes || !impl::devno(d))
                continue;
            std::string disk = dm_map ? (d.slaves.size() == 1 ? d.slaves.front() : std::string{})
                                      : std::string{impl::trim(d.parent.text)};
            if (ix.find(disk) == nullptr) {
                unresolved = true;
                disk.clear();
            }
            std::set<std::string> mount_points;
            std::string type;
            if (const auto it = mounted.by_dev.find(d.name); it != mounted.by_dev.end()) {
                type = it->second.front()->fstype;
                mount_points = impl::capped_mount_points(it->second, capped);
            }
            rep.data_rows.push_back(impl::row("partition", {disk, d.name, std::to_string(*bytes), type,
                                                            impl::join(mount_points), "sysfs"}));
        }
        std::sort(rep.data_rows.begin(), rep.data_rows.end());
        if (unresolved)
            acc.add_failure(impl::token("partitions", "unresolved_member"));
        if (capped)
            acc.add_failure(impl::token("partitions", "mount_points_capped"));
    }
    impl::conclude(rep, acc, "partitions", unavailable);
    return rep;
}

namespace impl {

/// A dm-name is "<vg>-<lv>" with a hyphen inside either name doubled. nullopt when no single
/// hyphen separates the two.
[[nodiscard]] inline std::optional<std::pair<std::string, std::string>>
split_lvm_name(std::string_view dm_name) {
    std::string vg;
    for (std::size_t i = 0; i < dm_name.size(); ++i) {
        if (dm_name[i] != '-') {
            vg += dm_name[i];
        } else if (i + 1 < dm_name.size() && dm_name[i + 1] == '-') {
            vg += '-';
            ++i;
        } else {
            std::string lv;
            for (std::size_t j = i + 1; j < dm_name.size(); ++j) {
                lv += dm_name[j];
                if (dm_name[j] == '-' && j + 1 < dm_name.size() && dm_name[j + 1] == '-')
                    ++j;
            }
            if (vg.empty() || lv.empty())
                return std::nullopt;
            return std::pair{std::move(vg), std::move(lv)};
        }
    }
    return std::nullopt;
}

/// The members of `d` that name a device in the snapshot; `unresolved` is set for any that do not.
[[nodiscard]] inline std::set<std::string> resolved_slaves(const BlockDev& d, const Index& ix,
                                                           bool& unresolved) {
    std::set<std::string> out;
    for (const std::string& s : d.slaves) {
        if (ix.find(s) != nullptr)
            out.insert(s);
        else
            unresolved = true;
    }
    return out;
}

} // namespace impl

/// `topology|...` rows: lvm_lv and lvm_vg (dm uuid LVM-), multipath (dm uuid mpath-), md. The leg
/// is constrained whenever it emits a row (see the header comment).
[[nodiscard]] inline partitions::Report build_topology(const Snapshot& s) {
    partitions::Report rep;
    yuzu::shared::ConstraintAccumulator acc;
    const bool unavailable = impl::begin(acc, "topology", s, false);
    if (!unavailable) {
        constexpr std::string_view kLvm = "LVM-";
        constexpr std::string_view kMpath = "mpath-";
        constexpr std::size_t kLvmUuid = 32; // each half of an LVM- uuid
        const impl::Index ix{s.devs};
        struct Group {
            std::set<std::string> names; // every parsed vg name the group's volumes carry
            std::set<std::string> members;
        };
        std::map<std::string, Group> groups; // 32-character vg uuid -> group
        bool unresolved = false;
        bool unlisted_layer = false;
        for (const BlockDev& d : s.devs) {
            const std::string_view uuid = impl::trim(d.dm_uuid.text);
            const std::string_view name = impl::trim(d.dm_name.text);
            const bool lvm = d.dm_uuid.read == Read::ok && uuid.substr(0, kLvm.size()) == kLvm;
            if (lvm && uuid.size() != kLvm.size() + 2 * kLvmUuid) {
                unlisted_layer = true; // an internal layer (thin pool, snapshot, cache): not listed
            } else if (lvm) {
                const std::string_view vg_uuid = uuid.substr(kLvm.size(), kLvmUuid);
                const std::string_view lv_uuid = uuid.substr(kLvm.size() + kLvmUuid);
                const auto names = d.dm_name.read == Read::ok ? impl::split_lvm_name(name)
                                                              : std::nullopt;
                const std::string vg = names ? names->first : "-";
                std::set<std::string> members;
                unresolved = impl::lvm_members(d, ix, members) || unresolved;
                rep.data_rows.push_back(impl::row(
                    "topology", {"lvm_lv", names ? names->second : std::string{name}, lv_uuid,
                                 impl::join(members), "vg=" + vg}));
                Group& g = groups[std::string{vg_uuid}];
                if (names)
                    g.names.insert(names->first);
                g.members.insert(members.begin(), members.end());
            } else if (d.dm_uuid.read == Read::ok && uuid.substr(0, kMpath.size()) == kMpath &&
                       uuid.size() > kMpath.size() && d.dm_name.read == Read::ok) {
                rep.data_rows.push_back(impl::row(
                    "topology", {"multipath", name, uuid.substr(kMpath.size()),
                                 impl::join(impl::resolved_slaves(d, ix, unresolved)), "-"}));
            } else if (d.name.compare(0, 2, "md") == 0 && d.md_level.read == Read::ok) {
                rep.data_rows.push_back(impl::row(
                    "topology",
                    {"md", d.name, d.md_uuid.read == Read::ok ? impl::trim(d.md_uuid.text) : "",
                     impl::join(impl::resolved_slaves(d, ix, unresolved)),
                     "level=" + std::string{impl::trim(d.md_level.text)}}));
            }
        }
        for (const auto& [vg_uuid, g] : groups)
            rep.data_rows.push_back(impl::row(
                "topology", {"lvm_vg", g.names.empty() ? "-" : *g.names.begin(), vg_uuid,
                             impl::join(g.members), "-"}));
        std::sort(rep.data_rows.begin(), rep.data_rows.end());
        if (unresolved)
            acc.add_failure(impl::token("topology", "unresolved_member"));
        if (!rep.data_rows.empty() || unlisted_layer)
            acc.add_failure(impl::token("topology", "uncaptured_layout"));
    }
    impl::conclude(rep, acc, "topology", unavailable);
    return rep;
}

} // namespace yuzu::disk_actions::linuxleg
