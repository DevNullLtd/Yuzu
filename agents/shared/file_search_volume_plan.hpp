/**
 * file_search_volume_plan.hpp -- the volume plan of an on-demand disk search and the path rules it shares with the
 * rows of a search. Pure: it reads a mount table the caller already parsed, never the filesystem. It lives in
 * agents/shared so a second plugin that walks local disks plans them with the same rule; the files plugin
 * re-exports every name (file_search_rows.hpp, file_search_volumes.hpp) and keeps its own fsv1 cursor, which binds
 * a search to the plan's hashes.
 *
 * A search walks ONE ROOT but may cross many mounts. The plan decides, from the mount table alone, which
 * mounts are searched (UNITS), which are not and why (REFUSED rows), and which mount points each unit's
 * walk must never enter (its PRUNE set). One slice searches one unit.
 *
 * PATH TESTS. Every path test here is on a component boundary (under()): /home2 is not under /home.
 *
 * CASE TWINS (macOS). Mount paths compare folded. Where the table lists two local mounts under spellings that differ
 * only in case or Unicode normalisation (a case-sensitive volume holds both), a local mount's path at or below such a
 * spelling is placed by the bytes of its components from the first one in which the listed spellings differ through the
 * spelling's last: a root named on one of the two searches that one, and `/` or `*` gives each its own unit. The
 * components before them fold. A comparison with no such spelling at or above its prefix is decided by the fold alone,
 * and network mounts always are.
 *
 * WINDOWS. A Windows walk never crosses a volume (a mount point is a reparse entry and is skipped), so its
 * mount table is the ONE volume that holds the root: mount_point is the label `/C:` or `/Volume{guid}`,
 * root_field the volume GUID path, fstype the filesystem name of a fixed drive or a drive-type token that
 * the allow-list refuses. The volume GUID path is part of the unit's hash, so a drive letter re-pointed
 * between slices ends the search (mount_table_changed). Its `source` is kNtfsEnumSource when the volume is to
 * be searched through its NTFS file records; that choice is part of the hash too, so a choice that changes
 * between slices answers source_changed (retryable) before anything is searched, and the previous cursor
 * stands.
 *
 * WHAT THE PLAN READS. The mounts at or under the root, plus the mounts that contain the root; a later
 * entry for a mount point covers an earlier one (the plan does that itself, so it never depends on the
 * reader). The mount that contains the root is the longest of the latter.
 * Without one the table does not describe the root and the plan is not valid.
 *
 * IDENTITY. A mount is its device label ("major:minor") and its root field, except an APFS mount whose source
 * parses (parse_apfs_source): that is its container and volume, so a snapshot and the volume it was taken of
 * are one identity whatever their device labels. Two in-scope mounts with
 * EQUAL identity are one subtree mounted twice: one stays (the mount containing the root if it is one of
 * them, else the first by mount-point bytes) and the other is not_searched/duplicate_mount. Mounts that
 * share a label but differ in root are separate units (btrfs subvolume mounts, a ReadWritePaths
 * self-bind, a directory bind), each walked from its own mount point. Containment is deliberately NOT
 * used: a walk cannot cross a btrfs subvolume boundary (other_device in fs_walk.hpp), so a mount
 * contained in another is not reachable through it.
 *
 * WHICH MOUNTS ARE SEARCHED. The allow-list (is_searchable_local_fstype), and on Linux the one overlay mount at `/`
 * when its layers are local (OVERLAY ROOT below). Every other in-scope mount is a refused row with its own reason,
 * decided in this order: network type, or the overlay root over a network mount -> network_mount; a /tmp or
 * /var/tmp bind from a private namespace -> private_namespace; a Windows volume that could not be read
 * (kUnreadableVolume) -> volume_unreadable; not on the allow-list -> fstype_not_allowed; an APFS snapshot that does
 * not contain the root -> snapshot; a macOS volume that is not a fixed local disk, which does not contain the root
 * (NOT FIXED DISKS below) -> fstype_not_allowed; macOS data volume under a root of "/" and no verified firmlinks in
 * the table ->
 * firmlinks_only (the system volume reaches it through its firmlinks; walking its mount point too would find
 * everything twice; see DATA VOLUME below); beneath a network
 * mount -> behind_network_mount (reaching it would open a directory on that mount); equal identity to a
 * kept mount -> duplicate_mount. A mount that is only an ANCESTOR of a unit and is of another refused type
 * (tmpfs, overlay) never blocks it: it is crossed by one no-follow open per hop and never listed.
 *
 * OVERLAY ROOT (Linux). A container's root filesystem is an overlay mounted at `/`, and overlay is not on the
 * allow-list, so without a rule a search of `/` in a container would plan nothing and read as nothing found. The
 * overlay mounted at `/` is searched when overlay_backing(entry, table) is local: every layer a plain absolute directory
 * and none on or under a network-type mount of the table. Over a network mount it is network_mount; when a layer
 * cannot be judged from its spelling, or the kept entry holds no options, it is fstype_not_allowed. Every other
 * overlay mount stays fstype_not_allowed (the merged directory of a container on its host is not a volume of the
 * host), and is_searchable_local_fstype does not list overlay.
 *
 * MOUNTS BELOW AN OVERLAY (Linux). A mount strictly below an overlay that rests on a network mount, the one at `/` or
 * any other, is behind_network_mount: reaching it goes through that overlay. An overlay that cannot be judged does not
 * refuse what is below it. The plan makes one overlay_backing call per overlay; inside a call, the overlays it rests on
 * are judged again (to a depth of four, each holder once per level), so an overlay that backs several is judged inside
 * each of them.
 *
 * NETWORK SPELLINGS. network_spellings is the one set of the places no walk opens: each network or strict-network
 * mount of the table as listed and, on macOS, in its other spelling under or outside the Data volume, whether or not
 * a firmlink pair verified. A walk that would start at or below one is refused: the share's own row reads
 * network_mount (fstype_not_allowed for a bare or unlisted fuse mount) and any other mount's behind_network_mount. A
 * share strictly below a walk root is pruned (Unit::network). Paths compare in one folded spelling
 * (detail::plan_spelling). A macOS share at the Data volume's mount point is spelled `/` too: the system volume reaches
 * that volume through its firmlinks, so no walk of any root is planned.
 *
 * PRUNING. A unit's prune set is its network spellings and every in-scope mount point strictly BELOW its walk root,
 * refused and dropped mounts included, never an ancestor. The walk never enters them and reports nothing for them: the
 * plan's rows are the one record of a pruned mount, a nested unit by its own volume row and a refused
 * mount by its own refused row (not_searched, or partial for firmlinks_only). So a mount point's own
 * directory name is not a match candidate. The exception is a path in Unit::respelled, a spelling the table does not
 * list: walk_root's spelling of a mount under a root typed in another case, a share's other spelling that the share's
 * own row does not stand for, and, on a Data tree with no verified firmlink, the Data spelling of a refused local
 * mount. A walk given the list names such a path as a gap where its directory is listed (network_mount for a share's
 * spelling on macOS, else other_device) and adds no row. Unit::answered holds the re-spellings of a typed root that
 * stand for a mount the type rules admit: the walk reads the device of such an entry, and leaves it out with no gap
 * when it is on another device, since that mount's own unit, row or dropped count answers for it. Nothing of any other
 * respelled entry is read.
 * The Data volume's tree also prunes its verified firmlink directories (DATA VOLUME).
 *
 * CAPS. At most kMaxVolumes volumes are planned, units first and then refused rows; the rest are counted
 * in volumes_dropped and make the verdict partial. A mount point longer than kMaxVolumePathBytes cannot
 * be a row and is counted the same way. Prune sets are computed before the cap. The rows refused_with_respelled adds
 * take the room the cap left, and the rest are counted in the count it returns.
 *
 * CONTAINERS. On macOS the kept mounts whose source parses as one APFS container (parse_apfs_source) are ONE unit:
 * its first tree is the mount containing the root, else the first by mount point, and the container's other mounts
 * follow in `more`, each walked from its own mount point like any unit. A unit is what one hung disk can stall,
 * so a worker abandoned in one tree stalls every tree of its container (Unit::key). The cap counts trees
 * (tree_count) and a volume cursor's index counts them too (trees); grouping comes after the cap, so a container
 * never hides volumes behind itself.
 *
 * NOT FIXED DISKS (macOS). The root `*` is every fixed local disk, and the kernel's mount record names two kinds of
 * volume that are not one: a volume the kernel marks removable (MountEntry::removable: removable media, and every
 * attached disk image measured), and a volume it keeps out of the user's view (MountEntry::hidden) in an APFS
 * container other than the one that holds the root, which is a system-role volume of the firmware container (the
 * volumes under /System/Volumes that are not of the boot container). Neither is a unit; each is a refused row
 * (fstype_not_allowed) whose fstype column reads `removable` or `nobrowse`, as a Windows removable drive reads
 * `removable`. The mount that contains the root is never refused for what it is, so a root named on such a volume
 * is searched. The hidden volumes of the root's own container stay trees of its unit (CONTAINERS).
 *
 * DATA VOLUME (macOS). The system volume reaches the directories of the Data volume that a firmlink names, so a search
 * of `/` walks those through it. With the table's verified firmlinks (MountTable::firmlinks: only a reader that made
 * the bounded verified read sets them, and only a list with at least one verified pair counts), the Data volume is
 * searched too, as a tree of its container walked from its mount point with the verified data-side directories
 * (Unit::firmlink_prune, byte order, also in its prune set) left to the walk of `/`, so every file is found once:
 * through the firmlink when a firmlink names its directory, through the Data tree otherwise. A pair that did not
 * verify prunes nothing. Without the list (never read, not read in time, or no pair verified) the Data volume stays
 * firmlinks_only under `/` and `*`; a root on the Data volume still walks its tree, which leaves out the Data spelling
 * of every local mount of a type no search enters outside /System/Volumes (a gap, no row). A root of the Data volume's
 * own mount point prunes no firmlink directory: the volume is the containing mount. With verified pairs the Data tree
 * also prunes the Data spelling of a local mount that lies on a verified firmlink (NETWORK
 * SPELLINGS covers every share). A share's other spelling that the share's own row does not stand for (a Data
 * spelling on no verified firmlink, or a share listed outside the root) goes to Unit::respelled, since it can be a
 * local directory of its own (PRUNING).
 *
 * ALL VOLUMES. The root `*` (kAllVolumesRoot) names every local volume of the host. It is not a path on any
 * OS, so one spelling serves all three. On Linux and macOS it plans exactly as root `/`, which already
 * plans every mount. On Windows every listed volume is in scope, none contains another and there is no
 * containing mount: each is a unit walked from its own mount point, in byte order, and the plan is valid
 * only with at least one entry.
 */
#pragma once

#include <file_search_coverage.hpp>
#include <network_fstype.hpp>
#include <sha256.hpp>

#if defined(__APPLE__)
#include <macos_name_fold.hpp>
#endif

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::shared::file_search {

/// The platform a leg runs on; it picks the name rule, the user-directory rule and the mount rules.
enum class Os { linux_os, macos, windows };

/// Volumes (units, then refused rows) one search plans; the rest are counted, never silently lost.
inline constexpr std::size_t kMaxVolumes = 64;

/// The root that names every local volume. Not a path on any OS; the request parser accepts exactly this text.
inline constexpr std::string_view kAllVolumesRoot = "*";

/// Bounds on what a plan can name: a mount point and a filesystem type.
inline constexpr std::size_t kMaxVolumePathBytes = 4'096;
inline constexpr std::size_t kMaxFstypeBytes = 64;

// ---- path tests ----

/// `path` is `prefix` or below it, on a component boundary. Both are absolute and have no trailing slash
/// ("/" is the prefix of everything). The ONE component-boundary test every path rule here uses.
[[nodiscard]] constexpr bool under(std::string_view path, std::string_view prefix) noexcept {
    if (prefix == "/")
        return !path.empty() && path.front() == '/';
    return path.size() >= prefix.size() && path.substr(0, prefix.size()) == prefix &&
           (path.size() == prefix.size() || path[prefix.size()] == '/');
}

// ASCII-only case folding: a Windows label compares `Users` and the volume's profile names this way and no
// further (the rule is a path rule, not a lookup). user_profile_model.hpp's iequals_ascii is not reused: it goes
// through std::tolower (locale-dependent, not constexpr) and the label rules here are constexpr.
[[nodiscard]] constexpr char ascii_lower(char c) noexcept {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

[[nodiscard]] constexpr bool ascii_ieq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (ascii_lower(a[i]) != ascii_lower(b[i]))
            return false;
    return true;
}

/// A Windows label `/<volume>/Users/<name>[/...]`: <volume> is the label's first component in either form
/// (`C:` or `Volume{guid}`), `Users` and the excluded names compare ASCII-case-insensitively, and the
/// shared profile directories (Public, Default, Default User, All Users) are system.
[[nodiscard]] constexpr bool is_windows_user_profile_path(std::string_view path) noexcept {
    if (path.empty() || path.front() != '/')
        return false;
    path.remove_prefix(1);
    const auto component = [&path](std::string_view& out) {
        if (path.empty())
            return false;
        const std::size_t slash = path.find('/');
        out = path.substr(0, slash);
        path = slash == std::string_view::npos ? std::string_view{} : path.substr(slash + 1);
        return true;
    };
    std::string_view volume, users, name;
    if (!component(volume) || volume.empty() || !component(users) || !ascii_ieq(users, "Users") ||
        !component(name) || name.empty())
        return false;
    for (const std::string_view shared : {"Public", "Default", "Default User", "All Users"})
        if (ascii_ieq(name, shared))
            return false;
    return true;
}

/// A user profile directory or anything below one. Linux: /home/<name> and /root, and the same layout's
/// spellings /var/home/<name> and /var/roothome (on an ostree-based system /home is a link the walk never
/// follows, so every home is reached as /var/home/<name>). macOS: /Users/<name> except /Users/Shared, and
/// /private/var/root (/var is a link there, so /var/root is never walked into and is not tagged); a path
/// below /System/Volumes/Data (the root of a complete data-volume search) is read without that prefix. A
/// home relocated elsewhere, or spelled in another case, is NOT tagged: the tag is a path rule, not a lookup.
/// Windows: /<volume>/Users/<name> (is_windows_user_profile_path), in either label form; a profile kept
/// elsewhere is reached through the unit's user roots (under_user_root).
[[nodiscard]] constexpr bool is_user_profile_path(std::string_view path, Os os) noexcept {
    if (os == Os::windows)
        return is_windows_user_profile_path(path);
    if (os == Os::linux_os)
        return (path.size() > 6 && path.substr(0, 6) == "/home/") || (path.size() > 10 && path.substr(0, 10) == "/var/home/") ||
               under(path, "/root") || under(path, "/var/roothome");
    constexpr std::string_view kDataVolume = "/System/Volumes/Data";
    if (under(path, kDataVolume))
        path.remove_prefix(kDataVolume.size());
    if (under(path, "/private/var/root"))
        return true;
    return path.size() > 7 && path.substr(0, 7) == "/Users/" && !under(path, "/Users/Shared");
}

/// `path` is one of `roots`, or below one, on a component boundary. `roots` are labels in the walked
/// unit's own namespace, and only the Windows shell supplies any (the POSIX one returns none), so the
/// comparison is the Windows label rule: ASCII-folded, on a component boundary.
[[nodiscard]] inline bool under_user_root(std::string_view path, std::span<const std::string> roots) noexcept {
    for (const std::string& root : roots) {
        if (root.empty())
            continue; // an empty prefix would read every path as user
        if (path.size() >= root.size() && ascii_ieq(path.substr(0, root.size()), root) &&
            (path.size() == root.size() || path[root.size()] == '/'))
            return true;
    }
    return false;
}


/// Strictly below: under() and not equal.
[[nodiscard]] inline bool strictly_under(std::string_view path, std::string_view prefix) noexcept {
    return path != prefix && under(path, prefix);
}

// ---- the plan ----

/// The token a Windows mount entry's `source` carries when its volume is to be searched through the NTFS file
/// records (file_search_win_rules.hpp, enum_source_token); the volume row names it too. Read on Windows only:
/// on POSIX `source` is the mounted device, whatever it is called.
inline constexpr std::string_view kNtfsEnumSource = "ntfs_enum";

/// How a unit is searched.
enum class UnitSource { walk, ntfs_enum };

/// One mount the search walks, from its own mount point (or, for the mount that contains the root, from
/// the root). A unit is the thing one hung disk can stall: on macOS the mounts of one disk container are ONE unit,
/// its first tree and the `more` that follow, each tree walked from its own mount point as a tree of its own.
struct Unit {
    std::string mount_point;
    std::string fstype;
    std::string label;      // "major:minor"
    std::string root_field; // the mount's root inside its filesystem
    std::string walk_root;
    std::vector<std::string> prune; // mount points strictly below walk_root, in byte order
    /// The network_spellings strictly below walk_root (also in `prune`). A walk compares these in the plan's folded
    /// spelling at every hop; every other prune entry it compares byte for byte.
    std::vector<std::string> network;
    /// The `prune` entries the table does not list in that spelling: walk_root's spelling of a mount the table spells
    /// otherwise, or, on a macOS Data tree with no verified firmlink, the Data spelling of a refused local mount. Either
    /// can be a local directory of its own, so a walk reports it as a gap.
    std::vector<std::string> respelled;
    /// The `respelled` entries that are walk_root's spelling of a mount the type rules admit (a unit, its twin, or a
    /// unit the cap drops): that mount is searched or counted under its own name, so a walk may leave such an entry out
    /// when it is on another device. No other entry is read.
    std::vector<std::string> answered;
    /// Paths of this tree the walk leaves to another tree because a verified firmlink reaches them there (macOS
    /// data volume); empty for every other tree. Covered by the units hash, so a cursor ends when it changes.
    std::vector<std::string> firmlink_prune;
    UnitSource source{UnitSource::walk};
    /// The disk container this tree belongs to (macOS); empty when the tree is a unit of its own. Every tree of one
    /// container carries the same value, which is what makes the key one.
    std::string container;
    std::vector<Unit> more; // the container's further trees, same shape, none with trees of its own

    /// The key an abandoned worker is recorded under: the volume's identity, never the spelling of its mount
    /// point (a Windows volume is reached as `/C:` or as `/Volume{guid}`, and one hung volume must not take a
    /// stalled slot per spelling). It is the identity build_plan already uses for one subtree mounted twice
    /// (label and root field), plus the type, plus the source when it is not the walk; a tree of a container
    /// is keyed by the container, so a worker abandoned in one tree stalls its siblings. units_hash below covers
    /// the fields itself, mount point included, and does not go through key().
    [[nodiscard]] std::string key() const {
        std::string out = container.empty() ? label + '\x1f' + root_field + '\x1f' + fstype : "container\x1f" + container;
        if (source == UnitSource::ntfs_enum)
            out.append(1, '\x1f').append(kNtfsEnumSource);
        return out;
    }
};

/// The trees of `units` in the order they are searched: each unit's first tree, then its `more`. The index of a
/// volume cursor counts these.
[[nodiscard]] inline std::vector<const Unit*> trees(const std::vector<Unit>& units) {
    std::vector<const Unit*> out;
    for (const Unit& u : units) {
        out.push_back(&u);
        for (const Unit& t : u.more)
            out.push_back(&t);
    }
    return out;
}

/// How many trees `units` hold: what the volume cap counts and what a cursor index is checked against.
[[nodiscard]] inline std::size_t tree_count(const std::vector<Unit>& units) {
    std::size_t n = units.size();
    for (const Unit& u : units)
        n += u.more.size();
    return n;
}

struct Refused {
    std::string mount_point;
    std::string fstype; // cut at kMaxFstypeBytes
    Reason reason{Reason::fstype_not_allowed};
};

struct VolumePlan {
    /// false, and nothing else is set, when no mount in the table contains the root, when judging the overlays needed
    /// more steps than the plan's budget (yuzu::shared::kMaxOverlayJudgeSteps) or when the stop flag answered true.
    bool valid{false};
    std::vector<Unit> units;
    std::vector<Refused> refused;
    std::size_t volumes_dropped{0};
    std::string units_hash;   // 16 lowercase hex digits
    std::string other_source_hash; // units_hash with every unit's source swapped (walk <-> NTFS file records)
    std::string refused_hash; // 16 lowercase hex digits
};

/// The trees of a plan in search order (see trees(units)).
[[nodiscard]] inline std::vector<const Unit*> trees(const VolumePlan& plan) {
    return trees(plan.units);
}

/// Refused rows, and how many volumes and rows are left out of them.
struct RefusedRows {
    std::vector<Refused> rows;
    std::size_t volumes_dropped{0};
};

/// The refused rows of a plan of "/" for a caller whose walk takes no Unit::respelled list: the plan's own, then a
/// network_mount row per re-spelled entry while trees plus rows are below kMaxVolumes; each entry past that is counted
/// on top of the plan's volumes_dropped. A plan of "/" with no firmlink list re-spells one thing, a share's other
/// spelling that the share's own row does not stand for.
[[nodiscard]] inline RefusedRows refused_with_respelled(const VolumePlan& plan) {
    RefusedRows out{plan.refused, plan.volumes_dropped};
    const std::size_t planned = tree_count(plan.units);
    for (const Unit* tree : trees(plan))
        for (const std::string& path : tree->respelled) {
            if (planned + out.rows.size() < kMaxVolumes)
                out.rows.push_back({path, {}, Reason::network_mount});
            else
                ++out.volumes_dropped;
        }
    return out;
}

/// The fstype column of a refused row whose volume the kernel marks removable (a Windows removable drive reads the same).
inline constexpr std::string_view kRemovableVolume = "removable";

/// The fstype column of a refused row whose volume is hidden (mounted nobrowse) in another APFS container than the root's.
inline constexpr std::string_view kHiddenVolume = "nobrowse";

namespace detail {

[[nodiscard]] inline std::string label_of(const yuzu::shared::MountEntry& e) {
    return std::to_string(e.dev_major) + ":" + std::to_string(e.dev_minor);
}

/// What the source of a macOS APFS mount names; nullopt for every other mount and for a source that is not an APFS
/// spelling.
[[nodiscard]] inline std::optional<yuzu::shared::ApfsSource> apfs_source_of(const yuzu::shared::MountEntry& e, Os os) {
    if (os != Os::macos || e.fstype != "apfs")
        return std::nullopt;
    return yuzu::shared::parse_apfs_source(e.source);
}

/// A /tmp or /var/tmp mount that a service manager bound in from a private per-service directory. The
/// root field is relative to the SOURCE filesystem, so what precedes the directory depends on the layout
/// (/tmp/..., /..., /@/tmp/... on a subvolume): the rule reads the last two components only. The root's
/// last component is `tmp` and the one before it starts with `systemd-private-`.
[[nodiscard]] inline bool is_private_tmp_bind(const yuzu::shared::MountEntry& e) {
    if (e.mount_point != "/tmp" && e.mount_point != "/var/tmp")
        return false;
    std::string_view r = e.root;
    constexpr std::string_view kTail = "/tmp";
    if (!r.ends_with(kTail))
        return false;
    r.remove_suffix(kTail.size());
    const auto slash = r.rfind('/');
    return slash != std::string_view::npos && r.substr(slash + 1).starts_with("systemd-private-");
}

inline constexpr const char* kMacosDataVolume = "/System/Volumes/Data";

/// The units of `units` with those of one disk container made ONE unit: the first tree of a container keeps its
/// place and the container's other trees follow it in `more`, in the order they were given. A tree with no
/// container is a unit of its own.
inline void group_by_container(std::vector<Unit>& units) {
    std::vector<Unit> grouped;
    std::unordered_map<std::string, std::size_t> first; // container -> its unit in `grouped`
    for (Unit& u : units) {
        if (!u.container.empty()) {
            if (const auto it = first.find(u.container); it != first.end()) {
                grouped[it->second].more.push_back(std::move(u));
                continue;
            }
            first.emplace(u.container, grouped.size());
        }
        grouped.push_back(std::move(u));
    }
    units = std::move(grouped);
}

[[nodiscard]] inline std::string hash16(std::string_view domain, const std::vector<std::string>& parts) {
    std::string buf(domain);
    for (const auto& p : parts) {
        const auto n = static_cast<std::uint32_t>(p.size());
        for (int i = 0; i < 4; ++i)
            buf.push_back(static_cast<char>((n >> (8 * i)) & 0xFFu));
        buf += p;
    }
    return yuzu::shared::sha256_hex(buf).substr(0, 16);
}

/// Sorts the refused rows and keeps one per mount point and reason: two shares at one point are one row, a second
/// reason there is its own.
inline void one_row_per_point_and_reason(std::vector<Refused>& refused) {
    const auto point_and_reason = [](const Refused& r) { return std::tie(r.mount_point, r.reason); };
    std::ranges::sort(refused, {}, point_and_reason);
    const auto repeated = std::ranges::unique(refused, {}, point_and_reason);
    refused.erase(repeated.begin(), repeated.end());
}

} // namespace detail

/// Covers the trees only: mount point, label, root field and fstype of each, in order. A tree that is not walked adds
/// its source (so a cursor is bound to the source that issued it); a walked tree adds no source part. A tree with a
/// firmlink prune adds, after those, a marker part, the count and each path in order; a tree with none adds no prune
/// part. Nothing about a refused mount changes it.
[[nodiscard]] inline std::string units_hash(const std::vector<Unit>& units) {
    std::vector<std::string> parts;
    for (const Unit* u : trees(units)) {
        for (const auto* f : {&u->mount_point, &u->label, &u->root_field, &u->fstype})
            parts.push_back(*f);
        if (u->source == UnitSource::ntfs_enum)
            parts.emplace_back(kNtfsEnumSource);
        if (!u->firmlink_prune.empty()) {
            parts.emplace_back("firmlink_prune");
            parts.push_back(std::to_string(u->firmlink_prune.size()));
            parts.insert(parts.end(), u->firmlink_prune.begin(), u->firmlink_prune.end());
        }
    }
    return detail::hash16("yuzu.file_search.units.v1", parts);
}

/// The hash a plan would have had under the OTHER source for every unit: the same mounts, the choice between
/// the walk and the NTFS file records flipped. A cursor whose hash equals it was issued for these mounts and
/// is refused only because that choice differs now (`source_changed`, retryable), not because a mount changed.
/// Exact for a one-unit plan, which is the only Windows plan (a root is one volume); a plan with several units
/// where only some flip matches neither hash and stays terminal `mount_table_changed`. Two sources only: a third
/// would need this swap rewritten.
[[nodiscard]] inline std::string other_source_hash(std::vector<Unit> units) {
    const auto flip = [](Unit& u) { u.source = u.source == UnitSource::ntfs_enum ? UnitSource::walk : UnitSource::ntfs_enum; };
    for (auto& u : units) {
        flip(u);
        for (auto& t : u.more)
            flip(t);
    }
    return units_hash(units);
}

/// Covers the refused rows: mount point and reason of each, in order.
[[nodiscard]] inline std::string refused_hash(const std::vector<Refused>& refused) {
    std::vector<std::string> parts;
    for (const auto& r : refused) {
        parts.push_back(r.mount_point);
        parts.emplace_back(to_token(r.reason));
    }
    return detail::hash16("yuzu.file_search.refused.v1", parts);
}

/// The `fstype` a Windows volume carries when its drive is a network drive (file_search_win_rules.hpp
/// fstype_token): not on the allow-list, and the one drive-type token the plan reads as a network mount.
inline constexpr std::string_view kWindowsRemoteDrive = "remote";

/// The `fstype` a Windows volume carries when it could not be read: its facts query did not answer, or the
/// volume answered and its filesystem could not be named (file_search_win_rules.hpp). Not on the allow-list.
inline constexpr std::string_view kUnreadableVolume = "unreadable";

namespace detail {
/// The spelling the plan compares mount paths in. macOS: macos_mount_fold on Apple builds (trailing slashes dropped,
/// NFC and case folded, the rule the checked file read judges a refused mount by), macos_mount_spelling (ASCII case
/// only) elsewhere; every other OS: as given. Comparison only: a unit keeps the mount point as the table lists it.
[[nodiscard]] inline std::string plan_spelling(Os os, std::string_view path) {
    if (os != Os::macos)
        return std::string{path};
#if defined(__APPLE__)
    return yuzu::shared::macos_mount_fold(path);
#else
    return yuzu::shared::macos_mount_spelling(path);
#endif
}
/// The offset of the '/' that ends the first `n` components of the absolute `path`; npos when it holds no more.
[[nodiscard]] inline std::size_t components_end(std::string_view path, std::ptrdiff_t n) {
    std::size_t at = 0;
    for (; n > 0 && at != std::string_view::npos; --n)
        at = path.find('/', at + 1);
    return at;
}
/// `path`, strictly below `root` in the plan's spelling, as a walk of `root` spells it: the root as it is written, then
/// the path's own further components. A walk builds its paths from the named root, so a root typed in another case
/// still meets the mounts below it.
[[nodiscard]] inline std::string respelled_below(std::string_view path, std::string_view root) {
    if (root == "/")
        return std::string{path};
    const std::size_t at = components_end(path, std::ranges::count(root, '/'));
    return at == std::string_view::npos ? std::string{path} : std::string{root}.append(path.substr(at));
}
} // namespace detail

/// Whether a mount-table entry is kept for the plan of `root` (the reader's keep rule, so the table is never held
/// whole): in scope of the root (at or under it, or containing it), any entry for the all-volumes root, every
/// network-type or strict-network (bare or unlisted FUSE) mount and, on Linux, every overlay: the plan never walks
/// these out of scope, but the judgement of an overlay root's layers reads them. On macOS also a mount the Data tree
/// reaches under its Data spelling: the root at, under or above that spelling.
[[nodiscard]] inline bool kept_for_plan(const yuzu::shared::MountEntry& e, std::string_view root, Os os) {
    // Compared in the plan's own spelling, so a root typed in another case keeps the mounts the plan will judge.
    const std::string mount = detail::plan_spelling(os, e.mount_point);
    const std::string named = detail::plan_spelling(os, root);
    if (root == kAllVolumesRoot || under(mount, named) || under(named, mount) ||
        yuzu::shared::is_network_mount_fstype(e.fstype) || yuzu::shared::is_strict_network_fstype(e.fstype) ||
        (os == Os::linux_os && e.fstype == "overlay"))
        return true;
    if (os != Os::macos)
        return false;
    // the Data tree can reach it under its Data spelling: a root below the Data volume, or below the mount so spelled
    const std::string data = detail::plan_spelling(os, std::string{detail::kMacosDataVolume} + e.mount_point);
    return under(data, named) || under(named, data);
}

/// Whether the plan of `root` reads the macOS firmlink list: `/`, every volume, or a root on the Data volume, whose
/// tree a mount on a firmlinked directory is reached in.
[[nodiscard]] inline bool plan_reads_firmlinks(std::string_view root) {
    return root == "/" || root == kAllVolumesRoot ||
           under(detail::plan_spelling(Os::macos, root), detail::plan_spelling(Os::macos, detail::kMacosDataVolume));
}


/// One spelling of a network or strict-network mount of a table.
struct NetworkSpelling {
    std::string path; ///< trailing slashes dropped
    const yuzu::shared::MountEntry* mount{nullptr};
    bool alias{false}; ///< the macOS other spelling, not the one the table lists
};

/// THE ONE set of the places a search never opens: every network and strict-network mount of the table, as listed and,
/// on macOS, in its other spelling (under the Data volume, or root-relative; `/` for a share at the Data volume's mount
/// point). The plan refuses a walk that would start
/// at or below any of them, prunes those below a walk root and the macOS firmlink read is given them.
[[nodiscard]] inline std::vector<NetworkSpelling> network_spellings(const yuzu::shared::MountTable& table, Os os) {
    std::vector<NetworkSpelling> out;
    for (const auto& e : table.entries) {
        if (e.mount_point.empty() || e.mount_point.front() != '/' ||
            !(yuzu::shared::is_network_mount_fstype(e.fstype) || yuzu::shared::is_strict_network_fstype(e.fstype)))
            continue;
        std::vector<std::string> both{std::string{yuzu::shared::detail::without_trailing_separators(e.mount_point)}};
        if (os == Os::macos) {
            yuzu::shared::add_macos_data_volume_aliases(both);
            if (detail::plan_spelling(os, both.front()) == detail::plan_spelling(os, detail::kMacosDataVolume))
                both.emplace_back("/");
        }
        for (std::size_t i = 0; i < both.size(); ++i)
            out.push_back({std::move(both[i]), &e, i != 0});
    }
    return out;
}

/// The mount paths the macOS firmlink read is given. Both lists hold both spellings of every share, so neither its
/// list guard nor its pair filter looks up a directory on a share.
struct FirmlinkProbe {
    std::vector<std::string> mounts; ///< every listed mount point: the list guard
    /// The pair filter's: without the mounts of a searchable local type other than `/` and the Data volume. A pair
    /// under one is looked up, and verifies where the mount shows at both of its sides, which the Data tree then
    /// leaves to the mount's own tree.
    std::vector<std::string> pairs;
    bool operator==(const FirmlinkProbe&) const = default;
};
[[nodiscard]] inline FirmlinkProbe firmlink_probe_mounts(const yuzu::shared::MountTable& table) {
    const std::string data = detail::plan_spelling(Os::macos, detail::kMacosDataVolume);
    FirmlinkProbe out;
    for (const auto& e : table.entries) {
        out.mounts.push_back(e.mount_point);
        const std::string at = detail::plan_spelling(Os::macos, e.mount_point);
        if (at == "/" || at == data || !yuzu::shared::is_searchable_local_fstype(e.fstype))
            out.pairs.push_back(e.mount_point);
    }
    for (NetworkSpelling& n : network_spellings(table, Os::macos)) {
        out.mounts.push_back(n.path);
        out.pairs.push_back(std::move(n.path));
    }
    return out;
}

/// The mount paths of the macOS firmlink read for a search of `root`; nullopt when no read is to be made: the plan does
/// not read the list (plan_reads_firmlinks), the table lists no Data volume, or an entry at `/` or at the Data volume's
/// mount point is not of a searchable local type. The pair filter judges a side by which mount point holds it, not by
/// that mount's type, so a share at either point would be looked up.
[[nodiscard]] inline std::optional<FirmlinkProbe>
firmlink_probe_for(std::string_view root, const yuzu::shared::MountTable& table) {
    if (!plan_reads_firmlinks(root))
        return std::nullopt;
    const std::string data = detail::plan_spelling(Os::macos, detail::kMacosDataVolume);
    bool listed = false;
    for (const auto& e : table.entries) {
        const std::string at = detail::plan_spelling(Os::macos, e.mount_point);
        if (at != "/" && at != data)
            continue;
        if (!yuzu::shared::is_searchable_local_fstype(e.fstype))
            return std::nullopt;
        listed = listed || at == data;
    }
    if (!listed)
        return std::nullopt;
    return firmlink_probe_mounts(table);
}

/// Plans the search of `requested` over `table`. `requested` is absolute and normalised (request parser), or
/// kAllVolumesRoot. `budget` is what the plan may spend judging its overlays, and its stop flag is asked at every
/// charge, once per mount point and once per unit; a cut budget answers an invalid plan, never one with an overlay left
/// unjudged.
[[nodiscard]] inline VolumePlan build_plan(const yuzu::shared::MountTable& table, const std::string& requested, Os os,
                                           yuzu::shared::OverlayJudgeBudget& budget) {
    using yuzu::shared::MountEntry;
    VolumePlan plan;

    const bool token = requested == kAllVolumesRoot;
    const bool every_volume = token && os == Os::windows; // no containing mount: every volume is a root of its own
    const std::string root = token && !every_volume ? "/" : requested;
    const bool has_verified_firmlinks = table.firmlinks && !table.firmlinks->empty();

    // Mount paths compare in one spelling (detail::plan_spelling); each is folded once.
    std::unordered_map<std::string, std::string> spelled;
    const auto fold = [&](std::string_view path) -> const std::string& {
        const auto it = spelled.find(std::string{path});
        return it != spelled.end() ? it->second : spelled.emplace(std::string{path}, detail::plan_spelling(os, path)).first->second;
    };
    const auto in = [&](std::string_view path, std::string_view prefix) { return under(fold(path), fold(prefix)); };
    const auto strictly_in = [&](std::string_view path, std::string_view prefix) {
        return fold(path) != fold(prefix) && under(fold(path), fold(prefix));
    };

    // In scope: at or under the root, or containing it.
    // One entry per listed spelling (trailing slashes dropped), the last one wins unless the earlier one is a
    // network mount, which a local entry never displaces. Spellings that differ by more are two mounts, each with
    // its own unit or row (a case-sensitive volume holds both; the network spellings still fold).
    const auto network_typed = [](const MountEntry& m) {
        return yuzu::shared::is_network_mount_fstype(m.fstype) || yuzu::shared::is_strict_network_fstype(m.fstype);
    };
    // The plan spellings two local entries share under different bytes (macOS: the fold is the identity elsewhere), each
    // with the first component (from 1) in which the listed bytes differ.
    std::map<std::string, std::ptrdiff_t, std::less<>> twins;
    std::unordered_map<std::string_view, std::string_view> listed_as; // plan spelling -> the bytes first listed
    for (const auto& e : table.entries) {
        if (e.mount_point.empty() || e.mount_point.front() != '/' || network_typed(e))
            continue;
        const auto listed = yuzu::shared::detail::without_trailing_separators(e.mount_point);
        const auto [it, fresh] = listed_as.try_emplace(fold(listed), listed);
        if (!fresh && it->second != listed) {
            const auto differs = std::ranges::mismatch(it->second, listed).in1;
            const std::ptrdiff_t part = std::ranges::count(it->second.begin(), differs, '/');
            auto& from = twins.try_emplace(std::string{it->first}, part).first->second;
            from = (std::min)(from, part);
        }
    }
    // in() for the placement of a local mount: for every twin spelling at or above the prefix, the components from the
    // first one its listed bytes differ in through its last are also the same bytes. The ones before them fold.
    const auto in_local = [&](std::string_view path, std::string_view prefix) {
        if (!in(path, prefix))
            return false;
        for (std::string_view at = fold(prefix); at.size() > 1; at = at.substr(0, at.rfind('/'))) {
            const auto twin = twins.find(at);
            if (twin == twins.end())
                continue;
            const auto last = std::ranges::count(at, '/');
            const auto decided = [&](std::string_view p) {
                const std::size_t from = detail::components_end(p, twin->second - 1);
                return p.substr(from, detail::components_end(p, last) - from);
            };
            if (decided(path) != decided(prefix))
                return false;
        }
        return true;
    };

    std::map<std::string, const MountEntry*> by_point; // byte order
    for (const auto& e : table.entries) {
        if (e.mount_point.empty() || e.mount_point.front() != '/' || e.mount_point.find('\0') != std::string::npos)
            continue;
        if (!(every_volume || in_local(e.mount_point, root) || in_local(root, e.mount_point)))
            continue;
        const auto [held, fresh] =
            by_point.try_emplace(std::string{yuzu::shared::detail::without_trailing_separators(e.mount_point)}, &e);
        if (!fresh && !(network_typed(*held->second) && !network_typed(e)))
            held->second = &e;
    }

    const MountEntry* containing = nullptr;
    std::string_view containing_at;
    for (const auto& [at, entry] : by_point)
        // the longest; of two spellings of one length, the one spelled as the root is
        if (!every_volume && in_local(root, at) &&
            (containing == nullptr || at.size() > containing_at.size() ||
             (at.size() == containing_at.size() && under(root, at)))) {
            containing = entry;
            containing_at = at;
        }
    if (every_volume ? by_point.empty() : containing == nullptr)
        return plan; // the table does not describe the root
    plan.valid = true;

    // The APFS container of the mount that holds the root: the one container whose hidden volumes are trees of its unit.
    std::optional<std::uint32_t> root_container;
    if (!every_volume)
        if (const auto apfs = detail::apfs_source_of(*containing, os); apfs && apfs->bound)
            root_container = apfs->container;

    const std::vector<NetworkSpelling> network = network_spellings(table, os);
    const auto on_firmlink = [&](std::string_view path) {
        return table.firmlinks && std::ranges::any_of(*table.firmlinks, [&](const yuzu::shared::Firmlink& link) {
                   return in(path, link.system);
               });
    };
    // What each overlay rests on, one overlay_backing call per overlay entry.
    std::unordered_map<const MountEntry*, yuzu::shared::OverlayBacking> backings;
    const auto backing_of = [&](const MountEntry& m) {
        const auto it = backings.find(&m);
        return it != backings.end() ? it->second
                                    : backings.emplace(&m, yuzu::shared::overlay_backing(m, table, budget)).first->second;
    };
    // Whether a parent of the mount point `point` is an overlay that rests on a network mount (Linux).
    const auto under_network_overlay = [&](std::string_view point) {
        while (os == Os::linux_os && point.size() > 1) {
            point = point.substr(0, std::max<std::size_t>(point.rfind('/'), 1));
            const auto it = by_point.find(std::string{point});
            if (it != by_point.end() && it->second->fstype == "overlay" &&
                backing_of(*it->second) == yuzu::shared::OverlayBacking::network)
                return true;
        }
        return false;
    };
    // A walk that starts at or below either spelling of a network mount would open a directory on it, wherever the
    // mount is listed; so would any mount beneath an overlay that rests on one.
    const auto behind_network = [&](const MountEntry& m, std::string_view walk_root) {
        return std::ranges::any_of(network, [&](const NetworkSpelling& n) { return in(walk_root, n.path); }) ||
               under_network_overlay(yuzu::shared::detail::without_trailing_separators(m.mount_point));
    };

    // A local mount of a type no search enters, outside /System/Volumes (`listed`: its mount point, separators dropped).
    const auto refused_local = [&](const MountEntry& m, std::string_view listed) {
        return listed.size() > 1 && listed.front() == '/' && !network_typed(m) &&
               !yuzu::shared::is_searchable_local_fstype(m.fstype) && !in(listed, "/System/Volumes");
    };

    // The innermost mount of a type no search enters, below `outer` byte for byte, that holds `walk_root` when its
    // mount point is spelled under `base`. Of two of one length, the one spelled as the root is, then byte order.
    const auto innermost_refused = [&](std::string_view walk_root, std::string_view base,
                                       std::string_view outer) -> const MountEntry* {
        const MountEntry* inner = nullptr;
        std::pair<std::size_t, bool> best{}; // folded length, spelled as the root is
        std::string inner_at;
        for (const auto& m : table.entries) {
            const std::string listed{yuzu::shared::detail::without_trailing_separators(m.mount_point)};
            const std::string at = std::string{base} + listed;
            if (!refused_local(m, listed) || listed.size() <= outer.size() || !under(listed, outer) || !in(walk_root, at))
                continue;
            const std::pair key{fold(listed).size(), under(walk_root, at)};
            if (inner == nullptr || key > best || (key == best && listed < inner_at)) {
                inner = &m;
                best = key;
                inner_at = listed;
            }
        }
        return inner;
    };
    // The mount of a type no search enters that holds the root though the containing mount `at` was chosen:
    // - a root spelled through the Data volume can lie on one listed under its root-relative path: refused when
    //   named as listed, so refused here too. The firmlink list is not consulted: a pair on or under a mount is
    //   never verified, so the list cannot show that the two spellings are two directories;
    // - a mount inside the containing one that only the case-twin rule keeps from holding the root: on a volume
    //   that ignores case the root is on it.
    const auto refused_holding = [&](std::string_view at) -> const MountEntry* {
        if (os == Os::macos && in(root, detail::kMacosDataVolume))
            if (const MountEntry* m = innermost_refused(root, detail::kMacosDataVolume, "/"))
                return m;
        return innermost_refused(root, {}, at);
    };

    std::vector<const MountEntry*> candidates; // searchable so far
    std::vector<Refused> refused;
    for (const auto& point : by_point) {
        if (!budget.take(0)) // one stop poll per mount point, and a cut budget ends the plan here
            return VolumePlan{};
        const std::string& mp = point.first;
        const MountEntry* e = point.second;
        const bool is_containing = e == containing;
        if (!every_volume && !in_local(mp, root) && !is_containing)
            continue; // an ancestor of the root that does not contain it: never searched, never reported
        if (mp.size() > kMaxVolumePathBytes) {
            ++plan.volumes_dropped;
            continue;
        }
        const auto refuse = [&refused, &mp, e](Reason why, std::string_view column = {}) {
            refused.push_back({mp, column.empty() ? e->fstype.substr(0, kMaxFstypeBytes) : std::string(column), why});
        };
        const auto hidden_elsewhere = [&] {
            const auto apfs = detail::apfs_source_of(*e, os);
            return e->hidden && e->fstype == "apfs" && !(apfs && apfs->bound && root_container && apfs->container == *root_container);
        };
        const bool overlay_root = os == Os::linux_os && e->fstype == "overlay" && mp == "/";
        const auto backing = overlay_root ? backing_of(*e) : yuzu::shared::OverlayBacking::unjudged;
        if (yuzu::shared::is_network_mount_fstype(e->fstype) || (os == Os::windows && e->fstype == kWindowsRemoteDrive) ||
            backing == yuzu::shared::OverlayBacking::network)
            refuse(Reason::network_mount);
        else if (detail::is_private_tmp_bind(*e))
            refuse(Reason::private_namespace);
        else if (os == Os::windows && e->fstype == kUnreadableVolume)
            refuse(Reason::volume_unreadable);
        else if (!yuzu::shared::is_searchable_local_fstype(e->fstype) &&
                 !(overlay_root && backing == yuzu::shared::OverlayBacking::local))
            refuse(Reason::fstype_not_allowed);
        else if (!is_containing && detail::apfs_source_of(*e, os).value_or(yuzu::shared::ApfsSource{}).snapshot)
            refuse(Reason::snapshot);
        else if (!is_containing && os == Os::macos && e->removable)
            refuse(Reason::fstype_not_allowed, kRemovableVolume);
        else if (!is_containing && os == Os::macos && hidden_elsewhere())
            refuse(Reason::fstype_not_allowed, kHiddenVolume);
        else if (os == Os::macos && root == "/" && fold(mp) == fold(detail::kMacosDataVolume) && !has_verified_firmlinks)
            refuse(Reason::firmlinks_only);
        else if (behind_network(*e, is_containing ? std::string_view{root} : std::string_view{mp}))
            refuse(Reason::behind_network_mount);
        else if (const MountEntry* other = is_containing ? refused_holding(mp) : nullptr; other != nullptr)
            refused.push_back({std::string{yuzu::shared::detail::without_trailing_separators(other->mount_point)},
                               other->fstype.substr(0, kMaxFstypeBytes), Reason::fstype_not_allowed});
        else
            candidates.push_back(e);
    }

    // Equal identity is one subtree mounted twice: keep the mount containing the root, else the first.
    std::vector<const MountEntry*> kept;
    std::unordered_map<std::string, const MountEntry*> by_identity;
    const auto identity_of = [os](const MountEntry& e) {
        if (const auto apfs = detail::apfs_source_of(e, os); apfs && apfs->bound)
            return "apfs:" + std::to_string(apfs->container) + ':' + std::to_string(apfs->volume);
        return detail::label_of(e) + '\x1f' + e.root;
    };
    for (const auto* e : candidates) { // byte order of the mount point
        const auto [it, inserted] = by_identity.try_emplace(identity_of(*e), e);
        if (!inserted && e == containing)
            it->second = e; // the containing mount wins over an earlier twin
    }
    for (const auto* e : candidates) {
        if (by_identity.at(identity_of(*e)) == e)
            kept.push_back(e);
        else
            refused.push_back({e->mount_point, e->fstype.substr(0, kMaxFstypeBytes), Reason::duplicate_mount});
    }

    // The mount containing the root first, walked from the root; the others by mount point.
    std::ranges::stable_sort(kept, [&](const MountEntry* a, const MountEntry* b) {
        if ((a == containing) != (b == containing))
            return a == containing;
        return a->mount_point < b->mount_point;
    });
    for (const auto* e : kept) {
        if (!budget.take(0)) // one stop poll per unit: each scans every mount point and network spelling
            return VolumePlan{};
        Unit u;
        u.mount_point = e->mount_point;
        u.fstype = e->fstype;
        u.label = detail::label_of(*e);
        u.root_field = e->root;
        u.walk_root = e == containing ? root : e->mount_point;
        if (const auto apfs = detail::apfs_source_of(*e, os); apfs && apfs->bound)
            u.container = "apfs:" + std::to_string(apfs->container);
        if (os == Os::windows && e->source == kNtfsEnumSource)
            u.source = UnitSource::ntfs_enum;
        for (const auto& point : by_point)
            if (fold(point.first) != fold(u.walk_root) && in_local(point.first, u.walk_root))
                u.prune.push_back(point.first);
        for (const NetworkSpelling& n : network) {
            if (!strictly_in(n.path, u.walk_root))
                continue;
            u.prune.push_back(n.path);
            u.network.push_back(n.path);
            // The other spelling can be a local directory of its own (a share at /mnt/x and the Data volume's mnt/x),
            // so the walk names it as a gap where it lists it (a Data spelling is in the Data volume's tree alone), and
            // a spelling that names nothing leaves no row. Not where the share's own row already stands for both: always
            // for a root-relative spelling, for a Data one only through a verified firmlink.
            const std::string listed{yuzu::shared::detail::without_trailing_separators(n.mount->mount_point)};
            if (!n.alias || (in(listed, "/System/Volumes") && !in(listed, detail::kMacosDataVolume)) ||
                (in(n.path, detail::kMacosDataVolume) && !in(u.walk_root, detail::kMacosDataVolume)) ||
                std::ranges::any_of(by_point, [&](const auto& other) { // another tree or row holds it
                    return strictly_in(other.first, u.walk_root) && in(n.path, other.first);
                }) ||
                (by_point.contains(listed) &&
                 (!in(n.path, detail::kMacosDataVolume) || on_firmlink(listed))))
                continue;
            u.respelled.push_back(e == containing ? detail::respelled_below(n.path, u.walk_root) : n.path);
        }
        const bool data_unit = os == Os::macos && fold(e->mount_point) == fold(detail::kMacosDataVolume);
        if (data_unit && root == "/" && has_verified_firmlinks) {
            for (const yuzu::shared::Firmlink& link : *table.firmlinks)
                u.firmlink_prune.push_back(yuzu::shared::firmlink_data_path(link));
            std::ranges::sort(u.firmlink_prune);
            const auto dup = std::ranges::unique(u.firmlink_prune);
            u.firmlink_prune.erase(dup.begin(), dup.end());
            u.prune.insert(u.prune.end(), u.firmlink_prune.begin(), u.firmlink_prune.end());
        }
        // A local mount made on a firmlinked directory is reached by the Data tree under its Data spelling too; any
        // other local mount (/mnt) has its own local directory there. One outside the root's scope (a named root on
        // the Data volume) of a type no search enters is pruned and gets its row here, or nothing would name it.
        if (data_unit && table.firmlinks)
            for (const auto& m : table.entries) {
                const std::string listed{yuzu::shared::detail::without_trailing_separators(m.mount_point)};
                if (listed.size() <= 1 || listed.front() != '/' || network_typed(m) || in(listed, "/System/Volumes") ||
                    !on_firmlink(listed))
                    continue;
                std::string alias = std::string{detail::kMacosDataVolume} + listed;
                const bool planned = by_point.contains(listed);
                if (!strictly_in(alias, u.walk_root) ||
                    (!planned && yuzu::shared::is_searchable_local_fstype(m.fstype)))
                    continue;
                u.prune.push_back(std::move(alias));
                if (!planned)
                    refused.push_back({listed, m.fstype.substr(0, kMaxFstypeBytes), Reason::fstype_not_allowed});
            }
        // The walk compares these byte for byte with the paths it builds below walk_root. Only the typed root's unit has
        // its entries re-spelled here: every other walks from the table's spelling, where another case can name another
        // directory. The block below adds Data spellings to a data unit's list whatever the root.
        if (e == containing)
            for (std::string& pruned : u.prune) {
                std::string walked = detail::respelled_below(pruned, u.walk_root);
                if (walked != pruned) {
                    u.respelled.push_back(walked);
                    if (std::ranges::any_of(candidates, [&](const MountEntry* admitted) {
                            return yuzu::shared::detail::without_trailing_separators(admitted->mount_point) == pruned;
                        }))
                        u.answered.push_back(walked);
                }
                pruned = std::move(walked);
            }
        // With no verified pair, which directories the firmlinks join is not known: the Data tree leaves out the Data
        // spelling of every local mount of a type no search enters, as a gap where it is listed and with no row.
        if (data_unit && !has_verified_firmlinks)
            for (const auto& m : table.entries) {
                const std::string listed{yuzu::shared::detail::without_trailing_separators(m.mount_point)};
                if (!refused_local(m, listed))
                    continue;
                const std::string alias = std::string{detail::kMacosDataVolume} + listed;
                if (!strictly_in(alias, u.walk_root))
                    continue;
                const std::string walked = detail::respelled_below(alias, u.walk_root);
                u.prune.push_back(walked);
                u.respelled.push_back(walked);
            }
        for (auto* list : {&u.prune, &u.network, &u.respelled, &u.answered}) {
            std::ranges::sort(*list);
            const auto twice = std::ranges::unique(*list);
            list->erase(twice.begin(), twice.end());
        }
        plan.units.push_back(std::move(u));
    }
    detail::one_row_per_point_and_reason(refused);

    // The cap: units first, then refused rows; whatever does not fit is counted.
    if (plan.units.size() > kMaxVolumes) {
        plan.volumes_dropped += plan.units.size() - kMaxVolumes + refused.size();
        plan.units.resize(kMaxVolumes);
        refused.clear();
    } else if (plan.units.size() + refused.size() > kMaxVolumes) {
        const std::size_t room = kMaxVolumes - plan.units.size();
        plan.volumes_dropped += refused.size() - room;
        refused.resize(room);
    }
    plan.refused = std::move(refused);
    detail::group_by_container(plan.units); // after the cap: the cap counts mounts
    plan.units_hash = units_hash(plan.units);
    plan.other_source_hash = other_source_hash(plan.units);
    plan.refused_hash = refused_hash(plan.refused);
    if (budget.cut) // an unjudged overlay admits what is below it: fail closed
        return VolumePlan{};
    return plan;
}

/// build_plan on a budget of its own, ended early when `stop` (when set) answers true.
[[nodiscard]] inline VolumePlan build_plan(const yuzu::shared::MountTable& table, const std::string& requested, Os os,
                                           const std::function<bool()>& stop = {}) {
    yuzu::shared::OverlayJudgeBudget budget{.stop = stop};
    return build_plan(table, requested, os, budget);
}

/// The unit a path belongs to: the one with the longest mount point on a component boundary above it.
[[nodiscard]] inline std::optional<std::size_t> volume_for(const VolumePlan& plan, std::string_view path) {
    std::optional<std::size_t> best;
    for (std::size_t i = 0; i < plan.units.size(); ++i)
        if (under(path, plan.units[i].mount_point) &&
            (!best || plan.units[i].mount_point.size() > plan.units[*best].mount_point.size()))
            best = i;
    return best;
}

} // namespace yuzu::shared::file_search
