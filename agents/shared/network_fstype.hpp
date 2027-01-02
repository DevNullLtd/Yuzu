// network_fstype.hpp -- one shared "can this filesystem type block on a remote server" predicate,
// the macOS-client extension of it, and the pure /proc/self/mountinfo text parser that feeds it.
//
// A read-only collector that walks directories on an operator-mountable path (an NFS-mounted
// /opt/java, an automounted tree) must not touch a mount whose server may be down: an
// uninterruptible open/getdents/read/statvfs pins a worker of the agent's ONE bounded command
// pool (shared with every plugin, quarantine dispatch included) until the server returns, and a
// hard mount can hold it for minutes to forever. Callers read /proc/self/mountinfo, pass each
// entry's filesystem type here, and skip the paths under a match. Consumers: the runtimes walk,
// filesystem_posture's `mounts` leg (governance G4-04: a name this list misses is an
// availability risk, not a missing number), privacy_permissions' macOS leg and
// remote_access_audit's macOS leg, which use `is_network_mount_fstype` (the same list plus the
// macOS-only names webdav, afpfs, macfuse, osxfuse), and the Linux walks that read the mount
// table through fs_walk::read_mount_table with the keep rule `keeps_network_mount` (mount_table_read.hpp).
//
// This is a DENY-list by name and is inherently incomplete -- the durable fix is a known-local
// allowlist, which needs its own review. It covers the network, cluster and paravirtualised types
// whose backing store is remote: nfs, nfs3, nfs4, cifs, smb3, smbfs, afs, ceph, glusterfs, 9p,
// virtiofs, lustre, beegfs, gfs2, ocfs2, gpfs, panfs, vboxsf, vmhgfs, prl_fs, autofs (a direct-map
// trigger point blocks on traversal), and the "fuse.<suffix>" types that are network-backed. It does
// NOT see a STACKED filesystem (an overlay/ecryptfs/loop over a dead network mount reports its own
// local type: an `overlay` whose lowerdir is NFS is the common container case) or a bare `fuse`
// mount (many are local) or a `fuse.<suffix>` the list does not name (the suffix list grows with
// the network-backed FUSE clients; an unlisted one is a residual): that needs a bounded-call seam
// in agent core, not a longer list. Callers that must not claim more say "network mounts of the
// listed types", never "network mounts". Echo's
// echo_mapdrive_collector.cpp keeps a deliberately different, map-drive-specific set.
//
// Platform-agnostic pure C++, no OS call, no I/O: the zero-dependency leaf-helper convention of
// this directory. `mount_entries` parses TEXT the caller already read; reading the file
// stays the caller's job (mount_table_read.hpp).
//
// Two additions serve an on-demand file search that must stay on local disks: `mount_entries`
// parses the same text into one MountEntry per well-formed line (plus a `malformed` count so an
// allow-list consumer can fail CLOSED on a table it could not read in full), and
// `is_searchable_local_fstype` is the exact, case-sensitive ALLOW-list of local filesystem names
// (the Windows names are volume-type names; the "fixed disk" half of the Windows rule is a
// drive-type check the Windows leg makes separately). `dev_major:dev_minor` is a mount label for
// searching each filesystem once, NOT a substitute for the device identity fstat reports (they
// differ on btrfs subvolumes). `mount_entries` counts a line it cannot take as malformed and yields
// no entry for it.
// The deny-list consumers named above have not moved to this allow-list; for them it is still the
// durable fix that needs its own review.
// `malformed` cannot see every short read: text cut between two lines, or inside the last line's
// super-options, still parses clean. A reader that stopped at its size cap or on an error must
// report the table unreadable itself.
#pragma once

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared {

[[nodiscard]] inline bool is_network_fstype(std::string_view fstype) noexcept {
    constexpr std::string_view kExact[] = {"nfs",   "nfs3",      "nfs4",   "cifs",   "smb3",
                                           "smbfs", "afs",       "ceph",   "glusterfs", "9p",
                                           "ncpfs", "coda",    "smb2",
                                           "virtiofs", "lustre", "beegfs", "gfs2",   "ocfs2",
                                           "gpfs",  "panfs",     "vboxsf", "vmhgfs", "prl_fs",
                                           "autofs"};
    for (const auto s : kExact) {
        if (fstype == s) return true;
    }
    constexpr std::string_view kFusePrefix = "fuse.";
    if (fstype.substr(0, kFusePrefix.size()) == kFusePrefix) {
        const auto suffix = fstype.substr(kFusePrefix.size());
        constexpr std::string_view kFuseSuffixes[] = {"sshfs",  "s3fs",      "davfs", "rclone",
                                                      "cephfs", "glusterfs", "nfs",   "smb",
                                                      "ceph-fuse", "vmhgfs-fuse", "prl_fsd",
                                                      // object-store / cloud-drive / distributed
                                                      // FUSE clients whose backing store is remote
                                                      "gcsfuse", "goofys", "blobfuse", "blobfuse2",
                                                      "ossfs", "obsfs", "cosfs", "juicefs",
                                                      "mfsmount", "moosefs", "lizardfs", "seaweedfs",
                                                      "weed", "curlftpfs", "httpfs2", "s3ql",
                                                      "onedrive", "google-drive-ocamlfuse",
                                                      "davfs2", "fuse-nfs"};
        for (const auto s : kFuseSuffixes) {
            if (suffix == s) return true;
        }
    }
    return false;
}

/// The shared deny-list plus the macOS client names it lacks: `webdav`, `afpfs` and the macFUSE
/// FUSE-over-anything family (`macfuse`, `osxfuse`) -- a user-run FUSE daemon serving a home can
/// hang exactly like a dead server.
[[nodiscard]] inline bool is_network_mount_fstype(std::string_view fstype) noexcept {
    return is_network_fstype(fstype) || fstype == "webdav" || fstype == "afpfs" ||
           fstype == "macfuse" || fstype == "osxfuse";
}

namespace detail {

/// `/` always; `\` too only where the walk spells a path with it (Windows). On POSIX a backslash is a name byte.
[[nodiscard]] constexpr bool is_mount_separator(char c) noexcept {
#if defined(_WIN32)
    return c == '/' || c == '\\';
#else
    return c == '/';
#endif
}

/// A listed mount point as the matchers compare it: trailing separators dropped, never the whole of `/`. An entry
/// spelled `/mnt/nfs/` names the mount `/mnt/nfs`.
[[nodiscard]] constexpr std::string_view without_trailing_separators(std::string_view mount) noexcept {
    while (mount.size() > 1 && is_mount_separator(mount.back()))
        mount.remove_suffix(1);
    return mount;
}

} // namespace detail

/// True iff `path` (absolute, normalised) is on or under a listed mount point: a segment-boundary
/// match (`/Users/test` is not under `/Users/tester`), a trailing separator on an entry is not part of its name, a `/`
/// mount covers every path, and so does an empty entry (it fails closed; no reader emits one).
[[nodiscard]] inline bool under_network_mount(std::string_view path,
                                              std::span<const std::string> mounts) noexcept {
    for (const std::string_view entry : mounts) {
        const auto m = detail::without_trailing_separators(entry);
        if (m == "/" || path == m ||
            (path.size() > m.size() && path.starts_with(m) && detail::is_mount_separator(path[m.size()])))
            return true;
    }
    return false;
}

/// True iff `path` is under a listed mount point OR contains one: a walk of `path` then touches
/// that mount. The root mount "/" contains everything.
[[nodiscard]] inline bool touches_network_mount(std::string_view path,
                                                std::span<const std::string> mounts) noexcept {
    if (under_network_mount(path, mounts)) return true;
    if (path == "/") return !mounts.empty();
    for (const std::string_view entry : mounts) {
        const auto m = detail::without_trailing_separators(entry);
        if (path.size() < m.size() && m.starts_with(path) && detail::is_mount_separator(m[path.size()]))
            return true;
    }
    return false;
}

/// The macOS Data volume, firmlinked into the root: `/System/Volumes/Data/home` and `/home` are one directory, and a
/// firmlink is not a symlink, so neither a prefix compare nor a no-follow open tells the two spellings apart
/// (docs/darwin-compat.md). The system lists a mount it creates (autofs's `/home`) with the volume prefix; a mount a
/// user makes is listed under the path it was made at.
inline constexpr std::string_view kMacosDataVolume = "/System/Volumes/Data";

/// True when `path` is the Data volume's mount point or lies below it, the fixed ASCII prefix compared without regard
/// to case (the volume is case-insensitive, so a mount can be listed under any spelling of it).
[[nodiscard]] inline bool on_macos_data_volume(std::string_view path) {
    const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
    const std::size_t n = kMacosDataVolume.size();
    return path.size() >= n && std::ranges::equal(path.substr(0, n), kMacosDataVolume, {}, lower, lower) &&
           (path.size() == n || path[n] == '/');
}

/// The root-relative spelling of a path that lives under the Data volume (`/System/Volumes/Data/home` is
/// `/home`); nullopt for any other path, for the volume's own mount point and for it spelled with a trailing slash.
[[nodiscard]] inline std::optional<std::string> macos_data_volume_alias(std::string_view path) {
    if (path.size() > kMacosDataVolume.size() + 1 && on_macos_data_volume(path))
        return std::string{path.substr(kMacosDataVolume.size())};
    return std::nullopt;
}

/// Adds the other spelling of every mount in `mounts`, in both directions: an entry on the Data volume gets the
/// root-relative form, any other absolute entry gets the Data-volume form. `/`, the volume's own mount point and a
/// relative entry get none. Pure string work, so it is made once where a list is made and every matcher then judges
/// either spelling; the extra entry only ever widens the refusal.
inline void add_macos_data_volume_aliases(std::vector<std::string>& mounts) {
    std::vector<std::string> aliases;
    for (const std::string_view m : mounts) {
        if (m.size() < 2 || m.front() != '/')
            continue;
        if (!on_macos_data_volume(m))
            aliases.push_back(std::string{kMacosDataVolume} + std::string{m});
        else if (auto stripped = macos_data_volume_alias(m))
            aliases.push_back(std::move(*stripped));
    }
    mounts.insert(mounts.end(), std::make_move_iterator(aliases.begin()), std::make_move_iterator(aliases.end()));
}

/// Decodes the octal escapes /proc/self/mountinfo uses inside a field (\040 space, \011 tab,
/// \012 newline, \134 backslash). A malformed escape is kept verbatim. The escapes of a NUL (\000) and of a
/// carriage return (\015) decode too; mount_entries refuses a line that holds either spelling of them.
[[nodiscard]] inline std::string unescape_mountinfo(std::string_view s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const bool octal = s[i] == '\\' && i + 3 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '3' &&
                           s[i + 2] >= '0' && s[i + 2] <= '7' && s[i + 3] >= '0' && s[i + 3] <= '7';
        if (!octal) {
            out += s[i];
            continue;
        }
        out += static_cast<char>(((s[i + 1] - '0') << 6) | ((s[i + 2] - '0') << 3) | (s[i + 3] - '0'));
        i += 3;
    }
    return out;
}

/// FUSE subtypes known to be LOCAL (a file-backed or in-kernel-adjacent view, no remote server): the
/// strict reading of `fuse.<suffix>` treats every other FUSE mount as network-capable.
[[nodiscard]] inline bool is_known_local_fuse_suffix(std::string_view suffix) noexcept {
    // gvfsd-fuse (it exports SMB, SFTP and WebDAV backends) and encfs (it layers over any backing directory, a
    // network mount included) are not here: either can be network-backed, so the strict reading keeps them out.
    constexpr std::string_view kLocal[] = {"portal",  "lxcfs",  "snapfuse", "squashfuse",
                                           "ntfs-3g", "ntfs3g", "fuseiso",  "archivemount"};
    for (const auto s : kLocal)
        if (suffix == s)
            return true;
    return false;
}

namespace detail {

/// True when `path` is `mount` or lies under it on a segment boundary.
[[nodiscard]] inline bool path_on_or_under(std::string_view path, std::string_view mount) noexcept {
    while (mount.size() > 1 && mount.back() == '/')
        mount.remove_suffix(1);
    if (mount.empty())
        return false;
    if (mount == "/" || path == mount)
        return true;
    return path.size() > mount.size() && path.compare(0, mount.size(), mount) == 0 &&
           path[mount.size()] == '/';
}

/// The `key=` value of a comma-separated super-options string ("" if absent).
[[nodiscard]] inline std::string_view option_value(std::string_view options,
                                                   std::string_view key) noexcept {
    std::size_t pos = 0;
    while (pos <= options.size()) {
        const auto comma = options.find(',', pos);
        const auto item =
            options.substr(pos, comma == std::string_view::npos ? std::string_view::npos : comma - pos);
        if (item.size() > key.size() && item.substr(0, key.size()) == key && item[key.size()] == '=')
            return item.substr(key.size() + 1);
        if (comma == std::string_view::npos)
            break;
        pos = comma + 1;
    }
    return {};
}

} // namespace detail

/// One mount from /proc/self/mountinfo. `dev_major:dev_minor` labels the mount; it is not the
/// fstat device identity.
struct MountEntry {
    std::string mount_point;
    std::string root;
    std::string fstype;
    std::string source;
    std::uint32_t dev_major{0};
    std::uint32_t dev_minor{0};
    /// The options after the source, as written (`ro,relatime,lowerdir=...`): mount_entries fills them for the rules
    /// that read them (StrictNetworkMounts, overlay_backing). A reader that keeps a table drops them (keep_mounts),
    /// except those of an overlay mounted at `/`.
    std::string super_options;
    /// macOS only, from the kernel's mount flags (macos_mount_entries): the kernel marks the volume removable
    /// (MNT_REMOVABLE: removable media, and every attached disk image measured), and keeps it out of the user's
    /// view (MNT_DONTBROWSE: the system-role volumes). Both false from every other reader.
    bool removable{false};
    bool hidden{false};
};

/// One firmlink of macOS (a line of /usr/share/firmlinks): a directory of the system volume and the directory of the
/// Data volume it is the same directory as. `system` is absolute; `data` is relative to the Data volume's root.
struct Firmlink {
    std::string system;
    std::string data;
    bool operator==(const Firmlink&) const = default;
};

struct MountTable {
    std::vector<MountEntry> entries;
    std::size_t malformed{0}; ///< non-blank lines that yielded no entry
    /// The firmlinks of macOS that were read AND verified (verified_firmlinks), set only by a reader that made that
    /// bounded read; absent otherwise. Absent is never "no firmlinks": the plan reads it as "not known".
    std::optional<std::vector<Firmlink>> firmlinks;
    /// The mount points a mount-table read treats as network for a layer, each once: where a kept network or
    /// strict-network mount (an autofs trigger excepted) or overlay is covered by an entry the reader's keep rule
    /// refuses, whatever that entry's type, or by a kept entry that is not a network type or is an autofs trigger; a
    /// covered autofs trigger leaves none. `entries` holds the covering mount only when the keep rule takes it
    /// (overlay_backing reads these beside the entries).
    std::set<std::string> covered_network;
};

namespace detail {

/// `fn(layer)` for every directory a lowerdir, upperdir or workdir names in an overlay's super-options, each
/// unescaped (a colon-separated list; an empty entry included), the keys in that order.
template <typename Fn>
inline void for_each_overlay_layer(std::string_view options, Fn&& fn) {
    for (const std::string_view key : {"lowerdir", "upperdir", "workdir"}) {
        const auto value = option_value(options, key);
        std::size_t p = 0;
        while (!value.empty() && p <= value.size()) {
            const auto colon = value.find(':', p);
            fn(std::string_view{unescape_mountinfo(
                value.substr(p, colon == std::string_view::npos ? std::string_view::npos : colon - p))});
            if (colon == std::string_view::npos)
                break;
            p = colon + 1;
        }
    }
}

} // namespace detail

/// The strict reading of one filesystem type: a listed network type, a bare `fuse`, or a `fuse.<suffix>` whose suffix is
/// not a known-local one (an unlisted FUSE client can be network-backed).
[[nodiscard]] inline bool is_strict_network_fstype(std::string_view fstype) {
    return is_network_fstype(fstype) || fstype == "fuse" ||
           (fstype.starts_with("fuse.") && !is_known_local_fuse_suffix(fstype.substr(5)));
}

/// The strict reading of a mount table (the path guard's, and the certificates discover, scan and protocols reads on
/// Linux), as a rule over parsed mounts.
/// It reports (1) every mount of a listed network type (is_network_fstype), (2) every `fuse` / `fuse.<suffix>` mount
/// whose suffix is not a known-local one (an unlisted FUSE client can be network-backed and a stopped daemon wedges a
/// reader in D state) and (3) an `overlay` mount whose lowerdir, upperdir or workdir lies on or under a network mount
/// point or an overlay of that kind (the common container case: an overlay over NFS reports its own local type). The
/// third needs the WHOLE table: an overlay may be listed before its backing mount or before the overlay it rests on, so
/// it is decided in finish(). Only an overlay's layers are kept, decoded, with one offset each, and no more than the
/// table it is fed holds (the reader's own byte bound is its bound).
class StrictNetworkMounts {
public:
    /// One parsed mount, in table order. `m.mount_point` is decoded; `m.super_options` is read only for an overlay.
    void add(const MountEntry& m) {
        if (is_strict_network_fstype(m.fstype)) {
            out_.push_back(m.mount_point);
        } else if (m.fstype == "overlay") {
            Overlay ov{m.mount_point, {}, {}};
            detail::for_each_overlay_layer(m.super_options, [&ov](std::string_view layer) {
                ov.layers += layer;
                ov.ends.push_back(ov.layers.size());
            });
            overlays_.push_back(std::move(ov));
        }
    }

    /// The mount points in table order, then the overlays over a network mount, in the order they join: an overlay
    /// resting on a network mount, then one resting on that overlay, to any depth. Each round tests the overlays still
    /// out against only the mount points the round before added, so a (layer, mount point) pair is compared once; it
    /// ends when a round adds none (a cycle of overlays on no network mount adds none in the first). Ends the rule:
    /// call it once.
    [[nodiscard]] std::vector<std::string> finish() {
        std::size_t tried = 0; // out_[0, tried) has been tried against every overlay still out
        while (tried < out_.size() && !overlays_.empty()) {
            const std::size_t end = out_.size();
            const std::span<const std::string> fresh{out_.data() + tried, end - tried};
            std::vector<std::string> joined;
            std::size_t kept = 0;
            for (std::size_t i = 0; i < overlays_.size(); ++i) {
                if (rests_on(overlays_[i], fresh)) {
                    joined.push_back(std::move(overlays_[i].mount_point));
                    continue;
                }
                if (kept != i)
                    overlays_[kept] = std::move(overlays_[i]);
                ++kept;
            }
            overlays_.erase(overlays_.begin() + static_cast<std::ptrdiff_t>(kept), overlays_.end());
            tried = end;
            for (auto& m : joined)
                out_.push_back(std::move(m));
        }
        overlays_.clear();
        return std::move(out_);
    }

private:
    struct Overlay {
        std::string mount_point;
        std::string layers;              ///< every layer, decoded, end to end
        std::vector<std::size_t> ends;   ///< the end offset in `layers` of each layer
    };

    /// True when a layer of `ov` lies on or under one of `mounts`.
    [[nodiscard]] static bool rests_on(const Overlay& ov, std::span<const std::string> mounts) {
        std::size_t begin = 0;
        for (const std::size_t end : ov.ends) {
            const std::string_view layer = std::string_view{ov.layers}.substr(begin, end - begin);
            begin = end;
            for (const auto& m : mounts)
                if (detail::path_on_or_under(layer, m))
                    return true;
        }
        return false;
    }

    std::vector<std::string> out_;
    std::vector<Overlay> overlays_;
};

namespace detail {
[[nodiscard]] inline bool parse_dev_number(std::string_view s, std::uint32_t& out) noexcept {
    if (s.empty()) return false;
    const char* const end = s.data() + s.size();
    const auto r = std::from_chars(s.data(), end, out);
    return r.ec == std::errc{} && r.ptr == end;
}

/// True when `line` holds a NUL or a carriage return, raw or as the escape unescape_mountinfo decodes to one (\000,
/// \015): no field of a real table holds either, and one that did could not be told from the end of its string.
[[nodiscard]] constexpr bool holds_nul_or_cr(std::string_view line) noexcept {
    return line.find_first_of(std::string_view{"\0\r", 2}) != std::string_view::npos ||
           line.find("\\000") != std::string_view::npos || line.find("\\015") != std::string_view::npos;
}

/// The kernel writes the read-only flag first in the super-options, `ro` or `rw`, alone or before a comma.
[[nodiscard]] inline bool starts_with_ro_or_rw(std::string_view options) noexcept {
    return options.size() >= 2 && (options.starts_with("ro") || options.starts_with("rw")) &&
           (options.size() == 2 || options[2] == ',');
}
} // namespace detail

/// Parses /proc/self/mountinfo text into entries, in table order. A blank line is ignored; a line
/// with no ` - `, fewer than six non-empty head fields (a doubled space leaves an empty one), a
/// `maj:min` that is not digits:digits, no fstype, a tail that ends before the super-options, super-options
/// that do not start with `ro` or `rw` (the kernel writes one of them first), or no newline at its end
/// (the kernel ends every line with one, so an unterminated last line is a table cut short) is
/// counted in `malformed` and yields no entry, as is a line that holds a NUL or a carriage return (raw or as the
/// escape \000 or \015, in any field and in any overlay layer). The source may be empty (the kernel writes it as it
/// was given to mount: ` - tmpfs  rw`).
[[nodiscard]] inline MountTable mount_entries(std::string_view mountinfo) {
    MountTable table;
    std::size_t pos = 0;
    while (pos < mountinfo.size()) {
        const auto nl = mountinfo.find('\n', pos);
        const std::string_view line =
            mountinfo.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        pos = nl == std::string_view::npos ? mountinfo.size() : nl + 1;
        if (line.empty()) continue;
        const auto sep = line.find(" - ");
        if (sep == std::string_view::npos || nl == std::string_view::npos || detail::holds_nul_or_cr(line)) {
            ++table.malformed;
            continue;
        }
        const std::string_view head = line.substr(0, sep);
        std::string_view f[6];
        std::size_t start = 0;
        int n = 0;
        while (n < 6 && start <= head.size()) {
            const auto sp = head.find(' ', start);
            const auto end = sp == std::string_view::npos ? head.size() : sp;
            f[n++] = head.substr(start, end - start);
            start = end + 1;
        }
        bool head_complete = n == 6;
        for (const auto field : f)
            head_complete = head_complete && !field.empty();
        const auto colon = head_complete ? f[2].find(':') : std::string_view::npos;
        MountEntry e;
        const std::string_view after = line.substr(sep + 3);
        const auto fs_end = after.find(' ');
        const std::string_view fstype = after.substr(0, fs_end);
        // `src_end` is the space between the source and the super-options; a line cut before the
        // super-options has none, or nothing after it.
        const auto src_end =
            fs_end == std::string_view::npos ? fs_end : after.find(' ', fs_end + 1);
        const bool tail_complete = src_end != std::string_view::npos && src_end + 1 < after.size();
        if (!head_complete || !tail_complete || fstype.empty() || colon == std::string_view::npos ||
            !detail::starts_with_ro_or_rw(after.substr(src_end + 1)) ||
            !detail::parse_dev_number(f[2].substr(0, colon), e.dev_major) ||
            !detail::parse_dev_number(f[2].substr(colon + 1), e.dev_minor)) {
            ++table.malformed;
            continue;
        }
        e.root = unescape_mountinfo(f[3]);
        e.mount_point = unescape_mountinfo(f[4]);
        e.fstype = std::string(fstype);
        e.source = unescape_mountinfo(after.substr(fs_end + 1, src_end - fs_end - 1));
        e.super_options = std::string(after.substr(src_end + 1));
        table.entries.push_back(std::move(e));
    }
    return table;
}

/// The bounds of a firmlink list: the system's own has 19 lines of under 100 bytes each.
inline constexpr std::size_t kMaxFirmlinkLines = 256;
inline constexpr std::size_t kMaxFirmlinkLineBytes = 1024;

namespace detail {

/// A path of `/`-separated components with none empty, `.` or `..` and no control byte; absolute when `absolute`, else
/// relative (no leading slash). A bare `/` has no component and is refused.
[[nodiscard]] inline bool is_plain_firmlink_path(std::string_view path, bool absolute) noexcept {
    if (path.empty() || (path.front() == '/') != absolute)
        return false;
    if (absolute)
        path.remove_prefix(1);
    for (;;) {
        const auto slash = path.find('/');
        const std::string_view part = path.substr(0, slash);
        if (part.empty() || part == "." || part == "..")
            return false;
        for (const char c : part)
            if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f)
                return false;
        if (slash == std::string_view::npos)
            return true;
        path.remove_prefix(slash + 1);
    }
}

} // namespace detail

/// What the layers of an overlay mount rest on, judged from the mount table alone (overlay_backing).
enum class OverlayBacking {
    local,    ///< every layer is a plain absolute directory and none is on or under a network or strict-network mount of the table
    network,  ///< a lowerdir, upperdir or workdir is on or under a network or strict-network mount of the table
    unjudged, ///< a layer cannot be judged from its spelling: no lowerdir, or a layer that is not a plain absolute path
};

/// The most steps of work one plan spends judging its overlays (4,294,967,296). A step is one mount point a scan is
/// about to look at (the pass that lists the network points, each plain layer's scan of those points, each plain
/// layer's scan of the table for the mount that holds it), one layer split from an overlay's options or one started
/// 1,024 bytes of the option text a read of one option scans.
inline constexpr std::uint64_t kMaxOverlayJudgeSteps = std::uint64_t{1} << 32;

/// The work one plan has left for judging its overlays, shared by every overlay_backing call of that plan. `cut` is set
/// for good once `stop` (when set) answers true or a charge does not fit.
struct OverlayJudgeBudget {
    std::uint64_t steps_left{kMaxOverlayJudgeSteps};
    std::function<bool()> stop;
    bool cut{false};

    /// Charges `n` steps (a scan is charged whole, before it runs) after asking `stop` once. false when the budget is
    /// cut: a cut budget is not charged and `stop` is not asked again.
    [[nodiscard]] bool take(std::uint64_t n) {
        if (cut)
            return false;
        if ((stop && stop()) || steps_left < n) {
            cut = true;
            return false;
        }
        steps_left -= n;
        return true;
    }
};

/// Whether the overlay `overlay` (an entry whose super_options the reader kept) is backed by local directories. A
/// layer is judged by its spelling in the options, unescaped, on a component boundary against every network-type
/// mount point (is_network_mount_fstype) and every strict-network one (is_strict_network_fstype: a bare `fuse`, an
/// unlisted `fuse.<suffix>`) of `table`, wherever the mount is listed, and against every point of
/// table.covered_network (a covered network mount or overlay: see MountTable::covered_network). A layer that is
/// relative, holds an empty, `.` or `..` component, a control byte, or is the data-only separator of a layer list (an
/// empty entry) cannot be placed on a mount by its text, and an overlay with no lowerdir has no layer to judge: both
/// are `unjudged`, and an unjudged overlay is never read as local. A layer on a network mount makes the overlay
/// `network` even when another layer is unjudged. A layer whose own mount (the longest one holding it) is another
/// overlay takes that overlay's answer (to a depth of four), so an overlay over an overlay over a network mount is
/// `network` and one whose backing overlay is unjudged is `unjudged`. The spelling is not resolved: a layer reached
/// through a link is judged as the options name it. The work is charged to `budget` where it is done, so `stop` is asked
/// inside both nested scans, never more than one pass over the table apart; once the budget is cut the answer is
/// `unjudged`, whatever the layers judged so far said.
[[nodiscard]] inline OverlayBacking overlay_backing(const MountEntry& overlay, const MountTable& table,
                                                    OverlayJudgeBudget& budget, int depth = 0) {
    // Each read of one option scans the option text: one step per started 1,024 bytes.
    const std::uint64_t scan = (overlay.super_options.size() + 1023) / 1024;
    if (!budget.take(scan) || detail::option_value(overlay.super_options, "lowerdir").empty())
        return OverlayBacking::unjudged;
    if (!budget.take(table.entries.size() + table.covered_network.size()))
        return OverlayBacking::unjudged;
    // The strict reading: a bare `fuse` mount and a `fuse.<suffix>` the local list does not name can be network-backed.
    std::vector<std::string> network;
    for (const MountEntry& e : table.entries)
        if (is_network_mount_fstype(e.fstype) || is_strict_network_fstype(e.fstype)) // the macOS names are on the first list only
            network.push_back(e.mount_point);
    network.insert(network.end(), table.covered_network.begin(), table.covered_network.end());
    // A layer on a network mount is network whatever the other layers read: a positive match wins over unjudged.
    bool unjudged = false;
    std::vector<std::string> plain;
    for (const std::string_view key : {"lowerdir", "upperdir", "workdir"}) {
        if (!budget.take(scan))
            return OverlayBacking::unjudged;
        const auto value = detail::option_value(overlay.super_options, key);
        std::size_t p = 0;
        while (!value.empty() && p <= value.size()) {
            if (!budget.take(1))
                return OverlayBacking::unjudged;
            const auto colon = value.find(':', p);
            auto layer = unescape_mountinfo(
                value.substr(p, colon == std::string_view::npos ? std::string_view::npos : colon - p));
            if (!detail::is_plain_firmlink_path(layer, true))
                unjudged = true;
            else
                plain.push_back(std::move(layer));
            if (colon == std::string_view::npos)
                break;
            p = colon + 1;
        }
    }
    for (const std::string& layer : plain) {
        if (!budget.take(network.size()))
            return OverlayBacking::unjudged;
        for (const std::string& m : network)
            if (detail::path_on_or_under(layer, m))
                return OverlayBacking::network;
    }
    // A layer whose own mount (the longest one holding it) is another overlay rests on what that overlay rests on.
    // Every layer is judged before unjudged is answered, each holder once.
    std::vector<const MountEntry*> judged;
    for (const std::string& layer : plain) {
        if (!budget.take(table.entries.size()))
            return OverlayBacking::unjudged;
        const MountEntry* holder = nullptr;
        for (const MountEntry& e : table.entries)
            if (detail::path_on_or_under(layer, e.mount_point) && (holder == nullptr || e.mount_point.size() > holder->mount_point.size()))
                holder = &e;
        if (holder == nullptr || holder->fstype != "overlay" || holder->mount_point == overlay.mount_point ||
            std::find(judged.begin(), judged.end(), holder) != judged.end())
            continue;
        judged.push_back(holder);
        const OverlayBacking below =
            depth < 4 ? overlay_backing(*holder, table, budget, depth + 1) : OverlayBacking::unjudged;
        if (budget.cut)
            return OverlayBacking::unjudged;
        if (below == OverlayBacking::network)
            return below;
        unjudged = unjudged || below == OverlayBacking::unjudged;
    }
    return unjudged ? OverlayBacking::unjudged : OverlayBacking::local;
}

/// overlay_backing of one overlay on a budget of its own.
[[nodiscard]] inline OverlayBacking overlay_backing(const MountEntry& overlay, const MountTable& table) {
    OverlayJudgeBudget budget;
    return overlay_backing(overlay, table, budget);
}

/// The firmlinks of the text of /usr/share/firmlinks: one `<absolute system path><TAB><relative data path>` per line.
/// A line that is too long, has no tab or two, or holds a path that is not plain (detail::is_plain_firmlink_path), too
/// many lines, or no line at all drops the WHOLE list: nullopt, never the pairs that did parse.
[[nodiscard]] inline std::optional<std::vector<Firmlink>> parse_firmlinks(std::string_view text) {
    std::vector<Firmlink> out;
    while (!text.empty()) {
        const auto newline = text.find('\n');
        const std::string_view line = text.substr(0, newline);
        text = newline == std::string_view::npos ? std::string_view{} : text.substr(newline + 1);
        const auto tab = line.find('\t');
        if (out.size() >= kMaxFirmlinkLines || line.size() > kMaxFirmlinkLineBytes || tab == std::string_view::npos ||
            line.find('\t', tab + 1) != std::string_view::npos)
            return std::nullopt;
        const std::string_view system = line.substr(0, tab);
        const std::string_view data = line.substr(tab + 1);
        if (!detail::is_plain_firmlink_path(system, true) || !detail::is_plain_firmlink_path(data, false))
            return std::nullopt;
        out.push_back({std::string{system}, std::string{data}});
    }
    if (out.empty())
        return std::nullopt;
    return out;
}

/// The data side of `link` as a path of the running system: under the Data volume's mount point.
[[nodiscard]] inline std::string firmlink_data_path(const Firmlink& link) {
    return std::string{kMacosDataVolume} + '/' + link.data;
}

/// A macOS mount path as the plan and the firmlink probe compare it: trailing slashes dropped (`/` stays) and ASCII
/// letters lower-cased, because the default APFS and HFS+ volumes are case-insensitive (`/Volumes/NAS` is
/// `/volumes/nas`). On Apple builds macos_mount_fold (macos_name_fold.hpp) adds the NFC-plus-case fold, the rule the
/// checked file read judges a refused mount by.
[[nodiscard]] inline std::string macos_mount_spelling(std::string_view path) {
    while (path.size() > 1 && path.back() == '/')
        path.remove_suffix(1);
    std::string out(path);
    for (char& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

/// How a macOS mount path is compared: macos_mount_spelling, or macos_mount_fold (macos_name_fold.hpp) on Apple builds.
using MountSpell = std::string (*)(std::string_view);

namespace detail {

/// The longest of `mounts` at or above `path`, both in `spell`; empty when none is.
[[nodiscard]] inline std::string longest_mount_above(std::string_view path, std::span<const std::string> mounts,
                                                     MountSpell spell) {
    const std::string spelled = spell(path);
    std::string best;
    for (const std::string& listed : mounts)
        if (std::string m = spell(listed); path_on_or_under(spelled, m) && m.size() > best.size())
            best = std::move(m);
    return best;
}

} // namespace detail

/// True when the system's firmlink list lies on the root mount: a list under any other mount (a share or a disk
/// mounted over its directory) is never read.
[[nodiscard]] inline bool firmlink_list_on_root(std::span<const std::string> mount_points, MountSpell spell) {
    return detail::longest_mount_above("/usr/share/firmlinks", mount_points, spell) == "/";
}

/// The pairs of `pairs` worth looking up: the longest mount point at or above the system side is `/` and the longest
/// at or above the data side is the Data volume, on component boundaries and in `spell`, so a mount
/// listed with a trailing slash or in another case is still the mount. A side that is, or lies under, any other
/// mount (a network mount, an autofs home) is never looked up, so the verification never opens a directory on one.
[[nodiscard]] inline std::vector<Firmlink> probeable_firmlinks(const std::vector<Firmlink>& pairs,
                                                               std::span<const std::string> mount_points,
                                                               MountSpell spell = &macos_mount_spelling) {
    const std::string data_volume = spell(kMacosDataVolume);
    std::vector<Firmlink> out;
    for (const Firmlink& link : pairs)
        if (detail::longest_mount_above(link.system, mount_points, spell) == "/" &&
            detail::longest_mount_above(firmlink_data_path(link), mount_points, spell) == data_volume)
            out.push_back(link);
    return out;
}

/// The pairs of `pairs` whose two sides are one directory: `same_dir(system path, data path)` is the caller's identity
/// test (the device and inode of each side, opened without following a link at any hop). Order is kept.
template <typename SameDir>
[[nodiscard]] inline std::vector<Firmlink> verified_firmlinks(const std::vector<Firmlink>& pairs, SameDir&& same_dir) {
    std::vector<Firmlink> out;
    for (const Firmlink& link : pairs)
        if (same_dir(link.system, firmlink_data_path(link)))
            out.push_back(link);
    return out;
}

/// Exact, case-sensitive allow-list of local filesystem names a search may enter. Everything
/// else (vfat, ntfs, fuseblk, fuse, overlay, squashfs, tmpfs, network types, "") is false.
[[nodiscard]] inline bool is_searchable_local_fstype(std::string_view fstype) noexcept {
    constexpr std::string_view kLocal[] = {"ext2",  "ext3", "ext4", "xfs",  "btrfs", "zfs", "f2fs",
                                           "apfs",  "hfs",  "NTFS", "ReFS", "FAT",   "FAT32", "exFAT"};
    for (const auto s : kLocal) {
        if (fstype == s) return true;
    }
    return false;
}

/// What the source of an APFS mount names: `/dev/disk<C>s<V>` is volume V of container C, `/dev/disk<C>s<V>s<S>` is
/// snapshot S of that volume, and `<name>@<device>` is the named snapshot of the volume the device part names. An
/// identity is bound only when a device part parsed; container 0 is a value (disk0s1), so `bound` is the flag, never
/// the number. A `@` whose device part is unreadable is a snapshot with no identity: the caller declines it and
/// never searches it beside its base volume.
struct ApfsSource {
    bool bound{false};
    std::uint32_t container{0};
    std::uint32_t volume{0};
    bool snapshot{false};
};

namespace detail {

/// The digits of `s` at `pos` as a number, and the position after them; false when there is no digit or the number
/// does not fit.
[[nodiscard]] inline bool take_number(std::string_view s, std::size_t& pos, std::uint32_t& out) noexcept {
    const char* const first = s.data() + pos;
    const char* const last = s.data() + s.size();
    const auto r = std::from_chars(first, last, out);
    if (r.ec != std::errc{}) // no digit (an unsigned read takes no sign) or too many
        return false;
    pos = static_cast<std::size_t>(r.ptr - s.data());
    return true;
}

/// `/dev/disk<C>s<V>` or `/dev/disk<C>s<V>s<S>`; nullopt for any other spelling.
[[nodiscard]] inline std::optional<ApfsSource> parse_apfs_device(std::string_view device) noexcept {
    constexpr std::string_view kPrefix = "/dev/disk";
    if (!device.starts_with(kPrefix))
        return std::nullopt;
    std::size_t pos = kPrefix.size();
    ApfsSource out;
    out.bound = true;
    if (!take_number(device, pos, out.container) || pos >= device.size() || device[pos] != 's')
        return std::nullopt;
    ++pos;
    if (!take_number(device, pos, out.volume))
        return std::nullopt;
    if (pos == device.size())
        return out;
    std::uint32_t snapshot = 0;
    if (device[pos] != 's')
        return std::nullopt;
    ++pos;
    if (!take_number(device, pos, snapshot) || pos != device.size())
        return std::nullopt;
    out.snapshot = true;
    return out;
}

} // namespace detail

/// The container, volume and snapshot of an APFS mount source; nullopt when the source is neither a device nor a
/// named snapshot (disk0, a path, an empty string).
[[nodiscard]] inline std::optional<ApfsSource> parse_apfs_source(std::string_view source) noexcept {
    const auto at = source.find('@');
    if (at == std::string_view::npos)
        return detail::parse_apfs_device(source);
    auto device = detail::parse_apfs_device(source.substr(at + 1));
    if (!device)
        return ApfsSource{.snapshot = true}; // a snapshot with no identity
    device->snapshot = true;
    return device;
}

} // namespace yuzu::shared
