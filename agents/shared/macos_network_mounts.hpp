// macos_network_mounts.hpp -- the macOS network-mount snapshot, shared by every leg that must not
// open a directory on a mount whose server may be down (remote_access_audit, runtimes).
//
// The table is getmntinfo_r_np(MNT_NOWAIT): the kernel's cache, answered without a call into any
// server, unprivileged. A mount whose filesystem type is a network one
// (yuzu::shared::is_network_mount_fstype, network_fstype.hpp) is reported by its mount-on path.
// The system lists a mount it creates under the Data volume (autofs `/home` can appear as
// `/System/Volumes/Data/home`), while a walk compares the logical root-relative path, so that
// spelling is reported with the volume prefix stripped as well; the extra entry only ever widens
// the guard.
//
// `macos_network_mount_points` is the filter over a table the caller already holds (the unit test
// fills a `statfs` array by hand); `with_macos_mount_table` is the one OS call, and
// `read_macos_network_mounts` is that call with the filter. A table that
// reads zero entries is a failed read, not an empty host (the root mount is always listed), so it
// answers nullopt. Residuals the snapshot cannot close: a mount that appears after it, a stacked
// filesystem over a dead network mount, a network type the deny-list does not name.
//
// `macos_mount_entries` is the same table as full MountEntry rows, for the on-demand file search's volume
// plan: a statfs entry has no mountinfo `root` field, so every entry reads root "/" and the plan's identity
// of a mount is its filesystem id alone (`f_fsid`, whose first word is the device number: two mounts of the
// same filesystem share it, two filesystems never do). Entries are returned in table order; a later entry
// for a mount point covers an earlier one, which is the plan's rule and the caller's to apply.
//
// Apple only: `f_fstypename` / `f_mntonname` are BSD `statfs` members. Header-only, no state.
#pragma once

#if defined(__APPLE__)

#include <network_fstype.hpp>

#include <sys/mount.h>
#include <sys/param.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::shared {

inline constexpr std::string_view kMacosDataVolume = "/System/Volumes/Data";

/// The root-relative spelling of a path that lives under the Data volume (`/System/Volumes/Data/home` is
/// `/home`); nullopt for any other path, and for the volume's own mount point.
[[nodiscard]] inline std::optional<std::string> macos_data_volume_alias(std::string_view path) {
    if (path.size() > kMacosDataVolume.size() + 1 && path.substr(0, kMacosDataVolume.size()) == kMacosDataVolume &&
        path[kMacosDataVolume.size()] == '/')
        return std::string{path.substr(kMacosDataVolume.size())};
    return std::nullopt;
}

/// Mount-on paths of the network-typed entries of `table[0..n)`, plus the Data-volume firmlink
/// spelling of any that live under /System/Volumes/Data.
[[nodiscard]] inline std::vector<std::string> macos_network_mount_points(const struct statfs* table,
                                                                         int n) {
    std::vector<std::string> out;
    for (int i = 0; i < n; ++i) {
        if (!is_network_mount_fstype(table[i].f_fstypename)) continue;
        const std::string_view on{table[i].f_mntonname};
        out.emplace_back(on);
        if (auto alias = macos_data_volume_alias(on))
            out.push_back(std::move(*alias));
    }
    return out;
}

/// `table[0..n)` as mount entries, in table order. An entry whose mount point is empty is counted in
/// `malformed` and yields no row (the kernel never produces one; a hand-filled table can).
[[nodiscard]] inline MountTable macos_mount_entries(const struct statfs* table, int n) {
    // The text of a fixed-size, NUL-terminated `statfs` name field, never reading past its end.
    const auto text = [](const auto& f) { return std::string(f, ::strnlen(f, sizeof f)); };
    MountTable out;
    for (int i = 0; i < n; ++i) {
        MountEntry e;
        e.mount_point = text(table[i].f_mntonname);
        if (e.mount_point.empty()) {
            ++out.malformed;
            continue;
        }
        e.root = "/";
        e.fstype = text(table[i].f_fstypename);
        e.source = text(table[i].f_mntfromname);
        e.dev_major = static_cast<std::uint32_t>(table[i].f_fsid.val[0]);
        e.dev_minor = static_cast<std::uint32_t>(table[i].f_fsid.val[1]);
        out.entries.push_back(std::move(e));
    }
    return out;
}

/// The one OS call: getmntinfo_r_np(MNT_NOWAIT) and `use(table, n)` over the block it returns, which a deleter owns from
/// the moment it is acquired. nullopt when the table could not be read; a table that reads zero entries is a failed read
/// (the root mount is always listed). `use` answers an optional, which is what this returns.
template <typename Use>
[[nodiscard]] inline auto with_macos_mount_table(Use&& use) -> decltype(use(static_cast<const struct statfs*>(nullptr), 0)) {
    struct statfs* raw = nullptr;
    const int n = ::getmntinfo_r_np(&raw, MNT_NOWAIT);
    const std::unique_ptr<struct statfs, decltype(&::free)> mnt{raw, &::free};
    if (n <= 0 || raw == nullptr) return std::nullopt;
    return use(mnt.get(), n);
}

/// The live snapshot; nullopt when the table could not be read.
[[nodiscard]] inline std::optional<std::vector<std::string>> read_macos_network_mounts() {
    return with_macos_mount_table([](const struct statfs* table, int n) {
        return std::optional<std::vector<std::string>>{macos_network_mount_points(table, n)};
    });
}

} // namespace yuzu::shared

#endif // defined(__APPLE__)
