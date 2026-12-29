#pragma once

// files_action_mounts.hpp -- the path helpers of the actions on one path: a path as UTF-8 bytes
// (path_utf8), the network mount list an action reads before it names a caller's path, and the
// Windows drive rule behind it.

#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <win_str.hpp> // yuzu::win::from_wide (path_utf8)
#endif

namespace yuzu::filesystem::action_mounts {

namespace fs = std::filesystem;

/// The path as UTF-8 bytes, for a row or a comparison. On Windows path::string() is the ANSI code
/// page and throws for a name it cannot hold, and u8string() throws for a name with an unpaired
/// UTF-16 surrogate, which Windows allows. from_wide, the shared converter, does neither: such a
/// unit becomes U+FFFD and every other name gets the bytes u8string() gives.
[[nodiscard]] inline std::string path_utf8(const fs::path& p) {
#ifdef _WIN32
    const std::wstring& wide = p.native();
    return yuzu::win::from_wide(wide.data(), static_cast<int>(wide.size()));
#else
    return p.string();
#endif
}

/// The path as the mount guard judges it: absolute (a lexical join with the working directory;
/// touches nothing) and lexically normalised, so "/mnt/nfs/", "/mnt//nfs", "/mnt/./nfs",
/// "/mnt/x/../nfs" and a relative spelling all name the mount. On failure `ec` is set and the
/// normalised spelling as given is returned.
[[nodiscard]] inline fs::path lexical_root(std::string_view raw_root, std::error_code& ec) {
    const fs::path raw{std::string{raw_root}};
    const fs::path absolute = fs::absolute(raw, ec);
    return (ec ? raw : absolute).lexically_normal();
}

/// The network mount points of this host and whether the table was read in full. `complete` is
/// false when it could not be (the list is then empty): the guard cannot be applied.
struct MountList {
    std::vector<std::string> mounts;
    bool complete{true};
};

/// The mount list for one table read. A failed read gives an EMPTY, incomplete list whatever
/// `mounts` holds (the platform glue passes what it parsed), so a partial table is never trusted.
[[nodiscard]] inline MountList mount_list_from(bool read_ok, std::vector<std::string> mounts) {
    if (!read_ok)
        return {{}, false};
    return {std::move(mounts), true};
}

/// The refusal of a target an action may not read or write, or empty. The mount table comes first
/// and `under_mount` judges the target's spelling against it; `is_reserved` asks the filesystem
/// about the target, so it is called only for a target under no listed mount. A link that leads to
/// such a mount is still resolved by that call.
template <class UnderMount, class IsReserved>
[[nodiscard]] std::string_view target_refusal(const MountList& list, UnderMount&& under_mount,
                                              IsReserved&& is_reserved) {
    if (!list.complete)
        return "mount_table_unreadable";
    if (under_mount(list.mounts))
        return "mount_refused";
    if (is_reserved())
        return "path is not accessible";
    return {};
}

#ifdef _WIN32
/// A drive root refused before it is touched: anything but a fixed disk. UNKNOWN fails closed;
/// REMOVABLE, CDROM, REMOTE and RAMDISK are refused (win_hive_file_guard.hpp refuses
/// `!= DRIVE_FIXED` the same way). NO_ROOT_DIR is the one other answer let through: no such drive
/// exists, so the open reports that it is not there instead of a refusal that never happened.
[[nodiscard]] inline bool win_root_drive_refused(UINT drive_type) noexcept {
    return drive_type != DRIVE_FIXED && drive_type != DRIVE_NO_ROOT_DIR;
}
#endif

} // namespace yuzu::filesystem::action_mounts
