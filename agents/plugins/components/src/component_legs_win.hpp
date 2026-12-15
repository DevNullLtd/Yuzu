/**
 * component_legs_win.hpp -- the decisions of the Windows leg of the components plugin: what it
 * walks (the two Program Files trees), what it keeps out, and the declarations of the functions
 * component_fs_win.cpp defines. The filesystem seam it walks through (WTF-8 names, the walk's path form,
 * the volume rule, directory records, ranged reads, and the no-reparse listing and open) is the shared
 * Windows leg, agents/shared/fs_walk_win.hpp; the names this plugin uses are re-exported below.
 *
 * PURE ABOVE THE GUARD, so every OS tests it: no Windows header, no I/O. component_fs_win.cpp is the
 * thin shell that feeds these functions what the OS answers (a known-folder path, a drive type) and binds
 * the shared leg. No component logic lives in either file: the walk, the limits, the scan, the archive
 * reads and the answer are the portable code the Linux and macOS legs already use, and the Windows leg
 * only supplies the filesystem seam they are written against.
 *
 * The Windows-only declarations at the foot are the ones the plugin calls: scan_targets,
 * scan_native_targets, operator_targets, sweep_targets and make_fs_ops, the same names and shapes as
 * the POSIX leg's (component_legs.hpp).
 */
#pragma once

#include "component_java_parsers.hpp" // java_detail::iequals
#include "component_legs.hpp"
#include "component_walk.hpp"

#include <fs_walk_win.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::components {

// ---- the shared Windows leg (agents/shared/fs_walk_win.hpp), re-exported so this plugin's code is unchanged ----

using yuzu::shared::fs_walk::BatchResult;
using yuzu::shared::fs_walk::DirBatchSource;
using yuzu::shared::fs_walk::DriveClass;
using yuzu::shared::fs_walk::DriveClassTest;
using yuzu::shared::fs_walk::ReadOnce;
using yuzu::shared::fs_walk::append_dir_batch;
using yuzu::shared::fs_walk::drive_class_from_type;
using yuzu::shared::fs_walk::drive_of_walk_path;
using yuzu::shared::fs_walk::entry_type_from_attributes;
using yuzu::shared::fs_walk::kAttrDevice;
using yuzu::shared::fs_walk::kAttrDirectory;
using yuzu::shared::fs_walk::kAttrReparsePoint;
using yuzu::shared::fs_walk::kDirInfoFileAttributes;
using yuzu::shared::fs_walk::kDirInfoFileId;
using yuzu::shared::fs_walk::kDirInfoFileName;
using yuzu::shared::fs_walk::kDirInfoFileNameLength;
using yuzu::shared::fs_walk::kDirInfoNextEntryOffset;
using yuzu::shared::fs_walk::kDriveCdrom;
using yuzu::shared::fs_walk::kDriveFixed;
using yuzu::shared::fs_walk::kDriveRamdisk;
using yuzu::shared::fs_walk::kDriveRemote;
using yuzu::shared::fs_walk::kDriveRemovable;
using yuzu::shared::fs_walk::kMaxReadAt;
using yuzu::shared::fs_walk::list_from_batches;
using yuzu::shared::fs_walk::native_path_from_walk;
using yuzu::shared::fs_walk::read_range;
using yuzu::shared::fs_walk::unix_seconds_from_filetime;
using yuzu::shared::fs_walk::utf16_from_wtf8;
using yuzu::shared::fs_walk::volume_is_fixed;
using yuzu::shared::fs_walk::walk_path_from_native;
using yuzu::shared::fs_walk::wtf8_from_utf16;
namespace win_detail = yuzu::shared::fs_walk::win_detail;

// ---- roots, exclusions and the volume rule ----

/// What a known-folder path is to the Windows leg.
enum class KnownFolderPath {
    root,        ///< `X:` plus a separator plus something: a directory the walk can be given
    network,     ///< a UNC path (`\\server\share\...`): a network location, never walked, counted
    unnameable,  ///< anything else (empty, relative, a bare drive root, an extended `\\?\` path): cannot be walked
};

/// Pure. UNC means two separators followed by a name; `\\?\` and `\\.\` are device and extended-length
/// namespaces, not network shares, so they are unnameable, which constrains the answer.
[[nodiscard]] inline KnownFolderPath classify_known_folder_path(std::string_view native) {
    const auto sep = [](char c) { return c == '\\' || c == '/'; };
    if (native.size() >= 3 && sep(native[0]) && sep(native[1]) && !sep(native[2]) && native[2] != '?' &&
        native[2] != '.')
        return KnownFolderPath::network;
    return win_detail::is_drive_relative_walk_path(walk_path_from_native(native)) ? KnownFolderPath::root
                                                                                   : KnownFolderPath::unnameable;
}

/// The candidate roots from the two known-folder paths (FOLDERID_ProgramFilesX64 and
/// FOLDERID_ProgramFilesX86, as WTF-8; never an environment variable), in walk order: the 64-bit tree
/// first, each in the walk's form, as a Targets whose `roots` are not yet vetted against their volume
/// (plan_windows_targets does that). NO CANDIDATE IS DROPPED SILENTLY: a UNC path is counted in
/// roots_network_skipped, and a path that cannot name a walkable directory (empty, relative, a bare
/// drive root, which must never become a root because one walk has a single entry budget a whole drive
/// would spend) sets mount_table_unreadable, the constraining token. Only a repeat of an earlier root
/// (compared ASCII case-insensitively: the same tree seen twice) is left out without a count, because
/// nothing is lost by it.
[[nodiscard]] inline Targets windows_candidate_roots(std::string_view program_files,
                                                     std::string_view program_files_x86) {
    Targets out;
    for (const std::string_view native : {program_files, program_files_x86}) {
        switch (classify_known_folder_path(native)) {
        case KnownFolderPath::network:
            ++out.roots_network_skipped;
            continue;
        case KnownFolderPath::unnameable:
            out.mount_table_unreadable = true;
            continue;
        case KnownFolderPath::root:
            break;
        }
        std::string root = walk_path_from_native(native);
        const bool repeat = std::ranges::any_of(
            out.roots, [&](const std::string& kept) { return java_detail::iequals(kept, root); });
        if (!repeat)
            out.roots.push_back(std::move(root));
    }
    return out;
}

/// The directories the `scan` and `native` walks must not list, by exact path: `WindowsApps` directly
/// under each root. Those are the Store packages, owned by the package manager and unreadable to most accounts;
/// the walk counts each one it meets (WalkStats::dirs_excluded), it never skips one silently.
[[nodiscard]] inline std::vector<std::string> windows_excluded_dirs(const std::vector<std::string>& roots) {
    std::vector<std::string> out;
    out.reserve(roots.size());
    for (const auto& r : roots)
        out.push_back(r + "/WindowsApps");
    return out;
}

/// True when `dir` is one of `excluded`. Windows paths compare ASCII case-insensitively (the volume
/// is case-insensitive; a directory is listed under the case it was created with).
[[nodiscard]] inline bool is_windows_excluded_dir(const std::vector<std::string>& excluded, std::string_view dir) {
    return std::ranges::any_of(excluded,
                               [&](const std::string& e) { return java_detail::iequals(e, dir); });
}

/// The walk policy both Windows actions share: WindowsApps under each of `t`'s roots is skipped (and
/// counted by the walk). The candidate test is the default one, Java archives, which is the `scan`
/// action's; `native` replaces it. The plugin builds its policy here and the tests run this same
/// function, so a policy that dropped the exclusion would fail on every OS.
[[nodiscard]] inline WalkPolicy windows_walk_policy(const Targets& t) {
    WalkPolicy p;
    p.skip_dir = [excluded = windows_excluded_dirs(t.roots)](const std::string& dir) {
        return is_windows_excluded_dir(excluded, dir);
    };
    return p;
}

/// Pure. Vets `candidates` (the output of windows_candidate_roots) against their volumes: a root on a
/// fixed drive is kept, in order; a root on a network, removable, optical or RAM drive is dropped and
/// counted in roots_network_skipped (informational: it is not on a fixed local volume); a root whose
/// drive type cannot be told, or that does not name a drive at all, is dropped and sets
/// mount_table_unreadable (constraining), never an informational count. A bare drive root is one of
/// those: it names a whole drive, not a directory below one, so the drive is not asked about and the
/// root is never kept (windows_candidate_roots drops it first; this is the second guard). The counts and
/// flag the candidates already carry are kept. Every dropped candidate is therefore counted or
/// constraining: no plan answers supported with a tree it never walked and nothing said. The other
/// Targets fields stay clear: there is no mount table here, and a mount point or junction below a root
/// is a reparse point the walk never enters.
[[nodiscard]] inline Targets plan_windows_targets(const Targets& candidates, const DriveClassTest& drive_class) {
    Targets t;
    t.roots_network_skipped = candidates.roots_network_skipped;
    t.mount_table_unreadable = candidates.mount_table_unreadable;
    for (const auto& root : candidates.roots) {
        const auto drive =
            win_detail::is_drive_relative_walk_path(root) ? drive_of_walk_path(root) : std::nullopt;
        switch (drive ? drive_class(*drive) : DriveClass::unknown) {
        case DriveClass::fixed:
            t.roots.push_back(root);
            break;
        case DriveClass::not_fixed:
            ++t.roots_network_skipped;
            break;
        case DriveClass::unknown:
            t.mount_table_unreadable = true;
            break;
        }
    }
    if (t.mount_table_unreadable)
        t.roots.clear(); // Targets' contract: an unestablished root list walks nothing
    return t;
}

/// Pure. The roots of both actions from the two known-folder lookups (nullopt: that lookup failed),
/// the 64-bit tree first, in walk order. Both lookups must have answered; otherwise nothing is walked
/// and mount_table_unreadable is set, so a failed lookup is a constrained answer and never an empty
/// host (`drive_class` is not asked in that case). Past that, every candidate is walked, counted or
/// constraining (windows_candidate_roots, plan_windows_targets).
[[nodiscard]] inline Targets windows_targets_from_known_folders(const std::optional<std::string>& program_files,
                                                                const std::optional<std::string>& program_files_x86,
                                                                const DriveClassTest& drive_class) {
    if (!program_files || !program_files_x86) {
        Targets t;
        t.mount_table_unreadable = true;
        return t;
    }
    return plan_windows_targets(windows_candidate_roots(*program_files, *program_files_x86), drive_class);
}

// ---- an operator root ----

/// Pure. The plan for one operator root, `native` the canonical `X:\a\b` that parse_windows_root answers:
/// the one root, in the walk's form, when its drive is a fixed disk; a drive that is not fixed (network,
/// removable, optical, RAM) is root_cause refused and a drive whose type cannot be told is root_cause
/// unreadable, each with no roots. A path that is not drive-relative names no directory to walk (invalid).
/// No mount table exists here: a mount point or junction below the root is a reparse point the walk counts
/// as a link and never enters, so local_mounts_below and only_device stay clear.
[[nodiscard]] inline Targets plan_windows_operator_targets(std::string_view native, const DriveClassTest& drive_class) {
    Targets t;
    std::string root = walk_path_from_native(native);
    const auto drive = win_detail::is_drive_relative_walk_path(root) ? drive_of_walk_path(root) : std::nullopt;
    if (!drive) {
        t.root_cause = RootCause::invalid;
        return t;
    }
    switch (drive_class(*drive)) {
    case DriveClass::fixed:
        t.roots.push_back(std::move(root));
        break;
    case DriveClass::not_fixed:
        t.root_cause = RootCause::refused;
        break;
    case DriveClass::unknown:
        t.root_cause = RootCause::unreadable;
        break;
    }
    return t;
}

/// Pure. Sets what the answer reads from the disk's verdict (`state`, the leg's check of the one root
/// reached with no link followed): a root that is a link, missing, not a directory or unreadable is emptied
/// from `t.roots` and named in `t.root_cause`; a usable root is left as planned.
inline void judge_windows_operator_root(Targets& t, RootState state) {
    if (const auto cause = root_cause_of(state)) {
        t.roots.clear();
        t.root_cause = cause;
    }
}

// ---- the sweep's targets ----

/// Pure. The sweep's targets on Windows: java and native walk the same trees, so one root lookup
/// (`lookup`, the live one is scan_targets) serves both, asked only when one of them is requested;
/// python and node have no leg here and their slots stay empty.
[[nodiscard]] inline SweepTargets plan_windows_sweep_targets(const std::array<bool, 4>& requested,
                                                             const std::function<Targets()>& lookup) {
    SweepTargets out;
    if (!requested[0] && !requested[3])
        return out;
    out.all = lookup();
    if (requested[0])
        out.kinds[0] = out.all;
    if (requested[3])
        out.kinds[3] = out.all;
    return out;
}

} // namespace yuzu::components

// ---- the Windows-only functions component_fs_win.cpp defines ----

#if defined(_WIN32)

namespace yuzu::components {

using yuzu::shared::fs_walk::live_drive_class;

/// The roots of the `scan` action: the 64-bit and 32-bit Program Files directories from the shell's
/// known-folder lookup, on fixed drives only (GetDriveTypeW). A lookup that fails, a path that names no
/// walkable directory and a drive whose type cannot be told answer no roots and mount_table_unreadable:
/// a failed read is a constrained answer, never an empty success. A UNC path or a drive that is not a
/// fixed disk is counted in roots_network_skipped.
[[nodiscard]] Targets scan_targets();

/// The roots of the `native` action: the same Program Files trees. The WindowsApps directory under
/// each is excluded by the plugin's walk policy (windows_walk_policy), not by the roots; the `scan`
/// action's walk is given the same exclusion.
[[nodiscard]] Targets scan_native_targets();

/// The filesystem the walk goes through: every directory and file is opened relative to its volume
/// root with no reparse point followed at any component (yuzu::win::open_dir_no_reparse,
/// open_file_no_reparse), and an entry that is itself a reparse point is typed link and never opened.
/// The volume is re-checked before EVERY open (volume_is_fixed over GetDriveTypeW): a drive that is no
/// longer a fixed local disk answers as an unopenable path, which the walk reports as its error cause,
/// never as an empty directory. `targets` is unused (there is no mount table); the parameter keeps the
/// POSIX leg's shape.
[[nodiscard]] FsOps make_fs_ops(const Targets& targets);

/// make_fs_ops over an injected volume test in place of GetDriveTypeW: the test seam that lets a unit
/// test show the per-open volume check refuses a drive that is not fixed, over a real temporary tree.
[[nodiscard]] FsOps make_fs_ops(const Targets& targets, const DriveClassTest& drive_class);

/// The live plan for an operator root (`root`: parse_windows_root's canonical form): its drive must be a
/// fixed disk (GetDriveTypeW), then the root is opened once through the shared leg under ReparseDirs::refuse,
/// so a link at any component, a missing or non-directory root or an unreadable one is named in root_cause
/// (judge_windows_operator_root). Nothing under the root is listed.
[[nodiscard]] Targets operator_targets(const std::string& root);

/// The live sweep targets: plan_windows_sweep_targets over scan_targets (SweepTargets' slot order).
/// The Windows leg lists no python parent, so `deadline` bounds nothing here.
[[nodiscard]] SweepTargets sweep_targets(const std::array<bool, 4>& requested,
                                         std::chrono::steady_clock::time_point deadline);

} // namespace yuzu::components

#endif // _WIN32
