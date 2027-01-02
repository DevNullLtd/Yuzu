/**
 * imprint_volumes.hpp -- which volumes the baseline indexes (ADR-3019 D6). Pure: it reads a mount table
 * the caller already parsed, never the filesystem.
 *
 * A plan is the whole device: one unit per local volume the baseline walks, a refusal per mount it is
 * told not to enter and why, and an `unsupported` entry per local volume it can name but cannot index.
 *
 * THE KEY. A unit's volume_key is what the store keeps a volume under across restarts and across the
 * device numbers the kernel hands out on a later boot: the filesystem type, the root field and the mount
 * point. It is NOT shared::file_search::Unit::key(), whose first field is the device number.
 *
 * AN INCOMPLETE READ DETACHES NOTHING. `ok` is false when the mount table could not be read in full (the
 * reader answers failure, never a truncated list) or does not describe the root: the caller changes no
 * row. A table that was read but names less than the device holds (a malformed row, a volume past the
 * volume cap) is used for what it names, and `partial` / `inventory_complete` say it is not the whole
 * device, so a stored volume the plan does not name is NOT reported detached.
 */
#pragma once

#include "imprint_exclusions.hpp"

#include <file_search_coverage.hpp>
#include <file_search_volume_plan.hpp>
#include <fs_walk_win.hpp>
#include <network_fstype.hpp>

#include <yuzu/agent/win_volumes.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::imprint {

/// The reason tokens a plan adds to the shared mount-refusal tokens (to_token(Reason)).
inline constexpr std::string_view kReasonNoStableFileId = "no_stable_file_id";
inline constexpr std::string_view kReasonNotFixed = "not_fixed";
inline constexpr std::string_view kReasonMountedFolder = "mounted_folder";

/// One volume the baseline walks, from `walk_root`, never entering a path in `prune`.
struct ImprintUnit {
    std::string volume_key;
    std::string mount_path;
    std::string fs_type;
    std::string walk_root;
    std::vector<std::string> prune; // mount points strictly below walk_root, in byte order
};

/// A mount or directory the baseline is told not to enter: `scope` is its path, `reason` a token.
struct ImprintRefusal {
    std::string scope;
    std::string reason;
};

/// A local volume that is named but not indexed: it gets its own volume row in state `unsupported`.
struct ImprintUnsupported {
    std::string volume_key;
    std::string mount_path;
    std::string fs_type;
    std::string reason;
};

struct ImprintPlan {
    bool ok{false};                 // false: read nothing into the store from this plan
    bool inventory_complete{false}; // true: a stored volume this plan does not name is gone
    bool partial{false};            // true: the plan names less than the device holds
    std::vector<ImprintUnit> units;
    std::vector<ImprintRefusal> refusals;
    std::vector<ImprintUnsupported> unsupported;
};

/// The FAT family: its listing ids are not stable, so a file cannot be followed from one pass to the next.
/// The mount tables spell it fat, FAT32, exFAT, vfat and msdos in any case.
[[nodiscard]] constexpr bool is_fat_family(std::string_view fs_type) noexcept {
    for (const std::string_view name : {"fat", "fat32", "exfat", "vfat", "msdos"})
        if (yuzu::shared::file_search::ascii_ieq(fs_type, name))
            return true;
    return false;
}

/// The store key of a mount: filesystem type, root field and mount point, joined by the separator
/// shared::file_search::Unit::key() uses.
[[nodiscard]] inline std::string volume_key_of(std::string_view fstype, std::string_view root_field,
                                               std::string_view mount_point) {
    return std::string{fstype} + '\x1f' + std::string{root_field} + '\x1f' + std::string{mount_point};
}

[[nodiscard]] inline std::string volume_key_of(const yuzu::shared::file_search::Unit& unit) {
    return volume_key_of(unit.fstype, unit.root_field, unit.mount_point);
}

/// The plan of a POSIX device: the shared volume rules over the mount table, planned from "/".
/// `table` is the mount reader's answer; nullopt is a failed read. `stop` (when set) ends the planning and `steps`
/// bounds its overlay judging: a stopped or over-budget plan is not ok, so nothing is read into the store from it.
[[nodiscard]] inline ImprintPlan plan_posix(const std::optional<yuzu::shared::MountTable>& table, Os os,
                                            const std::function<bool()>& stop = {},
                                            std::uint64_t steps = yuzu::shared::kMaxOverlayJudgeSteps) {
    namespace fs = yuzu::shared::file_search;
    ImprintPlan out;
    if (!table)
        return out;
    // ADR-3019 D3: a removable volume is indexed while attached. The shared plan refuses one (a name search
    // does not look there), so this plan is made without the removable mark.
    yuzu::shared::MountTable mounts = *table;
    for (auto& entry : mounts.entries)
        entry.removable = false;
    yuzu::shared::OverlayJudgeBudget budget{.steps_left = steps, .stop = stop};
    const fs::VolumePlan plan = fs::build_plan(mounts, "/", os, budget);
    if (!plan.valid)
        return out;
    out.ok = true;
    const fs::RefusedRows refused = fs::refused_with_respelled(plan);
    out.partial = refused.volumes_dropped > 0 || table->malformed > 0;
    out.inventory_complete = !out.partial;
    for (const auto& u : plan.units) {
        std::string key = volume_key_of(u);
        if (is_fat_family(u.fstype))
            out.unsupported.push_back({std::move(key), u.mount_point, u.fstype, std::string{kReasonNoStableFileId}});
        else
            out.units.push_back({std::move(key), u.mount_point, u.fstype, u.walk_root, u.prune});
    }
    for (const auto& r : refused.rows) {
        // The shared allow-list spells the FAT family FAT, FAT32 and exFAT only: a mount the kernel names vfat,
        // msdos or exfat is refused there, and here it is named as a volume that cannot be indexed.
        const auto fat = r.reason == fs::Reason::fstype_not_allowed && is_fat_family(r.fstype)
                             ? std::ranges::find_if(mounts.entries,
                                                    [&](const yuzu::shared::MountEntry& e) {
                                                        return e.fstype == r.fstype &&
                                                               yuzu::shared::detail::without_trailing_separators(
                                                                   e.mount_point) == r.mount_point;
                                                    })
                             : mounts.entries.end();
        if (fat != mounts.entries.end())
            out.unsupported.push_back({volume_key_of(fat->fstype, fat->root, r.mount_point), r.mount_point,
                                       fat->fstype, std::string{kReasonNoStableFileId}});
        else
            out.refusals.push_back({r.mount_point, fs::to_token(r.reason)});
    }
    return out;
}

/// A unit whose walk root is the store's directory or lies below it holds the store's own files and nothing
/// else to index: it is named, not opened, with one `own_store` row. A unit that merely contains the store's
/// directory is walked, and the walk passes the directory by.
inline void plan_out_own_store(ImprintPlan& plan, const ExclusionPolicy& policy) {
    for (auto it = plan.units.begin(); it != plan.units.end();) {
        if (!policy.holds_store(it->walk_root)) {
            ++it;
            continue;
        }
        plan.unsupported.push_back({std::move(it->volume_key), std::move(it->mount_path), std::move(it->fs_type),
                                    std::string{kReasonOwnStore}});
        it = plan.units.erase(it);
    }
}

// ---- Windows ----

/// GetVolumeInformationW answers these for a volume that has no filesystem to read (an empty card slot, an
/// unformatted volume): a state of the device, not a failed read.
inline constexpr std::uint32_t kErrNotReady = 21;
inline constexpr std::uint32_t kErrUnrecognizedVolume = 1005;

/// The plan of a Windows device from agent-core's bounded volume read. `drive_class` answers, for a drive
/// letter, whether its volume is a local fixed disk.
///
/// A read that did not complete, or whose listing failed at its first volume, is not a plan. A listing that
/// stopped later (a failed step, the volume cap) is used for the volumes it read and is marked incomplete. A
/// volume whose own read failed is neither a unit nor unsupported (it is not known what it is) and marks the
/// plan incomplete, so nothing about it is detached.
[[nodiscard]] inline ImprintPlan plan_windows(const yuzu::agent::win::Volumes& read,
                                              const yuzu::shared::fs_walk::DriveClassTest& drive_class) {
    namespace fsw = yuzu::shared::fs_walk;
    using yuzu::agent::win::VolumeEnumEnd;
    ImprintPlan out;
    if (read.status != yuzu::agent::BoundedStatus::Completed || read.enum_end == VolumeEnumEnd::FirstFailed ||
        read.enum_end == VolumeEnumEnd::Threw)
        return out;
    out.ok = true;
    out.inventory_complete = read.enum_end == VolumeEnumEnd::Complete;
    for (const auto& v : read.volumes) {
        const bool no_filesystem = v.fstype_error && (*v.fstype_error == kErrNotReady ||
                                                      *v.fstype_error == kErrUnrecognizedVolume);
        if (v.unread || v.mounts_error || (v.fstype_error && !no_filesystem)) {
            out.inventory_complete = false;
            continue;
        }
        std::optional<char> letter;
        std::vector<std::string> folders;
        for (const auto& mount : v.mount_points) {
            const std::string walk = fsw::walk_path_from_native(mount);
            if (!fsw::drive_of_walk_path(walk))
                continue;
            if (!fsw::is_drive_root_walk_path(walk))
                folders.push_back(walk);
            else if (!letter)
                letter = walk[0];
        }
        if (!letter) { // no drive letter: a volume reached only through folders of other volumes
            for (auto& folder : folders)
                out.refusals.push_back({std::move(folder), std::string{kReasonMountedFolder}});
            continue;
        }
        const std::string root{*letter, ':', '/'};
        switch (drive_class(*letter)) {
        case fsw::DriveClass::fixed:
            if (fsw::win_rules::fs_has_stable_ids(v.fstype))
                out.units.push_back({v.name, root, v.fstype, root, {}});
            else
                out.unsupported.push_back({v.name, root, v.fstype, std::string{kReasonNoStableFileId}});
            break;
        case fsw::DriveClass::not_fixed:
            out.unsupported.push_back({v.name, root, v.fstype, std::string{kReasonNotFixed}});
            break;
        case fsw::DriveClass::unknown:
            out.inventory_complete = false;
            break;
        }
    }
    out.partial = !out.inventory_complete;
    std::ranges::sort(out.units, {}, &ImprintUnit::mount_path);
    std::ranges::sort(out.unsupported, {}, &ImprintUnsupported::mount_path);
    std::ranges::sort(out.refusals, {}, &ImprintRefusal::scope);
    return out;
}

} // namespace yuzu::imprint
