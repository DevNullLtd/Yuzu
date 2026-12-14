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
#include <network_fstype.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::imprint {

/// The reason tokens a plan adds to the shared mount-refusal tokens (to_token(Reason)).
inline constexpr std::string_view kReasonNoStableFileId = "no_stable_file_id";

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
[[nodiscard]] constexpr bool is_fat_family(std::string_view fs_type) noexcept {
    return fs_type == "FAT" || fs_type == "FAT32" || fs_type == "exFAT";
}

/// The store key of a mount: filesystem type, root field and mount point, joined by the separator
/// shared::file_search::Unit::key() uses.
[[nodiscard]] inline std::string volume_key_of(const yuzu::shared::file_search::Unit& unit) {
    return unit.fstype + '\x1f' + unit.root_field + '\x1f' + unit.mount_point;
}

/// The plan of a POSIX device: the shared volume rules over the mount table, planned from "/".
/// `table` is the mount reader's answer; nullopt is a failed read.
[[nodiscard]] inline ImprintPlan plan_posix(const std::optional<yuzu::shared::MountTable>& table, Os os) {
    namespace fs = yuzu::shared::file_search;
    ImprintPlan out;
    if (!table)
        return out;
    const fs::VolumePlan plan = fs::build_plan(*table, "/", os);
    if (!plan.valid)
        return out;
    out.ok = true;
    out.partial = plan.volumes_dropped > 0 || table->malformed > 0;
    out.inventory_complete = !out.partial;
    for (const auto& u : plan.units) {
        std::string key = volume_key_of(u);
        if (is_fat_family(u.fstype))
            out.unsupported.push_back({std::move(key), u.mount_point, u.fstype, std::string{kReasonNoStableFileId}});
        else
            out.units.push_back({std::move(key), u.mount_point, u.fstype, u.walk_root, u.prune});
    }
    for (const auto& r : plan.refused)
        out.refusals.push_back({r.mount_point, fs::to_token(r.reason)});
    return out;
}

} // namespace yuzu::imprint
