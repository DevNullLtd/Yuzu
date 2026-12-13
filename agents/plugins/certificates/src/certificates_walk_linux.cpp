// certificates_walk_linux.cpp -- the Linux shell of the certificates `walk` action (ADR-3010 D12): the mount table
// and the leg of one unit. Which mounts are units, which are refused and which are pruned is decided by
// agents/shared/file_search_volume_plan.hpp's build_plan and certificates_walk.hpp's volumes_of, tested on every OS;
// this file only reads the table and builds the leg. No home is pruned: Linux homes are read.

#include "certificates_walk.hpp"

#if defined(__linux__)

#include "certificates_file_leg.hpp"

#include <mount_table_read.hpp>

namespace yuzu::certificates_walk {

WalkVolumes read_walk_volumes() {
    // A table that cannot be had in full (a failed or capped read, a line that yielded no entry) is no table: a mount
    // the walk did not see could be a network mount. So is one with more mount points than the reader keeps
    // (fsw::kMaxKeptMounts, the bound the file search holds): the plan is built on the command thread and its cost grows
    // with the square of the entries.
    std::optional<fsr::VolumePlan> plan;
    if (const auto table = fsw::read_mount_table({}); table && table->malformed == 0)
        plan = fsr::build_plan(*table, "/", fsr::Os::linux_os);
    return volumes_of(plan, fsr::Os::linux_os);
}

cd::FileLeg make_walk_leg(const WalkUnit& unit, const std::function<bool()>& stop) {
    return cd::make_posix_file_leg(unit.prune, stop);
}

} // namespace yuzu::certificates_walk

#endif // __linux__
