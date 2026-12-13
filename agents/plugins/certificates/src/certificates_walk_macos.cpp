// certificates_walk_macos.cpp -- the macOS shell of the certificates `walk` action (ADR-3010 D12): the mount table and
// the leg of one unit. Which mounts are units, which are refused and which are pruned is decided by
// agents/shared/file_search_volume_plan.hpp's build_plan and certificates_walk.hpp's volumes_of, tested on every OS;
// this file only reads the table and builds the leg. The user directories are not walked (ADR-3010 D10a).

#include "certificates_walk.hpp"

#if defined(__APPLE__)

#include "certificates_file_leg.hpp"

#include <mount_table_read.hpp>

namespace yuzu::certificates_walk {

WalkVolumes read_walk_volumes() {
    // getmntinfo_r_np(MNT_NOWAIT) is the kernel's cache, answered without a call into any server (the shared reader).
    // No entry, or more mount points than the reader keeps, is no table.
    std::optional<fsr::VolumePlan> plan;
    if (const auto table = fsw::read_mount_table({}))
        plan = fsr::build_plan(*table, "/", fsr::Os::macos);
    return volumes_of(plan, fsr::Os::macos);
}

cd::FileLeg make_walk_leg(const WalkUnit& unit, const std::function<bool()>& stop) {
    return cd::make_posix_file_leg(unit.prune, stop);
}

} // namespace yuzu::certificates_walk

#endif // __APPLE__
