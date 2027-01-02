// certificates_walk_linux.cpp -- the Linux shell of the certificates `walk` action (ADR-3010 D12): the mount table
// and the leg of one unit. Which mounts are units, which are refused and which are pruned is decided by
// agents/shared/file_search_volume_plan.hpp's build_plan and certificates_walk.hpp's volumes_of, tested on every OS;
// this file only reads the table and builds the leg. No home is pruned: Linux homes are read.

#include "certificates_walk.hpp"

#if defined(__linux__)

#include "certificates_file_leg.hpp"

#include <mount_table_read.hpp>

namespace yuzu::certificates_walk {

WalkVolumes read_walk_volumes(const std::function<bool()>& stop) {
    // volumes_of_table decides what a table that was not read, or holds a line that yielded no entry, plans: nothing.
    // More mount points than the reader keeps (fsw::kMaxKeptMounts, the bound the file search holds) is not read: the
    // plan is built on the command thread and its cost grows with the square of the entries.
    // A mount point that is no directory (a bind mount of one file) is no volume: the shared leg's own root state says so.
    return volumes_of_table(fsw::read_mount_table({}), fsr::Os::linux_os, [](const std::string& mount_point) {
        return fsw::PosixFs{}.root_state(mount_point) == fsw::RootState::not_a_directory;
    }, stop);
}

cd::FileLeg make_walk_leg(const WalkUnit& unit, const std::function<bool()>& stop) {
    return cd::make_held_posix_file_leg(unit.walk_root, unit.prune, unit.network, stop);
}

} // namespace yuzu::certificates_walk

#endif // __linux__
