// certificates_walk_win.cpp -- the Windows shell of the certificates `walk` action (ADR-3010 D12): the fixed drives, the
// profile list and the leg of one unit. Every decision is certificates_walk.hpp's windows_volumes (tested on every OS):
// which drive is a unit, which is a note, which profile directory is a user root the walk leaves, and when the list is
// too doubtful to walk any drive. The facts are read by certificates_scan_win.cpp's read_windows_facts, the one function
// the scan shares, which copies them over whole and filters nothing: the ProfileList read as win_profiles.hpp made it (its
// three registry codes, the cap and truncated flags, the count of failed reads, every record), and for each record with a
// path the root state of its profile directory, asked of the one Windows leg (cd::make_win_file_leg: the directory leg's open of it, no link
// followed, nothing listed), and the drives with the type the shared leg asks (fsw::live_drive_class). No
// privilege is taken and no thread is started.

#include "certificates_file_leg.hpp"
#include "certificates_walk.hpp"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <fs_walk_win.hpp>

#include <utility>
#include <vector>

namespace yuzu::certificates_walk {

static_assert(kErrorSuccess == ERROR_SUCCESS);
static_assert(kErrorNoMoreItems == ERROR_NO_MORE_ITEMS);

WalkVolumes read_walk_volumes(const std::function<bool()>& /*stop: the volume list is not planned*/) {
    // The drives and the ProfileList, read by the ONE shell function the scan shares (certificates_scan_win.cpp); the plan
    // judges them before it walks a drive.
    scan::WindowsFacts facts = scan::read_windows_facts();
    WalkVolumes v = windows_volumes(facts.drives, facts.profiles, facts.volumes_cause);
    v.windows = std::move(facts);
    return v;
}

cd::FileLeg make_walk_leg(const WalkUnit& /*unit*/, const std::function<bool()>& stop) {
    return cd::make_held_win_file_leg(stop); // one set of volume legs for the whole walk, whichever unit
}

} // namespace yuzu::certificates_walk

#endif // _WIN32
