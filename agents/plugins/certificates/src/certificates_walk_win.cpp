// certificates_walk_win.cpp -- the Windows shell of the certificates `walk` action (ADR-3010 D12): the fixed drives, the
// profile list and the leg of one unit. Every decision is certificates_walk.hpp's windows_volumes (tested on every OS):
// which drive is a unit, which is a note, which profile directory is a user root the walk leaves, and when the list is
// too doubtful to walk any drive. This file copies the facts over whole and filters nothing: the ProfileList read as
// win_profiles.hpp made it (its three registry codes, the cap and truncated flags, the count of failed reads, every
// record), and for each record with a path the root state of its profile directory, asked of the one Windows leg
// (certificates_scan_win.cpp's cd::make_win_file_leg: the directory leg's open of it, no link followed, nothing listed). No
// privilege is taken and no thread is started; a drive's type is the shared leg's own call (fsw::live_drive_class).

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
#include <win_profiles.hpp>

#include <utility>
#include <vector>

namespace yuzu::certificates_walk {

static_assert(kErrorSuccess == ERROR_SUCCESS);
static_assert(kErrorNoMoreItems == ERROR_NO_MORE_ITEMS);

namespace {

[[nodiscard]] DriveClass drive_class_of(fsw::DriveClass c) noexcept {
    switch (c) {
    case fsw::DriveClass::fixed: return DriveClass::fixed;
    case fsw::DriveClass::not_fixed: return DriveClass::not_fixed;
    case fsw::DriveClass::unknown: break;
    }
    return DriveClass::unknown;
}

[[nodiscard]] ProfileRoot profile_root_of(fsw::RootState s) noexcept {
    switch (s) {
    case fsw::RootState::ok: return ProfileRoot::ok;
    case fsw::RootState::not_found: return ProfileRoot::absent;
    case fsw::RootState::is_link: return ProfileRoot::link;
    case fsw::RootState::not_a_directory:
    case fsw::RootState::other: break;
    }
    return ProfileRoot::unknown;
}

} // namespace

WalkVolumes read_walk_volumes() {
    // The drive letters, each upper case ('A' plus the bit index), each with the type the shared leg asks again at every
    // open. An empty mask (GetLogicalDrives failed) is an empty list, which the plan reads as a failed read.
    std::vector<WinDrive> drives;
    const DWORD mask = ::GetLogicalDrives();
    for (unsigned bit = 0; bit < 26; ++bit) {
        if ((mask & (1u << bit)) == 0)
            continue;
        const char letter = static_cast<char>('A' + bit);
        drives.push_back({letter, drive_class_of(fsw::live_drive_class(letter))});
    }

    // The profile list, whole: the plan judges it before it drops any record.
    const auto listing = yuzu::win::enumerate_profile_list();
    ProfileListFacts facts;
    facts.root_rc = listing.root_rc;
    facts.last_rc = listing.last_rc;
    facts.probe_rc = listing.probe_rc;
    facts.at_cap = listing.records.size() >= yuzu::win::kMaxProfiles;
    facts.truncated = listing.truncated;
    facts.record_failures = listing.record_failures.size();
    const cd::FileLeg leg = cd::make_win_file_leg({});
    for (const auto& rec : listing.records) {
        ProfileFact fact{rec.sid, rec.profile_image_path, rec.profile_image_path_unreadable, ProfileRoot::unknown};
        if (!rec.profile_image_path.empty())
            fact.root = profile_root_of(leg.root_state(fsw::walk_path_from_native(rec.profile_image_path)));
        facts.records.push_back(std::move(fact));
    }
    return windows_volumes(drives, facts);
}

cd::FileLeg make_walk_leg(const WalkUnit& /*unit*/, const std::function<bool()>& stop) {
    return cd::make_win_file_leg(stop);
}

} // namespace yuzu::certificates_walk

#endif // _WIN32
