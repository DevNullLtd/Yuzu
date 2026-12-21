// certificates_scan_win.cpp -- the Windows shell of the certificates `scan` action (ADR-3010): it resolves the known
// folders through the known-folder API (never an environment variable) and builds the leg, and returns them; the plan
// (certificates_scan.hpp, scan_plan) decides the roots and applies the delivered password. The leg is the shared Windows
// walker (fs_walk_win.hpp: one directory leg per volume, opened relative to its volume root, no reparse point followed at
// any component, fixed local volumes only, the drive type judged when each volume opens and again at every file open) and the bounded one-call content reader. The per-user profile directories are not read (ADR-3010 D10a: nothing
// measured them under antivirus and cloud placeholders): one coverage row, `not_attempted` with `user_dir_unmeasured`.
// No path in this file is built under the users directory.

#include "certificates_scan.hpp"

#if defined(_WIN32)

#include "certificates_file_leg.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <fs_walk_win.hpp>

#include <yuzu/agent/win_profile_list_read.hpp>
#include <yuzu/agent/win_volumes.hpp>

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::certificates_scan {

namespace {

namespace fsw = ::yuzu::shared::fs_walk;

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
    case fsw::RootState::network_mount:
    case fsw::RootState::permission_denied:
    case fsw::RootState::other: break;
    }
    return ProfileRoot::unknown;
}

} // namespace

} // namespace yuzu::certificates_scan

namespace yuzu::certificates_scan {

WindowsFacts read_windows_facts() {
    // The drive letters, each upper case ('A' plus the bit index), each with the type the shared leg asks again at every
    // open. An empty mask (GetLogicalDrives failed) is an empty list, which the plan reads as a failed read.
    WindowsFacts out;
    const DWORD mask = ::GetLogicalDrives();
    for (unsigned bit = 0; bit < 26; ++bit) {
        if ((mask & (1u << bit)) == 0)
            continue;
        const char letter = static_cast<char>('A' + bit);
        out.drives.push_back({letter, drive_class_of(fsw::live_drive_class(letter))});
    }

    // The volume behind each letter: ONE bounded names-only listing (ADR-3008; it opens no volume), so two letters of one
    // volume are known as one. A listing that did not answer, or did not end whole (a failed or capped enumeration), names
    // no volume and says why; the plan then walks no drive.
    const auto names = yuzu::agent::win::read_volume_names(yuzu::agent::win::kVolumeNamesDeadline);
    if (const auto gap = cd::bounded_gap(names.status)) {
        out.volumes_cause = gap->reason.str();
    } else if (names.enum_end != yuzu::agent::win::VolumeEnumEnd::Complete) {
        out.volumes_cause = "read_failed";
    } else {
        std::vector<VolumeMounts> listed; // a volume whose mount points could not be read names no letter
        for (const auto& v : names.volumes)
            if (!v.unread && !v.mounts_error)
                listed.push_back({v.name, v.mount_points});
        for (WinDrive& drive : out.drives)
            drive.volume = volume_of_letter(drive.letter, listed);
    }

    // The profile list, whole: the plan judges it before it drops any record. One bounded call (ADR-3008): a call that
    // did not answer is a failed list, and its coverage names the cause.
    const auto listing = yuzu::agent::win::read_profile_list(yuzu::agent::win::kProfileListDeadline);
    if (const auto gap = cd::bounded_gap(listing.status)) {
        out.profiles.cause = gap->reason.str();
        return out;
    }
    out.profiles.root_rc = listing.root_rc;
    out.profiles.last_rc = listing.last_rc;
    out.profiles.probe_rc = listing.probe_rc;
    out.profiles.at_cap = listing.at_cap;
    out.profiles.truncated = listing.truncated;
    out.profiles.record_failures = listing.record_failures;
    fsw::WinVolumeLegs legs(fsw::live_drive_class);
    for (const auto& rec : listing.records) {
        ProfileFact fact{rec.sid, rec.profile_image_path, rec.profile_image_path_unreadable, ProfileRoot::unknown};
        if (!rec.profile_image_path.empty()) // the root state of the directory: the leg's open of it, nothing listed
            fact.root = profile_root_of(legs.root_state(fsw::walk_path_from_native(rec.profile_image_path)));
        out.profiles.records.push_back(std::move(fact));
    }
    return out;
}

ScanInputs read_scan_inputs(const cd::PlatformCtx& ctx, const WindowsFactsFn& facts) {
    ScanInputs in;
    in.os = fsr::Os::windows;
    if (facts)
        in.windows = facts(); // the snapshot the walk already read
    else
        in.windows = read_windows_facts();
    in.program_data = cd::known_folder(cd::KnownFolder::program_data);
    in.program_files = cd::known_folder(cd::KnownFolder::program_files);
    in.program_files_x86 = cd::known_folder(cd::KnownFolder::program_files_x86);
    if (const auto windows = cd::known_folder(cd::KnownFolder::windows); windows && windows->size() >= 2 && (*windows)[1] == ':')
        in.system_drive = windows->substr(0, 2);
    in.make_leg = [&ctx](std::vector<std::string>) { return cd::paced(cd::make_win_file_leg(ctx.stop), ctx.pace, ctx.yielding); };
    return in;
}

} // namespace yuzu::certificates_scan

#endif // _WIN32
