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

#include <shlobj.h> // SHGetKnownFolderPath, FOLDERID_*

#include <fs_walk_win.hpp>

#include <yuzu/agent/file_content_read.hpp>
#include <yuzu/agent/win_profile_list_read.hpp>
#include <yuzu/agent/win_volumes.hpp>

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace yuzu::certificates_scan {

namespace {

namespace fsw = ::yuzu::shared::fs_walk;

/// A known folder as a walk path (`C:/Program Files`), or nothing when the lookup failed.
[[nodiscard]] std::optional<std::string> known_folder(const KNOWNFOLDERID& id) {
    PWSTR raw = nullptr;
    const HRESULT hr = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &raw);
    // CoTaskMemFree is the required deallocator, whether or not the call succeeded.
    const std::unique_ptr<std::remove_pointer_t<PWSTR>, decltype(&::CoTaskMemFree)> owned(raw, &::CoTaskMemFree);
    if (FAILED(hr) || raw == nullptr)
        return std::nullopt;
    const std::wstring_view w{raw};
    return fsw::walk_path_from_native(fsw::wtf8_from_utf16(std::u16string(w.begin(), w.end())));
}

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

namespace yuzu::certificates_discover {

std::optional<std::string> known_folder_program_data() {
    return ::yuzu::certificates_scan::known_folder(FOLDERID_ProgramData);
}

namespace {

FileLeg win_file_leg(const std::shared_ptr<fsw::WinVolumeLegs>& legs, std::function<bool()> stop) {
    FileLeg leg;
    // One set of volume legs for the listing and the root check: a root is judged by the same open a listing makes.
    leg.fs = fsw::make_fs_ops(legs, fsw::live_drive_class);
    leg.root_state = [legs](const std::string& path) { return legs->root_state(path); };
    leg.read_chunk = [](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(
            yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes, yuzu::agent::kFileContentDeadline));
    };
    leg.stop = std::move(stop);
    return leg;
}

} // namespace

FileLeg make_win_file_leg(std::function<bool()> stop) {
    return win_file_leg(std::make_shared<fsw::WinVolumeLegs>(fsw::live_drive_class), std::move(stop));
}

FileLeg make_held_win_file_leg(std::function<bool()> stop) {
    std::shared_ptr<void>& legs = walk_held_leg().take("windows", HeldLeg::Clock::now(), [] {
        return std::static_pointer_cast<void>(std::make_shared<fsw::WinVolumeLegs>(fsw::live_drive_class));
    });
    return win_file_leg(std::static_pointer_cast<fsw::WinVolumeLegs>(legs), std::move(stop));
}

} // namespace yuzu::certificates_discover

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
        out.volumes_cause = std::string(gap->reason.view());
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
        out.profiles.cause = std::string(gap->reason.view());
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
    in.program_data = known_folder(FOLDERID_ProgramData);
    in.program_files = known_folder(FOLDERID_ProgramFilesX64);
    in.program_files_x86 = known_folder(FOLDERID_ProgramFilesX86);
    if (const auto windows = known_folder(FOLDERID_Windows); windows && windows->size() >= 2 && (*windows)[1] == ':')
        in.system_drive = windows->substr(0, 2);
    in.make_leg = [&ctx](std::vector<std::string>) { return cd::paced(cd::make_win_file_leg(ctx.stop), ctx.pace); };
    return in;
}

} // namespace yuzu::certificates_scan

#endif // _WIN32
