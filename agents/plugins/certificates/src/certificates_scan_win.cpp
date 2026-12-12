// certificates_scan_win.cpp -- the Windows shell of the certificates `scan` action (ADR-3010): it resolves the known
// folders through the known-folder API (never an environment variable) and builds the leg, and returns them; the plan
// (certificates_scan.hpp, scan_plan) decides the roots and applies the delivered password. The leg is the shared Windows
// walker (fs_walk_win.hpp: no reparse point is followed at any component, fixed local volumes only, re-asked at every
// open) and the bounded one-call content reader. The per-user profile directories are not read (ADR-3010 D10a: nothing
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
#include <win_no_reparse_open.hpp>
#include <win_profiles.hpp>

#include <yuzu/agent/file_content_read.hpp>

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

/// What a root is, asked of the OS without following a link: only an absent directory is `not_found`. A drive root and a
/// root below one go through the same answer (the shared listing open, which re-asks the drive class and opens a bare
/// root through the opener's root handle); a drive root never reads as a link.
[[nodiscard]] fsw::RootState root_state_of(const std::string& walk_path, const fsw::DriveClassTest& drive_class) {
    const auto opened = fsw::win_detail::open_dir_for_listing(walk_path, drive_class);
    switch (opened.status) {
    case yuzu::win::NoReparseOpen::ok: return fsw::RootState::ok;
    case yuzu::win::NoReparseOpen::absent: return fsw::RootState::not_found;
    case yuzu::win::NoReparseOpen::refused:
        return opened.nt_status == static_cast<NTSTATUS>(0xC000050B) // STATUS_REPARSE_POINT_ENCOUNTERED
                   ? fsw::RootState::is_link
                   : fsw::RootState::other;
    case yuzu::win::NoReparseOpen::unsupported: break;
    }
    return fsw::RootState::other;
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

FileLeg make_win_file_leg(std::function<bool()> stop) {
    const fsw::DriveClassTest drive_class = fsw::live_drive_class;
    FileLeg leg;
    leg.fs = fsw::make_fs_ops(drive_class);
    leg.root_state = [drive_class](const std::string& path) {
        return ::yuzu::certificates_scan::root_state_of(path, drive_class);
    };
    leg.read_chunk = [](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(
            yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes, yuzu::agent::kFileContentDeadline));
    };
    leg.now = [] { return std::chrono::steady_clock::now(); };
    leg.stop = std::move(stop);
    return leg;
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

    // The profile list, whole: the plan judges it before it drops any record.
    const auto listing = yuzu::win::enumerate_profile_list();
    out.profiles.root_rc = listing.root_rc;
    out.profiles.last_rc = listing.last_rc;
    out.profiles.probe_rc = listing.probe_rc;
    out.profiles.at_cap = listing.records.size() >= yuzu::win::kMaxProfiles;
    out.profiles.truncated = listing.truncated;
    out.profiles.record_failures = listing.record_failures.size();
    const fsw::DriveClassTest drive_class = fsw::live_drive_class;
    for (const auto& rec : listing.records) {
        ProfileFact fact{rec.sid, rec.profile_image_path, rec.profile_image_path_unreadable, ProfileRoot::unknown};
        if (!rec.profile_image_path.empty()) // the root state of the directory: one no-reparse open, nothing listed
            fact.root = profile_root_of(root_state_of(fsw::walk_path_from_native(rec.profile_image_path), drive_class));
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
