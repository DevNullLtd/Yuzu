// certificates_scan_win.cpp -- the Windows shell of the certificates `scan` action (ADR-3010): the roots of
// certificates_scan.hpp's tables, resolved through the known-folder API (never an environment variable), each a walk
// source over the shared file source. The leg is the shared Windows walker (fs_walk_win.hpp: no reparse point is
// followed at any component, fixed local volumes only, re-asked at every open) and the bounded one-call content
// reader. The per-user profile directories are not read (ADR-3010 D10a: nothing measured them under antivirus and cloud
// placeholders): one coverage row, `not_attempted` with `user_dir_unmeasured`. No path in this file is built under
// the users directory.

#include "certificates_scan.hpp"

#if defined(_WIN32)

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

#include <yuzu/agent/file_content_read.hpp>

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>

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

/// The no-reparse open of a root's directory. A bare drive root `X:/` is the opener's root handle (the walk path has no
/// component below the letter for native_path_from_walk to spell); anything else opens below its root. The handle stays
/// in the result. A path that is no walk path, or whose drive is not a fixed disk right now, makes no open and is
/// `refused` with no handle.
[[nodiscard]] yuzu::win::NoReparseOpenResult open_root_dir(const std::string& walk_path, const fsw::DriveClassTest& drive_class) {
    if (!fsw::volume_is_fixed(walk_path, drive_class))
        return {};
    if (fsw::is_drive_root_walk_path(walk_path))
        return yuzu::win::open_drive_root_no_reparse(static_cast<wchar_t>(*fsw::drive_of_walk_path(walk_path)));
    const auto wide = fsw::native_path_from_walk(walk_path);
    if (!wide)
        return {};
    return yuzu::win::open_dir_no_reparse(fsw::win_detail::to_wstring(*wide));
}

/// What a root is, asked of the OS without following a link: only an absent directory is `not_found`. A drive root and a
/// root below one go through the same answer; a drive root never reads as a link.
[[nodiscard]] fsw::RootState root_state_of(const std::string& walk_path, const fsw::DriveClassTest& drive_class) {
    const auto opened = open_root_dir(walk_path, drive_class);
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

} // namespace

[[nodiscard]] cd::FileLeg make_win_file_leg(std::function<bool()> stop) {
    const fsw::DriveClassTest drive_class = fsw::live_drive_class;
    cd::FileLeg leg;
    leg.fs = fsw::make_fs_ops(drive_class);
    leg.root_state = [drive_class](const std::string& path) { return root_state_of(path, drive_class); };
    leg.read_chunk = [](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(
            yuzu::agent::read_file_content_chunk(path, {}, offset, max_bytes, yuzu::agent::kFileContentDeadline));
    };
    leg.now = [] { return std::chrono::steady_clock::now(); };
    leg.stop = std::move(stop);
    return leg;
}

std::vector<cd::Source> build_scan_plan(const cd::PlatformCtx& ctx) {
    std::vector<cd::Source> plan;
    const auto program_data = known_folder(FOLDERID_ProgramData);
    const auto program_files = known_folder(FOLDERID_ProgramFilesX64);
    const auto program_files_x86 = known_folder(FOLDERID_ProgramFilesX86);
    std::optional<std::string> system_drive;
    if (const auto windows = known_folder(FOLDERID_Windows); windows && windows->size() >= 2 && (*windows)[1] == ':')
        system_drive = windows->substr(0, 2);
    const cd::FileLeg leg = cd::paced(make_win_file_leg(ctx.stop), ctx.pace);
    for (const ScanRoot& root : windows_roots(program_data, program_files, program_files_x86, system_drive))
        plan.push_back(scan_source(root, leg));
    // a lookup that failed walks nothing and says so, once, never as "no certificates there"
    if (!program_data || !program_files || !program_files_x86 || !system_drive)
        plan.push_back(status_source("scan:known_folders", {"inaccessible", "read_failed"}));
    plan.push_back(user_profiles_source());
    return plan;
}

} // namespace yuzu::certificates_scan

#endif // _WIN32
