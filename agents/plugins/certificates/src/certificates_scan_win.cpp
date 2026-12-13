// certificates_scan_win.cpp -- the Windows shell of the certificates `scan` action (ADR-3010): the roots of
// certificates_scan.hpp's tables, resolved through the known-folder API (never an environment variable), each a walk
// source over the shared file source. The leg is the shared Windows walker (fs_walk_win.hpp: one directory leg per
// volume, opened relative to its volume root, no reparse point followed at any component, fixed local volumes only,
// the drive type judged when each volume opens and again at every file open) and the bounded one-call content
// reader. The per-user profile directories are not read (ADR-3010 D10a: nothing measured them under antivirus and cloud
// placeholders): one coverage row, `not_attempted` with `user_dir_unmeasured`. No path in this file is built under
// the users directory.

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

} // namespace

} // namespace yuzu::certificates_scan

namespace yuzu::certificates_discover {

std::optional<std::string> known_folder_program_data() {
    return ::yuzu::certificates_scan::known_folder(FOLDERID_ProgramData);
}

FileLeg make_win_file_leg(std::function<bool()> stop) {
    const fsw::DriveClassTest drive_class = fsw::live_drive_class;
    // One set of volume legs for the listing and the root check: a root is judged by the same open a listing makes.
    const auto legs = std::make_shared<fsw::WinVolumeLegs>(drive_class);
    FileLeg leg;
    leg.fs = fsw::make_fs_ops(legs, drive_class);
    leg.root_state = [legs](const std::string& path) { return legs->root_state(path); };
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

std::vector<cd::Source> build_scan_plan(const cd::PlatformCtx& ctx, const char* operator_password) {
    std::vector<cd::Source> plan;
    const auto program_data = known_folder(FOLDERID_ProgramData);
    const auto program_files = known_folder(FOLDERID_ProgramFilesX64);
    const auto program_files_x86 = known_folder(FOLDERID_ProgramFilesX86);
    std::optional<std::string> system_drive;
    if (const auto windows = known_folder(FOLDERID_Windows); windows && windows->size() >= 2 && (*windows)[1] == ':')
        system_drive = windows->substr(0, 2);
    const cd::FileLeg leg = cd::paced(cd::make_win_file_leg(ctx.stop), ctx.pace);
    for (const ScanRoot& root : windows_roots(program_data, program_files, program_files_x86, system_drive))
        plan.push_back(scan_source(root, leg, operator_password));
    // a lookup that failed walks nothing and says so, once, never as "no certificates there"
    if (!program_data || !program_files || !program_files_x86 || !system_drive)
        plan.push_back(status_source("scan:known_folders", {"inaccessible", "read_failed"}));
    plan.push_back(container_layers_unsupported_source());
    plan.push_back(user_profiles_source());
    return plan;
}

} // namespace yuzu::certificates_scan

#endif // _WIN32
