/**
 * component_fs_win.cpp -- the Windows binding of the components plugin: the known-folder lookup
 * of the two Program Files roots, and the scan and sweep targets built from them (component_legs_win.hpp).
 *
 * This file consumes the shared Windows leg (agents/shared/fs_walk_win.hpp: one WinDirLeg per volume, built
 * under ReparseDirs::refuse, so no reparse point is ever opened; its banner holds the volume rule and the
 * residuals) and holds only what needs the shell's known-folder API.
 */
#include "component_legs_win.hpp"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <shlobj.h> // SHGetKnownFolderPath, FOLDERID_ProgramFilesX64 / X86

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>

namespace yuzu::components {

namespace {

[[nodiscard]] std::optional<std::string> known_folder_wtf8(const KNOWNFOLDERID& id) {
    PWSTR raw = nullptr;
    const HRESULT hr = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &raw);
    // CoTaskMemFree is the required deallocator, whether or not the call succeeded.
    const std::unique_ptr<std::remove_pointer_t<PWSTR>, decltype(&::CoTaskMemFree)> owned(raw, &::CoTaskMemFree);
    if (FAILED(hr) || raw == nullptr)
        return std::nullopt;
    const std::wstring_view w{raw};
    return wtf8_from_utf16(std::u16string(w.begin(), w.end()));
}

} // namespace

Targets scan_targets() {
    // The rule (a failed lookup walks nothing and says so; every dropped candidate is counted or
    // constrains) is windows_targets_from_known_folders'.
    return windows_targets_from_known_folders(known_folder_wtf8(FOLDERID_ProgramFilesX64),
                                              known_folder_wtf8(FOLDERID_ProgramFilesX86), live_drive_class);
}

Targets scan_native_targets() {
    return scan_targets();
}

Targets operator_targets(const std::string& root) {
    Targets t = plan_windows_operator_targets(root, live_drive_class);
    if (!t.roots.empty()) {
        yuzu::shared::fs_walk::WinVolumeLegs legs{live_drive_class};
        judge_windows_operator_root(t, legs.root_state(t.roots.front()));
    }
    return t;
}

SweepTargets sweep_targets(const std::array<bool, 4>& requested, std::chrono::steady_clock::time_point /*deadline*/) {
    return plan_windows_sweep_targets(requested, [] { return scan_targets(); });
}

FsOps make_fs_ops(const Targets& targets) {
    return make_fs_ops(targets, live_drive_class);
}

FsOps make_fs_ops(const Targets& /*targets*/, const DriveClassTest& drive_class) {
    return yuzu::shared::fs_walk::make_fs_ops(drive_class);
}

} // namespace yuzu::components

#endif // _WIN32
