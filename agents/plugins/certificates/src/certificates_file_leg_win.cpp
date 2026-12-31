// certificates_file_leg_win.cpp -- the Windows file leg and the known-folder lookup that `discover`, `scan` and `walk`
// share (declared in certificates_file_leg.hpp). The leg is the shared Windows walker (fs_walk_win.hpp: one directory leg
// per volume, opened relative to its volume root, no reparse point followed at any component, fixed local volumes only,
// the drive type judged when each volume opens and again at every file open) over the bounded one-call content reader
// (yuzu::agent::read_file_content_chunk, ADR-3008). The known folders come from the known-folder API, never an
// environment variable.

#include "certificates_file_leg.hpp"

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

#include <yuzu/agent/file_content_read.hpp>

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace yuzu::certificates_discover {

namespace {

namespace fsw = ::yuzu::shared::fs_walk;

[[nodiscard]] const KNOWNFOLDERID& folder_id(KnownFolder which) noexcept {
    switch (which) {
    case KnownFolder::program_data: return FOLDERID_ProgramData;
    case KnownFolder::program_files: return FOLDERID_ProgramFilesX64;
    case KnownFolder::program_files_x86: return FOLDERID_ProgramFilesX86;
    case KnownFolder::windows: break;
    }
    return FOLDERID_Windows;
}

FileLeg win_file_leg(const std::shared_ptr<fsw::WinVolumeLegs>& legs, std::function<bool()> stop) {
    FileLeg leg;
    // One set of volume legs for the listing and the root check: a root is judged by the same open a listing makes.
    leg.fs = fsw::make_fs_ops(legs, fsw::live_drive_class);
    leg.root_state = [legs](const std::string& path) { return legs->root_state(path); };
    leg.read_chunk = [refused = yuzu::agent::prepare_refused_mounts({})](const std::string& path, std::uint64_t offset,
                                                                         std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(refused, path, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
    leg.stop = std::move(stop);
    return leg;
}

} // namespace

std::optional<std::string> known_folder(KnownFolder which) {
    PWSTR raw = nullptr;
    const HRESULT hr = SHGetKnownFolderPath(folder_id(which), KF_FLAG_DEFAULT, nullptr, &raw);
    // CoTaskMemFree is the required deallocator, whether or not the call succeeded.
    const std::unique_ptr<std::remove_pointer_t<PWSTR>, decltype(&::CoTaskMemFree)> owned(raw, &::CoTaskMemFree);
    if (FAILED(hr) || raw == nullptr)
        return std::nullopt;
    const std::wstring_view w{raw};
    return fsw::walk_path_from_native(fsw::wtf8_from_utf16(std::u16string(w.begin(), w.end())));
}

FileLeg make_win_file_leg(std::function<bool()> stop) {
    return win_file_leg(std::make_shared<fsw::WinVolumeLegs>(fsw::live_drive_class), std::move(stop));
}

FileLeg make_held_win_file_leg(std::function<bool()> stop) {
    std::shared_ptr<void>& legs = walk_held_leg().take("windows", HeldLeg::Clock::now(), [] {
        return std::static_pointer_cast<void>(std::make_shared<fsw::WinVolumeLegs>(fsw::live_drive_class));
    });
    FileLeg leg = win_file_leg(std::static_pointer_cast<fsw::WinVolumeLegs>(legs), std::move(stop));
    leg.keeps_pass = true; // the volume legs the holder keeps continue the pass a cut page was reading
    return leg;
}

} // namespace yuzu::certificates_discover

#endif // _WIN32
