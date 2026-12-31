#pragma once

/**
 * win_trusted_scratch_dir.hpp -- a scratch directory on a volume the descriptor hash trusts
 * (Windows).
 *
 * The hash refuses a file whose volume is not named NTFS (agents/shared/open_descriptors_hash.hpp,
 * stamp_trusted_windows_volume), and a runner's temp directory can be on one that is not. A fixture
 * file that must be hashed goes under %ProgramData% then. The POSIX counterpart is
 * trusted_scratch_dir.hpp.
 */

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "guard_win_handle.hpp" // agents/core/src
#include "test_helpers.hpp"

#include <open_descriptors_hash.hpp>

#include <filesystem>
#include <iterator>
#include <string>
#include <system_error>

namespace yuzu::test {

/// Where a fixture file goes: the temp directory, or a directory under %ProgramData% (the system
/// drive).
enum class Volume { trusted_if_possible, temp };

/// The file system name of the volume `handle` is on, narrowed; false when the OS does not say.
[[nodiscard]] inline bool volume_name(HANDLE handle, std::string& narrow) {
    wchar_t name[MAX_PATH + 1] = {};
    if (!::GetVolumeInformationByHandleW(handle, nullptr, 0, nullptr, nullptr, nullptr, name,
                                         static_cast<DWORD>(std::size(name))))
        return false;
    narrow.clear();
    for (const wchar_t* c = name; *c != L'\0'; ++c)
        narrow.push_back(*c < 0x80 ? static_cast<char>(*c) : '?');
    return true;
}

/// Whether the leg believes the stamp of the volume that holds the directory `dir`. A directory
/// that cannot be opened or asked is untrusted, and nothing throws: a scratch directory's
/// constructor calls this after it made the directory.
[[nodiscard]] inline bool directory_volume_trusted(const std::filesystem::path& dir) {
    const yuzu::agent::detail::ScopedWinHandle<&yuzu::agent::detail::close_handle_> handle{
        ::CreateFileW(dir.c_str(), FILE_READ_ATTRIBUTES,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    std::string narrow;
    return handle && volume_name(handle.get(), narrow) &&
           yuzu::shared::stamp_trusted_windows_volume(narrow);
}

/// A directory of its own under %ProgramData%, made only when the temp volume is not trusted and
/// the system drive's volume is; `path` is empty otherwise. The runner's temp directory can be on a
/// volume that is not named NTFS, and the trust rule is that name alone, so a fixture file there
/// reads as untrusted. Removed with its contents.
struct ProgramDataScratch {
    std::filesystem::path path;
    std::string note; // why `path` is empty: a failure then names the step that was not taken
    explicit ProgramDataScratch(Volume volume = Volume::trusted_if_possible) {
        if (volume == Volume::temp) {
            note = "the case asked for the temp volume";
            return;
        }
        if (directory_volume_trusted(std::filesystem::temp_directory_path())) {
            note = "the temp volume is trusted";
            return;
        }
        wchar_t base[MAX_PATH + 1] = {};
        const DWORD length =
            ::GetEnvironmentVariableW(L"ProgramData", base, static_cast<DWORD>(std::size(base)));
        if (length == 0 || length >= std::size(base)) {
            note = "the temp volume is untrusted and %ProgramData% is unset or too long";
            return;
        }
        const auto dir = std::filesystem::path{base} /
                         unique_temp_path("yuzu_test_descriptor_hash_dir_").filename();
        std::error_code ec;
        if (!std::filesystem::create_directory(dir, ec)) {
            note = "the temp volume is untrusted and %ProgramData% cannot hold a directory (" +
                   ec.message() + ")";
            return;
        }
        if (directory_volume_trusted(dir)) {
            path = dir;
        } else {
            std::filesystem::remove(dir, ec);
            note = "neither the temp volume nor the %ProgramData% volume is trusted";
        }
    }
    ~ProgramDataScratch() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
    ProgramDataScratch(const ProgramDataScratch&) = delete;
    ProgramDataScratch& operator=(const ProgramDataScratch&) = delete;

    /// The directory fixture files go in.
    [[nodiscard]] std::filesystem::path dir() const {
        return path.empty() ? std::filesystem::temp_directory_path() : path;
    }
};

} // namespace yuzu::test

#endif
