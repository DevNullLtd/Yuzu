/**
 * mapped_file_read_win.cpp -- the Windows calls behind the pure assembly in mapped_files_win.hpp
 * (docs/adr/3012-open-descriptors-of-a-process.md).
 *
 * CONTRACT, pinned by tests/test_mapped_files_lexical.py:
 *   - a process is opened once, with the query right and nothing else: no memory is read, no handle
 *     is duplicated and no privilege is enabled;
 *   - its address space is walked with VirtualQueryEx, and a mapping's name is the one the kernel
 *     reports (GetMappedFileNameW, one call site);
 *   - a file is opened by that name for its attributes only, with no reparse point followed.
 */

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h> // GetMappedFileNameW

#include "mapped_file_read_win.hpp"

#include "guard_win_handle.hpp"

#include <bounded_wait.hpp> // time_budget_spent (agents/shared)
#include <mapped_files_win.hpp>
#include <process_detail_win.hpp> // fetch_system_process_snapshot
#include <win_no_reparse_open.hpp>
#include <win_str.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::agent::detail {

namespace {

namespace sh = yuzu::shared;

/// The longest name the OS can give a file, in UTF-16 units.
constexpr std::size_t kMaxMappedNameUnits = 32768;
static_assert(sizeof(wchar_t) == sizeof(char16_t));

constexpr std::uint64_t filetime_bits(const FILETIME& time) {
    return (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
}

/// The process being walked, and the one name buffer of the listing.
struct MappedBinding {
    ScopedWinHandle<&close_handle_> process;
    std::u16string name_units = std::u16string(kMaxMappedNameUnits, u'\0');

    std::uint32_t open(std::uint32_t pid) {
        ScopedWinHandle<&close_handle_> opened{::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
        const DWORD err = opened ? 0 : ::GetLastError();
        process = std::move(opened);
        return err;
    }

    sh::WinLife life() const {
        // The exit code says whether the process ran at the sample; the exit time of a running
        // process is undefined.
        DWORD code = 0;
        if (!::GetExitCodeProcess(process.get(), &code))
            return {.err = ::GetLastError()};
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!::GetProcessTimes(process.get(), &created, &exited, &kernel, &user))
            return {.err = ::GetLastError()};
        const std::uint64_t stamp =
            code == STILL_ACTIVE ? 0 : std::max<std::uint64_t>(filetime_bits(exited), 1);
        return {.created = filetime_bits(created), .exited = stamp};
    }

    sh::WinRegion region(std::uint64_t address) const {
        MEMORY_BASIC_INFORMATION info{};
        const SIZE_T got = ::VirtualQueryEx(
            process.get(), reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
            &info, sizeof info);
        if (got != sizeof info) {
            const DWORD err = got == 0 ? ::GetLastError() : ERROR_BAD_LENGTH;
            // "Invalid parameter" is the answer for an address past the user address space.
            return {.status = err == ERROR_INVALID_PARAMETER ? sh::WinRegion::Status::end_of_space
                                                             : sh::WinRegion::Status::failed,
                    .error = err};
        }
        return {.status = sh::WinRegion::Status::ok,
                .base = reinterpret_cast<std::uintptr_t>(info.BaseAddress),
                .size = info.RegionSize,
                .image = info.Type == MEM_IMAGE,
                .allocation_base = reinterpret_cast<std::uintptr_t>(info.AllocationBase)};
    }

    std::optional<std::string> name(std::uint64_t allocation_base) {
        const DWORD units = ::GetMappedFileNameW(
            process.get(),
            reinterpret_cast<void*>(static_cast<std::uintptr_t>(allocation_base)),
            reinterpret_cast<wchar_t*>(name_units.data()), static_cast<DWORD>(name_units.size()));
        return sh::decode_mapped_name(name_units, units);
    }
};

/// The identity of the file at `nt_name`, from a handle with attribute rights only.
std::optional<sh::WinFileIdentity> identity_of(const std::string& nt_name) {
    const auto opened =
        yuzu::win::open_nt_name_for_attributes(yuzu::win::to_wide(nt_name, /*strict=*/true));
    if (opened.status != yuzu::win::NoReparseOpen::ok)
        return std::nullopt;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(opened.file.get(), &info))
        return std::nullopt;
    const sh::WinFileIdentity out{
        .file_index = (std::uint64_t{info.nFileIndexHigh} << 32) | info.nFileIndexLow,
        .volume_serial = info.dwVolumeSerialNumber};
    if (out.file_index == 0 || out.volume_serial == 0)
        return std::nullopt;
    return out;
}

} // namespace

sh::OpenDescriptorList read_windows_mapped(std::optional<std::uint32_t> only,
                                           std::chrono::steady_clock::time_point started,
                                           std::chrono::milliseconds deadline) {
    // A failed fetch is an empty buffer, which the walker calls malformed: the list fails.
    const std::vector<unsigned char> processes = sh::fetch_system_process_snapshot();
    const sh::WinListedPids listed = sh::settle_windows_pids(
        sh::parse_system_process_buffer(
            processes, reinterpret_cast<std::uintptr_t>(processes.data()),
            only ? std::numeric_limits<std::size_t>::max() : sh::kMaxProcessDetailRows),
        only);

    MappedBinding binding;
    const sh::WinMappedSource source{
        [&binding](std::uint32_t pid) { return binding.open(pid); },
        [&binding] { return binding.life(); },
        [&binding](std::uint64_t address) { return binding.region(address); },
        [&binding](std::uint64_t base) { return binding.name(base); }, &identity_of};
    sh::DescriptorBudget budget;
    budget.out_of_time = [started, deadline] {
        return sh::time_budget_spent(started, deadline, std::chrono::steady_clock::now());
    };
    return sh::assemble_descriptor_list(
        listed.pids, {}, std::move(budget),
        [&](std::uint32_t pid, sh::DescriptorBudget& left, sh::EndpointJoin&) {
            const auto it = listed.created.find(pid);
            return sh::assemble_windows_mapped(
                pid, it != listed.created.end() ? std::optional{it->second} : std::nullopt, source,
                left);
        });
}

} // namespace yuzu::agent::detail

#endif // _WIN32
