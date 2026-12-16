/**
 * open_descriptor_read_win.cpp -- the Windows calls behind the pure assembly in
 * open_descriptors_win.hpp (docs/adr/3012-open-descriptors-of-a-process.md).
 *
 * CONTRACT, pinned by tests/test_open_descriptors_lexical.py:
 *   - a process is opened with the right to duplicate a handle and the limited query right, and
 *     nothing else; no privilege is enabled;
 *   - a handle snapshot holds kernel object addresses: they are in-memory keys and reach no row,
 *     log or error;
 *   - nothing here closes a handle by name: every close is an owner's destructor.
 */

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h> // NTSTATUS (after windows.h)

#include "open_descriptor_read_win.hpp"

#include "guard_win_handle.hpp"

#include <open_descriptors_win.hpp>

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace yuzu::agent::detail {

namespace {

namespace sh = yuzu::shared;

using KernelHandle = ScopedWinHandle<&close_handle_>;

static_assert(sh::kWinAccessDenied == ERROR_ACCESS_DENIED);
static_assert(sh::kWinInvalidParameter == ERROR_INVALID_PARAMETER);
static_assert(sh::kWinInvalidData == ERROR_INVALID_DATA);
static_assert(sh::kWinInvalidHandle == ERROR_INVALID_HANDLE);
static_assert(sh::kWinGenFailure == ERROR_GEN_FAILURE);

/// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX and SYSTEM_HANDLE_INFORMATION_EX, which winternl.h does not
/// declare. They pin the walker's offsets.
struct HandleEntryMirror {
    PVOID object;
    ULONG_PTR pid;
    ULONG_PTR value;
    ULONG granted_access;
    USHORT creator_back_trace_index;
    USHORT type_index;
    ULONG attributes;
    ULONG reserved;
};
struct HandleTableMirror {
    ULONG_PTR count;
    ULONG_PTR reserved;
    HandleEntryMirror entries[1];
};
static_assert(sizeof(HandleEntryMirror) == sh::syshandle::kEntrySize);
static_assert(offsetof(HandleEntryMirror, object) == sh::syshandle::kObject);
static_assert(offsetof(HandleEntryMirror, pid) == sh::syshandle::kUniqueProcessId);
static_assert(offsetof(HandleEntryMirror, value) == sh::syshandle::kHandleValue);
static_assert(offsetof(HandleEntryMirror, type_index) == sh::syshandle::kObjectTypeIndex);
static_assert(offsetof(HandleTableMirror, entries) == sh::syshandle::kHeaderSize);

using NtQuerySystemFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

/// ntdll's entry points, held by value: what a probe thread calls touches no static storage.
struct NtApi {
    NtQuerySystemFn system{};
};

template <class Fn> Fn nt_symbol(HMODULE ntdll, const char* name) {
    return reinterpret_cast<Fn>(reinterpret_cast<void*>(::GetProcAddress(ntdll, name)));
}

/// Resolved once; null when the module or a symbol is missing.
const NtApi* nt_api() {
    static const NtApi resolved = [] {
        NtApi api;
        if (const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll"))
            api.system = nt_symbol<NtQuerySystemFn>(ntdll, "NtQuerySystemInformation");
        return api;
    }();
    return resolved.system ? &resolved : nullptr;
}

/// The system handle snapshot; empty on any failure and past the ceiling. Only a successful fill is
/// returned: a mismatched call leaves partial writes.
std::vector<unsigned char> fetch_system_handle_snapshot(const NtApi& nt) {
    constexpr ULONG kSystemExtendedHandleInformation = 64;
    constexpr auto kStatusMismatch = static_cast<NTSTATUS>(sh::kNtInfoLengthMismatch);
    std::vector<unsigned char> buf(std::size_t{1} << 20);
    for (int attempt = 0; attempt < 6; ++attempt) {
        ULONG needed = 0;
        const NTSTATUS status = nt.system(kSystemExtendedHandleInformation, buf.data(),
                                          static_cast<ULONG>(buf.size()), &needed);
        if (status == kStatusMismatch) {
            const auto capacity = sh::snapshot_capacity_for(needed);
            if (!capacity)
                return {};
            buf.resize(*capacity);
            continue;
        }
        if (status != 0)
            return {};
        return buf;
    }
    return {};
}

/// NUL held open with no access: the snapshot entry of this handle names the File type.
KernelHandle open_null_device() {
    return KernelHandle{::CreateFileW(L"NUL", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                      OPEN_EXISTING, 0, nullptr)};
}

constexpr std::uint64_t filetime_bits(const FILETIME& time) {
    return (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
}

/// The process being read: opened with the two rights it needs, never inheritable.
struct ProcessBinding {
    KernelHandle process;

    std::uint32_t open(std::uint32_t pid) {
        KernelHandle opened{::OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
        const DWORD err = opened ? 0 : ::GetLastError();
        process = std::move(opened);
        return err;
    }

    sh::WinLife life() const {
        // Zeroed: the call leaves the exit time of a running process undefined.
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!::GetProcessTimes(process.get(), &created, &exited, &kernel, &user))
            return {.err = ::GetLastError()};
        return {.created = filetime_bits(created), .exited = filetime_bits(exited)};
    }
};

} // namespace

} // namespace yuzu::agent::detail

#endif // _WIN32
