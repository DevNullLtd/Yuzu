/**
 * open_descriptor_read_win.cpp -- the Windows calls behind the pure assembly in
 * open_descriptors_win.hpp (docs/adr/3012-open-descriptors-of-a-process.md).
 *
 * CONTRACT, pinned by tests/test_open_descriptors_lexical.py:
 *   - a process is opened with the right to duplicate a handle and the limited query right, and
 *     nothing else; no privilege is enabled;
 *   - a handle is duplicated once, with no access and not inheritable, only when a probe thread can
 *     take the job that queries it; that job owns the duplicate, so only a probe thread closes it;
 *   - the job names its duplicate in the registry until just before the close, so no listing
 *     duplicates or queries a duplicate a probe holds;
 *   - the three queries on a duplicate (device type, standard information, name) are made only by
 *     the probe job, on a probe lane, and stop once that thread is retired;
 *   - the one reopen of a duplicate asks FILE_READ_ATTRIBUTES and SYNCHRONIZE and nothing else: no data
 *     right is asked in this file, and nothing reads, seeks or maps what a handle names;
 *   - a handle snapshot holds kernel object addresses: nothing here reads one, so none reaches a
 *     probe key, row, log or error;
 *   - nothing here closes a handle by name: every close is an owner's destructor.
 */

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h> // before windows.h
#include <ws2tcpip.h> // inet_ntop
#include <windows.h>
#include <iphlpapi.h> // GetExtendedTcpTable, GetExtendedUdpTable
#include <winioctl.h> // FILE_DEVICE_*
#include <winternl.h> // NTSTATUS, IO_STATUS_BLOCK, UNICODE_STRING (after windows.h)

#include "open_descriptor_read_win.hpp"

#include "guard_win_handle.hpp"
#include "open_descriptor_probe_lane.hpp"
#include "open_descriptor_read_seam.hpp"
#include "open_descriptor_reopen_win.hpp"

#include <yuzu/agent/open_descriptor_hash.hpp> // kDescriptorHashBaseDeadline
#include <yuzu/agent/open_descriptor_read.hpp> // kOpenDescriptorsDeadline

#include <bounded_wait.hpp> // time_budget_spent (agents/shared)
#include <open_descriptors_hash.hpp> // windows_reopen_refusal, windows_call_outcome
#include <open_descriptors_win.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::agent::detail {

namespace {

namespace sh = yuzu::shared;

using KernelHandle = ScopedWinHandle<&close_handle_>;

/// From one measured host: answered queries took up to 136 ms and 22 objects did not answer
/// (docs/adr/3012-open-descriptors-of-a-process.md D5).
constexpr std::chrono::milliseconds kDescriptorProbeStall{250};
constexpr std::size_t kMaxParkedDescriptorProbes = 32;
static_assert(kDescriptorProbeStall < kOpenDescriptorsDeadline - kOpenDescriptorsDeadline / 4,
              "a probe can start under the default deadline");

/// How long the reopen of a handle may take before its probe is retired. Provisional until the lab run of the
/// hash measures the reopen alone (docs/adr/3008-bounded-os-calls-in-agent-core.md D6). It stays under the
/// deadline a hash gets before its first byte, so a stuck probe answers `stalled`, not a driver timeout.
constexpr std::chrono::milliseconds kDescriptorReopenStall{1000};
static_assert(kDescriptorReopenStall < kDescriptorHashBaseDeadline,
              "a reopen can stall inside the deadline a hash has before its first byte");

/// A parked probe thread outlives the listing that started it, so this reference is never released
/// (the new_slot() rule).
const std::shared_ptr<ProbeRegistry>& g_probe_registry =
    *new std::shared_ptr<ProbeRegistry>(std::make_shared<ProbeRegistry>());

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

static_assert(sh::kWinDevCdRom == FILE_DEVICE_CD_ROM);
static_assert(sh::kWinDevCdRomFs == FILE_DEVICE_CD_ROM_FILE_SYSTEM);
static_assert(sh::kWinDevDisk == FILE_DEVICE_DISK);
static_assert(sh::kWinDevDiskFs == FILE_DEVICE_DISK_FILE_SYSTEM);
static_assert(sh::kWinDevMailslot == FILE_DEVICE_MAILSLOT);
static_assert(sh::kWinDevNamedPipe == FILE_DEVICE_NAMED_PIPE);
static_assert(sh::kWinDevNetworkFs == FILE_DEVICE_NETWORK_FILE_SYSTEM);
static_assert(sh::kWinDevUnknown == FILE_DEVICE_UNKNOWN);
static_assert(sh::kWinDevVirtualDisk == FILE_DEVICE_VIRTUAL_DISK);

/// FILE_FS_DEVICE_INFORMATION, which the user-mode headers do not declare. The standard
/// information is the SDK's FILE_STANDARD_INFO, the same layout.
struct DeviceInfoMirror {
    ULONG device_type;
    ULONG characteristics;
};
static_assert(sizeof(DeviceInfoMirror) == 8);
static_assert(sizeof(FILE_STANDARD_INFO) == 24);
static_assert(offsetof(FILE_STANDARD_INFO, NumberOfLinks) == 16);
static_assert(offsetof(FILE_STANDARD_INFO, DeletePending) == 20);
static_assert(offsetof(FILE_STANDARD_INFO, Directory) == 21);

/// A name of the whole name cap and its terminator, after the string header the answer starts with.
constexpr std::size_t kNameUnits = sh::kDescriptorNameCap + 1;
constexpr std::size_t kNameInfoBytes = sizeof(UNICODE_STRING) + kNameUnits * sizeof(wchar_t);
static_assert(sizeof(wchar_t) == sizeof(char16_t));
static_assert(sizeof(UNICODE_STRING) == sh::unicode_string::kSize);
static_assert(offsetof(UNICODE_STRING, Length) == sh::unicode_string::kLength);
static_assert(offsetof(UNICODE_STRING, Buffer) == sh::unicode_string::kBuffer);

constexpr ULONG kFileFsVolumeInformation = 1; // FS_INFORMATION_CLASS
constexpr ULONG kFileFsDeviceInformation = 4; // FS_INFORMATION_CLASS
constexpr ULONG kFileStandardInformation = 5; // FILE_INFORMATION_CLASS
constexpr ULONG kFileInternalInformation = 6; // FILE_INFORMATION_CLASS
constexpr ULONG kObjectNameInformation = 1;   // OBJECT_INFORMATION_CLASS

using NtQuerySystemFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
/// NtQueryVolumeInformationFile and NtQueryInformationFile have one shape.
using NtQueryFileFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
using NtQueryObjectFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtStatusToDosFn = ULONG(NTAPI*)(NTSTATUS);
/// CompareObjectHandles (kernelbase): whether two handles name one kernel object.
using CompareHandlesFn = BOOL(WINAPI*)(HANDLE, HANDLE);

/// The resolved entry points (ntdll's, and the one handle comparison), held by value: what a probe
/// thread calls touches no static storage.
struct NtApi {
    NtQuerySystemFn query_system{};
    NtQueryFileFn volume{};
    NtQueryFileFn file{};
    NtQueryObjectFn object{};
    NtStatusToDosFn to_dos{};
    CompareHandlesFn compare{};
};

template <class Fn> Fn nt_symbol(HMODULE module, const char* name) {
    return reinterpret_cast<Fn>(reinterpret_cast<void*>(::GetProcAddress(module, name)));
}

/// Resolved once; null when the module or a symbol is missing.
const NtApi* nt_api() {
    static const NtApi resolved = [] {
        NtApi api;
        if (const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll")) {
            api.query_system = nt_symbol<NtQuerySystemFn>(ntdll, "NtQuerySystemInformation");
            api.volume = nt_symbol<NtQueryFileFn>(ntdll, "NtQueryVolumeInformationFile");
            api.file = nt_symbol<NtQueryFileFn>(ntdll, "NtQueryInformationFile");
            api.object = nt_symbol<NtQueryObjectFn>(ntdll, "NtQueryObject");
            api.to_dos = nt_symbol<NtStatusToDosFn>(ntdll, "RtlNtStatusToDosError");
        }
        if (const HMODULE kernelbase = ::GetModuleHandleW(L"kernelbase.dll"))
            api.compare = nt_symbol<CompareHandlesFn>(kernelbase, "CompareObjectHandles");
        return api;
    }();
    const bool complete =
        resolved.query_system && resolved.volume && resolved.file && resolved.object &&
        resolved.to_dos && resolved.compare;
    return complete ? &resolved : nullptr;
}

// The owner-pid row layouts pin the offsets the shared parser reads; the rows of each table follow
// its 32-bit count.
using sh::detail::kWinTables;
static_assert(sizeof(MIB_TCPROW_OWNER_PID) == kWinTables[0].row);
static_assert(offsetof(MIB_TCPROW_OWNER_PID, dwLocalAddr) == kWinTables[0].local_addr);
static_assert(offsetof(MIB_TCPROW_OWNER_PID, dwLocalPort) == kWinTables[0].local_port);
static_assert(offsetof(MIB_TCPROW_OWNER_PID, dwOwningPid) == kWinTables[0].pid);
static_assert(offsetof(MIB_TCPROW_OWNER_PID, dwRemoteAddr) == kWinTables[0].remote_addr);
static_assert(offsetof(MIB_TCPROW_OWNER_PID, dwRemotePort) == kWinTables[0].remote_port);
static_assert(offsetof(MIB_TCPROW_OWNER_PID, dwState) == kWinTables[0].state);
static_assert(sizeof(MIB_TCP6ROW_OWNER_PID) == kWinTables[1].row);
static_assert(offsetof(MIB_TCP6ROW_OWNER_PID, ucLocalAddr) == kWinTables[1].local_addr);
static_assert(offsetof(MIB_TCP6ROW_OWNER_PID, dwLocalPort) == kWinTables[1].local_port);
static_assert(offsetof(MIB_TCP6ROW_OWNER_PID, dwOwningPid) == kWinTables[1].pid);
static_assert(offsetof(MIB_TCP6ROW_OWNER_PID, dwLocalScopeId) == kWinTables[1].local_scope);
static_assert(offsetof(MIB_TCP6ROW_OWNER_PID, dwRemoteScopeId) == kWinTables[1].remote_scope);
static_assert(offsetof(MIB_TCP6ROW_OWNER_PID, ucRemoteAddr) == kWinTables[1].remote_addr);
static_assert(offsetof(MIB_TCP6ROW_OWNER_PID, dwRemotePort) == kWinTables[1].remote_port);
static_assert(offsetof(MIB_TCP6ROW_OWNER_PID, dwState) == kWinTables[1].state);
static_assert(sizeof(MIB_UDPROW_OWNER_PID) == kWinTables[2].row);
static_assert(offsetof(MIB_UDPROW_OWNER_PID, dwLocalAddr) == kWinTables[2].local_addr);
static_assert(offsetof(MIB_UDPROW_OWNER_PID, dwLocalPort) == kWinTables[2].local_port);
static_assert(offsetof(MIB_UDPROW_OWNER_PID, dwOwningPid) == kWinTables[2].pid);
static_assert(sizeof(MIB_UDP6ROW_OWNER_PID) == kWinTables[3].row);
static_assert(offsetof(MIB_UDP6ROW_OWNER_PID, ucLocalAddr) == kWinTables[3].local_addr);
static_assert(offsetof(MIB_UDP6ROW_OWNER_PID, dwLocalPort) == kWinTables[3].local_port);
static_assert(offsetof(MIB_UDP6ROW_OWNER_PID, dwOwningPid) == kWinTables[3].pid);
static_assert(offsetof(MIB_UDP6ROW_OWNER_PID, dwLocalScopeId) == kWinTables[3].local_scope);
static_assert(offsetof(MIB_TCPTABLE_OWNER_PID, table) == sizeof(DWORD));
static_assert(offsetof(MIB_TCP6TABLE_OWNER_PID, table) == sizeof(DWORD));
static_assert(offsetof(MIB_UDPTABLE_OWNER_PID, table) == sizeof(DWORD));
static_assert(offsetof(MIB_UDP6TABLE_OWNER_PID, table) == sizeof(DWORD));

/// One owner-pid table: sized by a first call, then filled under the cap in at most two attempts,
/// since the table can grow between them. Empty on any failure.
template <class Call> std::vector<unsigned char> fetch_owner_pid_table(const Call& call) {
    std::vector<unsigned char> buf;
    DWORD size = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        const DWORD rc = call(buf.empty() ? nullptr : buf.data(), &size);
        if (rc == NO_ERROR && !buf.empty())
            return buf;
        if (rc != ERROR_INSUFFICIENT_BUFFER || size > sh::kWinEndpointTableCap)
            break;
        buf.resize(size);
    }
    return {};
}

/// The 4 or 16 address bytes of a table row as text; a zone id is the table parser's to add.
std::string address_text(std::span<const unsigned char> bytes) {
    in6_addr address{}; // room for either family
    std::memcpy(&address, bytes.data(), bytes.size());
    char text[INET6_ADDRSTRLEN]{};
    ::inet_ntop(bytes.size() == 4 ? AF_INET : AF_INET6, &address, text, sizeof text);
    return text;
}

/// The TCP and UDP tables with their owning pids, both families. A table that could not be read
/// makes the whole answer incomplete.
sh::WinEndpointTables read_endpoint_tables() {
    const auto tcp = [](ULONG family) {
        return fetch_owner_pid_table([family](void* out, DWORD* size) {
            return ::GetExtendedTcpTable(out, size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
        });
    };
    const auto udp = [](ULONG family) {
        return fetch_owner_pid_table([family](void* out, DWORD* size) {
            return ::GetExtendedUdpTable(out, size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        });
    };
    const std::array<std::vector<unsigned char>, 4> raw{tcp(AF_INET), tcp(AF_INET6), udp(AF_INET),
                                                        udp(AF_INET6)};
    return sh::parse_win_endpoint_tables({raw[0], raw[1], raw[2], raw[3]}, address_text);
}

/// The system handle snapshot: the buffer the call filled and how many of its bytes it returned, or
/// the Win32 code of the call that failed (denied, past the ceiling, never filled).
struct HandleSnapshot {
    std::vector<unsigned char> buffer;
    std::size_t returned{0};
    std::uint32_t error{0}; ///< set when `buffer` is empty

    /// What the decoders read: never the buffer's capacity.
    std::span<const unsigned char> bytes() const { return std::span{buffer}.first(returned); }
};

/// Only a successful fill is returned: a mismatched call leaves partial writes.
HandleSnapshot fetch_system_handle_snapshot(const NtApi& nt) {
    constexpr ULONG kSystemExtendedHandleInformation = 64;
    constexpr auto kStatusMismatch = static_cast<NTSTATUS>(sh::kNtInfoLengthMismatch);
    const auto failed = [&nt](NTSTATUS status) {
        const auto code = static_cast<std::uint32_t>(nt.to_dos(status));
        return HandleSnapshot{{}, 0, code != 0 ? code : sh::kWinGenFailure};
    };
    std::vector<unsigned char> buf(std::size_t{1} << 20);
    for (int attempt = 0; attempt < 6; ++attempt) {
        ULONG needed = 0;
        const NTSTATUS status = nt.query_system(kSystemExtendedHandleInformation, buf.data(),
                                          static_cast<ULONG>(buf.size()), &needed);
        if (status == kStatusMismatch) {
            const auto capacity = sh::snapshot_capacity_for(needed);
            if (!capacity)
                return failed(status);
            buf.resize(*capacity);
            continue;
        }
        if (status != 0)
            return failed(status);
        // A length the buffer cannot hold is a failure, never a clamp.
        if (needed < sh::syshandle::kHeaderSize || needed > buf.size())
            return {{}, 0, sh::kWinInvalidData};
        return {std::move(buf), needed, 0};
    }
    return failed(kStatusMismatch); // never successfully filled: the contents are undefined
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
        KernelHandle opened{
            ::OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
        const DWORD err = opened ? 0 : ::GetLastError();
        process = std::move(opened);
        return err;
    }

    sh::WinLife life() const {
        // The exit code decides whether the process ran at the sample (a process that exited with
        // STILL_ACTIVE itself reads as running). GetProcessTimes leaves the exit time of a running
        // process undefined, so that time is read only for a process whose code says it exited.
        DWORD code = 0;
        if (!::GetExitCodeProcess(process.get(), &code))
            return {.err = ::GetLastError()};
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!::GetProcessTimes(process.get(), &created, &exited, &kernel, &user))
            return {.err = ::GetLastError()};
        // A stamp of 0 would read as running, so an exited process never reports one.
        const std::uint64_t stamp =
            code == STILL_ACTIVE ? 0 : std::max<std::uint64_t>(filetime_bits(exited), 1);
        return {.created = filetime_bits(created), .exited = stamp};
    }
};

/// The Win32 code of an NT status, which the facts keep beside it.
std::uint32_t win32_of(const NtApi& nt, std::uint32_t status) noexcept {
    return static_cast<std::uint32_t>(nt.to_dos(static_cast<NTSTATUS>(status)));
}

/// The first two queries on a duplicate, made by the probe job: the device type, then the standard
/// information, which is asked only when the first answered and `retired` is still clear.
void query_device_and_standard(const NtApi& nt, const KernelHandle& duplicate,
                               const std::atomic<bool>& retired, sh::WinFileFacts& out) noexcept {
    IO_STATUS_BLOCK io{};
    DeviceInfoMirror device{};
    out.device_status = static_cast<std::uint32_t>(
        nt.volume(duplicate.get(), &io, &device, sizeof device, kFileFsDeviceInformation));
    out.device_win32 = win32_of(nt, out.device_status);
    if (out.device_status != 0)
        return; // no name query unless the device type answered
    out.device_type = device.device_type;
    out.device_characteristics = device.characteristics;
    if (retired)
        return;
    FILE_STANDARD_INFO standard{};
    out.standard_status = static_cast<std::uint32_t>(
        nt.file(duplicate.get(), &io, &standard, sizeof standard, kFileStandardInformation));
    out.standard_win32 = win32_of(nt, out.standard_status);
    out.directory = standard.Directory != 0;
    out.delete_pending = standard.DeletePending != 0;
    out.links = standard.NumberOfLinks;
}

/// What one probe answers: the facts of its duplicate, or that the duplicate is of an object a stuck
/// probe still holds, which was then not asked about at all.
struct ProbeAnswer {
    sh::WinFileFacts facts;
    bool stuck{false};
};

/// The queries on one duplicate, which the job owns: the device type, the standard information, the name and,
/// for a regular disk file alone, its file index. `run` makes Nt calls on fixed buffers and allocates nothing:
/// the name goes into the capacity the reader reserved.
struct WinProbeJob {
    /// Declared before `duplicate`, so destroyed after its close: the value stays named while the
    /// close runs, which can block, and the lane has ended its parked mark before the close starts.
    std::unique_ptr<HeldProbeHandle> held;
    KernelHandle duplicate;
    NtApi nt;
    sh::WinFileFacts facts;

    /// The registry ticket of the duplicate this job holds, which a retire marks parked.
    std::uint64_t held_ticket() const noexcept { return held ? held->ticket() : 0; }

    /// On the lane thread, before any query: a retired probe makes none, and a duplicate of the
    /// object a stuck probe holds would block as that probe does, so it is answered stuck and
    /// closed with the job.
    ProbeAnswer run(const std::atomic<bool>& retired) noexcept {
        if (retired)
            return {}; // nobody reads this answer
        const auto same_object = [this](void* a, void* b) noexcept { return nt.compare(a, b) != FALSE; };
        if (held && held->same_as_parked(duplicate.get(), same_object))
            return {.stuck = true};
        return {.facts = query(retired)};
    }

    sh::WinFileFacts query(const std::atomic<bool>& retired) noexcept {
        sh::WinFileFacts out = std::move(facts);
        query_device_and_standard(nt, duplicate, retired, out);
        if (out.device_status != 0 || retired)
            return out;
        alignas(UNICODE_STRING) unsigned char info[kNameInfoBytes];
        ULONG needed = 0;
        out.name_status = static_cast<std::uint32_t>(
            nt.object(duplicate.get(), kObjectNameInformation, info, sizeof info, &needed));
        out.name_win32 = win32_of(nt, out.name_status);
        // Only the bytes the call returned are decoded: more than the buffer holds is a failure.
        if (out.name_status == 0 &&
            (needed > sizeof info ||
             !sh::copy_object_name(std::span<const unsigned char>{info, needed},
                                   reinterpret_cast<std::uintptr_t>(info), out.name))) {
            out.name_status = sh::kNtUnsuccessful;
            out.name_win32 = sh::kWinInvalidData;
        }
        // A regular disk file's index and volume, from the same duplicate, after the name: it is the row's object id, which
        // the hash compares with the file its own handle names. Only the bytes the call returned are decoded.
        if (!retired && sh::win_kind_of(out) == sh::DescriptorKind::file) {
            alignas(8) unsigned char index[sh::file_internal_information::kSize];
            IO_STATUS_BLOCK io{};
            const NTSTATUS status = nt.file(duplicate.get(), &io, index, sizeof index, kFileInternalInformation);
            if (status == 0 && io.Information == sizeof index)
                out.file_id = sh::decode_file_index(std::span<const unsigned char>{index, io.Information});
            else
                out.file_index_unread = true;
            // The volume's serial, on the same duplicate: a file index names a file on one volume only. A label
            // longer than the buffer answers a buffer overflow with the fixed part filled, which is enough.
            alignas(8) unsigned char volume[64];
            IO_STATUS_BLOCK vio{};
            const NTSTATUS vstatus = nt.volume(duplicate.get(), &vio, volume, sizeof volume, kFileFsVolumeInformation);
            std::optional<std::uint64_t> serial;
            if ((vstatus == 0 || static_cast<std::uint32_t>(vstatus) == sh::kNtBufferOverflow) &&
                vio.Information <= sizeof volume)
                serial = sh::decode_volume_serial(std::span<const unsigned char>{volume, vio.Information});
            if (serial)
                out.volume_serial = *serial;
            else
                out.volume_unread = true;
        }
        return out;
    }
};

/// The one duplicate of a handle of the target process: no access of its own, not inheritable, no options, and
/// owned from the next statement. `err` is the error of the call when it is refused. Called only by the factory
/// the lane runs once a probe thread can take the job, so no other thread holds a duplicate.
KernelHandle duplicate_for_probe(HANDLE process, std::uint64_t value, std::uint32_t& err) noexcept {
    HANDLE raw = nullptr;
    const BOOL copied = ::DuplicateHandle(process, reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(value)),
                                          ::GetCurrentProcess(), &raw, 0, FALSE, 0);
    KernelHandle duplicate{copied ? raw : nullptr};
    if (!duplicate)
        err = ::GetLastError();
    return duplicate;
}

/// One handle: skipped when it matches a stuck probe or is a duplicate a probe holds, else asked
/// about on the lane, which has the duplicate made only once a probe thread can take it; that
/// thread skips it too when it is of the object a stuck probe holds. Only that thread closes it: a
/// close can block for as long as the query could.
sh::WinDescribe describe_handle(ProbeLane<WinProbeJob>& lane, HANDLE process, const NtApi& nt,
                                const sh::WinHandleEntry& entry, std::uint64_t created) {
    const ProbeKey key{entry.pid, created, entry.value};
    if (lane.stuck(key))
        return {.stalled = true};
    std::u16string name;
    name.reserve(kNameUnits); // here: nothing between the duplicate and its hand-over may throw
    auto held = std::make_unique<HeldProbeHandle>(g_probe_registry);
    std::uint32_t refused = 0;
    auto answered = lane.ask(
        key, kDescriptorProbeStall, [&]() noexcept -> std::optional<WinProbeJob> {
            KernelHandle duplicate = duplicate_for_probe(process, entry.value, refused);
            if (!duplicate)
                return std::nullopt;
            held->hold(::GetCurrentProcessId(), reinterpret_cast<std::uintptr_t>(duplicate.get()));
            return WinProbeJob{
                std::move(held), std::move(duplicate), nt, {.name = std::move(name)}};
        });
    if (answered)
        return answered->stuck ? sh::WinDescribe{.stalled = true}
                               : sh::WinDescribe{.facts = std::move(answered->facts)};
    if (answered.error() == ProbeMiss::no_job)
        return {.duplicate_err = refused};
    return {.stalled = true}; // no probe thread could take a job, or no answer inside the stall
}

/// The reopen of one handle: the duplicate, the queries that say whether it names a regular file on a local
/// disk device, and the ONE reopen of it that asks attribute rights only. The job owns the duplicate and ends
/// on the lane thread, after `run` and before its answer is posted; the handle in the answer is the agent's own.
struct WinReopenJob {
    std::unique_ptr<HeldProbeHandle> held;
    KernelHandle duplicate;
    NtApi nt;

    std::uint64_t held_ticket() const noexcept { return held ? held->ticket() : 0; }

    /// On the lane thread, before any query: a retired probe makes none, and a duplicate of the object a stuck
    /// probe holds would block as that probe does, so it answers `stalled` and the job closes it.
    ReopenedFile run(const std::atomic<bool>& retired) noexcept {
        if (retired)
            return {}; // nobody reads this answer
        const auto same_object = [this](void* a, void* b) noexcept { return nt.compare(a, b) != FALSE; };
        if (held && held->same_as_parked(duplicate.get(), same_object))
            return {.outcome = sh::DescriptorHashOutcome::stalled};
        sh::WinFileFacts facts;
        query_device_and_standard(nt, duplicate, retired, facts);
        if (retired)
            return {};
        if (const auto refused = sh::windows_reopen_refusal(facts)) {
            const std::uint32_t code = facts.device_status != 0 ? facts.device_win32 : facts.standard_win32;
            return {.outcome = *refused, .win32 = *refused == sh::DescriptorHashOutcome::failed ? code : 0};
        }
        KernelHandle reopened{::ReOpenFile(duplicate.get(), FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                           FILE_FLAG_OPEN_REPARSE_POINT)};
        if (!reopened) {
            const std::uint32_t err = ::GetLastError();
            return {.outcome = sh::windows_call_outcome(err), .win32 = err};
        }
        return {.outcome = sh::DescriptorHashOutcome::ok, .file = std::move(reopened)};
    }
};

} // namespace

/// One listing: the process snapshot, then the endpoint tables, then the handle snapshot with NUL
/// held open across it, then each process's handles in turn on one probe lane.
yuzu::shared::OpenDescriptorList
read_windows_descriptors(std::optional<std::uint32_t> only,
                         std::chrono::steady_clock::time_point started,
                         std::chrono::milliseconds deadline) {
    const NtApi* nt = nt_api();
    if (!nt) {
        sh::OpenDescriptorList failed;
        failed.list_error = ERROR_PROC_NOT_FOUND;
        return failed;
    }
    // A failed fetch is an empty buffer, which the walker calls malformed: the list fails. A named
    // pid is looked for in the whole snapshot.
    const std::vector<unsigned char> processes = sh::fetch_system_process_snapshot();
    const sh::WinListedPids listed = sh::settle_windows_pids(
        sh::parse_system_process_buffer(
            processes, reinterpret_cast<std::uintptr_t>(processes.data()),
            only ? std::numeric_limits<std::size_t>::max() : sh::kMaxProcessDetailRows),
        only);
    // After the process snapshot and before any closing sample, so an entry of a pid whose
    // identity holds is that process's.
    const sh::WinEndpointTables tables = read_endpoint_tables();
    const KernelHandle probe = open_null_device();
    const HandleSnapshot snapshot = fetch_system_handle_snapshot(*nt);
    sh::WinFileHandles files =
        sh::collect_file_handles(snapshot.bytes(), ::GetCurrentProcessId(),
                                 reinterpret_cast<std::uintptr_t>(probe.get()));
    if (!files.listed)
        files.error = snapshot.error;

    ProbeLane<WinProbeJob> lane{g_probe_registry, kMaxParkedDescriptorProbes};
    ProcessBinding binding;
    sh::WinHandleSource source;
    source.open = [&binding](std::uint32_t pid) {
        return binding.open(pid);
    };
    source.life = [&binding] {
        return binding.life();
    };
    source.describe = [&](const sh::WinHandleEntry& entry, std::uint64_t created) {
        return describe_handle(lane, binding.process.get(), *nt, entry, created);
    };
    sh::DescriptorBudget budget;
    budget.out_of_time = [started, deadline] {
        // One describe can wait out a whole stall, so the stall is counted before it starts.
        return sh::time_budget_spent(started, deadline,
                                     std::chrono::steady_clock::now() + kDescriptorProbeStall);
    };
    return sh::assemble_windows_descriptor_list(listed.pids, listed.created, files, tables, source,
                                                std::move(budget));
}

ReopenedFile reopen_descriptor_file(std::uint32_t pid, std::uint64_t created, std::uint64_t handle_value,
                                    std::chrono::steady_clock::time_point stop_at) {
    using Outcome = sh::DescriptorHashOutcome;
    const auto refused = [](Outcome outcome, std::uint32_t win32 = 0) {
        ReopenedFile out;
        out.outcome = outcome;
        out.win32 = win32;
        return out;
    };
    const NtApi* nt = nt_api();
    if (!nt)
        return refused(Outcome::failed, ERROR_PROC_NOT_FOUND);
    // The process is opened and its identity settled first: the open handle keeps the pid from being given to
    // another process, so the snapshot below is one of the process the listing named, and a replaced or ended
    // process is never answered as a closed handle.
    ProcessBinding binding;
    if (const std::uint32_t err = binding.open(pid); err != 0)
        return refused(err == sh::kWinInvalidParameter ? Outcome::exited : sh::windows_call_outcome(err), err);
    const sh::WinLife life = binding.life();
    if (life.err != 0)
        return refused(sh::windows_call_outcome(life.err), life.err);
    if (life.created != created)
        return refused(Outcome::pid_reused);
    if (life.exited != 0)
        return refused(Outcome::exited);

    // The handle must be one of the File type that the process holds at the snapshot: an absent value is a closed one.
    const KernelHandle probe = open_null_device();
    const HandleSnapshot snapshot = fetch_system_handle_snapshot(*nt);
    const sh::WinFileHandles files = sh::collect_file_handles(
        snapshot.bytes(), ::GetCurrentProcessId(), reinterpret_cast<std::uintptr_t>(probe.get()));
    if (!files.listed)
        return refused(Outcome::failed, snapshot.error != 0 ? snapshot.error : sh::kWinInvalidData);
    const sh::WinPidHandles own = sh::handles_of(files, pid, std::numeric_limits<std::size_t>::max());
    if (std::ranges::find(own.handles, handle_value, &sh::WinHandleEntry::value) == own.handles.end())
        return refused(Outcome::descriptor_closed);

    // The probe waits for the stall or for the time the call has left, whichever is shorter.
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        stop_at - std::chrono::steady_clock::now());
    if (left <= std::chrono::milliseconds::zero())
        return refused(Outcome::timeout);
    ProbeLane<WinReopenJob> reopen_lane{g_probe_registry, kMaxParkedDescriptorProbes};
    const ProbeKey key{pid, created, handle_value};
    if (reopen_lane.stuck(key))
        return refused(Outcome::stalled);
    auto held = std::make_unique<HeldProbeHandle>(g_probe_registry);
    std::uint32_t duplicate_err = 0;
    auto answered = reopen_lane.ask(
        key, (std::min)(kDescriptorReopenStall, left), [&]() noexcept -> std::optional<WinReopenJob> {
            KernelHandle duplicate = duplicate_for_probe(binding.process.get(), handle_value, duplicate_err);
            if (!duplicate)
                return std::nullopt;
            held->hold(::GetCurrentProcessId(), reinterpret_cast<std::uintptr_t>(duplicate.get()));
            return WinReopenJob{std::move(held), std::move(duplicate), *nt};
        });
    if (answered)
        return std::move(*answered);
    if (answered.error() == ProbeMiss::no_job)
        return refused(sh::windows_call_outcome(duplicate_err), duplicate_err);
    return refused(Outcome::stalled); // no probe thread could take a job, or no answer inside the stall
}

} // namespace yuzu::agent::detail

namespace yuzu::agent {

std::size_t parked_descriptor_probes_for_test(std::chrono::milliseconds wait,
                                              std::size_t baseline) {
    return detail::g_probe_registry->wait_until_at_most(std::chrono::steady_clock::now() + wait,
                                                        baseline);
}

} // namespace yuzu::agent

#endif // _WIN32
