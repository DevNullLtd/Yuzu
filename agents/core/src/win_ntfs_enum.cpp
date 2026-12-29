// win_ntfs_enum.cpp -- bounded NTFS metadata reads. See yuzu/agent/win_ntfs_enum.hpp for why this
// lives in agent-core and what these calls may do.
//
// CONTRACT, pinned by tests/test_win_ntfs_enum_lexical.py over this file with line splices undone and
// comments stripped:
//   - exactly five control codes: FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_QUERY_USN_JOURNAL,
//     IOCTL_STORAGE_QUERY_PROPERTY, FSCTL_ENUM_USN_DATA and FSCTL_READ_USN_JOURNAL. All five go to
//     ONE volume device handle per call, opened with the one read right this file names and never
//     read from as a file; the names read sends FSCTL_GET_NTFS_VOLUME_DATA (it needs no access
//     right) to its root-directory handle, for the volume's serial;
//   - each control code is sent by one DeviceIoControl( call that names it (five call sites; no code
//     held in a variable or spelled as a number), none of NtFsControlFile, NtDeviceIoControlFile or
//     their Zw forms is spelled, no Ldr* loader function is spelled, ntdll supplies this file exactly
//     NtQueryInformationFile and RtlNtStatusToDosError, each by a string literal, and no macro is
//     defined or undefined beyond the two include guards, so none can rebind or assemble these names;
//   - exactly two path opens: that volume device and the volume root directory (the by-id hint);
//   - every by-id open asks for the attribute-read right and nothing else, and opens a reparse
//     point as itself (never follows it); no write, delete or data-read call or right is spelled.
// This file enables and adjusts no privilege (pinned). But the by-id opens carry backup semantics
// on the process token, so while SeBackupPrivilege is enabled there (the service account, or
// another agent thread inside a PrivilegeScope) a file's ACL does not refuse them: names are NOT
// access-controlled by this call, and an id's win_error 5 is that token refused at that moment,
// never a statement about who may see the name.
// The volume device is not opened with the zero-access handle disk_actions uses for its storage
// queries (disk_actions_win.cpp): a caller refused the read open cannot enumerate either, so a
// second path would only add a way to answer half a question.
// Each reader sets SEM_FAILCRITICALERRORS on its worker thread, so a not-ready or locked volume
// answers an error instead of raising a dialog nobody dismisses. Background I/O mode is NOT used:
// it lowers I/O priority, so under disk contention a healthy call would run past a deadline sized
// at 4x the healthy normal-priority time (ADR-3008 D6); pacing between calls is the caller's.
//
// MEASURED ON NVMe ONLY, one Windows 11 build 26100 host. The two 5000 ms deadlines are over 4x
// the worst time seen there (ADR-3008 D6): 1.32 ms for the volume facts and, warm, 115.8 ms for
// 1,024 names. One enumeration page spanning 2,894,239 MFT record slots, few of them in use, ran
// past 5000 ms twice under load, so kUsnEnumDeadline is 60000 ms: the header has the figures and
// what stays unbounded. Not measured: HDD, SATA, USB, a gap above 2.9 million slots, ReFS, a cache
// cold for the whole MFT, a journal that wraps between two pages.

#include <yuzu/agent/win_ntfs_enum.hpp>

#include "bounded_run.hpp"
#include "volume_slots.hpp"
#include "win_ntfs_names_loop.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <winioctl.h>
#include <winternl.h> // IO_STATUS_BLOCK, NTSTATUS (after windows.h)

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <span>
#include <unordered_map>

#include <bounded_wait.hpp>          // time_budget_spent (agents/shared)
#include <win_thread_error_mode.hpp> // agents/shared

#include "guard_win_handle.hpp"

#endif

namespace yuzu::agent::win {

namespace ntfs = ::yuzu::shared::ntfs;

namespace {

// Process-wide: one read in flight per function.
SingleFlightSlot& g_volume_slot = bounded_run::new_slot();
SingleFlightSlot& g_usn_slot = bounded_run::new_slot();
SingleFlightSlot& g_names_slot = bounded_run::new_slot();

constexpr std::uint32_t kInvalidParameter = 87; // ERROR_INVALID_PARAMETER

// The journal codes, spelled without a Windows type (the Windows block proves each against its name).
constexpr std::uint32_t kAccessDenied = 5;
constexpr std::uint32_t kInvalidData = 13;
constexpr std::uint32_t kJournalDeleteInProgress = 1178;
constexpr std::uint32_t kJournalNotActive = 1179;
constexpr std::uint32_t kJournalEntryDeleted = 1181;

UsnJournalEnd journal_end_of(std::uint32_t code) noexcept {
    switch (code) {
    case 0:
        return UsnJournalEnd::ok;
    case kAccessDenied:
        return UsnJournalEnd::access_denied;
    case kJournalDeleteInProgress:
        return UsnJournalEnd::delete_in_progress;
    case kJournalNotActive:
        return UsnJournalEnd::not_active;
    case kJournalEntryDeleted:
        return UsnJournalEnd::entry_deleted;
    default:
        return UsnJournalEnd::failed;
    }
}

/// The position read over its one call: `query(at)` fills `at` and returns a win_error.
template <typename Query> UsnJournalPosition journal_position_of(Query query) {
    UsnJournalPosition at;
    at.win_error = query(at);
    at.end = journal_end_of(at.win_error);
    return at;
}

/// One FSCTL_READ_USN_JOURNAL output buffer. It is never resized.
constexpr std::size_t kUsnJournalBufferBytes = 64 * 1024;

/// The batch read over its two calls: `query(at)` as in journal_position_of, then
/// `read(journal_id, start_usn, out, got)`, made only for the caller's own journal and a start it
/// still holds. A refused page gives no records.
template <typename Query, typename Read>
UsnJournalBatch journal_batch_of(std::uint64_t journal_id, std::uint64_t start_usn, Query query,
                                 Read read) {
    const UsnJournalPosition at = journal_position_of(query);
    UsnJournalBatch out;
    out.win_error = at.win_error;
    out.end = at.end;
    if (at.end != UsnJournalEnd::ok)
        return out;
    if (at.journal_id != journal_id) {
        out.end = UsnJournalEnd::id_mismatch;
        return out;
    }
    if (start_usn < at.first_usn || start_usn > at.next_usn) {
        out.end = UsnJournalEnd::entry_deleted;
        return out;
    }
    std::vector<std::byte> buf(kUsnJournalBufferBytes);
    std::uint32_t got = 0;
    out.win_error = read(journal_id, start_usn, std::span<std::byte>{buf}, got);
    out.end = journal_end_of(out.win_error);
    if (out.end != UsnJournalEnd::ok)
        return out;
    if (got <= buf.size()) {
        if (auto page = ntfs::parse_usn_journal_output(std::span<const std::byte>{buf.data(), got})) {
            out.next_usn = page->next_usn;
            out.more = page->next_usn < at.next_usn;
            out.records = std::move(page->records);
            return out;
        }
    }
    out.win_error = kInvalidData;
    out.end = UsnJournalEnd::failed;
    return out;
}

#ifdef _WIN32

/// One FSCTL_ENUM_USN_DATA output buffer: far above the 16,384 smallest records it can hold.
constexpr std::size_t kUsnEnumBufferBytes = 1024 * 1024;
/// One FileHardLinkInformation answer: room for the 64 longest names the decoder keeps.
constexpr std::size_t kNamesBufferBytes = 64 * 1024;
/// The path bytes one names call returns before the rest are answered as unattempted.
constexpr std::size_t kMaxNamesResultBytes = 8 * 1024 * 1024;

using FileHandle = ::yuzu::agent::detail::ScopedWinHandle<&::yuzu::agent::detail::close_handle_>;

static_assert(sizeof(wchar_t) == sizeof(char16_t)); // widen() and parent_path() convert per element

// The codes spelled without a Windows type, proved against the SDK here.
static_assert(kInvalidParameter == static_cast<std::uint32_t>(ERROR_INVALID_PARAMETER));
static_assert(detail::kNamesSizeCapCode == static_cast<std::uint32_t>(ERROR_MORE_DATA));
static_assert(detail::kNamesTimeBudgetCode == static_cast<std::uint32_t>(ERROR_TIMEOUT));
static_assert(kAccessDenied == static_cast<std::uint32_t>(ERROR_ACCESS_DENIED));
static_assert(kInvalidData == static_cast<std::uint32_t>(ERROR_INVALID_DATA));
static_assert(kJournalDeleteInProgress == static_cast<std::uint32_t>(ERROR_JOURNAL_DELETE_IN_PROGRESS));
static_assert(kJournalNotActive == static_cast<std::uint32_t>(ERROR_JOURNAL_NOT_ACTIVE));
static_assert(kJournalEntryDeleted == static_cast<std::uint32_t>(ERROR_JOURNAL_ENTRY_DELETED));
static_assert(ntfs::kUsnReasonFileCreate == static_cast<std::uint32_t>(USN_REASON_FILE_CREATE));
static_assert(ntfs::kUsnReasonFileDelete == static_cast<std::uint32_t>(USN_REASON_FILE_DELETE));
static_assert(ntfs::kUsnReasonEaChange == static_cast<std::uint32_t>(USN_REASON_EA_CHANGE));
static_assert(ntfs::kUsnReasonRenameNewName == static_cast<std::uint32_t>(USN_REASON_RENAME_NEW_NAME));
static_assert(ntfs::kUsnReasonClose == static_cast<std::uint32_t>(USN_REASON_CLOSE));

// NtQueryInformationFile(FileHardLinkInformation) fills FILE_LINKS_INFORMATION, which the SDK
// headers do not declare (the WDK does). This mirror pins the layout the decoder reads.
struct LinksHeaderMirror {
    ULONG BytesNeeded;
    ULONG EntriesReturned;
};
struct LinkEntryMirror {
    ULONG NextEntryOffset;
    LONGLONG ParentFileId;
    ULONG FileNameLength; // in UTF-16 units
    WCHAR FileName[1];
};
static_assert(sizeof(LinksHeaderMirror) == ntfs::kLinksHeaderSize);
static_assert(offsetof(LinkEntryMirror, NextEntryOffset) == ntfs::kLinkNextOffset);
static_assert(offsetof(LinkEntryMirror, ParentFileId) == ntfs::kLinkParentOffset);
static_assert(offsetof(LinkEntryMirror, FileNameLength) == ntfs::kLinkNameLengthOffset);
static_assert(offsetof(LinkEntryMirror, FileName) == ntfs::kLinkNameOffset);

// The USN record offsets the decoder reads, pinned against the SDK. USN_RECORD is the V2 layout;
// mingw does not declare USN_RECORD_V3, so those offsets are proved by the MSVC compile.
static_assert(offsetof(USN_RECORD, RecordLength) == ntfs::kUsnLengthOffset);
static_assert(offsetof(USN_RECORD, MajorVersion) == ntfs::kUsnMajorOffset);
static_assert(offsetof(USN_RECORD, FileReferenceNumber) == ntfs::kUsnV2FrnOffset);
static_assert(offsetof(USN_RECORD, ParentFileReferenceNumber) == ntfs::kUsnV2ParentOffset);
static_assert(offsetof(USN_RECORD, FileAttributes) == ntfs::kUsnV2AttributesOffset);
static_assert(offsetof(USN_RECORD, FileNameLength) == ntfs::kUsnV2NameLengthOffset);
static_assert(offsetof(USN_RECORD, FileNameOffset) == ntfs::kUsnV2NameOffsetOffset);
static_assert(offsetof(USN_RECORD, FileName) == ntfs::kUsnV2HeaderSize);
static_assert(offsetof(USN_RECORD, Usn) == ntfs::kUsnV2UsnOffset);
static_assert(offsetof(USN_RECORD, TimeStamp) == ntfs::kUsnV2TimeStampOffset);
static_assert(offsetof(USN_RECORD, Reason) == ntfs::kUsnV2ReasonOffset);
static_assert(offsetof(USN_RECORD, SourceInfo) == ntfs::kUsnV2SourceInfoOffset);
static_assert(sizeof(FILE_ID_128) == 2 * ntfs::kUsnIdHalf);
#ifdef _MSC_VER
static_assert(offsetof(USN_RECORD_V3, RecordLength) == ntfs::kUsnLengthOffset);
static_assert(offsetof(USN_RECORD_V3, MajorVersion) == ntfs::kUsnMajorOffset);
static_assert(offsetof(USN_RECORD_V3, FileReferenceNumber) == ntfs::kUsnV3FrnOffset);
static_assert(offsetof(USN_RECORD_V3, ParentFileReferenceNumber) == ntfs::kUsnV3ParentOffset);
static_assert(offsetof(USN_RECORD_V3, FileAttributes) == ntfs::kUsnV3AttributesOffset);
static_assert(offsetof(USN_RECORD_V3, FileNameLength) == ntfs::kUsnV3NameLengthOffset);
static_assert(offsetof(USN_RECORD_V3, FileNameOffset) == ntfs::kUsnV3NameOffsetOffset);
static_assert(offsetof(USN_RECORD_V3, FileName) == ntfs::kUsnV3HeaderSize);
static_assert(offsetof(USN_RECORD_V3, Usn) == ntfs::kUsnV3UsnOffset);
static_assert(offsetof(USN_RECORD_V3, TimeStamp) == ntfs::kUsnV3TimeStampOffset);
static_assert(offsetof(USN_RECORD_V3, Reason) == ntfs::kUsnV3ReasonOffset);
static_assert(offsetof(USN_RECORD_V3, SourceInfo) == ntfs::kUsnV3SourceInfoOffset);
#endif

// MFT_ENUM_DATA_V1, which only newer SDK headers declare.
struct MftEnumDataV1 {
    ULONGLONG StartFileReferenceNumber;
    LONGLONG LowUsn;
    LONGLONG HighUsn;
    USHORT MinMajorVersion;
    USHORT MaxMajorVersion;
};
static_assert(sizeof(MftEnumDataV1) == 32);

// READ_USN_JOURNAL_DATA_V1, which only newer SDK headers declare.
struct ReadUsnJournalDataV1 {
    LONGLONG StartUsn;
    DWORD ReasonMask;
    DWORD ReturnOnlyOnClose;
    DWORDLONG Timeout;
    DWORDLONG BytesToWaitFor;
    DWORDLONG UsnJournalID;
    USHORT MinMajorVersion;
    USHORT MaxMajorVersion;
};
static_assert(sizeof(ReadUsnJournalDataV1) == 48);

constexpr ULONG kFileHardLinkInformation = 46; // FILE_INFORMATION_CLASS
// A warning that comes with partial data: the link list did not fit the buffer.
constexpr NTSTATUS kStatusBufferOverflow = static_cast<NTSTATUS>(0x80000005);
constexpr DWORD kMaxPathUnits = 32768;         // the longest path any call here returns

std::wstring widen(const std::string& ascii) { // the name has passed valid_volume_name
    return std::wstring(ascii.begin(), ascii.end());
}

/// The volume device (`\\.\C:`), for the five control codes. Full sharing; never read from.
/// `err` is the failing GetLastError(), captured here before anything can overwrite it.
FileHandle open_volume_device(const std::string& volume, DWORD& err) {
    const std::wstring path = L"\\\\.\\" + widen(volume);
    FileHandle h{::CreateFileW(path.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                               OPEN_EXISTING, 0, nullptr)};
    err = h ? 0 : ::GetLastError();
    return h;
}

/// The volume root directory (`\\?\C:\`): the hint every by-id open needs. Attributes only.
FileHandle open_volume_root(const std::string& volume, DWORD& err) {
    const std::wstring path = L"\\\\?\\" + widen(volume) + L"\\";
    FileHandle h{::CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                               OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    err = h ? 0 : ::GetLastError();
    return h;
}

/// The one by-id open: the 64-bit file id, attributes only, a reparse point opened as itself,
/// directories allowed. No privilege is enabled or adjusted here, but FILE_FLAG_BACKUP_SEMANTICS
/// is honoured on the process token, so while SeBackupPrivilege is enabled on it a file's ACL does
/// not refuse this open (see the banner).
FileHandle open_by_id(HANDLE hint, std::uint64_t frn, DWORD& err) {
    FILE_ID_DESCRIPTOR d{};
    d.dwSize = sizeof d;
    d.Type = FileIdType;
    d.FileId.QuadPart = static_cast<LONGLONG>(frn);
    FileHandle h{::OpenFileById(hint, &d, FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)};
    err = h ? 0 : ::GetLastError();
    return h;
}

/// What FSCTL_GET_NTFS_VOLUME_DATA says of the volume `h` is open on.
struct VolumeData {
    std::uint64_t serial = 0;
    std::uint64_t mft_valid_bytes = 0;
    std::uint32_t bytes_per_file_record = 0;
};

/// FSCTL_GET_NTFS_VOLUME_DATA on `h` (a volume device, or any handle on the volume: the code needs
/// no access right). The one place the control call is made, so a page and a names batch read
/// their volume serial exactly as read_ntfs_volume does. A failure is the raw code; what it means
/// (a volume that is not NTFS answers ERROR_INVALID_FUNCTION) is the caller's to decide.
std::expected<VolumeData, DWORD> query_volume_data(HANDLE h) {
    alignas(NTFS_VOLUME_DATA_BUFFER) std::array<BYTE, 256> data{};
    DWORD got = 0;
    if (!::DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, data.data(),
                           static_cast<DWORD>(data.size()), &got, nullptr))
        return std::unexpected(::GetLastError());
    if (got < sizeof(NTFS_VOLUME_DATA_BUFFER))
        return std::unexpected(DWORD{ERROR_INVALID_DATA});
    const auto* v = reinterpret_cast<const NTFS_VOLUME_DATA_BUFFER*>(data.data());
    return VolumeData{static_cast<std::uint64_t>(v->VolumeSerialNumber.QuadPart),
                      static_cast<std::uint64_t>(v->MftValidDataLength.QuadPart),
                      v->BytesPerFileRecordSegment};
}

using NtQueryFileFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
using NtStatusToDosFn = ULONG(NTAPI*)(NTSTATUS);
struct NtApi {
    NtQueryFileFn query = nullptr;
    NtStatusToDosFn to_dos = nullptr;
};

/// ntdll's two functions, resolved once (thread-safe init) the way win_no_reparse_open.hpp
/// resolves NtCreateFile. null = the module or a symbol is missing.
const NtApi* nt_api() {
    static const NtApi resolved = [] {
        NtApi api;
        if (const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll")) {
            api.query = reinterpret_cast<NtQueryFileFn>(
                reinterpret_cast<void*>(::GetProcAddress(ntdll, "NtQueryInformationFile")));
            api.to_dos = reinterpret_cast<NtStatusToDosFn>(
                reinterpret_cast<void*>(::GetProcAddress(ntdll, "RtlNtStatusToDosError")));
        }
        return api;
    }();
    return resolved.query != nullptr && resolved.to_dos != nullptr ? &resolved : nullptr;
}

/// FSCTL_QUERY_USN_JOURNAL on a volume device handle: the journal's id, first USN and next USN.
/// The one place the control call is made. Returns 0, or the failing code.
std::uint32_t query_usn_journal(HANDLE h, UsnJournalPosition& at) {
    alignas(8) std::array<BYTE, 128> reply{};
    DWORD got = 0;
    if (!::DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, reply.data(),
                           static_cast<DWORD>(reply.size()), &got, nullptr))
        return ::GetLastError();
    // The id, the first USN and the next USN lead every version of USN_JOURNAL_DATA.
    if (got < offsetof(USN_JOURNAL_DATA, NextUsn) + sizeof(USN))
        return ERROR_INVALID_DATA;
    const auto* d = reinterpret_cast<const USN_JOURNAL_DATA*>(reply.data());
    at.journal_id = d->UsnJournalID;
    at.first_usn = static_cast<std::uint64_t>(d->FirstUsn);
    at.next_usn = static_cast<std::uint64_t>(d->NextUsn);
    return 0;
}

/// FSCTL_READ_USN_JOURNAL on a volume device handle: every reason, versions 2 and 3, and no wait
/// (no timeout, no bytes to wait for). The one place the control call is made.
std::uint32_t read_usn_records(HANDLE h, std::uint64_t journal_id, std::uint64_t start_usn,
                               std::span<std::byte> out, std::uint32_t& got) {
    ReadUsnJournalDataV1 in{static_cast<LONGLONG>(start_usn), 0xFFFFFFFF, 0, 0, 0, journal_id, 2, 3};
    DWORD bytes = 0;
    if (!::DeviceIoControl(h, FSCTL_READ_USN_JOURNAL, &in, sizeof in, out.data(),
                           static_cast<DWORD>(out.size()), &bytes, nullptr))
        return ::GetLastError();
    got = bytes;
    return 0;
}

NtfsVolume read_volume_raw(const std::string& volume) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    NtfsVolume out;
    DWORD err = 0;
    const FileHandle dev = open_volume_device(volume, err);
    if (!dev) {
        out.win_error = err;
        return out;
    }
    DWORD got = 0;

    const auto facts = query_volume_data(dev.get());
    if (!facts) {
        // A volume that is not NTFS is an answer (ntfs false), not an error.
        out.win_error = facts.error() == ERROR_INVALID_FUNCTION ? 0 : facts.error();
        return out;
    }
    out.ntfs = true;
    out.volume_serial = facts->serial;
    out.mft_valid_bytes = facts->mft_valid_bytes;
    out.bytes_per_file_record = facts->bytes_per_file_record;

    UsnJournalPosition journal;
    if (const std::uint32_t e = query_usn_journal(dev.get(), journal); e == 0) {
        out.journal_active = true;
        out.journal_id = journal.journal_id;
    } else if (e != ERROR_JOURNAL_NOT_ACTIVE && e != ERROR_JOURNAL_DELETE_IN_PROGRESS &&
               out.win_error == 0) {
        out.win_error = e;
    }

    // Storage facts: a device that will not answer leaves its field unknown, never guessed.
    const auto query = [&](STORAGE_PROPERTY_ID id, void* reply, DWORD size) {
        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = id;
        q.QueryType = PropertyStandardQuery;
        return ::DeviceIoControl(dev.get(), IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, reply,
                                 size, &got, nullptr) != 0;
    };
    DEVICE_SEEK_PENALTY_DESCRIPTOR seek{};
    if (query(StorageDeviceSeekPenaltyProperty, &seek, sizeof seek) && got >= sizeof seek)
        out.seek_penalty = seek.IncursSeekPenalty ? SeekPenalty::incurs : SeekPenalty::none;
    alignas(STORAGE_DEVICE_DESCRIPTOR) std::array<BYTE, 1024> device{};
    if (query(StorageDeviceProperty, device.data(), static_cast<DWORD>(device.size())) &&
        got >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
        out.bus_type = static_cast<std::uint32_t>(
            reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(device.data())->BusType);
    return out;
}

UsnEnumPage read_usn_enum_raw(const std::string& volume, std::uint64_t start_frn) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    UsnEnumPage out;
    DWORD err = 0;
    const FileHandle dev = open_volume_device(volume, err);
    if (!dev) {
        out.win_error = err;
        return out;
    }
    // The serial first, from the handle the page is read through: it names the volume this page
    // belongs to, and a volume that is not NTFS is refused here with its own code.
    const auto facts = query_volume_data(dev.get());
    if (!facts) {
        out.win_error = facts.error();
        return out;
    }
    out.volume_serial = facts->serial;
    std::vector<BYTE> buf(kUsnEnumBufferBytes);
    MftEnumDataV1 in{start_frn, 0, INT64_MAX, 2, 3}; // USN range everything, V2 to V3
    DWORD got = 0;
    if (!::DeviceIoControl(dev.get(), FSCTL_ENUM_USN_DATA, &in, sizeof in, buf.data(),
                           static_cast<DWORD>(buf.size()), &got, nullptr)) {
        const DWORD e = ::GetLastError();
        if (e == ERROR_HANDLE_EOF)
            out.end = true;
        else
            out.win_error = e;
        return out;
    }
    auto page = ntfs::parse_usn_enum_output(
        std::as_bytes(std::span{buf.data(), std::min<std::size_t>(got, buf.size())}));
    if (!page) {
        out.parse_error = page.error();
        // A caller that reads only win_error and end must not resume from next_frn 0.
        out.win_error = ERROR_INVALID_DATA;
        return out;
    }
    out.next_frn = page->next_frn;
    out.records = std::move(page->records);
    return out;
}

/// The volume-relative path of directory `frn` ("\dir\sub", "\" for the root); empty when the
/// open was refused, GetFinalPathNameByHandleW failed, the path is over kMaxPathUnits or it did
/// not fit the second try (never a real answer: a real one starts with a separator).
std::u16string parent_path(HANDLE hint, std::uint64_t frn) {
    DWORD err = 0;
    const FileHandle dir = open_by_id(hint, frn, err);
    if (!dir)
        return {};
    std::wstring buf(512, L'\0');
    for (int attempt = 0; attempt < 2; ++attempt) {
        const DWORD n = ::GetFinalPathNameByHandleW(dir.get(), buf.data(),
                                                    static_cast<DWORD>(buf.size()),
                                                    FILE_NAME_NORMALIZED | VOLUME_NAME_NONE);
        if (n == 0 || n > kMaxPathUnits)
            return {};
        if (n < buf.size()) // it fit: n units, no terminator counted
            return std::u16string(buf.begin(), buf.begin() + n); // per element: no aliasing cast
        buf.assign(std::size_t{n} + 1, L'\0'); // too small: n is the size needed
    }
    return {};
}

using ParentCache = std::unordered_map<std::uint64_t, std::u16string>;

/// Every name of one file. A link whose parent directory's open was refused, or whose path could
/// not be read, is dropped and marks the entry truncated: a path is never guessed. `stop_now` is
/// the call's time budget, asked between links (never before the first).
template <typename StopFn>
FileNameEntry resolve_one(const NtApi& nt, HANDLE hint, const NtfsFileId& id,
                          std::vector<BYTE>& buf, ParentCache& parents, StopFn stop_now) {
    FileNameEntry out;
    if (id.hi != 0) { // NTFS ids have a zero high half; the 128-bit open is not built
        out.win_error = kInvalidParameter;
        return out;
    }
    DWORD err = 0;
    const FileHandle file = open_by_id(hint, id.lo, err);
    if (!file) {
        out.win_error = err;
        return out;
    }
    IO_STATUS_BLOCK io{};
    const NTSTATUS st = nt.query(file.get(), &io, buf.data(), static_cast<ULONG>(buf.size()),
                                 kFileHardLinkInformation);
    // An overflow answers the links that fit, so the entry gets those names and `truncated`.
    if (st != 0 && st != kStatusBufferOverflow) {
        out.win_error = nt.to_dos(st);
        return out;
    }
    const std::size_t got = std::min<std::size_t>(io.Information, buf.size());
    const auto links = ntfs::parse_file_links_information(std::as_bytes(std::span{buf.data(), got}));
    if (!links) {
        out.win_error = ERROR_INVALID_DATA;
        return out;
    }
    out.truncated = links->truncated || st == kStatusBufferOverflow;
    detail::append_link_paths(
        links->links, id.lo, stop_now,
        [&](std::uint64_t parent_id) -> const std::u16string& {
            auto dir = parents.find(parent_id);
            if (dir == parents.end())
                dir = parents.emplace(parent_id, parent_path(hint, parent_id)).first;
            return dir->second;
        },
        out);
    return out;
}

FileNames read_names_raw(const std::string& volume, const std::vector<NtfsFileId>& ids,
                         std::chrono::steady_clock::time_point started,
                         std::chrono::milliseconds deadline) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    const NtApi* nt = nt_api();
    if (nt == nullptr)
        return detail::whole_call_failed(ids.size(), ERROR_CALL_NOT_IMPLEMENTED);
    DWORD err = 0;
    const FileHandle hint = open_volume_root(volume, err);
    if (!hint)
        return detail::whole_call_failed(ids.size(), err);
    // The serial, from the handle every by-id open below is made relative to.
    const auto facts = query_volume_data(hint.get());
    if (!facts)
        return detail::whole_call_failed(ids.size(), facts.error());
    std::vector<BYTE> buf(kNamesBufferBytes);
    ParentCache parents;
    const auto stop_now = [started, deadline] {
        return yuzu::shared::time_budget_spent(started, deadline, std::chrono::steady_clock::now());
    };
    FileNames out = detail::resolve_names(
        ids, stop_now,
        [&](const NtfsFileId& id) {
            return resolve_one(*nt, hint.get(), id, buf, parents, stop_now);
        },
        kMaxNamesResultBytes);
    out.volume_serial = facts->serial;
    return out;
}

UsnJournalPosition read_journal_position_raw(const std::string& volume) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    DWORD err = 0;
    const FileHandle dev = open_volume_device(volume, err);
    return journal_position_of([&](UsnJournalPosition& at) {
        return dev ? query_usn_journal(dev.get(), at) : static_cast<std::uint32_t>(err);
    });
}

UsnJournalBatch read_journal_batch_raw(const std::string& volume, std::uint64_t journal_id,
                                       std::uint64_t start_usn) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    DWORD err = 0;
    const FileHandle dev = open_volume_device(volume, err);
    return journal_batch_of(
        journal_id, start_usn,
        [&](UsnJournalPosition& at) {
            return dev ? query_usn_journal(dev.get(), at) : static_cast<std::uint32_t>(err);
        },
        [&](std::uint64_t id, std::uint64_t from, std::span<std::byte> out, std::uint32_t& got) {
            return read_usn_records(dev.get(), id, from, out, got);
        });
}

#else

constexpr std::uint32_t kNotImplemented = 120; // ERROR_CALL_NOT_IMPLEMENTED

NtfsVolume read_volume_raw(const std::string&) {
    NtfsVolume out;
    out.win_error = kNotImplemented; // no NTFS volume reads on this OS
    return out;
}

UsnEnumPage read_usn_enum_raw(const std::string&, std::uint64_t) {
    UsnEnumPage out;
    out.win_error = kNotImplemented;
    return out;
}

FileNames read_names_raw(const std::string&, const std::vector<NtfsFileId>& ids,
                         std::chrono::steady_clock::time_point, std::chrono::milliseconds) {
    return detail::whole_call_failed(ids.size(), kNotImplemented);
}

UsnJournalPosition read_journal_position_raw(const std::string&) {
    return journal_position_of([](UsnJournalPosition&) { return kNotImplemented; });
}

UsnJournalBatch read_journal_batch_raw(const std::string&, std::uint64_t journal_id,
                                       std::uint64_t start_usn) {
    return journal_batch_of(
        journal_id, start_usn, [](UsnJournalPosition&) { return kNotImplemented; },
        [](std::uint64_t, std::uint64_t, std::span<std::byte>, std::uint32_t&) {
            return kNotImplemented;
        });
}

#endif

/// The answer for a refused argument: Completed, win_error 87, no call (87 is not reserved to it).
template <typename Result> Result refused() {
    Result out;
    out.status = BoundedStatus::Completed;
    out.win_error = kInvalidParameter;
    return out;
}

/// The answer for a names call whose volume name or id count is refused, else nullopt. It is one
/// entry per id, so Completed keeps meaning "one entry per id" (the rule a caller indexes by). The
/// cost is about twice the caller's own id vector, which the in-process caller already holds, and
/// cannot be amplified from outside.
std::optional<FileNames> names_refusal(std::string_view volume,
                                       const std::vector<NtfsFileId>& ids) {
    if (ntfs::valid_volume_name(volume) && ids.size() <= kMaxFileNameIds)
        return std::nullopt;
    return detail::whole_call_failed(ids.size(), kInvalidParameter);
}

enum class JournalRead : unsigned { position, batch };

/// One journal read of each kind in flight PER VOLUME, so a parked read holds up no other volume, no
/// enumeration and no file search. nullptr when the slot could not be made (the read is Rejected).
SingleFlightSlot* journal_slot(JournalRead read, std::string_view volume) noexcept {
    const auto slot = bounded_run::contained_setup([&] {
        static auto* const slots = new ::yuzu::agent::detail::VolumeSlots{
            ::yuzu::agent::detail::kMaxVolumeSlots};
        return slots->get(static_cast<unsigned>(read), std::string(volume));
    });
    return slot.value_or(nullptr);
}

/// One journal read on its volume's slot. `make_work(volume)` builds the worker's own callable; a
/// setup that cannot be made (no slot, a copy that throws) answers Rejected.
template <typename Result, typename MakeWork>
Result journal_read(JournalRead read, const char* what, std::string_view volume,
                    std::chrono::milliseconds deadline, MakeWork make_work) {
    if (!ntfs::valid_volume_name(volume))
        return refused<Result>();
    SingleFlightSlot* const slot = journal_slot(read, volume);
    auto work = bounded_run::contained_setup([&] { return make_work(std::string(volume)); });
    if (slot == nullptr || !work)
        return Result{};
    return bounded_run::run_bounded_read<Result>(*slot, deadline, what, std::move(*work));
}

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

NtfsVolume read_ntfs_volume(std::string_view volume, std::chrono::milliseconds deadline) {
    if (!ntfs::valid_volume_name(volume))
        return refused<NtfsVolume>();
    return bounded_run::run_bounded_read<NtfsVolume>(
        g_volume_slot, deadline, "ntfs_volume",
        [vol = std::string(volume)] { return read_volume_raw(vol); });
}

UsnEnumPage read_usn_enum_page(std::string_view volume, std::uint64_t start_frn,
                               std::chrono::milliseconds deadline) {
    if (!ntfs::valid_volume_name(volume))
        return refused<UsnEnumPage>();
    return bounded_run::run_bounded_read<UsnEnumPage>(
        g_usn_slot, deadline, "ntfs_usn_enum",
        [vol = std::string(volume), start_frn] { return read_usn_enum_raw(vol, start_frn); });
}

FileNames read_file_names_by_id(std::string_view volume, const std::vector<NtfsFileId>& ids,
                                std::chrono::milliseconds deadline) {
    if (auto refusal = names_refusal(volume, ids))
        return std::move(*refusal);
    // Read here, before the driver and its slot wait, so the names budget counts that wait
    // (ADR-3008 D2). The lexical gate pins this statement's place and its hand-off to the worker.
    const auto started = std::chrono::steady_clock::now();
    return bounded_run::run_bounded_read<FileNames>(
        g_names_slot, deadline, "ntfs_file_names",
        [vol = std::string(volume), copy = ids, started, deadline] {
            return read_names_raw(vol, copy, started, deadline);
        });
}

UsnJournalPosition read_usn_journal_position(std::string_view volume,
                                             std::chrono::milliseconds deadline) {
    return journal_read<UsnJournalPosition>(
        JournalRead::position, "ntfs_usn_position", volume, deadline, [](std::string vol) {
            return [vol = std::move(vol)] { return read_journal_position_raw(vol); };
        });
}

UsnJournalPosition read_usn_journal_position_for_test(
    std::string_view volume, std::chrono::milliseconds deadline,
    const std::function<std::uint32_t(const std::string&, UsnJournalPosition&)>& query) {
    return journal_read<UsnJournalPosition>(
        JournalRead::position, "ntfs_usn_position", volume, deadline, [&](std::string vol) {
            return [owned = query, vol = std::move(vol)] {
                return journal_position_of(
                    [&](UsnJournalPosition& at) { return owned(vol, at); });
            };
        });
}

UsnJournalBatch read_usn_journal(std::string_view volume, std::uint64_t journal_id,
                                 std::uint64_t start_usn, std::chrono::milliseconds deadline) {
    return journal_read<UsnJournalBatch>(
        JournalRead::batch, "ntfs_usn_journal", volume, deadline,
        [journal_id, start_usn](std::string vol) {
            return [vol = std::move(vol), journal_id, start_usn] {
                return read_journal_batch_raw(vol, journal_id, start_usn);
            };
        });
}

UsnJournalBatch read_usn_journal_for_test(
    std::string_view volume, std::uint64_t journal_id, std::uint64_t start_usn,
    std::chrono::milliseconds deadline,
    const std::function<std::uint32_t(const std::string&, UsnJournalPosition&)>& query,
    const std::function<std::uint32_t(std::uint64_t, std::uint64_t, std::span<std::byte>,
                                      std::uint32_t&)>& read) {
    return journal_read<UsnJournalBatch>(
        JournalRead::batch, "ntfs_usn_journal", volume, deadline, [&](std::string vol) {
            return [vol = std::move(vol), journal_id, start_usn, q = query, r = read] {
                return journal_batch_of(
                    journal_id, start_usn,
                    [&](UsnJournalPosition& at) { return q(vol, at); }, r);
            };
        });
}

NtfsVolume read_ntfs_volume_for_test(std::string_view volume, std::chrono::milliseconds deadline,
                                     const std::function<NtfsVolume(const std::string&)>& reader) {
    if (!ntfs::valid_volume_name(volume))
        return refused<NtfsVolume>();
    // An init-capture, so the copy the worker owns is not const (the lambda stays nothrow movable).
    return bounded_run::run_bounded_read<NtfsVolume>(
        g_volume_slot, deadline, "ntfs_volume",
        [owned = reader, vol = std::string(volume)] { return owned(vol); });
}

UsnEnumPage read_usn_enum_page_for_test(
    std::string_view volume, std::uint64_t start_frn, std::chrono::milliseconds deadline,
    const std::function<UsnEnumPage(const std::string&, std::uint64_t)>& reader) {
    if (!ntfs::valid_volume_name(volume))
        return refused<UsnEnumPage>();
    return bounded_run::run_bounded_read<UsnEnumPage>(
        g_usn_slot, deadline, "ntfs_usn_enum",
        [owned = reader, vol = std::string(volume), start_frn] { return owned(vol, start_frn); });
}

FileNames read_file_names_by_id_for_test(
    std::string_view volume, const std::vector<NtfsFileId>& ids, std::chrono::milliseconds deadline,
    const std::function<FileNames(const std::string&, const std::vector<NtfsFileId>&)>& reader) {
    if (auto refusal = names_refusal(volume, ids))
        return std::move(*refusal);
    return bounded_run::run_bounded_read<FileNames>(
        g_names_slot, deadline, "ntfs_file_names",
        [owned = reader, vol = std::string(volume), copy = ids] { return owned(vol, copy); });
}

} // namespace yuzu::agent::win
