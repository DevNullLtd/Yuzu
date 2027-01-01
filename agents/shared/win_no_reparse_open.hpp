// win_no_reparse_open.hpp -- open ONE local-drive file or directory with no reparse point
// followed anywhere below the drive root, in a single kernel name resolution.
//
// WHY. A path-resolving open (CreateFileW on `X:\a\b\file`) follows a reparse point in any
// ancestor directory, and a separate attribute check of each ancestor first leaves a window in
// which a writer of a user-writable ancestor can swap a junction or symlink in (for a junction
// to a UNC path, the open would then connect outbound with the caller's identity). This header
// closes the window instead of narrowing it.
//
// MECHANISM (binding; the shape of agents/core/src/confined_fs_win.cpp and of echo's
// open_local_image_no_reparse):
//   1. The ONE path-resolving open is `CreateFileW(L"X:\\")` on the volume root. A volume root is
//      never an NTFS reparse point; the handle is checked to be a directory and not a reparse point.
//   2. `NtCreateFile` with OBJECT_ATTRIBUTES.RootDirectory = that handle and ObjectName = the
//      relative remainder, with OBJ_DONT_REPARSE. The kernel resolves every component below the
//      root inside that one call and answers STATUS_REPARSE_POINT_ENCOUNTERED the moment any
//      component is a reparse point, before it is followed, so there is no user-mode window and no
//      outbound connection. The root is opened as a handle first because `\??\X:` is itself an
//      object-manager symbolic link that OBJ_DONT_REPARSE would refuse.
//   3. FILE_OPEN_REPARSE_POINT also opens a leaf reparse point as itself (never its target); the
//      caller's by-handle checks refuse it.
//
// FAIL CLOSED. Never a path-based fallback: a missing `NtCreateFile` symbol, a build that rejects
// OBJ_DONT_REPARSE (STATUS_INVALID_PARAMETER), or any other failure is a refusal.
// `drive_relative_name` refuses the spellings `NtCreateFile` would resolve differently from
// CreateFileW (see below), so such a name reads as refused, never as a false "absent". A root-level
// DOS device name (`X:\NUL`) passes the lexical filter by design: the open answers not-found, and a
// device handle would fail the caller's by-handle disk-type check.
//
// STATUS MAPPING: ok (handle owned), absent (object name or path not found), unsupported (no
// NtCreateFile, or STATUS_INVALID_PARAMETER), refused (everything else: a reparse point
// encountered, access denied, a bad name, a root that cannot be verified).
//
// RELATIVE TO A HELD DIRECTORY. `open_in_dir` is step 2 of the mechanism alone, from a directory
// handle the caller already holds, with a disposition the caller chooses, so it can create; the name
// is ONE component. `rename_in_dir` renames an open file to a name in that same directory, replacing
// what is there, by handle. No path is resolved by either.
//
// The header never logs (agents/shared headers do not pull spdlog into consumers); a consumer
// that wants the `unsupported` cause in its log reads the status.
//
// FOUR OPENS, ONE MECHANISM. `open_file_no_reparse` opens a regular file for reading (the read
// primitive behind the runtimes plugin's JVM `release` read); `open_dir_no_reparse` opens a
// directory below a drive root for listing (the components and certificates Windows legs);
// `open_file_for_delete_no_reparse` opens a file asking DELETE and nothing else (the agent's
// KvStore, to move a store aside that the agent account has no entry on). Those three are one call
// to `no_reparse_detail::open_below_root`, which holds the `drive_relative_name` filter, the root
// handle, the OBJ_DONT_REPARSE NtCreateFile call and the status mapping; each open chooses only the
// access mask, the share mask and the create options (FILE_OPEN_REPARSE_POINT in all three). The
// directory open adds one by-handle check of its own (below) because a leaf reparse point is opened
// as itself, not followed. The fourth, `open_drive_root_no_reparse`, returns step 1 of the mechanism
// on its own: the verified root handle, so a bare drive root can be listed. Its answer is `ok` or
// `refused` only, and its CreateFileW has no deadline.
//
// The Windows body is `#ifdef _WIN32`; `drive_relative_name` and `root_attributes_accepted` are pure and above the
// guard, and `is_drive_letter` is pure in win_drive_letter.hpp, so every OS tests them.
#pragma once

#include <win_drive_letter.hpp> // yuzu::win::is_drive_letter

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace yuzu::win {

/// The check on the bare root's own handle: the attribute query succeeded, the handle is a directory
/// (0x10, FILE_ATTRIBUTE_DIRECTORY) and not a reparse point (0x400, FILE_ATTRIBUTE_REPARSE_POINT).
/// Pure, so every OS tests all three refusals; the Windows block static_asserts both values against
/// the SDK. `open_volume_root` makes its three checks through this one call.
[[nodiscard]] constexpr bool root_attributes_accepted(bool query_ok, std::uint32_t attributes) noexcept {
    return query_ok && (attributes & 0x10u) != 0 && (attributes & 0x400u) == 0;
}

/// `X:\a\b\file` (or `X:/a/b/file`) -> `a\b\file`. Pure and lexical. nullopt (refuse) for anything
/// the NT open would treat differently from CreateFileW: a name that is not `<drive letter>:` plus a
/// separator (a UNC or relative name, a bare root), an empty segment, a `.` or `..` segment, a
/// component ending in '.' or ' ' (the Win32 layer strips those, the NT open does not), an
/// embedded NUL.
[[nodiscard]] inline std::optional<std::wstring> drive_relative_name(const std::wstring& path) {
    if (path.size() < 4 || path[1] != L':' || (path[2] != L'\\' && path[2] != L'/'))
        return std::nullopt;
    if (!is_drive_letter(path[0]))
        return std::nullopt;
    std::wstring out;
    out.reserve(path.size() - 3);
    std::size_t start = 3;
    while (true) {
        const std::size_t sep = path.find_first_of(L"\\/", start);
        const std::wstring seg =
            path.substr(start, sep == std::wstring::npos ? std::wstring::npos : sep - start);
        if (seg.empty() || seg == L"." || seg == L".." || seg.back() == L'.' ||
            seg.back() == L' ' || seg.find(L'\0') != std::wstring::npos)
            return std::nullopt;
        if (!out.empty())
            out += L'\\';
        out += seg;
        if (sep == std::wstring::npos)
            break;
        start = sep + 1;
    }
    return out;
}

} // namespace yuzu::win

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <winternl.h> // UNICODE_STRING, OBJECT_ATTRIBUTES, IO_STATUS_BLOCK, NTSTATUS (after windows.h)

#include <cstring>
#include <limits>
#include <new>
#include <string_view>
#include <vector>

namespace yuzu::win {

static_assert(0x10u == FILE_ATTRIBUTE_DIRECTORY, "root_attributes_accepted names FILE_ATTRIBUTE_DIRECTORY");
static_assert(0x400u == FILE_ATTRIBUTE_REPARSE_POINT,
              "root_attributes_accepted names FILE_ATTRIBUTE_REPARSE_POINT");

/// Owns one HANDLE; closed in the destructor. Move-only.
class NoReparseHandle {
public:
    NoReparseHandle() = default;
    explicit NoReparseHandle(HANDLE h) noexcept : h_(h) {}
    NoReparseHandle(const NoReparseHandle&) = delete;
    NoReparseHandle& operator=(const NoReparseHandle&) = delete;
    NoReparseHandle(NoReparseHandle&& o) noexcept : h_(o.h_) { o.h_ = INVALID_HANDLE_VALUE; }
    NoReparseHandle& operator=(NoReparseHandle&& o) noexcept {
        if (this != &o) {
            reset();
            h_ = o.h_;
            o.h_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }
    ~NoReparseHandle() { reset(); }
    [[nodiscard]] HANDLE get() const noexcept { return h_; }

private:
    void reset() noexcept {
        if (h_ != INVALID_HANDLE_VALUE && h_ != nullptr)
            CloseHandle(h_);
        h_ = INVALID_HANDLE_VALUE;
    }
    HANDLE h_{INVALID_HANDLE_VALUE};
};

enum class NoReparseOpen { ok, absent, refused, unsupported };

struct NoReparseOpenResult {
    NoReparseOpen status{NoReparseOpen::refused};
    NoReparseHandle file; ///< valid only when status == ok
    /// NtCreateFile's return value; stays 0 when the call was not made. 0 is also STATUS_SUCCESS:
    /// the directory open's by-handle refusal leaves `status == refused` with a success value
    /// here. Among the failures that `status` folds into `refused`, it tells STATUS_ACCESS_DENIED
    /// apart from STATUS_REPARSE_POINT_ENCOUNTERED.
    NTSTATUS nt_status{0};
};

namespace no_reparse_detail {

using NtCreateFileFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                                         PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

// Resolved once (thread-safe init). null = the module or symbol is missing.
inline NtCreateFileFn resolve_ntcreatefile() {
    static const NtCreateFileFn resolved = []() -> NtCreateFileFn {
        const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll == nullptr)
            return nullptr;
        return reinterpret_cast<NtCreateFileFn>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "NtCreateFile")));
    }();
    return resolved;
}

// Local NT values: <winternl.h> does not export them reliably and <ntstatus.h> collides with
// <winnt.h>'s STATUS_* macros (confined_fs_win.cpp banner).
constexpr ULONG kObjCaseInsensitive = 0x00000040UL;
constexpr ULONG kObjDontReparse = 0x00001000UL;
constexpr ULONG kFileOpen = 0x00000001UL;
constexpr ULONG kFileNonDirectoryFile = 0x00000040UL;
constexpr ULONG kFileOpenReparsePoint = 0x00200000UL;
constexpr ULONG kFileDirectoryFile = 0x00000001UL;
constexpr ULONG kFileSynchronousIoNonalert = 0x00000020UL;
constexpr ULONG kFileCreate = 0x00000002UL;
constexpr NTSTATUS kStatusNotSupported = static_cast<NTSTATUS>(0xC00000BBL);
constexpr NTSTATUS kStatusInvalidInfoClass = static_cast<NTSTATUS>(0xC0000003L);
constexpr DWORD kFileTraverse = 0x00000020UL;
constexpr NTSTATUS kStatusObjectNameNotFound = static_cast<NTSTATUS>(0xC0000034L);
constexpr NTSTATUS kStatusObjectPathNotFound = static_cast<NTSTATUS>(0xC000003AL);
constexpr NTSTATUS kStatusInvalidParameter = static_cast<NTSTATUS>(0xC000000DL);

/// Open `X:\` as a verified directory handle (not a reparse point). The traverse right is asked
/// for because NT relative-name resolution traverse-checks the root handle, then retried once
/// without it for a root whose ACL grants listing but not traverse (confined_fs_win.cpp open_root).
inline NoReparseHandle open_volume_root(wchar_t drive_letter) {
    const wchar_t root[] = {drive_letter, L':', L'\\', L'\0'};
    HANDLE raw = CreateFileW(root, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | kFileTraverse,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                             OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED) {
        raw = CreateFileW(root, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                          nullptr);
    }
    NoReparseHandle owned(raw); // owned from this statement on
    if (owned.get() == INVALID_HANDLE_VALUE)
        return {};
    BY_HANDLE_FILE_INFORMATION info{};
    // The query runs in its own statement: the attribute word is read only after the call has filled `info`
    // (C++ leaves the evaluation order of function arguments unspecified, and MSVC evaluates them right to left).
    const bool queried = GetFileInformationByHandle(owned.get(), &info) != 0;
    if (!root_attributes_accepted(queried, info.dwFileAttributes))
        return {};
    return owned;
}

/// The one NtCreateFile call: `relative` resolved from the held directory `root` with
/// OBJ_DONT_REPARSE. `access`, `share_access`, `disposition` and `create_options` are NtCreateFile's.
/// The status mapping is the file banner's.
[[nodiscard]] inline NoReparseOpenResult
open_relative(HANDLE root, const std::wstring& relative, ACCESS_MASK access, ULONG share_access,
              ULONG disposition, ULONG create_options, PSECURITY_DESCRIPTOR security = nullptr) {
    NoReparseOpenResult result;

    const NtCreateFileFn nt_create_file = resolve_ntcreatefile();
    if (nt_create_file == nullptr) {
        result.status = NoReparseOpen::unsupported;
        return result;
    }

    // UNICODE_STRING::Length is a USHORT byte count.
    const std::size_t bytes = relative.size() * sizeof(wchar_t);
    if (bytes > (std::numeric_limits<USHORT>::max)())
        return result;

    UNICODE_STRING name{};
    name.Length = static_cast<USHORT>(bytes);
    name.MaximumLength = name.Length;
    // const_cast proof (confined_fs_win.cpp make_unicode_string): as OBJECT_ATTRIBUTES::ObjectName
    // the Buffer is an INPUT NtCreateFile never writes through; it BORROWS `relative`, which
    // outlives the call below.
    name.Buffer = const_cast<PWSTR>(relative.c_str());

    OBJECT_ATTRIBUTES attrs{};
    attrs.Length = sizeof(attrs);
    attrs.RootDirectory = root;
    attrs.ObjectName = &name;
    attrs.Attributes = kObjCaseInsensitive | kObjDontReparse;
    attrs.SecurityDescriptor = security; // used by a create only

    HANDLE raw = INVALID_HANDLE_VALUE;
    IO_STATUS_BLOCK iosb{};
    const NTSTATUS status = nt_create_file(&raw, access, &attrs, &iosb, /*AllocationSize=*/nullptr,
                                           /*FileAttributes=*/0, share_access, disposition,
                                           create_options, /*EaBuffer=*/nullptr, /*EaLength=*/0);
    result.nt_status = status;
    if (status >= 0) {
        result.file = NoReparseHandle(raw); // owned at the statement it is produced
        result.status = NoReparseOpen::ok;
    } else if (status == kStatusObjectNameNotFound || status == kStatusObjectPathNotFound) {
        result.status = NoReparseOpen::absent;
    } else if (status == kStatusInvalidParameter) {
        result.status = NoReparseOpen::unsupported;
    } // else refused (STATUS_REPARSE_POINT_ENCOUNTERED, access denied, ...)
    return result;
}

/// The one open behind open_file_no_reparse, open_dir_no_reparse and open_file_for_delete_no_reparse:
/// `path` (`X:\...` or `X:/...`) is resolved relative to the verified volume-root handle. `access`,
/// `share_access` and `create_options` are NtCreateFile's DesiredAccess, ShareAccess and
/// CreateOptions; the disposition is always FILE_OPEN, so nothing is ever created.
[[nodiscard]] inline NoReparseOpenResult open_below_root(const std::wstring& path,
                                                         ACCESS_MASK access, ULONG share_access,
                                                         ULONG create_options) {
    const auto relative = drive_relative_name(path);
    if (!relative)
        return {}; // refused: a name the NT open would resolve differently
    const NoReparseHandle root = open_volume_root(path[0]);
    if (root.get() == INVALID_HANDLE_VALUE)
        return {};
    return open_relative(root.get(), *relative, access, share_access, kFileOpen, create_options);
}

} // namespace no_reparse_detail

/// Open `path` (`X:\...` or `X:/...`) for reading with no reparse point followed below the drive
/// root. See the file banner for the mechanism and the status mapping. `share_access` is the
/// NtCreateFile ShareAccess mask (FILE_SHARE_*); the default lets other writers, renamers and
/// deleters proceed while the handle is held, and a caller that holds the handle to pin the file
/// passes FILE_SHARE_READ so a rename, delete or rewrite of it fails while the handle is open.
/// `desired_access` is the NtCreateFile access mask: the default is the read the file open has always
/// asked for; a caller that must look at a file's attributes before it asks for any data right passes
/// FILE_READ_ATTRIBUTES (the handle can then neither read nor recall the file). SYNCHRONIZE is always added to
/// the mask: the open asks for synchronous I/O (FILE_SYNCHRONOUS_IO_NONALERT), which the kernel refuses without
/// it (STATUS_INVALID_PARAMETER, `unsupported`).
[[nodiscard]] inline NoReparseOpenResult
open_file_no_reparse(const std::wstring& path,
                     ULONG share_access = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     ACCESS_MASK desired_access = FILE_GENERIC_READ) {
    using namespace no_reparse_detail;
    return open_below_root(path, desired_access | SYNCHRONIZE, share_access,
                           kFileNonDirectoryFile | kFileSynchronousIoNonalert |
                               kFileOpenReparsePoint);
}

/// Open the directory `path` (`X:\...` or `X:/...`; a bare drive root is `open_drive_root_no_reparse`'s)
/// for listing with no reparse point followed below the drive root: the file open's mechanism with
/// FILE_DIRECTORY_FILE and list access. The status mapping is the file open's. One more refusal: a leaf that is a
/// reparse point is opened as itself (FILE_OPEN_REPARSE_POINT, never its target), so the handle's own
/// attributes are read before it is returned and a reparse point, or anything that is not a
/// directory, is `refused` with the handle closed. The returned handle is synchronous: list it with
/// GetFileInformationByHandleEx(FileIdBothDirectoryInfo).
[[nodiscard]] inline NoReparseOpenResult open_dir_no_reparse(const std::wstring& path) {
    using namespace no_reparse_detail;
    NoReparseOpenResult result =
        open_below_root(path, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        kFileDirectoryFile | kFileSynchronousIoNonalert | kFileOpenReparsePoint);
    if (result.status != NoReparseOpen::ok)
        return result;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(result.file.get(), &info) ||
        !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        // A leaf reparse point opened as itself, or not a directory.
        result.file = NoReparseHandle{}; // closed here
        result.status = NoReparseOpen::refused;
    }
    return result;
}

/// Open the bare root `X:\` of a volume as a directory handle for listing: step 1 of the mechanism,
/// returned on its own. The handle is the one `no_reparse_detail::open_volume_root` makes: the traverse
/// right first, retried once without it, and checked by its own attributes to be a directory and not
/// a reparse point. `ok` carries the owned handle; every other answer is `refused` with no handle and
/// `nt_status` 0: a character that is not a drive letter (no OS call is made), no such volume, access
/// denied, a root that is a reparse point or not a directory. It never answers `absent` or
/// `unsupported`. The handle is synchronous with list access: list it with
/// GetFileInformationByHandleEx(FileIdBothDirectoryInfo). No name below the drive letter is resolved.
/// The caller asks the drive type first (fs_walk_win.hpp does, before every open), and the CreateFileW
/// has no deadline of its own.
[[nodiscard]] inline NoReparseOpenResult open_drive_root_no_reparse(wchar_t drive_letter) {
    NoReparseOpenResult result; // refused, no handle, nt_status 0
    if (!is_drive_letter(drive_letter))
        return result;
    result.file = no_reparse_detail::open_volume_root(drive_letter);
    if (result.file.get() != INVALID_HANDLE_VALUE)
        result.status = NoReparseOpen::ok;
    return result;
}

/// Open the file `path` (`X:\...` or `X:/...`) asking DELETE and nothing else, with no reparse
/// point followed below the drive root: the file open's mechanism with a DELETE-only access mask.
/// It is for renaming or deleting a file whose DACL has no entry for the caller. Of the rights an
/// open can ask, only DELETE and FILE_READ_ATTRIBUTES can come from the parent directory
/// (delete-child), and CreateFileW adds SYNCHRONIZE to every request, which the directory cannot
/// grant. Measured on a Windows host: on such a file an ordinary CreateFileW(DELETE) and
/// MoveFileExW answered error 5, while this open succeeded and SetFileInformationByHandle
/// (FileRenameInfo) then renamed the file.
/// The handle is NOT synchronous and carries no right but DELETE: it is good for
/// SetFileInformationByHandle rename or disposition calls and nothing else. A leaf reparse point is
/// opened as itself and this handle cannot be used to tell, so the caller checks the name first; a
/// rename or delete through it acts on the link, never its target. ShareAccess is all three
/// FILE_SHARE_* bits. The status mapping is the file open's.
[[nodiscard]] inline NoReparseOpenResult open_file_for_delete_no_reparse(const std::wstring& path) {
    using namespace no_reparse_detail;
    // No SYNCHRONIZE, and so no kFileSynchronousIoNonalert (which would need it).
    return open_below_root(path, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           kFileNonDirectoryFile | kFileOpenReparsePoint);
}

/// Open the file at the absolute NT name `name` (`\Device\HarddiskVolume3\...`, as the kernel names
/// a mapping) for its attributes only, with no reparse point followed anywhere in the name (a leaf
/// reparse point opens as itself). The handle can read no byte of the file, recall none of it and
/// refuse no other program a read, write, rename or delete. The caller says which device names it
/// may pass; a name that does not start with `\` is `refused` with no call made. The status mapping
/// is the file open's.
[[nodiscard]] inline NoReparseOpenResult open_nt_name_for_attributes(const std::wstring& name) {
    using namespace no_reparse_detail;
    if (name.empty() || name.front() != L'\\')
        return {};
    return open_relative(nullptr, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, kFileOpen,
                         kFileNonDirectoryFile | kFileSynchronousIoNonalert | kFileOpenReparsePoint);
}

/// ONE component to create or open inside a held directory: no separator, no stream colon, no
/// embedded NUL, not `.` or `..`, no trailing '.' or ' ' (the Win32 layer strips those, the NT open
/// does not).
[[nodiscard]] inline bool is_single_name(const std::wstring& name) noexcept {
    return !name.empty() && name.back() != L'.' && name.back() != L' ' &&
           name.find_first_of(std::wstring_view(L"\\/:\0", 4)) == std::wstring::npos;
}

/// Open or create (`disposition`: kFileOpen, kFileCreate) the single name `leaf` inside the held
/// directory `dir`, no reparse point followed. A leaf reparse point opens as itself when
/// `create_options` has FILE_OPEN_REPARSE_POINT. A name that is not one component is `refused`.
[[nodiscard]] inline NoReparseOpenResult
open_in_dir(HANDLE dir, const std::wstring& leaf, ACCESS_MASK access, ULONG share_access,
            ULONG disposition, ULONG create_options, PSECURITY_DESCRIPTOR security = nullptr) {
    if (!is_single_name(leaf))
        return {};
    return no_reparse_detail::open_relative(dir, leaf, access, share_access, disposition,
                                            create_options, security);
}

/// Rename the open `file` (DELETE access) to `leaf` inside the held directory `dir`, replacing a
/// file already there. POSIX semantics first, so a reader holding the old file keeps it; a volume
/// that has none (FAT, exFAT) gets the plain replace. Returns NtSetInformationFile's status.
[[nodiscard]] inline NTSTATUS rename_in_dir(HANDLE file, HANDLE dir, const std::wstring& leaf) {
    using namespace no_reparse_detail;
    using SetFn = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, int);
    static const SetFn set = []() -> SetFn {
        const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll == nullptr ? nullptr
                                : reinterpret_cast<SetFn>(reinterpret_cast<void*>(
                                      GetProcAddress(ntdll, "NtSetInformationFile")));
    }();
    if (set == nullptr || !is_single_name(leaf))
        return kStatusNotSupported;
    // FILE_RENAME_INFORMATION has FILE_RENAME_INFO's layout: flags, root, length in bytes, name.
    const std::size_t name_bytes = leaf.size() * sizeof(wchar_t);
    // The buffer comes from operator new, so it is aligned for any type no stricter than the default new
    // alignment, and FILE_RENAME_INFO is an implicit-lifetime aggregate: the vector's storage holds one.
    static_assert(alignof(FILE_RENAME_INFO) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__);
    std::vector<std::byte> buf(sizeof(FILE_RENAME_INFO) + name_bytes);
    auto* info = std::launder(reinterpret_cast<FILE_RENAME_INFO*>(buf.data()));
    info->RootDirectory = dir;
    info->FileNameLength = static_cast<DWORD>(name_bytes);
    std::memcpy(info->FileName, leaf.data(), name_bytes);
    constexpr int kRenameInformation = 10, kRenameInformationEx = 65;
    constexpr DWORD kReplaceIfExists = 0x1, kPosixSemantics = 0x2;
    IO_STATUS_BLOCK iosb{};
    info->Flags = kReplaceIfExists | kPosixSemantics;
    const NTSTATUS status =
        set(file, &iosb, buf.data(), static_cast<ULONG>(buf.size()), kRenameInformationEx);
    if (status != kStatusInvalidParameter && status != kStatusNotSupported &&
        status != kStatusInvalidInfoClass)
        return status;
    info->Flags = 0;
    info->ReplaceIfExists = TRUE;
    return set(file, &iosb, buf.data(), static_cast<ULONG>(buf.size()), kRenameInformation);
}

} // namespace yuzu::win

#endif // _WIN32
