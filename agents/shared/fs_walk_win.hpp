/**
 * fs_walk_win.hpp -- the Windows no-reparse leg of the filesystem seam (FsOps in fs_walk.hpp): the shared
 * Windows leg, beside fs_walk_posix.hpp. The components, certificates and files plugins
 * list through its WinDirLeg (one per volume, over agent-core confined_fs; `ReparseDirs` is the one policy
 * a consumer chooses: refuse every reparse point, or list a populated cloud folder). Reading file content
 * is the second half of this header, through a handle it opened and checked.
 *
 * PURE ABOVE THE GUARD, so every OS tests it: no Windows header, no I/O. Everything below `#if
 * defined(_WIN32)` is a thin shell that feeds the pure functions what the OS answers (a drive type, one
 * batch of directory records, one ReadFile) and holds the handles. No consumer logic lives here: which roots
 * to walk, which directories to exclude and what a component is stay with the caller.
 *
 * NAMES ARE LOSSLESS. The walk holds paths as `/`-joined strings, and a Windows file name is any
 * sequence of 16-bit units, including an unpaired surrogate that no UTF-8 string can carry. A lossy
 * conversion (an unpaired surrogate becomes U+FFFD, as yuzu::win::from_wide does) could make the walk
 * open a different file from the one it listed, one whose name really holds U+FFFD. The leg therefore
 * uses WTF-8: UTF-8, with an unpaired surrogate written as its own three-byte sequence, so the
 * listed name and the opened name are the same units. The row writer maps any byte that is not
 * well-formed UTF-8 to `?` (wire_field), so such a name never reaches a row as anything but `?`.
 *
 * Read-only: no write, no subprocess, no network, no environment variable. Wide APIs only.
 *
 * NO REPARSE POINT IS FOLLOWED AT ANY COMPONENT. The Program Files trees are writable by installers
 * and, below an application's own directory, often by non-administrators, and the agent reads them as
 * a privileged account, so a junction or symbolic link planted anywhere on a path would make the agent
 * read what the planter cannot, or (for a junction to a UNC path) connect outbound with its identity.
 * Every directory is therefore opened by WinDirLeg relative to a handle it already holds: the volume root
 * by confined_fs::open_root, each hop below it by confined_fs::open_dir_at under the consumer's ReparseDirs
 * policy (`refuse` admits no reparse point at any hop). There is no path-based fallback and no
 * check-then-open window, and a directory swapped for a junction after it was listed is the held handle's
 * directory, never the junction's; a leg opened afterwards refuses the junction. Every file below a volume
 * root is opened relative to that root in ONE kernel name resolution that refuses a reparse point at any
 * component (yuzu::win::open_file_no_reparse, agents/shared/win_no_reparse_open.hpp). An entry whose own
 * attributes carry FILE_ATTRIBUTE_REPARSE_POINT is typed `link` (counted by the walk) and never opened under
 * `refuse`, whatever kind of reparse point it is; a leg that admits populated cloud folders reads the tag
 * to tell one from a link. A file is read through the handle that was opened and checked, never by path again.
 *
 * ONE LEG PER VOLUME (WinVolumeLegs). A drive letter's leg holds the handles of the current path (at most
 * kMaxPositionDepth + 1) and answers every listing, page and root check of that drive from them, behind the
 * volume's lock. A bare drive root (`X:/`, is_drive_root_walk_path) is the root handle the leg opened, frame 0
 * of its stack, checked to be a directory and not a reparse point by open_root. A file open refuses a root:
 * a root is never a file, and the typing read answers `refused` for it.
 *
 * VOLUMES. Only DRIVE_FIXED volumes are walked. At planning a root on a mapped network drive, a removable,
 * optical or RAM drive is dropped and counted (roots_network_skipped, informational), a root whose drive type
 * cannot be told is dropped and constrains the answer (mount_table_unreadable), and so does a known-folder path
 * that names no walkable directory; a UNC path is counted like a network drive. The drive type is asked when a
 * volume's leg tries to open its root (anything but DriveClass::fixed refuses every call of that leg) and again before
 * every file open (volume_is_fixed; the content open asks it once, for its two opens), because a drive letter
 * can be re-pointed inside the scan window: a drive that has stopped being fixed is a refused open, which the walk
 * reports as dir_unreadable or a changed archive, never as an empty directory. A directory is listed from the
 * root the leg holds, so a re-pointed letter cannot move a listing already open.
 * Nothing below a root can leave its volume, because a volume mount point is a reparse point.
 *
 * RESIDUALS, stated plainly:
 *  - NtCreateFile, CreateFileW (the root open), GetFileInformationByHandleEx and ReadFile carry no deadline of
 *    their own. The 45 s wall budget in WalkLimits is checked between directories and between files; it is
 *    NOT a hard bound on one call, and a dead fixed volume can park a call, as it can for the runtimes
 *    plugin's read of the same primitive.
 *  - A file the OS stores behind a reparse point (a cloud placeholder, a file compressed with the
 *    Windows Overlay Filter) is counted as a link and not read: the leg never opens a reparse point to
 *    find out what it is.
 *  - A directory or file named with a trailing '.' or ' ' is listed: each hop is opened by its NT name relative to
 *    the handle of its parent, which no Win32 path layer rewrites. A content read of such a file goes through the
 *    no-reparse path open, which refuses a segment ending in '.' or ' ' (the Win32 layer would strip it), so
 *    the read answers `refused`, never `not_found`.
 *  - last-write time is compared at 100 ns resolution on the same handle, but a writer that rewrites
 *    a file and restores its size and time cannot be told from no change (the POSIX leg's residual).
 *  - A directory cannot be renamed while the leg holds a handle to a directory below it (a leg case pins it). What the
 *    leg holds: the directories of the current path, each released when a later call moves off that path (acquire
 *    closes the frames that leave it); the walk root (frame 0), until the leg is destroyed; and the directory of a
 *    pass the stop hook cut (KeptScan), until that pass is continued or dropped. Every directory is opened relative to
 *    the handle of its parent, so these handles are the leg's confinement and are not released to free a rename.
 *  - Every listing and page reports the identity of the held handle (ListResult::dev, file_id and birth): the
 *    64-bit volume serial, the file id and the creation stamp. The device of a file's stamp (content_stamp) is the
 *    same value, from the one `win_detail::device_of`, so a stamp and the listing of its directory name one volume
 *    in one spelling. Listing ids are stable on NTFS only, decided by the
 *    filesystem's name (read from the volume root's handle unless the caller names it); a volume that keeps no
 *    stable id, or whose name the OS does not answer, reports file_id 0, and the walker then never pages that
 *    directory (PAGED DIRECTORIES on walk_ordered, fs_walk.hpp).
 *
 * THE CONTENT OPEN (open_for_content), for the bounded content reader (fs_read.hpp). The reader never
 * hands a file a data right until the file has shown it is a plain local file:
 *   1. a path that names a data stream (a ':' after the drive designator) is `invalid`; any other path that is
 *      not a walk path is `refused`; a volume that is not a fixed local disk is mount_refused (asked once, for
 *      both opens);
 *   2. an ATTRIBUTE-ONLY handle (FILE_READ_ATTRIBUTES | SYNCHRONIZE, no data right) is opened, its attributes
 *      are read and content_read_refusal decides them, and GetFileType must say a disk; any refusal returns
 *      here, and NO data-capable open is made; the probe is closed;
 *   3. the data handle is opened the way open_regular_file opens one;
 *   4. the checks of step 2 are made again on the data handle before it is returned, so a file swapped
 *      between the two opens is refused before any ReadFile.
 * What this gives BY CONSTRUCTION is only that no data right is requested for a file whose attribute-only
 * handle shows a recall or offline bit. It makes no measured claim about recall. Residuals: between steps 2 and 3 a file swapped for a cloud placeholder gets a data-capable open before
 * step 4 refuses it, and whether that open recalls is unmeasured; whether an
 * attribute-only open of a recall-on-open file recalls it is unmeasured (#8755); a file that becomes a
 * placeholder between the data-handle check and the ReadFile is read; and in the default view a hydrated
 * cloud file reads as a plain file.
 *
 * WHY A CONTENT OPEN OR READ WAS REFUSED. Three tables, all pure and tested on every OS (the Windows shell below
 * only feeds them): kContentAttrRows over the attributes of an opened handle, in a FIXED precedence
 * (content_read_refusal); kContentOpenRows over the NTSTATUS the no-reparse open answered (content_open_reason);
 * and the one Win32 error a ReadFile can fail with that is not `io` (content_read_failure).
 *   ATTRIBUTES (first row that matches wins)
 *     not_regular   a directory (0x10) or a device (0x40), whatever else is set
 *     placeholder   RECALL_ON_OPEN (0x40000), RECALL_ON_DATA_ACCESS (0x400000) or OFFLINE (0x1000), even when the
 *                   reparse bit is also set (the measured unhydrated cloud files carry both)
 *     link          a reparse point (0x400) that is none of those
 *   OPEN (the NTSTATUS of the NtCreateFile that failed)
 *     not_found          STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND
 *     permission_denied  STATUS_ACCESS_DENIED
 *     busy               STATUS_SHARING_VIOLATION, STATUS_DELETE_PENDING, STATUS_DEVICE_NOT_READY
 *     refused            every other status: a reparse point at an ANCESTOR (STATUS_REPARSE_POINT_ENCOUNTERED), a
 *                        directory leaf (STATUS_FILE_IS_A_DIRECTORY, refused by the kernel under
 *                        FILE_NON_DIRECTORY_FILE before a handle exists), a name the NT open cannot spell or one
 *                        it was never asked about (no NtCreateFile call: status 0), STATUS_INVALID_PARAMETER
 *   READ (the Win32 error of the ReadFile that failed)
 *     busy               ERROR_LOCK_VIOLATION (another process holds a byte-range lock over the range)
 *     io                 every other failure
 * `link` means a leaf reparse point that is not a directory only: a directory-junction leaf is a directory to the
 * kernel and is `refused`.
 */
#pragma once

#include <fs_read.hpp>
#include <fs_walk.hpp>
#include <fs_walk_win_rules.hpp>
#include <wtf8.hpp>
#include <win_no_reparse_open.hpp> // yuzu::win::is_drive_letter: the one letter rule (the Windows body is guarded)

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::fs_walk {

// ---- names: UTF-16 <-> WTF-8 (lossless; the codec is wtf8.hpp) ----

using wtf8::has_unpaired_surrogate;
using wtf8::next_code_point;
using wtf8::utf16_from_wtf8;
using wtf8::wtf8_encode;
using wtf8::wtf8_from_utf16;

/// Pure. The byte order of the WTF-8 spelling of `units` against `bytes`, with no string built: each code point is
/// encoded into four bytes of stack and compared in place (as unsigned bytes, the order std::string_view uses).
[[nodiscard]] constexpr std::strong_ordering compare_utf16_to_wtf8(std::u16string_view units,
                                                                  std::string_view bytes) noexcept {
    std::size_t at = 0;
    for (std::size_t i = 0; i < units.size();) {
        char enc[4];
        const std::size_t n = wtf8_encode(next_code_point(units, i), enc);
        for (std::size_t k = 0; k < n; ++k, ++at) {
            if (at == bytes.size())
                return std::strong_ordering::greater; // `bytes` is a proper prefix of the name
            const auto a = static_cast<unsigned char>(enc[k]);
            const auto b = static_cast<unsigned char>(bytes[at]);
            if (a != b)
                return a < b ? std::strong_ordering::less : std::strong_ordering::greater;
        }
    }
    return at == bytes.size() ? std::strong_ordering::equal : std::strong_ordering::less;
}

/// Pure. Whether a listed name, still UTF-16, can be on a page above `floor`: exactly PageSelector's floor test on
/// the converted name, answered without converting it.
[[nodiscard]] constexpr bool utf16_clears_floor(std::u16string_view units, const ListFloor& floor) noexcept {
    if (floor.name.empty())
        return true;
    const auto order = compare_utf16_to_wtf8(units, floor.name);
    return order > 0 || (order == 0 && floor.inclusive);
}

// ---- paths ----

namespace win_detail {

[[nodiscard]] constexpr char ascii_upper(char c) noexcept {
    return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c;
}

/// `X:/` followed by at least one more character: a path below a drive root, not the root itself
/// (is_drive_root_walk_path names that).
[[nodiscard]] constexpr bool is_drive_relative_walk_path(std::string_view p) noexcept {
    return p.size() > 3 && yuzu::win::is_drive_letter(p[0]) && p[1] == ':' && p[2] == '/' && p.find('\0') == std::string_view::npos;
}

} // namespace win_detail

/// Pure. A bare drive root: exactly `X:/`, three bytes. `C:`, `C:/x`, `/`, the backslash form and a
/// path with an embedded NUL are none.
[[nodiscard]] constexpr bool is_drive_root_walk_path(std::string_view p) noexcept {
    return p.size() == 3 && yuzu::win::is_drive_letter(p[0]) && p[1] == ':' && p[2] == '/';
}

/// The walk's form of a native path (already WTF-8): every `\` becomes `/` (neither is legal inside a
/// Windows name, so nothing is lost) and trailing separators go. `C:\Program Files\` reads
/// `C:/Program Files`.
[[nodiscard]] inline std::string walk_path_from_native(std::string_view native) {
    std::string out(native);
    std::ranges::replace(out, '\\', '/');
    while (out.size() > 3 && out.back() == '/')
        out.pop_back();
    return out;
}

/// Pure. A ':' after the drive designator is NTFS's data-stream syntax (`file:stream`, `dir::$INDEX_ALLOCATION`): a
/// walk path never names one, so such a path is refused before any open decides anything about it.
[[nodiscard]] constexpr bool names_data_stream(std::string_view walk_path) noexcept {
    return walk_path.find(':', 2) != std::string_view::npos;
}

/// Pure. What a content read of `walk_path` is refused with before any open: `invalid` for a data stream, else ok.
[[nodiscard]] constexpr fs_read::ReadStatus content_path_status(std::string_view walk_path) noexcept {
    return names_data_stream(walk_path) ? fs_read::ReadStatus::invalid : fs_read::ReadStatus::ok;
}

/// The wide, backslash-separated path the no-reparse open takes, from a walk path. nullopt unless the
/// path is `X:/` plus something and is valid WTF-8: a relative or UNC path, a bare drive root, an
/// embedded NUL, a data stream. The open itself refuses the rest (an empty, `.` or `..` segment; the file open also
/// refuses a segment ending in '.' or ' '): a refusal is a refusal there, never a quiet repair here.
[[nodiscard]] inline std::optional<std::u16string> native_path_from_walk(std::string_view walk_path) {
    if (!win_detail::is_drive_relative_walk_path(walk_path) || names_data_stream(walk_path))
        return std::nullopt;
    auto wide = utf16_from_wtf8(walk_path);
    if (!wide)
        return std::nullopt;
    std::ranges::replace(*wide, u'/', u'\\');
    return wide;
}

/// Pure. The components of a walk path below its drive designator: `X:/a/b` gives {a, b} and a bare root gives none.
/// nullopt for any other spelling (UNC, relative, `X:` alone, an embedded NUL, a data stream). An empty segment, `.` and
/// `..` are kept as they are: the opener refuses them, a refusal is a refusal there and never a quiet repair here.
/// Also nullopt for a path that is not WTF-8 (a stray continuation byte, an overlong or cut-short sequence, a value
/// past U+10FFFF, a surrogate pair spelled as two 3-byte forms): '/' is ASCII, so decoding the whole path decides what
/// decoding each component would. An unpaired surrogate in its 3-byte form is valid WTF-8 and splits like any other
/// name.
[[nodiscard]] inline std::optional<std::vector<std::string>> walk_components(std::string_view walk_path) {
    if (!is_drive_root_walk_path(walk_path) && !(win_detail::is_drive_relative_walk_path(walk_path) && !names_data_stream(walk_path)))
        return std::nullopt;
    if (!utf16_from_wtf8(walk_path))
        return std::nullopt;
    std::vector<std::string> out;
    for (std::size_t at = 3; at < walk_path.size();) {
        const std::size_t slash = walk_path.find('/', at);
        out.emplace_back(walk_path.substr(at, slash == std::string_view::npos ? std::string_view::npos : slash - at));
        if (slash == std::string_view::npos)
            break;
        at = slash + 1;
    }
    return out;
}

/// What a volume is to the one question the leg asks of it: may it be read. The three answers carry
/// three different consequences, so the leg never folds them into a bool.
enum class DriveClass {
    fixed,     ///< a local fixed disk (DRIVE_FIXED): the only kind the leg walks or opens
    not_fixed, ///< a network, removable, optical or RAM drive: never walked, counted (informational)
    unknown,   ///< the type cannot be told (DRIVE_UNKNOWN, DRIVE_NO_ROOT_DIR, an undocumented value): constrains
};

/// GetDriveTypeW's return values the leg tells apart (stable Windows constants, kept here so the rule
/// is testable on every OS; the Windows shell below static_asserts them against the SDK's).
inline constexpr std::uint32_t kDriveRemovable = 2;
inline constexpr std::uint32_t kDriveFixed = 3;
inline constexpr std::uint32_t kDriveRemote = 4;
inline constexpr std::uint32_t kDriveCdrom = 5;
inline constexpr std::uint32_t kDriveRamdisk = 6;

/// Pure. GetDriveTypeW's answer as a DriveClass: only the five documented kinds that name a volume are
/// classified; DRIVE_UNKNOWN (0), DRIVE_NO_ROOT_DIR (1) and any value Windows never documented are
/// `unknown`, because a volume whose type cannot be told must not read as a skipped network drive.
[[nodiscard]] constexpr DriveClass drive_class_from_type(std::uint32_t drive_type) noexcept {
    switch (drive_type) {
    case kDriveFixed:
        return DriveClass::fixed;
    case kDriveRemovable:
    case kDriveRemote:
    case kDriveCdrom:
    case kDriveRamdisk:
        return DriveClass::not_fixed;
    default:
        return DriveClass::unknown;
    }
}

/// Test seam: the class of the volume of this drive letter (upper case). The live one is GetDriveTypeW
/// on `X:\`, through drive_class_from_type.
using DriveClassTest = std::function<DriveClass(char drive)>;

/// Pure. The upper-case drive letter of a walk path: `X:/` plus something, or a bare drive root
/// (`X:/`). nullopt for any other path (UNC, relative, `X:` alone, an embedded NUL).
[[nodiscard]] inline std::optional<char> drive_of_walk_path(std::string_view walk_path) {
    if (!win_detail::is_drive_relative_walk_path(walk_path) && !is_drive_root_walk_path(walk_path))
        return std::nullopt;
    return win_detail::ascii_upper(walk_path[0]);
}

/// Pure. The per-open gate: true only when `walk_path` names a drive and that drive is a local fixed
/// disk RIGHT NOW. The shell asks it before every directory open and every file open, not once at
/// planning, because a drive letter can be re-pointed (SUBST, a disk swap, hot-plug) inside the scan
/// window (the `runtimes` plugin re-checks DRIVE_FIXED on every read for the same reason). Anything
/// but a fixed answer, `unknown` included, refuses the open. The check and the open are two calls:
/// re-pointing the drive in that gap takes privilege or physical access (`runtimes` has the same
/// residual).
[[nodiscard]] inline bool volume_is_fixed(std::string_view walk_path, const DriveClassTest& drive_class) {
    const auto drive = drive_of_walk_path(walk_path);
    return drive && drive_class(*drive) == DriveClass::fixed;
}

/// Which open a directory listing takes.
enum class DirOpen {
    refused,     ///< not a walk path, or its drive is not fixed at the time of the call: nothing is opened
    volume_root, ///< a bare `X:/`: the volume root
    below_root,  ///< `X:/` plus something: opened relative to the root, no reparse point followed
};

/// Pure. The open a listing of `walk_path` takes. The drive type is asked on every call, a root's
/// included, once and only for a path that names a drive: a spelling that is neither a root nor a
/// path below one is refused without asking.
[[nodiscard]] inline DirOpen dir_open_of(std::string_view walk_path, const DriveClassTest& drive_class) {
    const bool root = is_drive_root_walk_path(walk_path);
    if (!root && !native_path_from_walk(walk_path))
        return DirOpen::refused;
    if (!volume_is_fixed(walk_path, drive_class))
        return DirOpen::refused;
    return root ? DirOpen::volume_root : DirOpen::below_root;
}

// ---- one directory listing, from the records the OS returns ----

/// FILE_ATTRIBUTE_* values the leg reads (stable Windows constants, kept here so the rule is testable
/// on every OS; the Windows shell below static_asserts them against the SDK's).
inline constexpr std::uint32_t kAttrDirectory = 0x00000010;
inline constexpr std::uint32_t kAttrDevice = 0x00000040;
inline constexpr std::uint32_t kAttrReparsePoint = 0x00000400;

/// A reparse point of any kind (a junction, a symbolic link, a mount point, a cloud placeholder, a
/// compressed-on-disk stub) is a link: counted, never listed through and never opened, whatever else
/// its attributes say. Then a directory is a dir, a device record is `other`, anything else a file.
[[nodiscard]] constexpr DirEntry::Type entry_type_from_attributes(std::uint32_t attributes) noexcept {
    if ((attributes & kAttrReparsePoint) != 0)
        return DirEntry::Type::link;
    if ((attributes & kAttrDirectory) != 0)
        return DirEntry::Type::dir;
    if ((attributes & kAttrDevice) != 0)
        return DirEntry::Type::other;
    return DirEntry::Type::file;
}

/// The cloud and offline attribute bits a content read refuses (stable Windows constants; the shell below
/// static_asserts them against the SDK's).
inline constexpr std::uint32_t kAttrOffline = 0x00001000;
inline constexpr std::uint32_t kAttrRecallOnOpen = 0x00040000;
inline constexpr std::uint32_t kAttrRecallOnDataAccess = 0x00400000;

/// One row of the attribute table: any bit of `mask` set refuses the file with `status`.
struct ContentAttrRow {
    std::uint32_t mask;
    fs_read::ReadStatus status;
};

/// The attribute rows in their FIXED precedence: the first row whose mask meets the attributes decides. (1) a
/// directory or a device is not_regular, whatever else is set; (2) a recall-on-open, recall-on-data-access or
/// offline bit is `placeholder`, even when the reparse bit is set too; (3) a reparse point that is none of those
/// is a `link`.
inline constexpr ContentAttrRow kContentAttrRows[] = {
    {kAttrDirectory | kAttrDevice, fs_read::ReadStatus::not_regular},
    {kAttrRecallOnOpen | kAttrRecallOnDataAccess | kAttrOffline, fs_read::ReadStatus::placeholder},
    {kAttrReparsePoint, fs_read::ReadStatus::link},
};

/// Pure. Whether a file with these attributes may be read for content, and why not: `ok` (no row matches) or the
/// reason of the first row that does.
[[nodiscard]] constexpr fs_read::ReadStatus content_read_refusal(std::uint32_t attributes) noexcept {
    for (const auto& row : kContentAttrRows)
        if ((attributes & row.mask) != 0)
            return row.status;
    return fs_read::ReadStatus::ok;
}

/// The NTSTATUS values a failed content open is judged by (stable values, MS-ERREF; <ntstatus.h> collides with
/// <winnt.h>'s macros, so the SDK has no spelling of them to assert against: the two the opener also names are
/// asserted against its constants by the Windows shell below).
inline constexpr std::uint32_t kNtObjectNameNotFound = 0xC0000034;
inline constexpr std::uint32_t kNtObjectPathNotFound = 0xC000003A;
inline constexpr std::uint32_t kNtAccessDenied = 0xC0000022;
inline constexpr std::uint32_t kNtSharingViolation = 0xC0000043;
inline constexpr std::uint32_t kNtDeletePending = 0xC0000056;
inline constexpr std::uint32_t kNtDeviceNotReady = 0xC00000A3;
/// ERROR_LOCK_VIOLATION: ReadFile over a range another process holds a byte-range lock on.
inline constexpr std::uint32_t kWin32LockViolation = 33;

struct ContentOpenRow {
    std::uint32_t nt_status;
    fs_read::ReadStatus status;
};

inline constexpr ContentOpenRow kContentOpenRows[] = {
    {kNtObjectNameNotFound, fs_read::ReadStatus::not_found},
    {kNtObjectPathNotFound, fs_read::ReadStatus::not_found},
    {kNtAccessDenied, fs_read::ReadStatus::permission_denied},
    {kNtSharingViolation, fs_read::ReadStatus::busy},
    {kNtDeletePending, fs_read::ReadStatus::busy},
    {kNtDeviceNotReady, fs_read::ReadStatus::busy},
};

/// Pure. Why a content open that did not produce a handle answered `nt_status` (the NtCreateFile return value the
/// opener carries; 0 when the call was never made): the row's reason, else `refused`.
[[nodiscard]] constexpr fs_read::ReadStatus content_open_reason(std::uint32_t nt_status) noexcept {
    for (const auto& row : kContentOpenRows)
        if (row.nt_status == nt_status)
            return row.status;
    return fs_read::ReadStatus::refused;
}

/// Pure. Why a ReadFile on an opened data handle failed, given GetLastError(): `busy` for a lock violation, else `io`.
[[nodiscard]] constexpr fs_read::ReadStatus content_read_failure(std::uint32_t win32_error) noexcept {
    return win32_error == kWin32LockViolation ? fs_read::ReadStatus::busy : fs_read::ReadStatus::io;
}

/// Layout of one FILE_ID_BOTH_DIR_INFO record, the batch GetFileInformationByHandleEx returns for
/// FileIdBothDirectoryInfo (little-endian). Offsets of the fields the leg reads; the shell
/// static_asserts them against the SDK struct on the host that compiles it.
inline constexpr std::size_t kDirInfoNextEntryOffset = 0;
inline constexpr std::size_t kDirInfoFileAttributes = 56;
inline constexpr std::size_t kDirInfoFileNameLength = 60;
inline constexpr std::size_t kDirInfoEaSize = 64; // for an entry with the reparse attribute, the reparse tag
inline constexpr std::size_t kDirInfoFileId = 96;
inline constexpr std::size_t kDirInfoFileName = 104;

/// What one batch of records did to the listing being built.
enum class BatchResult {
    more,      ///< every record taken; ask for the next batch
    truncated, ///< a record arrived past the cap: ListResult::truncated is set, stop asking
    malformed, ///< a record is not a record (runs past the batch, odd or empty name): refuse the listing
};

/// The default `units_wanted` of decode_dir_batch: every name.
struct AllUnits {
    constexpr bool operator()(std::u16string_view) const noexcept { return true; }
};

/// Decodes the records of one batch and hands each to `sink` (a DirEntry: a record's name as WTF-8, its type from
/// the attributes, its file reference number); `.` and `..` are skipped. Records are chained by NextEntryOffset
/// and the chain ends at a record whose offset is 0, so bytes after the last record are never read; every field is
/// checked against `batch` first (the OS is trusted for the shape, never for the bound). `sink` answers false to
/// stop: the result is then `truncated`. An entry carries leg_hint (attributes in the high half, reparse tag in the
/// low) and, for a name with an unpaired surrogate, a name_too_long gap. `wanted` is asked with each record's
/// WTF-8 name before the entry is built: a name it refuses is skipped (its attributes and file id are not read into an entry, `sink` is not
/// called) but the chain is still followed and validated. `units_wanted` is asked first, with the name's UTF-16
/// units, before any string is built: a name it refuses (one below the page floor) costs no allocation.
template <class Sink, class Wanted, class UnitsWanted = AllUnits>
[[nodiscard]] BatchResult decode_dir_batch(std::span<const std::byte> batch, Sink&& sink, Wanted&& wanted,
                                           UnitsWanted&& units_wanted = {}) {
    const auto load32 = [&batch](std::size_t at) {
        std::uint32_t v = 0;
        std::memcpy(&v, batch.data() + at, sizeof(v));
        return v;
    };
    const auto load64 = [&batch](std::size_t at) {
        std::uint64_t v = 0;
        std::memcpy(&v, batch.data() + at, sizeof(v));
        return v;
    };
    std::size_t at = 0;
    for (;;) {
        // The fixed part (through FileId) must be inside the batch, and so must the name it declares.
        if (batch.size() < kDirInfoFileName || at > batch.size() - kDirInfoFileName)
            return BatchResult::malformed;
        const std::uint32_t next = load32(at + kDirInfoNextEntryOffset);
        const std::uint32_t attributes = load32(at + kDirInfoFileAttributes);
        const std::uint32_t name_bytes = load32(at + kDirInfoFileNameLength);
        if (name_bytes == 0 || name_bytes % 2 != 0 || name_bytes > batch.size() - at - kDirInfoFileName)
            return BatchResult::malformed;

        std::u16string units(name_bytes / 2, u'\0');
        std::memcpy(units.data(), batch.data() + at + kDirInfoFileName, name_bytes);
        if (units != u"." && units != u".." && units_wanted(std::u16string_view{units})) {
            std::string name = wtf8_from_utf16(units);
            if (wanted(std::string_view{name})) {
                DirEntry e;
                e.name = std::move(name);
                e.type = entry_type_from_attributes(attributes);
                e.file_id = load64(at + kDirInfoFileId); // unique per volume only: dev stays 0 on this leg
                // What classify() reads: the attributes, and the reparse tag the record keeps in EaSize.
                e.leg_hint = (static_cast<std::uint64_t>(attributes) << 32) |
                             ((attributes & kAttrReparsePoint) != 0 ? load32(at + kDirInfoEaSize) : 0u);
                if (has_unpaired_surrogate(units)) // no UTF-8 spelling: reported, never matched or placed
                    e.gap = yuzu::shared::file_search::GapCause::name_too_long;
                if (!sink(std::move(e)))
                    return BatchResult::truncated;
            }
        }
        if (next == 0)
            return BatchResult::more;
        if (next < kDirInfoFileName || next > batch.size() - at)
            return BatchResult::malformed; // a record cannot start inside the previous one or past the batch
        at += next;
    }
}

/// Appends the records of one batch to `out`. `cap` is the per-directory cap: the first real record past it
/// sets out.truncated and stops.
[[nodiscard]] inline BatchResult append_dir_batch(std::span<const std::byte> batch, std::size_t cap, ListResult& out) {
    return decode_dir_batch(
        batch,
        [&](DirEntry&& e) {
            if (out.entries.size() >= cap) {
                out.truncated = true;
                return false;
            }
            out.entries.push_back(std::move(e));
            return true;
        },
        [](std::string_view) { return true; });
}

/// The next batch of records: its bytes (valid until the next call), an empty span at the end of the
/// directory, nullopt when the OS failed.
using DirBatchSource = std::function<std::optional<std::span<const std::byte>>()>;

/// The whole listing from a batch source, in the shape fs_walk_posix.hpp returns: entries sorted
/// by name (so the scan-wide caps cut the same rows on the same tree, whatever order the volume
/// answers in), `truncated` when a record existed past `cap`, and `error` with no entries when the
/// source failed or a batch was malformed: a half-read directory is never an answer.
[[nodiscard]] inline ListResult list_from_batches(const DirBatchSource& next_batch, std::size_t cap) {
    ListResult out;
    for (;;) {
        const auto batch = next_batch();
        if (!batch) {
            out.error = true;
            break;
        }
        if (batch->empty())
            break;
        const BatchResult r = append_dir_batch(*batch, cap, out);
        if (r == BatchResult::malformed) {
            out.error = true;
            break;
        }
        if (r == BatchResult::truncated)
            break;
    }
    if (out.error) {
        out.entries.clear();
        out.truncated = false;
    } else {
        std::ranges::sort(out.entries, {}, &DirEntry::name);
    }
    return out;
}

/// What one pass over a directory's records ended with.
enum class PassEnd {
    done,        ///< the end of the directory: every record was offered
    interrupted, ///< the stop hook fired before a batch: the names taken so far wait in `set` for the pass to continue
    failed,      ///< the source failed or a batch was malformed: a half-read directory is never a page
};

/// One pass over every record of a directory into `set` (the pass of a PageSet leg): each record is decoded, the
/// ones `set` offers are typed by `finish(DirEntry&)` and added. `stop` (may be empty) is asked before every batch,
/// so a pass is abandoned after at most one 64 KiB batch (about 600 records at the 106-byte minimum record) past the
/// moment it turns true. The caller seals the set on `done`, keeps it with the scan position on `interrupted` (the
/// pass continues at the next batch) and drops it on `failed`.
template <class Finish>
[[nodiscard]] PassEnd fill_page_set(const DirBatchSource& next_batch, PageSet& set, const std::function<bool()>& stop,
                                    Finish&& finish) {
    for (;;) {
        if (stop && stop())
            return PassEnd::interrupted;
        const auto batch = next_batch();
        if (!batch)
            return PassEnd::failed;
        if (batch->empty())
            return PassEnd::done;
        if (decode_dir_batch(
                *batch,
                [&](DirEntry&& e) {
                    finish(e);
                    set.add(std::move(e));
                    return true;
                },
                [&set](std::string_view name) { return set.offer(name); },
                [&set](std::u16string_view units) { return utf16_clears_floor(units, set.floor()); }) ==
            BatchResult::malformed)
            return PassEnd::failed;
    }
}

// ---- one file: times and ranged reads ----

/// A Windows FILETIME (100 ns ticks since 1601-01-01 UTC) as Unix seconds, rounded toward the past.
[[nodiscard]] constexpr std::int64_t unix_seconds_from_filetime(std::uint64_t filetime) noexcept {
    constexpr std::int64_t kSecondsFrom1601To1970 = 11644473600;
    return static_cast<std::int64_t>(filetime / 10000000u) - kSecondsFrom1601To1970;
}

/// The creation time of a file in whole Unix seconds, from the CreationTime ticks of its FileBasicInfo; absent for
/// a zero, which is what a volume that keeps none reports. Never a stand-in such as the write time.
[[nodiscard]] constexpr std::optional<std::int64_t> birth_seconds_from_filetime(std::uint64_t created) noexcept {
    return created == 0 ? std::nullopt : std::optional<std::int64_t>{unix_seconds_from_filetime(created)};
}

/// The creation time of a directory as the microseconds its identity carries (birth_micros_of): 0 (unknown) for a
/// zero CreationTime, which is what a volume that keeps none reports, for one before the epoch and for one that does
/// not fit kBirthMicrosMax. Never a stand-in such as the write time.
[[nodiscard]] constexpr std::uint64_t birth_micros_from_filetime(std::uint64_t created) noexcept {
    return created == 0 ? 0
                        : birth_micros_of(unix_seconds_from_filetime(created),
                                          static_cast<std::int64_t>(created % 10000000u) * 100);
}

/// The most one read_at call serves; a larger request is refused, never cut, because a short answer
/// means end of file to the caller (the POSIX leg's bound).
inline constexpr std::size_t kMaxReadAt = 16u * 1024 * 1024;

/// One positioned read of at most `len` bytes into `buf`: the count read (0 at end of file), nullopt
/// when the OS failed. the Windows shell's is ReadFile with an explicit offset.
using ReadOnce = std::function<std::optional<std::size_t>(std::uint64_t offset, char* buf, std::size_t len)>;

/// FileView::read_at over `read_once`: exactly `len` bytes unless the file ends first, in which case
/// the bytes that exist (fewer than asked only at end of file). nullopt for an I/O error and for a
/// request past what a signed 64-bit offset can address or past kMaxReadAt.
template <class Buf = std::string>
[[nodiscard]] std::optional<Buf> read_range(std::uint64_t offset, std::size_t len, const ReadOnce& read_once) {
    constexpr auto kMaxOffset = static_cast<std::uint64_t>(INT64_MAX);
    if (len > kMaxReadAt || offset > kMaxOffset || len > kMaxOffset - offset)
        return std::nullopt;
    Buf out(len, '\0');
    std::size_t got = 0;
    while (got < len) {
        const auto n = read_once(offset + got, out.data() + got, len - got);
        if (!n)
            return std::nullopt;
        if (*n == 0)
            break;
        got += (std::min)(*n, len - got);
    }
    out.resize(got);
    return std::optional<Buf>{std::move(out)};
}

} // namespace yuzu::shared::fs_walk

#if defined(_WIN32)

#include <chrono>
#include <expected>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <yuzu/agent/confined_fs.hpp> // after windows.h: the one handle-relative opener the leg binds

namespace yuzu::shared::fs_walk {

namespace win_detail {

// The pure layer states these Windows constants and the record layout; the SDK is the authority.
static_assert(sizeof(wchar_t) == sizeof(char16_t), "UTF-16 units are copied between wchar_t and char16_t");
static_assert(kAttrDirectory == FILE_ATTRIBUTE_DIRECTORY);
static_assert(kAttrDevice == FILE_ATTRIBUTE_DEVICE);
static_assert(kAttrReparsePoint == FILE_ATTRIBUTE_REPARSE_POINT);
static_assert(kAttrOffline == FILE_ATTRIBUTE_OFFLINE);
static_assert(kAttrRecallOnOpen == FILE_ATTRIBUTE_RECALL_ON_OPEN);
static_assert(kWin32LockViolation == ERROR_LOCK_VIOLATION);
static_assert(static_cast<std::uint32_t>(yuzu::win::no_reparse_detail::kStatusObjectNameNotFound) == kNtObjectNameNotFound);
static_assert(static_cast<std::uint32_t>(yuzu::win::no_reparse_detail::kStatusObjectPathNotFound) == kNtObjectPathNotFound);
static_assert(kAttrRecallOnDataAccess == FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS);
static_assert(kDriveRemovable == DRIVE_REMOVABLE);
static_assert(kDriveFixed == DRIVE_FIXED);
static_assert(kDriveRemote == DRIVE_REMOTE);
static_assert(kDriveCdrom == DRIVE_CDROM);
static_assert(kDriveRamdisk == DRIVE_RAMDISK);
static_assert(kDirInfoNextEntryOffset == offsetof(FILE_ID_BOTH_DIR_INFO, NextEntryOffset));
static_assert(kDirInfoFileAttributes == offsetof(FILE_ID_BOTH_DIR_INFO, FileAttributes));
static_assert(kDirInfoFileNameLength == offsetof(FILE_ID_BOTH_DIR_INFO, FileNameLength));
static_assert(kDirInfoEaSize == offsetof(FILE_ID_BOTH_DIR_INFO, EaSize));
static_assert(kDirInfoFileId == offsetof(FILE_ID_BOTH_DIR_INFO, FileId));
static_assert(kDirInfoFileName == offsetof(FILE_ID_BOTH_DIR_INFO, FileName));

inline constexpr std::size_t kBatchBytes = 64u * 1024; // one GetFileInformationByHandleEx answer

[[nodiscard]] inline std::wstring to_wstring(const std::u16string& s) {
    return std::wstring(s.begin(), s.end());
}

/// The eight bytes at `p` as one little-endian value (every Windows target is).
[[nodiscard]] inline std::uint64_t read_u64(const BYTE* p) {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

/// What a handle says about its file right now: the pair unchanged() compares, and the attributes the
/// open checks.
struct Stamp {
    std::uint64_t size{0};
    std::uint64_t last_write{0}; // FILETIME ticks
    DWORD attributes{0};
};

[[nodiscard]] inline std::optional<Stamp> stamp_of(HANDLE h) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info))
        return std::nullopt;
    Stamp s;
    s.size = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    s.last_write = (static_cast<std::uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
                   info.ftLastWriteTime.dwLowDateTime;
    s.attributes = info.dwFileAttributes;
    return s;
}

/// The device of an open handle, the one spelling the listing (ListResult::dev) and the stamp (FileStamp::dev) share,
/// so a file's stamp and its directory's listing name one volume with one value: the 64-bit volume serial FileIdInfo
/// gives, or, where that query is not answered (the FAT family), the handle's 32-bit volume serial. 0 when neither is.
[[nodiscard]] inline std::uint64_t device_of(HANDLE h) {
    FILE_ID_INFO id{};
    if (GetFileInformationByHandleEx(h, FileIdInfo, &id, sizeof(id)))
        return id.VolumeSerialNumber;
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileInformationByHandle(h, &info) ? info.dwVolumeSerialNumber : 0;
}

/// What one pass over a directory carries between its calls: the 8-byte aligned storage of the records, the first-call
/// flag (the first call restarts the scan, the next ones continue it), and the OS error of the call that failed.
struct Scan {
    std::vector<std::uint64_t> buffer = std::vector<std::uint64_t>(kBatchBytes / sizeof(std::uint64_t));
    bool restart{true};
    DWORD error{0};
};

/// A pass the stop hook cut, as WinDirLeg keeps it: the scan position and the handle that position is on. An open
/// directory handle holds its own enumeration position, so the cut pass owns a handle (a duplicate of the frame's: both
/// name one file object and so one position) and goes on reading from it whatever becomes of the frame. A walk that
/// resumes inside a directory lists every directory above it first, which closes the frames below those, and the
/// pass would otherwise go on from a position of a reopened handle that is not the one it had reached.
struct KeptScan {
    Scan scan;
    yuzu::agent::confined_fs::WinHandle held; // empty until the pass is cut
};

/// The batches of directory records of an open directory handle, as one pass over it: an empty span is the end of
/// the directory and nullopt is an OS failure (its error is left in `scan.error`). `scan` must outlive the source.
[[nodiscard]] inline DirBatchSource batch_source(HANDLE h, Scan& scan) {
    return [h, &scan]() -> std::optional<std::span<const std::byte>> {
        const auto cls = scan.restart ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo;
        scan.restart = false;
        if (GetFileInformationByHandleEx(h, cls, scan.buffer.data(), static_cast<DWORD>(kBatchBytes)))
            return std::span<const std::byte>{reinterpret_cast<const std::byte*>(scan.buffer.data()), kBatchBytes};
        scan.error = GetLastError();
        if (scan.error == ERROR_NO_MORE_FILES)
            return std::span<const std::byte>{}; // the end of the directory
        return std::nullopt;
    };
}

} // namespace win_detail

[[nodiscard]] inline DriveClass live_drive_class(char drive) {
    const wchar_t root[] = {static_cast<wchar_t>(drive), L':', L'\\', L'\0'};
    return drive_class_from_type(GetDriveTypeW(root));
}

/// The batches of one directory's records, as the leg asks for them: the OS's by default, a fixed source in a unit case
/// that counts the passes made over a directory.
using BatchSourceOf = std::function<DirBatchSource(HANDLE dir, win_detail::Scan& scan)>;

/// The identity a listing reports for a directory: its device, its file id (0 = unknown) and its creation stamp in
/// microseconds (0 = unknown).
struct ListedIdentity {
    std::uint64_t dev{0};
    std::uint64_t file_id{0};
    std::uint64_t birth{0};
};

/// How a leg is asked to read one directory. Everything but the volume is optional.
struct WinDirLegOptions {
    /// The reparse policy of every directory open (confined_fs::ReparseDirs): `refuse` for a leg that never
    /// enters a reparse point, `allow_populated_cloud` for one that lists a populated cloud folder.
    yuzu::agent::confined_fs::ReparseDirs reparse{yuzu::agent::confined_fs::ReparseDirs::refuse};
    /// The filesystem's name ("NTFS"), when the caller already holds it; read from the opened volume root when absent.
    std::optional<std::string> fs_name;
    /// Asked before every attempt to open the volume root (the drive-type rule); false refuses every call of the leg,
    /// and the refusal is kept.
    std::function<bool()> admit;
    /// The most the names of one pass over a directory keep for its later pages (PageSet).
    std::size_t page_set_bytes{kPageSetBytes};
    BatchSourceOf batch_source; // empty: GetFileInformationByHandleEx on the held handle
    // test seam: the identity a directory opened for listing reports, given what the handle itself read; empty = the
    // handle's own. It runs after the handle's reads and before the device check, so the production reads run in
    // every test and the seam can only replace what a listing reports.
    std::function<ListedIdentity(const std::string& dir, const ListedIdentity& read)> identity;
};

/// THE ONE WINDOWS DIRECTORY LEG. One volume, opened when first needed and then held: the volume root by `open_root`,
/// every directory below it by `open_dir_at` from the deepest handle already held, so no open ever resolves a path
/// and a directory swapped for a junction after it was listed is the held handle's directory, never the junction's.
/// Not thread-safe: one walk per leg, as the POSIX leg. Everything it opens, it opens lazily, on first use, on the
/// thread that walks, and closes in its destructor.
///
/// THE WALK ROOT. `walk_root` names the directory (components below the volume root) the leg opens first and holds
/// as frame 0; the frames below it are the directories of the current path. A caller whose walk starts at the
/// volume root passes none. `place` turns a walk directory into its components below the walk root (nullopt for a
/// directory this leg does not serve), so the label spelling a consumer uses is its own and no label is ever
/// handed to the OS. `place` is asked before anything is opened: a directory it refuses opens nothing and asks
/// `admit` nothing (`root_state()` opens the roots by design). At most kMaxPositionDepth + 1 frames are held (a
/// Position names at most kMaxPositionDepth directories below the walk root); a deeper directory is a failed open.
///
/// WHAT KEEPS THE LEG FROM RECALLING A CLOUD PLACEHOLDER is the rule file_search states once (its banner): every
/// directory's attributes are re-read on the OPENED handle and a recall or offline bit closes it unread
/// (a `dataless` failure), and no open flag is relied on.
class WinDirLeg {
public:
    using Place = std::function<std::optional<std::vector<std::string>>(const std::string& dir)>;

    /// A directory of the current path: its handle (owned by the leg, valid until the next call), or why it
    /// could not be had.
    struct Acquired {
        HANDLE handle{INVALID_HANDLE_VALUE};
        std::optional<win_rules::OpenFailure> failure;
    };

    WinDirLeg(std::string volume_root, std::vector<std::string> walk_root, Place place, WinDirLegOptions options = {})
        : volume_root_(std::move(volume_root)), walk_root_(std::move(walk_root)), place_(std::move(place)),
          options_(std::move(options)) {}

    /// The volume root and the walk root: ok, or what the latest open attempt says. Opens them when first needed;
    /// ensure_open states which failures are kept and which the next call opens again.
    [[nodiscard]] RootState root_state() {
        ensure_open();
        return failure_ ? failure_->root : RootState::ok;
    }

    /// The directory `dir`: `place` and the frame bound are asked first, so a directory the leg does not serve (a
    /// spelling `place` refuses, a path deeper than the frame bound) opens nothing and asks `admit` nothing. For a
    /// served directory the volume root and the walk root are opened if they are not held, the held frames' common
    /// prefix with its path is kept by exact name, the rest is closed, and only the missing hops are opened, each from
    /// the deepest held handle. A hop the OS refuses and a placeholder are failures.
    [[nodiscard]] Acquired acquire(const std::string& dir) {
        Acquired out;
        const auto parts = place_ ? place_(dir) : std::nullopt;
        if (!parts || parts->size() + 1 > yuzu::shared::file_search::kMaxPositionDepth + 1) {
            out.failure = win_rules::OpenFailure{};
            return out;
        }
        ensure_open();
        if (failure_) {
            out.failure = failure_;
            return out;
        }
        if (stack_.empty()) {
            out.failure = win_rules::OpenFailure{};
            return out;
        }
        std::size_t keep = 0; // frames below the walk root that match the path
        while (keep < parts->size() && keep + 1 < stack_.size() && stack_[keep + 1].name == (*parts)[keep])
            ++keep;
        stack_.erase(stack_.begin() + static_cast<std::ptrdiff_t>(keep) + 1, stack_.end());
        for (std::size_t i = keep; i < parts->size(); ++i) {
            yuzu::agent::confined_fs::OpenDirResult r = yuzu::agent::confined_fs::open_dir_at(
                stack_.back().handle.get(), (*parts)[i], volume_->identity(), options_.reparse);
            if (r.reason != yuzu::agent::confined_fs::Reason::None) {
                out.failure = win_rules::failure_of(r.reason, r.os_error, r.reparse_tag);
                return out;
            }
            // The recheck on the OPENED handle, before anything is enumerated: a placeholder is closed unread.
            if (win_rules::has_recall(r.attributes)) {
                out.failure = win_rules::dataless_failure();
                return out;
            }
            stack_.push_back({(*parts)[i], std::move(r.h)});
        }
        out.handle = stack_.back().handle.get();
        return out;
    }

    /// Lists `dir`, at most `cap` entries, sorted by name. The directory's identity is read from the held handle
    /// (device, file id, creation stamp); a listing without a device is not one. Every entry is typed by the leg's
    /// reparse policy and carries the id the one id policy gives it.
    [[nodiscard]] ListResult list(const std::string& dir, std::size_t cap) {
        ListResult out;
        const Acquired a = open_listing(dir, out);
        kept_.drop(); // this call reads the held handle from its first record: a cut pass on it cannot continue
        if (out.error)
            return out;
        win_detail::Scan scan;
        ListResult listed = list_from_batches(source_of(a.handle, scan), cap);
        if (listed.error) {
            out.error = true;
            out.cause = win_rules::list_error_of(yuzu::agent::confined_fs::Reason::OsError, scan.error, 0);
            return out;
        }
        out.entries = std::move(listed.entries);
        out.truncated = listed.truncated;
        for (DirEntry& e : out.entries)
            finish(e);
        return out;
    }

    /// One page of `dir` (FsOps::list_page): the `cap` entries that sort first above `floor`. The names of ONE pass
    /// over the held handle are kept in a PageSet, and the next page of the same directory, of the same identity
    /// (device, file id and creation stamp, HeldPages::serves), whose floor the set covers is served from it with no
    /// second pass; a set that cannot answer takes a new pass, which replaces it. `stop` (may be empty) is asked
    /// before every batch of a pass and a true answer ends the call as an `interrupted` one with no page. The pass is
    /// kept, not abandoned: it keeps a handle of its own (win_detail::KeptScan), the names taken so far and the scan
    /// position stay with the leg, and the next call for the same directory, identity and floor continues from the
    /// next batch on that handle, whatever the calls between did to the frames. A call for a directory above the cut
    /// one leaves the pass (KeptPassSlot::take); any other call drops it, and a failure leaves none. The error rules
    /// are list()'s.
    [[nodiscard]] ListResult list_page(const std::string& dir, const ListFloor& floor, std::size_t cap,
                                       const std::function<bool()>& stop) {
        ListResult out;
        const Acquired a = open_listing(dir, out);
        if (out.error) {
            pages_.reset();
            kept_.drop();
            return out;
        }
        auto pass = kept_.take(dir, out, floor);
        if (!pass) {
            if (pages_ && pages_->serves(dir, out, floor, cap)) {
                ListResult served = pages_->set.page(floor, cap);
                out.entries = std::move(served.entries);
                out.truncated = served.truncated;
                return out;
            }
            pages_.reset(); // a pass replaces the set; one that fails or is stopped leaves none
            pass.emplace(KeptPass<win_detail::KeptScan>{dir, out.dev, out.file_id, out.birth, floor,
                                                        PageSet(floor, options_.page_set_bytes),
                                                        win_detail::KeptScan{}});
        }
        // A continued pass reads from the handle it owns; a new one from the held frame's, which it duplicates if it is cut.
        const HANDLE reading = pass->state.held.valid() ? pass->state.held.get() : a.handle;
        switch (fill_page_set(source_of(reading, pass->state.scan), pass->set, stop,
                              [this](DirEntry& e) { finish(e); })) {
        case PassEnd::interrupted:
            if (!pass->state.held.valid())
                pass->state.held = yuzu::agent::confined_fs::WinHandle(duplicate_of(a.handle));
            if (pass->state.held.valid()) // no handle to keep the position on: the pass is not kept
                kept_.keep(std::move(*pass));
            return interrupted_page();
        case PassEnd::failed:
            out.error = true;
            out.cause = win_rules::list_error_of(yuzu::agent::confined_fs::Reason::OsError, pass->state.scan.error, 0);
            return out;
        case PassEnd::done:
            break;
        }
        pass->set.seal();
        ListResult served = pass->set.page(floor, cap);
        out.entries = std::move(served.entries);
        out.truncated = served.truncated;
        pages_.emplace(HeldPages{dir, out.dev, out.file_id, out.birth, std::move(pass->set)});
        return out;
    }

    /// The identity of the volume root, for the opens a caller makes below a handle this leg holds. Valid once a
    /// call has succeeded.
    [[nodiscard]] const yuzu::agent::confined_fs::FileIdentity& identity() const { return volume_->identity(); }

    /// Whether the volume's listing ids are stable (NTFS only), known once the root is open.
    [[nodiscard]] bool stable_ids() const noexcept { return stable_; }

private:
    struct Frame {
        std::string name; // empty for the walk root
        yuzu::agent::confined_fs::WinHandle handle;
    };

    /// Opens the volume root, then the walk root hop by hop, the next call that needs them. A success, an `admit`
    /// refusal and a volume root that cannot be spelled are kept and answered by every call; any other failure (the
    /// root open, a hop, a placeholder hop, no handle for the walk root) is answered by this call and the next call
    /// opens again. An attempt builds into locals and commits them only when it has succeeded, so a failed attempt
    /// leaves nothing open. A hop is never enumerated: only the walk root's handle is kept.
    void ensure_open() {
        namespace cfs = yuzu::agent::confined_fs;
        if (opened_)
            return;
        failure_.reset();
        if (options_.admit && !options_.admit()) {
            failure_ = win_rules::OpenFailure{};
            opened_ = true;
            return;
        }
        const auto wide = utf16_from_wtf8(volume_root_);
        if (!wide) {
            failure_ = win_rules::OpenFailure{};
            opened_ = true;
            return;
        }
        auto root = cfs::open_root(std::filesystem::path(win_detail::to_wstring(*wide)));
        if (!root.root) {
            failure_ = win_rules::failure_of(root.reason, root.os_error, 0);
            return;
        }
        const bool stable =
            win_rules::fs_has_stable_ids(options_.fs_name ? *options_.fs_name : volume_fs_name(root.root->h_.get()));
        HANDLE parent = root.root->h_.get();
        cfs::WinHandle held; // the hop just opened; the previous hop closes when it is replaced
        for (const std::string& hop : walk_root_) {
            cfs::OpenDirResult r = cfs::open_dir_at(parent, hop, root.root->identity(), options_.reparse);
            if (r.reason != cfs::Reason::None) {
                failure_ = win_rules::failure_of(r.reason, r.os_error, r.reparse_tag);
                return;
            }
            if (win_rules::has_recall(r.attributes)) { // a placeholder hop: closed unread
                failure_ = win_rules::dataless_failure();
                return;
            }
            held = std::move(r.h);
            parent = held.get();
        }
        if (!held.valid()) { // no hops: frame 0 is a duplicate of the volume root's handle
            held = cfs::WinHandle(duplicate_of(root.root->h_.get()));
            if (!held.valid()) {
                failure_ = win_rules::OpenFailure{}; // no handle for the walk root: it cannot be listed
                return;
            }
        }
        volume_ = std::move(*root.root);
        stable_ = stable;
        stack_.push_back({{}, std::move(held)}); // frame 0: the walk root
        opened_ = true;
    }

    /// The directory `dir` and its identity, read from the held handle into `out`: the device is `win_detail::device_of`
    /// (the one spelling a file's stamp uses too) and the 128-bit FileIdInfo gives, where ids are stable, the id; where
    /// it is not answered (the FAT family) the id is UNKNOWN. The creation stamp comes from the same handle. The
    /// `identity` seam, when set, replaces all three after those reads. A failure leaves `out.error` set (and
    /// `out.cause` for an open that failed).
    [[nodiscard]] Acquired open_listing(const std::string& dir, ListResult& out) {
        Acquired a = acquire(dir);
        if (a.failure) {
            out.error = true;
            out.cause = a.failure->list;
            return a;
        }
        out.dev = win_detail::device_of(a.handle);
        FILE_ID_INFO info{};
        if (::GetFileInformationByHandleEx(a.handle, FileIdInfo, &info, sizeof(info)) != 0)
            out.file_id = win_rules::stable_id(stable_, win_detail::read_u64(info.FileId.Identifier),
                                               win_detail::read_u64(info.FileId.Identifier + 8));
        FILE_BASIC_INFO basic{};
        if (::GetFileInformationByHandleEx(a.handle, FileBasicInfo, &basic, sizeof(basic)) != 0)
            out.birth = birth_micros_from_filetime(static_cast<std::uint64_t>(basic.CreationTime.QuadPart));
        if (options_.identity) {
            const ListedIdentity seen = options_.identity(dir, {out.dev, out.file_id, out.birth});
            out.dev = seen.dev;
            out.file_id = seen.file_id;
            out.birth = seen.birth;
        }
        if (out.dev == 0) // a listing without a device is not one
            out.error = true;
        return a;
    }

    [[nodiscard]] DirBatchSource source_of(HANDLE dir, win_detail::Scan& scan) const {
        return options_.batch_source ? options_.batch_source(dir, scan) : win_detail::batch_source(dir, scan);
    }

    /// Types a decoded entry by the leg's reparse policy and puts the one id policy on its id.
    void finish(DirEntry& e) const {
        const auto attributes = static_cast<std::uint32_t>(e.leg_hint >> 32);
        const auto tag = static_cast<std::uint32_t>(e.leg_hint & 0xFFFFFFFFu);
        const win_rules::Listed l = win_rules::classify_for(options_.reparse, attributes, tag, e.gap.has_value());
        e.type = l.type;
        e.gap = l.gap;
        e.file_id = win_rules::stable_id(stable_, e.file_id, 0);
    }

    [[nodiscard]] static HANDLE duplicate_of(HANDLE h) {
        HANDLE dup = INVALID_HANDLE_VALUE;
        if (::DuplicateHandle(::GetCurrentProcess(), h, ::GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) == 0)
            return INVALID_HANDLE_VALUE;
        return dup;
    }

    /// The filesystem name of the volume `root` is on; empty when the OS does not answer (the ids are then not stable).
    [[nodiscard]] static std::string volume_fs_name(HANDLE root) {
        wchar_t name[MAX_PATH + 1] = {};
        if (::GetVolumeInformationByHandleW(root, nullptr, 0, nullptr, nullptr, nullptr, name, MAX_PATH + 1) == 0)
            return {};
        const std::wstring_view w{name};
        return wtf8_from_utf16(std::u16string(w.begin(), w.end()));
    }

    std::string volume_root_;
    std::vector<std::string> walk_root_;
    Place place_;
    WinDirLegOptions options_;
    bool stable_{false};
    bool opened_{false};
    std::optional<win_rules::OpenFailure> failure_;
    std::optional<yuzu::agent::confined_fs::ConfinedRoot> volume_;
    std::vector<Frame> stack_; // [0] the walk root, then one frame per directory below it

    std::optional<HeldPages> pages_; // the last paged pass (list_page)
    KeptPassSlot<win_detail::KeptScan> kept_; // the pass the stop hook cut, continued by the next matching list_page
};

/// One positioned ReadFile on `h` as read_range's ReadOnce: the count read (0 at end of file), nullopt when the
/// OS failed; a failure stores content_read_failure of its error through `why` when one is given. `h` must stay
/// open, and `why` alive, for as long as the result is used.
[[nodiscard]] inline ReadOnce read_file_once(HANDLE h, fs_read::ReadStatus* why = nullptr) {
    return [h, why](std::uint64_t at, char* buf, std::size_t n) -> std::optional<std::size_t> {
        OVERLAPPED where{};
        where.Offset = static_cast<DWORD>(at & 0xFFFFFFFFu);
        where.OffsetHigh = static_cast<DWORD>(at >> 32);
        DWORD got = 0;
        if (ReadFile(h, buf, static_cast<DWORD>(n), &got, &where))
            return static_cast<std::size_t>(got);
        const DWORD error = GetLastError();
        if (error == ERROR_HANDLE_EOF)
            return std::size_t{0};
        if (why != nullptr)
            *why = content_read_failure(error);
        return std::nullopt;
    };
}

[[nodiscard]] inline std::optional<FileView> open_regular_file(const std::string& path, const DriveClassTest& drive_class) {
    const auto wide = native_path_from_walk(path);
    if (!wide || !volume_is_fixed(path, drive_class)) // re-checked at every open, as the leg asks it when a volume opens
        return std::nullopt;
    auto opened = yuzu::win::open_file_no_reparse(win_detail::to_wstring(*wide));
    if (opened.status != yuzu::win::NoReparseOpen::ok)
        return std::nullopt;
    const auto held = std::make_shared<yuzu::win::NoReparseHandle>(std::move(opened.file));
    const HANDLE h = held->get();

    // The open refuses a directory and a reparse point on the way; a leaf reparse point is opened as
    // itself, so its attributes are checked here, and a device handle fails the disk-type check.
    const auto first = win_detail::stamp_of(h);
    if (!first || (first->attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 ||
        GetFileType(h) != FILE_TYPE_DISK)
        return std::nullopt;

    FileView v;
    v.size = first->size;
    v.mtime = unix_seconds_from_filetime(first->last_write);
    v.read_at = [held](std::uint64_t offset, std::size_t len) {
        return read_range(offset, len, read_file_once(held->get()));
    };
    v.unchanged = [held, size = first->size, last_write = first->last_write] {
        const auto now = win_detail::stamp_of(held->get());
        return now && now->size == size && now->last_write == last_write;
    };
    return v;
}

/// The stamp of an open handle (fs_read::stamped_chunk): the device (`win_detail::device_of`, the value the listing of
/// the file's directory reports as ListResult::dev), file index, size, last-write time and
/// ChangeTime (FileBasicInfo), the last two converted the same way, and the CreationTime from the same query
/// (information only: it is out of the stamp's equality, and a zero CreationTime is absent). ChangeTime is
/// whatever the volume reports, and equality is all the reader asks of it. What the stamp cannot see is in fs_read.hpp. nullopt when either
/// query fails: a failed ChangeTime query is never a zero that would silently restore an older stamp.
[[nodiscard]] inline std::optional<fs_read::FileStamp> content_stamp(HANDLE h) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info))
        return std::nullopt;
    FILE_BASIC_INFO basic{};
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof basic))
        return std::nullopt;
    const std::uint64_t ticks = (static_cast<std::uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
                                info.ftLastWriteTime.dwLowDateTime;
    const auto change = static_cast<std::uint64_t>(basic.ChangeTime.QuadPart);
    const auto birth = birth_seconds_from_filetime(static_cast<std::uint64_t>(basic.CreationTime.QuadPart));
    return fs_read::FileStamp{win_detail::device_of(h),
                              (static_cast<std::uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow,
                              (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow,
                              unix_seconds_from_filetime(ticks),
                              static_cast<std::int64_t>(ticks % 10000000u) * 100,
                              unix_seconds_from_filetime(change),
                              static_cast<std::int64_t>(change % 10000000u) * 100,
                              birth};
}

/// Opens `walk_path` for a content read: an attribute-only probe first, the data handle only after the probe
/// showed a plain local file, and the same checks again on the data handle (the order and the reasons are in
/// the banner). The handle, or why not.
[[nodiscard]] inline std::expected<yuzu::win::NoReparseHandle, fs_read::ReadStatus>
open_for_content(const std::string& walk_path, const DriveClassTest& drive_class) {
    using fs_read::ReadStatus;
    if (const ReadStatus bad = content_path_status(walk_path); bad != ReadStatus::ok)
        return std::unexpected(bad);
    const auto wide = native_path_from_walk(walk_path);
    if (!wide)
        return std::unexpected(ReadStatus::refused);
    if (!volume_is_fixed(walk_path, drive_class))
        return std::unexpected(ReadStatus::mount_refused);
    const std::wstring path = win_detail::to_wstring(*wide);

    const auto opener_reason = [](const yuzu::win::NoReparseOpenResult& r) {
        return content_open_reason(static_cast<std::uint32_t>(r.nt_status));
    };
    // What one handle says: its attributes (content_read_refusal) and that it is a disk file.
    const auto refusal_of = [](HANDLE h) {
        const auto stamp = win_detail::stamp_of(h);
        if (!stamp)
            return ReadStatus::io;
        if (const ReadStatus r = content_read_refusal(stamp->attributes); r != ReadStatus::ok)
            return r;
        return GetFileType(h) == FILE_TYPE_DISK ? ReadStatus::ok : ReadStatus::not_regular;
    };

    {
        const auto probe = yuzu::win::open_file_no_reparse(
            path, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_READ_ATTRIBUTES | SYNCHRONIZE);
        if (probe.status != yuzu::win::NoReparseOpen::ok)
            return std::unexpected(opener_reason(probe));
        if (const ReadStatus r = refusal_of(probe.file.get()); r != ReadStatus::ok)
            return std::unexpected(r); // no data-capable open has been made
    } // the probe closes before the data handle is asked for
    auto data = yuzu::win::open_file_no_reparse(path);
    if (data.status != yuzu::win::NoReparseOpen::ok)
        return std::unexpected(opener_reason(data));
    if (const ReadStatus r = refusal_of(data.file.get()); r != ReadStatus::ok)
        return std::unexpected(r); // swapped between the two opens: refused before any ReadFile
    return std::move(data.file);
}

/// The legs of a walk that crosses volumes: one WinDirLeg per drive letter, built on the first call that names the
/// drive and held until this object is destroyed. A walk path is `X:/` plus components (walk_components); the drive's
/// type is asked before every attempt to open the root (DriveClass::fixed admits it, anything else refuses every call
/// for that drive, and the refusal is kept), because everything below the held root handle is opened relative to it,
/// so a drive letter re-pointed afterwards cannot move a listing. Every call takes the volume's lock: a leg is one
/// walk's, and this is as safe to call from two threads as the stateless leg it replaces. The handles of the current
/// path stay open (kMaxPositionDepth + 1 per volume at most) until a later call moves off that path, the walk root's
/// until the destructor.
class WinVolumeLegs {
public:
    explicit WinVolumeLegs(DriveClassTest drive_class,
                           yuzu::agent::confined_fs::ReparseDirs reparse = yuzu::agent::confined_fs::ReparseDirs::refuse)
        : drive_class_(std::move(drive_class)), reparse_(reparse) {}

    [[nodiscard]] ListResult list(const std::string& dir, std::size_t cap) {
        const auto volume = volume_of(dir);
        if (!volume)
            return refused();
        const std::lock_guard lock(volume->mu);
        return volume->leg.list(dir, cap);
    }

    [[nodiscard]] ListResult list_page(const std::string& dir, const ListFloor& floor, std::size_t cap,
                                       const std::function<bool()>& stop) {
        const auto volume = volume_of(dir);
        if (!volume)
            return refused();
        const std::lock_guard lock(volume->mu);
        return volume->leg.list_page(dir, floor, cap, stop);
    }

    /// What `dir` is to the walk, reached with no link followed: ok, or what the first failed open says.
    [[nodiscard]] RootState root_state(const std::string& dir) {
        const auto volume = volume_of(dir);
        if (!volume)
            return RootState::other;
        const std::lock_guard lock(volume->mu);
        const WinDirLeg::Acquired a = volume->leg.acquire(dir);
        return a.failure ? a.failure->root : RootState::ok;
    }

private:
    struct Volume {
        std::mutex mu;
        WinDirLeg leg;
        Volume(char drive, const DriveClassTest& drive_class, yuzu::agent::confined_fs::ReparseDirs reparse)
            : leg(std::string{drive, ':', '\\'}, {},
                  [drive](const std::string& dir) -> std::optional<std::vector<std::string>> {
                      if (drive_of_walk_path(dir) != drive)
                          return std::nullopt;
                      return walk_components(dir);
                  },
                  options_of(drive, drive_class, reparse)) {}

        [[nodiscard]] static WinDirLegOptions options_of(char drive, const DriveClassTest& drive_class,
                                                         yuzu::agent::confined_fs::ReparseDirs reparse) {
            WinDirLegOptions o;
            o.reparse = reparse;
            o.admit = [drive, drive_class] { return drive_class(drive) == DriveClass::fixed; };
            return o;
        }
    };

    [[nodiscard]] static ListResult refused() {
        ListResult out;
        out.error = true; // not a walk path: nothing is opened
        return out;
    }

    /// The volume of a walk path's drive, built on the first call that names it; null for a path that names none.
    [[nodiscard]] Volume* volume_of(std::string_view dir) {
        const auto drive = drive_of_walk_path(dir);
        if (!drive)
            return nullptr;
        const std::lock_guard lock(mu_);
        auto& slot = volumes_[*drive];
        if (!slot)
            slot = std::make_unique<Volume>(*drive, drive_class_, reparse_);
        return slot.get();
    }

    DriveClassTest drive_class_;
    yuzu::agent::confined_fs::ReparseDirs reparse_;
    std::mutex mu_;
    std::map<char, std::unique_ptr<Volume>> volumes_;
};

/// The filesystem the walk goes through, over `legs`: every listing is the held leg of its drive (WinVolumeLegs).
/// Every file is opened relative to its volume root with no reparse point followed at any component, and an entry
/// that is itself a reparse point is typed link and never opened; `drive_class` is re-asked before every FILE open
/// (live_drive_class in production), a file open resolving its drive letter again.
[[nodiscard]] inline FsOps make_fs_ops(const std::shared_ptr<WinVolumeLegs>& legs, const DriveClassTest& drive_class) {
    FsOps ops;
    ops.list = [legs](const std::string& dir, std::size_t cap) { return legs->list(dir, cap); };
    ops.list_page = [legs](const std::string& dir, const ListFloor& floor, std::size_t cap,
                           const std::function<bool()>& stop) { return legs->list_page(dir, floor, cap, stop); };
    ops.open_file = [drive_class](const std::string& path) { return open_regular_file(path, drive_class); };
    ops.now = [] { return std::chrono::steady_clock::now(); };
    return ops;
}

[[nodiscard]] inline FsOps make_fs_ops(const DriveClassTest& drive_class) {
    return make_fs_ops(std::make_shared<WinVolumeLegs>(drive_class), drive_class);
}

} // namespace yuzu::shared::fs_walk

#endif // _WIN32
