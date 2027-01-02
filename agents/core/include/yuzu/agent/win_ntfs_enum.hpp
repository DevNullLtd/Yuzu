#pragma once

/**
 * win_ntfs_enum.hpp -- bounded NTFS metadata reads: the facts of one volume, one page of its file
 * records, every name of a batch of files by id, and the change journal's current position and
 * one batch of its records.
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * Each read is a DeviceIoControl or an open-by-id with no deadline of its own. Bounding the wait
 * needs a detached worker, whose code must not live in a plugin the agent can unload (ADR-3008,
 * bounded_single_flight.hpp). A plugin calls the exported functions below and spells no volume
 * open and no control code. Every function has its own process-wide slot (each journal read one
 * per volume): one read in flight, a
 * second caller waits for a healthy read inside its own deadline, and after a deadline hit callers
 * are answered Abandoned until the blocked worker returns. Every field of a result other than
 * `status` is meaningful only when status == Completed.
 *
 * WHAT THEY MAY DO. tests/test_win_ntfs_enum_lexical.py pins the control codes, the path opens and
 * the rights over win_ntfs_enum.cpp. The name grammar and the non-Windows answer are held by unit
 * tests; the sharing mode of the opens is pinned by neither.
 *   - The volume argument must pass ntfs::valid_volume_name ("C:" or "Volume{guid}") or the answer
 *     is win_error 87 with no call. 87 is not reserved to that refusal (see OTHER VOLUMES).
 *   - read_ntfs_volume, read_usn_enum_page, read_usn_journal_position and read_usn_journal open the
 *     volume device GENERIC_READ with full sharing and use it for FSCTL_GET_NTFS_VOLUME_DATA,
 *     FSCTL_QUERY_USN_JOURNAL, IOCTL_STORAGE_QUERY_PROPERTY, FSCTL_ENUM_USN_DATA and
 *     FSCTL_READ_USN_JOURNAL only. No journal is created, resized or deleted. They never read file data from
 *     it. That open needs an administrator: an unprivileged caller is answered Completed with
 *     win_error 5 and decides for itself what that means.
 *   - read_file_names_by_id never opens the volume device. It opens the volume root directory as
 *     the OpenFileById hint (and sends it FSCTL_GET_NTFS_VOLUME_DATA, a code that needs no access
 *     right, for the volume's serial), and each by-id open asks FILE_READ_ATTRIBUTES only and
 *     opens a reparse point as itself.
 *   - This code enables and adjusts no privilege (pinned). But the by-id opens carry backup
 *     semantics on the process token, so while SeBackupPrivilege is enabled on it (the service
 *     account, or another agent thread inside a PrivilegeScope) a file's ACL does not refuse them.
 *     Names are NOT access-controlled by this call: the enumeration already gives every name to the
 *     same caller. An id's win_error 5 is that token refused at that moment, never a statement
 *     about who may see the name.
 *   - Non-Windows builds answer Completed with win_error 120 (ERROR_CALL_NOT_IMPLEMENTED).
 * The worker opens, uses and closes every handle itself; its arguments are copies; the result is
 * plain data.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

#include <ntfs_usn_parsers.hpp> // agents/shared

namespace yuzu::agent::win {

/// Per call. The names call stops taking new ids at three quarters of it (see FileNames).
inline constexpr std::chrono::milliseconds kNtfsVolumeDeadline{5000};
inline constexpr std::chrono::milliseconds kFileNamesDeadline{5000};

/// One enumeration page. Its control call passes every unused MFT record slot until the buffer
/// fills or the MFT ends, so its time grows with that gap, not with the buffer. Measured on one
/// Windows 11 build 26100 host (NVMe; C: MFT 3,924,033,536 bytes = 3,832,064 slots):
///   - the page from FRN 937,825 to 3,832,064 (2,894,239 slots, 6,292 records, 560,360 bytes) ran
///     past a 5000 ms deadline twice under load (cut off, so its worst is not known) and took
///     1171.7 ms, then 797 to 818 ms, with no deadline;
///   - on a just-attached VHDX, the page from FRN 11,942 to 983,654 (971,712 slots, 11,596
///     records; 960,000 of its 1,000,000 files had been deleted) took 1231.9, 1305.0 and
///     1385.5 ms cold and about 300 ms warm.
/// NOT BOUNDED. By extrapolation, not measurement: at the cold VHDX rate, about 1.3 to 1.4 ms per
/// 1,000 slots, 4x one page's time (ADR-3008 D6) stays inside this constant only up to a gap of
/// about 10 million slots on this device class. The cut-off C: samples were slower (over 1.7 ms
/// per 1,000 slots), so under load it covers less. A larger gap or a slower device can end a
/// healthy page TimedOut, which is an incomplete walk and never its end. One page passes at most
/// mft_valid_bytes / bytes_per_file_record slots (NtfsVolume); a caller that must cover more
/// passes a longer deadline. The deadline is also how long one call can hold its caller's thread:
/// for its own page, or waiting behind a page already in flight (the slot wait is inside the
/// deadline). A caller on a shared worker pool, a shutdown path or any other time-bound path
/// passes a deadline that path can afford, or runs the walk where a hold this long is allowed; it
/// does not pass this constant by default.
inline constexpr std::chrono::milliseconds kUsnEnumDeadline{60000};

/// Each of the two journal reads: the position read (a query) and the batch read (a query and a read).
inline constexpr std::chrono::milliseconds kUsnJournalDeadline{5000};

/// How a journal read ended. The OS's answer is named here and ruled nowhere: what an end means
/// depends on the call made and on what the caller holds, so the caller decides.
enum class UsnJournalEnd {
    ok,
    entry_deleted,      ///< 1181, or a start outside what the journal holds
    delete_in_progress, ///< 1178
    not_active,         ///< 1179: the volume has no journal
    id_mismatch,        ///< the journal's id is not the caller's
    access_denied,      ///< 5: the volume could not be opened or asked
    failed,             ///< anything else, a refused or short answer included
};

/// The journal's current place on one volume. The three numbers are set only when `end` is ok.
struct UsnJournalPosition {
    BoundedStatus status = BoundedStatus::Rejected;
    UsnJournalEnd end = UsnJournalEnd::failed;
    std::uint32_t win_error = 0;  ///< the failing call's code; 0 when none failed
    std::uint64_t journal_id = 0; ///< changes when the journal is deleted and made again
    std::uint64_t first_usn = 0;  ///< the oldest record the journal still holds
    std::uint64_t next_usn = 0;   ///< where the next record will be written
};

/// One journal read: the records from a start USN, as many as one 64 KiB answer holds. The call
/// does not wait for a record to be written. records, next_usn and more are set only when `end` is
/// ok; a page the decoder refuses is `failed` with win_error 13 and no records.
struct UsnJournalBatch {
    BoundedStatus status = BoundedStatus::Rejected;
    UsnJournalEnd end = UsnJournalEnd::failed;
    std::uint32_t win_error = 0; ///< the failing call's code; 0 when none failed
    std::uint64_t next_usn = 0;  ///< the start of the next read
    bool more = false;           ///< the journal held records past next_usn when it was queried
    std::vector<yuzu::shared::ntfs::UsnJournalRecord> records;
};

/// The most ids one read_file_names_by_id call takes. More is refused with win_error 87.
inline constexpr std::size_t kMaxFileNameIds = 1024;

/// A file id: the 64-bit NTFS file reference number, and the high half of a 128-bit id (always
/// 0 on NTFS). An id with a non-zero high half is not resolved: its entry is answered win_error 87
/// (ERROR_INVALID_PARAMETER) and no open is made. See FileNameEntry::win_error for what 87 means.
/// Pass the id with its sequence number: on one Windows 11 host the bare root id 5 answered 87
/// (measured for the root only).
struct NtfsFileId {
    std::uint64_t lo = 0;
    std::uint64_t hi = 0;
};

/// Whether a device pays a seek penalty. `unknown` is a device that did not answer or was not asked
/// (a volume that is not NTFS returns before the storage queries), never `none` (solid state).
enum class SeekPenalty { unknown, none, incurs };

/// OTHER VOLUMES, measured on one Windows 11 build 26100 host. Each figure is win_error, the names
/// call's being the whole call's:
///
///   volume                                  read_ntfs_volume   read_usn_enum_page   names by id
///   FAT32, exFAT                            0 (ntfs false)     1                    1
///   partition with no filesystem (RAW)      87                 87                   1005
///   BitLocker-locked (password protector)   87                 87                   0x80310000
///   ReFS                                    not measured       not measured         not measured
///
/// So 87 is not reserved to a refused volume name: a caller that must tell the two apart checks the
/// name itself (ntfs::valid_volume_name). Only ntfs false WITH win_error 0 means "not NTFS"; with
/// win_error set, ntfs false says nothing about the filesystem.

/// The facts of one volume. win_error is 0 when every fact was read, else the first failing
/// control call's code. A volume that is not NTFS (ntfs false, win_error 0), a journal that is
/// not active and a storage property the device does not answer are answers, not errors.
struct NtfsVolume {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t win_error = 0;
    bool ntfs = false;
    std::uint64_t volume_serial = 0;
    std::uint64_t mft_valid_bytes = 0;
    std::uint32_t bytes_per_file_record = 0;
    bool journal_active = false;
    std::uint64_t journal_id = 0;     ///< 0 when the journal is not active
    SeekPenalty seek_penalty = SeekPenalty::unknown;
    std::uint32_t bus_type = 0;       ///< STORAGE_BUS_TYPE; 0 unknown (not answered or not asked)
};

/// VOLUME IDENTITY. Every call re-opens the volume by name, and a start id or an id list means
/// something only on the volume that produced it. Each page and each names result therefore
/// carries `volume_serial`, read with FSCTL_GET_NTFS_VOLUME_DATA from the handle its data came
/// from, and a serial that cannot be read fails the call. A caller joins pages and names batches
/// only while every volume_serial equals the first; on a change the listing is incomplete. Two
/// volumes cloned from one image share a serial, so equal serials are necessary, not sufficient.

/// One FSCTL_ENUM_USN_DATA call. A page with win_error or parse_error set carries no records and no
/// next_frn and ends the walk as incomplete: a caller never restarts it from FRN 0 or resumes it
/// from a next_frn of 0. An `end` page carries its volume_serial.
struct UsnEnumPage {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t win_error = 0;
    bool end = false;                 ///< ERROR_HANDLE_EOF: there is no page past the start id
    std::uint64_t volume_serial = 0;  ///< of the volume the page was read from (see above)
    std::uint64_t next_frn = 0;       ///< the start id to pass for the next page
    std::optional<yuzu::shared::ntfs::UsnParseError> parse_error; ///< the buffer was refused: no records
    std::vector<yuzu::shared::ntfs::UsnRecord> records;
};

/// What one id resolved to.
struct FileNameEntry {
    /// 0 resolved; else the id's own code, or the unattempted code. 87 is the code this call gives
    /// an id whose high half is non-zero (no open made), and it is NOT reserved to that refusal: an
    /// attempted id keeps whatever its open or query answered, and an id the volume does not hold
    /// answers 87 too (measured with an id taken from another volume). A per-id 87 is therefore
    /// read against the id the caller passed (a non-zero `hi` is the refusal), never by its value
    /// alone.
    /// When the whole call failed (FileNames::win_error set, processed 0) every entry carries the
    /// call's code and no id was attempted, 87 included for a refused volume name or id count, so a
    /// per-id 87 is read against FileNames::win_error first and only then against the id's `hi`.
    /// 13 (ERROR_INVALID_DATA) is the code this call gives an id whose link list the decoder
    /// refused; like 87 it is not reserved to that cause.
    std::uint32_t win_error = 0;
    bool truncated = false;           ///< a name is missing: more links than the cap or than the
                                      ///< read buffer held, a link whose parent directory's open
                                      ///< was refused or whose path could not be read, a link whose
                                      ///< own name holds a backslash (read back, it would split into
                                      ///< two components), or the time budget ended between two links
    std::vector<std::u16string> paths; ///< one per hard link, volume-relative UTF-16. The root
                                       ///< directory's one link names itself as its parent, so
                                       ///< the root's own id answers the one path "\"
};

/// The names of a batch of files.
///
/// COMPLETENESS. When status is Completed, `entries` holds EXACTLY one entry per input id, in
/// input order. Ids [processed, n) were not attempted, and each carries an explicit code and no
/// paths: 1460 (ERROR_TIMEOUT) when the worker's time budget ended, 234 (ERROR_MORE_DATA) when
/// the result size cap was reached. An attempted id keeps its own win_error (0 on success). A
/// caller can therefore never read a short answer as a full one: it resumes from ids[processed].
/// When status is not Completed, `entries` is empty and every id is unprocessed. When a whole
/// call fails (the volume root cannot be opened or its serial read, the volume name or id count
/// is refused), every entry carries that code and processed is 0.
///
/// The first id is always attempted, so a Completed answer to a non-empty batch has processed of
/// at least 1 unless win_error is set; a first id that itself runs past the deadline is an honest
/// TimedOut. After the first, the worker stops taking new ids once three quarters of the call's
/// deadline has elapsed, so the partial answer returns inside the caller's wait instead of being
/// discarded as TimedOut; the same budget ends the links of one file (FileNameEntry::truncated).
/// One by-id open that itself blocks past the whole deadline still ends the call as TimedOut.
///
/// `volume_serial` is the volume the names were read from (see UsnEnumPage); 0 when the call
/// failed.
struct FileNames {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t win_error = 0;      ///< the whole-call failure code, else 0
    std::uint32_t processed = 0;      ///< ids handed to the resolver
    std::uint64_t volume_serial = 0;  ///< of the volume the names were read from
    std::vector<FileNameEntry> entries;
};

/// The facts of `volume`. One bounded read.
YUZU_EXPORT NtfsVolume read_ntfs_volume(std::string_view volume,
                                        std::chrono::milliseconds deadline);

/// One FSCTL_ENUM_USN_DATA call (MFT_ENUM_DATA_V1, USN range 0 to the maximum, major versions 2
/// to 3) from `start_frn`, into a 1 MiB buffer. Pacing between pages is the caller's.
YUZU_EXPORT UsnEnumPage read_usn_enum_page(std::string_view volume, std::uint64_t start_frn,
                                           std::chrono::milliseconds deadline);

/// Every name of each of `ids` (at most kMaxFileNameIds). See FileNames.
YUZU_EXPORT FileNames read_file_names_by_id(std::string_view volume,
                                            const std::vector<NtfsFileId>& ids,
                                            std::chrono::milliseconds deadline);

/// Where the change journal of `volume` stands, from one FSCTL_QUERY_USN_JOURNAL. One read in
/// flight per volume.
YUZU_EXPORT UsnJournalPosition read_usn_journal_position(std::string_view volume,
                                                         std::chrono::milliseconds deadline);

/// The records of `volume` from `start_usn` on, from the journal `journal_id` names: one
/// FSCTL_QUERY_USN_JOURNAL and at most one FSCTL_READ_USN_JOURNAL. Another journal id is
/// id_mismatch and a start outside what the journal holds is entry_deleted, both without a journal read.
/// One read in flight per volume.
YUZU_EXPORT UsnJournalBatch read_usn_journal(std::string_view volume, std::uint64_t journal_id,
                                             std::uint64_t start_usn,
                                             std::chrono::milliseconds deadline);

/// Test seams: same driver, same slot, injected reader (it receives the validated name and the
/// copied arguments, and must own everything it touches). The name and id count are validated
/// before the reader is called. No default arguments (see keychain_read.hpp).
YUZU_EXPORT NtfsVolume read_ntfs_volume_for_test(
    std::string_view volume, std::chrono::milliseconds deadline,
    const std::function<NtfsVolume(const std::string&)>& reader);

YUZU_EXPORT UsnEnumPage read_usn_enum_page_for_test(
    std::string_view volume, std::uint64_t start_frn, std::chrono::milliseconds deadline,
    const std::function<UsnEnumPage(const std::string&, std::uint64_t)>& reader);

YUZU_EXPORT FileNames read_file_names_by_id_for_test(
    std::string_view volume, const std::vector<NtfsFileId>& ids,
    std::chrono::milliseconds deadline,
    const std::function<FileNames(const std::string&, const std::vector<NtfsFileId>&)>& reader);

/// The journal seam injects the OS call, not the answer, so the rules around it are what a test sees:
/// `query` fills the position's id, first and next and returns the call's win_error (0 success).
YUZU_EXPORT UsnJournalPosition read_usn_journal_position_for_test(
    std::string_view volume, std::chrono::milliseconds deadline,
    const std::function<std::uint32_t(const std::string&, UsnJournalPosition&)>& query);

/// `read(journal_id, start_usn, out, got)` stands for the one journal read: it fills `out`, sets
/// `got` to the bytes it wrote and returns the call's win_error.
YUZU_EXPORT UsnJournalBatch read_usn_journal_for_test(
    std::string_view volume, std::uint64_t journal_id, std::uint64_t start_usn,
    std::chrono::milliseconds deadline,
    const std::function<std::uint32_t(const std::string&, UsnJournalPosition&)>& query,
    const std::function<std::uint32_t(std::uint64_t, std::uint64_t, std::span<std::byte>,
                                      std::uint32_t&)>& read);

} // namespace yuzu::agent::win
