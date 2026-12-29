#pragma once

/**
 * win_file_ea.hpp -- bounded read and write of ONE NTFS extended attribute (the file tag) on a file the
 * caller already holds open (ADR-3008).
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * The attribute calls have no deadline of their own: a stalled volume or a hung filter driver holds them for
 * ever. Bounding the wait needs a detached worker, whose code must not live in a plugin the agent can unload
 * (see bounded_single_flight.hpp). A plugin calls the exported functions and never the driver. No plugin
 * names either call, and a lexical gate (tests/test_bounded_os_call_lexical.py, item (k)) refuses a plugin
 * that does. Agent core's walk (walk_read.cpp) is the one caller of the two calls, and the same gate holds that
 * (item (v)).
 *
 * WHAT ONE CALL DOES (Windows)
 * ----------------------------
 * The caller passes a file HANDLE it holds, as `void*` (this header names no Windows type). The call
 * duplicates that handle on the calling thread and does everything else on a worker thread, which owns the
 * duplicate. The worker judges the duplicate (a refusal is answered before any attribute-right open), opens
 * the file ONCE more with ReOpenFile on the duplicate asking only attribute rights (read: read EA, read
 * attributes, synchronize; write adds write EA; every share mode; never a data right, never backup
 * semantics), and judges and identifies that handle again. The caller's handle, its position and its access
 * rights are never used for the attribute calls.
 *
 * The attribute is ONE fixed name, kFileTagEaName, of at most kFileTagEaMaxValueBytes bytes. The name is not
 * a parameter: a generic writer could set the attributes other writers own. A read is one NtQueryEaFile for
 * that one name into a fixed, zeroed buffer of kEaQueryBufferBytes, never resized; only the bytes the OS says
 * it returned are decoded, and an attribute that does not fit the buffer, or is longer than
 * kFileTagEaMaxValueBytes, is `truncated` with no bytes returned. The record's Flags byte and
 * NextEntryOffset are not read: the lengths, the name and the value of the first record decide. A write is one NtSetEaFile of one record,
 * so every other attribute of the file is untouched; it removes nothing to make room (a full attribute space
 * is `ea_limit`).
 *
 * WHAT IT REFUSES, BEFORE ANY ATTRIBUTE-RIGHT OPEN
 * ------------------------------------------------
 * The worker exposes its own thread's cloud-files view first, as the handle hash's worker does, so a file's
 * recall attributes are judged as they are; a worker that cannot have the view answers `unsupported` and asks
 * the OS nothing.
 * The attributes of the held handle are judged first (content_read_refusal, fs_walk_win.hpp): a directory, a
 * device or a handle that answers its queries and is not a disk file (a pipe) is `not_regular`; a handle whose
 * attribute or stamp query fails is `unknown` with the OS code, because those queries run before the disk-file
 * test; a file with the offline, recall-on-open or recall-on-data-access attribute is `placeholder`; any other
 * reparse point is `link`. The same judgment is
 * made again on the attribute handle before its first query. A write of an empty value, or of more than
 * kFileTagEaMaxValueBytes bytes, is `invalid_value` with no OS call: a zero-length set would delete the
 * attribute.
 *
 * THE DEFAULT DATA STREAM. The tag is one attribute of the file and describes the file's default data
 * stream. The caller holds a handle on that stream. The calls open, create, alter and remove no stream, and
 * a handle on another stream is not told apart: that is a precondition on the caller, not something the
 * call checks. tests/unit/test_win_file_ea.cpp pins what such a handle answers (RESIDUALS, below) and that
 * every stream is left as it was.
 *
 * WHAT `changed` MEANS
 * --------------------
 * A write takes `expected`, the stamp the handle hash returned for the same file (fs_read::FileStamp: volume,
 * file id, size, last-write time and change time). Any difference between `expected` and the file's stamp
 * (taken on the held handle, again on the attribute handle, and before and after the comparison read) is
 * `changed` and nothing is written: the file is not the one the digest describes. A read is `changed` when
 * the stamp moves while it runs, or when the attribute handle is another file than the held one. The change
 * time is part of the stamp, so a file whose metadata is touched between the hash and the write stays
 * untagged until it is hashed again.
 *
 * `unchanged` is a write that found the attribute already holding exactly the bytes asked: no set call is
 * made, and the stamp that comes back is the one read after the comparison.
 *
 * AFTER THE SET. The stamp is taken again once the set has answered. The set itself moves the change time, so
 * `ok` carries that stamp. A volume, file id, size or last-write time that is not the one `expected` named
 * is `changed`: the attribute was written, but the file is not the one the digest describes, so the tag
 * cannot verify (it binds size and last-write time) and the caller hashes the file again. A set that fails
 * answers its own outcome with its NTSTATUS, and a call whose stop point has passed makes no set (`timeout`). A
 * set that lands and is followed by a stamp query that fails answers that failure with no stamp: the attribute
 * is already written.
 *
 * AFTER A TimedOut WRITE. A write that answers TimedOut can still land when the OS returns, and the caller
 * records nothing from it. A write that landed moved the file's change time, so a retry with the same
 * `expected` answers `changed` before any attribute-right open; the caller then hashes the file again, and
 * the write that follows finds the stored bytes equal (the tag binds no change time, so the same content
 * seals to the same bytes) and answers `unchanged` with no set call. A write that did not land is written by
 * the retry. The cost of a late write is one more hash of that file, never a wrong tag.
 *
 * RESIDUALS
 * ---------
 *   - Change detection is by stamp (fs_read.hpp lists what a stamp cannot see: a rewrite inside one timestamp
 *     tick, a volume that keeps no change time, a writer that resets it).
 *   - The comparison is not atomic with the set, and the check after the set does not compare the change time:
 *     a same-size rewrite that restores the last-write time between the last comparison and the set answers
 *     `ok`. `ok` alone does not prove the tag was written over the bytes the caller hashed.
 *   - A volume that keeps no extended attributes answers `unsupported`. A file the OS reports no attribute for
 *     is `absent`, so `absent` on a volume this header does not name is not proof that attributes are kept.
 *   - A handle on a named stream is not told apart from one on the default stream. Through one, a read answers
 *     `query_failed` with STATUS_INVALID_PARAMETER (0xC000000D) and no value, a write makes no set, and no
 *     stream of the file is changed; tests/unit/test_win_file_ea.cpp pins each.
 *
 * ONE CALL IN FLIGHT, ABANDONED WORKERS
 * -------------------------------------
 * Reads and writes share one slot and one deadline, kFileEaDeadline: the calls take milliseconds. A call that
 * finds a healthy call in flight waits for it inside its own deadline. A call past its deadline answers
 * `TimedOut`; its worker stays blocked until the OS returns, and callers are answered `Abandoned` until it
 * has. The slot is one for the whole process, not one per volume: a call blocked on one volume answers
 * `Abandoned` to the tag calls on every volume until the OS returns. A refusal by the outstanding-call
 * ceiling, and a setup that cannot be made (the call's buffers cannot be allocated), is `Rejected`: no worker
 * runs and the duplicate is closed on the calling thread. A duplicate that cannot be made (a null or invalid
 * handle, or an OS error from DuplicateHandle) is not a setup that failed: the call answers `Completed` with
 * `unknown` or the mapped refusal and the OS code, before any slot is taken. A throw inside the worker answers `Completed` with
 * outcome `unknown`, never `TimedOut`. The write takes the caller's stop flag and reads it with its own stop
 * point immediately before the one set (`cancelled`, nothing written); a set already issued to the OS completes,
 * and the read has no flag: one short call under a ceiling checks its own stop point.
 *
 * WHO CLOSES THE HANDLES. The duplicate is made on the calling thread, the only thread on which the caller's
 * handle is known to be open, and handed to the worker: once a call is admitted the worker is the sole owner
 * of the duplicate and of the attribute handle, and closes both on its own thread, inside its body, before the
 * slot is freed (a worker blocked in an OS call closes them after the OS returns, and only then frees the
 * slot). A call whose worker never runs closes its unused duplicate on the calling thread.
 *
 * THE RESULT. `status` says whether the call completed (BoundedStatus); every other field is empty unless it
 * is Completed. `outcome` is the typed cause and is never collapsed; `value` is the attribute only when a read
 * is `ok`; `stamp` is the file's stamp at which the answer holds, set for `ok`, `absent`, `truncated` and
 * `unchanged`; an OS error that is not mapped keeps its code in `os_error`, and the status the attribute call
 * answered keeps its NTSTATUS in `nt_status`.
 *
 * NO PRIVILEGE, NO LOGGING. The calls enable no privilege and open without backup intent, so the rights of the
 * account the agent runs as decide every open. They log nothing: the typed result is the report.
 *
 * NON-WINDOWS builds have no handle to read or write, and answer before any worker starts, Completed: a write of an
 * empty value or of more than kFileTagEaMaxValueBytes bytes is `invalid_value` (the value is refused first, on
 * every OS), and every other call is `unsupported`.
 */

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include <fs_read.hpp> // fs_read::FileStamp (agents/shared)

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/win_file_hash.hpp> // HandleHashFacts: what a handle says about its file
#include <yuzu/plugin.h>                // YUZU_EXPORT

namespace yuzu::agent {
class SingleFlightSlot; // bounded_single_flight.hpp: agent-core and test images only
}

namespace yuzu::agent::win {

/// The one attribute the calls read and write. Not a parameter.
inline constexpr std::string_view kFileTagEaName = "YUZU.IMPRINT";
/// The longest value a call reads or writes (a file tag is 50 bytes).
inline constexpr std::size_t kFileTagEaMaxValueBytes = 128;
/// The one size of the buffer an attribute query answers into: a record for a value of the cap and the
/// longest name the file keeps fit with room to spare. It is never resized.
inline constexpr std::size_t kEaQueryBufferBytes = 512;
/// The deadline every call is clamped to. On one local NTFS volume the slowest of 200 reads took 0.65 ms and the
/// slowest of 200 writes 0.31 ms (ADR-3008 D6 records that run). A Windows run of the walk's tag leg (one Windows
/// 11 host, NTFS, debug build, as an elevated administrator and as SYSTEM, idle and under load) kept a tag read or
/// write under 1 ms, a refused write (access denied) took 1.1 ms, and real-time antivirus scanning made no
/// measurable difference. Not measured: a release build, the agent's service account or a standard-user token, a
/// cloud placeholder window, ReFS, a network share.
inline constexpr std::chrono::milliseconds kFileEaDeadline{5000};

/// Why a Completed call ended. Never collapsed: each cause keeps its own value.
enum class FileEaOutcome {
    ok,                ///< read: `value` and `stamp` are the attribute; write: the attribute was written, `stamp` is the file's after it
    absent,            ///< read: the file has no attribute under the name (or an empty one)
    unchanged,         ///< write: the attribute already held exactly these bytes; nothing was written
    changed,           ///< the stamp differs from `expected`, moved during the call, or the attribute handle is another file
    timeout,           ///< the call's own stop point passed before the set; nothing was written
    cancelled,         ///< write: the caller's stop flag was set before the set; nothing was written
    not_regular,       ///< a directory, a device or not a disk file
    link,              ///< a reparse point that is not a placeholder
    placeholder,       ///< an offline or recall-on-open or recall-on-data-access file
    truncated,         ///< read: the attribute is larger than kFileTagEaMaxValueBytes or than the query buffer; no bytes are returned
    ea_limit,          ///< write: the file's attribute space cannot take the record; nothing was removed to make room
    invalid_value,     ///< write: the value is empty or longer than kFileTagEaMaxValueBytes; no OS call was made
    unsupported,       ///< this build or this volume keeps no extended attributes, or the worker could not be given the exposed cloud-files view (nothing was asked of the OS)
    read_only,         ///< write: the set answered media-write-protected; a write-protected volume refused at the open is `reopen_failed` (ERROR_WRITE_PROTECT in `os_error`)
    access_denied,     ///< refused for the account's rights, at an open or at the set
    sharing_violation, ///< refused because another handle holds the file
    reopen_failed,     ///< the one attribute-right open failed for another cause; `os_error` is its code
    query_failed,      ///< the attribute query failed or answered bytes that do not decode; `nt_status` is its status
    set_failed,        ///< the set failed for another cause; `nt_status` is its status
    unknown,           ///< a failure no other value names (an invalid handle, a failed stamp query, a throw); `os_error` is its code when it has one
};

struct FileEaResult {
    BoundedStatus status = BoundedStatus::Rejected;
    FileEaOutcome outcome = FileEaOutcome::unknown; ///< meaningful only when status is Completed
    std::uint32_t os_error = 0;                     ///< the OS code of a failure, else 0
    std::uint32_t nt_status = 0;                    ///< the NTSTATUS of a failed attribute call, else 0
    std::string value;                              ///< a read's bytes, only when outcome is ok
    yuzu::shared::fs_read::FileStamp stamp;         ///< ok, absent, truncated or unchanged
};

/// What one NtQueryEaFile answered: its status, the byte count the OS reports, and the whole fixed buffer.
/// The op never trims and never decodes; the portable flow decodes only the returned count.
struct EaQueryReply {
    std::uint32_t nt_status = 0;
    std::uint64_t returned = 0;
    std::span<const std::byte> storage; ///< valid while the ops that returned it live
};

/// The OS calls the worker makes, injected by a test. Each answers its failure as an OS error code (or an
/// NTSTATUS for the two attribute calls). The closures own everything they touch: they run on a worker that
/// can outlive the call.
struct FileEaOps {
    using Facts = std::function<std::expected<HandleHashFacts, std::uint32_t>()>;
    Facts held_facts;                                   ///< of the caller's file, through the duplicate
    std::function<std::uint32_t()> reopen;              ///< the ONE attribute-right open: 0, or the OS error
    Facts ea_facts;                                     ///< of the attribute handle, once it is open
    std::function<EaQueryReply()> query;                ///< NtQueryEaFile for kFileTagEaName
    std::function<std::uint32_t(std::string_view record)> set; ///< NtSetEaFile of one record: its NTSTATUS
};

/// Builds the ops on the calling thread; a throw, or null ops, is `Rejected`.
using FileEaSetup = std::function<std::unique_ptr<FileEaOps>()>;

/// Reads the one attribute of the file the caller holds `file_handle` on (a HANDLE as `void*`; this header
/// names no Windows type), within `deadline` clamped to [0, kFileEaDeadline]. No default arguments (see
/// keychain_read.hpp). A build with no such handle answers Completed with `unsupported`.
YUZU_EXPORT FileEaResult read_tag_ea_bounded(void* file_handle, std::chrono::milliseconds deadline);

/// Writes `value` (1 to kFileTagEaMaxValueBytes bytes: anything else is `invalid_value` with no OS call) as the
/// one attribute of the file the caller holds `file_handle` on, if the file still has the stamp `expected`
/// (what `changed` means, above). `cancel` is the caller's stop flag (a flag from make_hash_cancel_flag(), whose
/// control block is agent-core's): the worker holds a copy and reads it immediately before the one set, and a set
/// seen with the flag raised is `cancelled` with nothing written; a null `cancel` never cancels. No default
/// arguments. A build with no such handle answers Completed with `invalid_value` for an empty or over-cap value
/// and `unsupported` otherwise.
YUZU_EXPORT FileEaResult write_tag_ea_bounded(void* file_handle, std::string_view value,
                                              const yuzu::shared::fs_read::FileStamp& expected,
                                              std::shared_ptr<const std::atomic<bool>> cancel,
                                              std::chrono::milliseconds deadline);

/// Test seams: the same driver, flows and results as the two calls, over ops built by `setup` on the calling
/// thread and a slot of the test's own (it must outlive any abandoned worker: never destroy it). For test
/// binaries only. No default arguments (see keychain_read.hpp).
YUZU_EXPORT FileEaResult read_tag_ea_for_test(SingleFlightSlot& slot, const FileEaSetup& setup,
                                              std::chrono::milliseconds deadline);
/// The same call as read_tag_ea_for_test on a worker whose thread cannot be given the exposed cloud-files view:
/// the answer is `unsupported` and not one op ran.
YUZU_EXPORT FileEaResult read_tag_ea_unexposed_for_test(SingleFlightSlot& slot, const FileEaSetup& setup,
                                                        std::chrono::milliseconds deadline);
YUZU_EXPORT FileEaResult write_tag_ea_for_test(SingleFlightSlot& slot, const FileEaSetup& setup,
                                               std::string_view value,
                                               const yuzu::shared::fs_read::FileStamp& expected,
                                               std::shared_ptr<const std::atomic<bool>> cancel,
                                               std::chrono::milliseconds deadline);

} // namespace yuzu::agent::win
