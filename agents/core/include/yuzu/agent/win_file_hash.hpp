#pragma once

/**
 * win_file_hash.hpp -- bounded, cancellable SHA-256 of the content of a file the caller already holds
 * open (ADR-3008).
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * A read of a file's content has no deadline of its own: a stalled volume, a hung filter driver or a
 * dead mount holds the read for ever. Bounding the wait needs a detached worker, whose code must not
 * live in a plugin the agent can unload (see bounded_single_flight.hpp). A plugin calls the exported
 * function and never the driver.
 *
 * WHAT ONE CALL DOES (Windows)
 * ----------------------------
 * The caller passes a file HANDLE it holds, as `void*` (this header names no Windows type). The call
 * duplicates that handle and does everything else on a worker thread, which owns the duplicate. Neither
 * the caller's handle nor the caller's position in the file is ever used for a read: the data comes
 * from ONE separate file object opened with ReOpenFile on the duplicate (read data, read attributes,
 * synchronize; every share mode; no backup semantics), which has a file position of its own, so the
 * caller's position and the file's bytes are not moved by this call. The file is read in sequential
 * 64 KiB chunks, up to `max_bytes`.
 *
 * WHAT IT REFUSES, BEFORE ANY DATA-RIGHT OPEN
 * -------------------------------------------
 * The attributes of the held handle are judged first (content_read_refusal, fs_walk_win.hpp): a
 * directory, a device or a handle that is not a disk file is `not_regular`; a file with the offline,
 * recall-on-open or recall-on-data-access attribute is `placeholder`; any other reparse point is
 * `link`. No data-right open is made for any of them. A file larger than `max_bytes` is `oversize`
 * before any read. The same attributes are judged again on the data handle before its first read.
 *
 * WHAT `changed` MEANS
 * --------------------
 * The data handle's volume serial and file id must equal the held handle's before the first read. The
 * file's stamp (size, last-write time, change time, volume and file id: fs_read::FileStamp) is taken on
 * the data handle before the first read and again after the last: any difference, a read past the
 * stamped size, or an end of file short of it is `changed`, and no digest is returned. The stamp that
 * comes back with `ok` is the one taken before and after.
 *
 * RESIDUALS
 * ---------
 *   - A file can gain a recall attribute between the attribute judgment and the data-right open; the
 *     judgment on the data handle, before its first read, is the bound, and the stamp taken after the
 *     last read shows a change made during the read.
 *   - The digest is of the content as read between the two stamps. What the caller does with it later
 *     is outside them: a file rewritten after the last stamp is not seen by this call.
 *   - Change detection is by stamp (fs_read.hpp lists what a stamp cannot see: a same-size rewrite
 *     inside one timestamp tick, a volume that keeps no change time, a writer that resets it).
 *
 * ONE CALL IN FLIGHT, ABANDONED WORKERS
 * -------------------------------------
 * One call per process is in flight: a second concurrent call answers `Busy` at once and starts no
 * worker. A call past its deadline answers `TimedOut`; its worker stops at the next chunk boundary
 * (its own deadline has passed too), or, when it is blocked inside one ReadFile, stays blocked until the
 * OS returns. Callers are answered `Abandoned` until it has returned. A refusal by the outstanding-call
 * ceiling is `Rejected`, and so is a setup that cannot be made (the ops cannot be allocated): no worker
 * runs, and the call's own duplicate is closed on the calling thread.
 *
 * WHO CLOSES THE HANDLES. The duplicate is made on the calling thread, the only thread on which the
 * caller's handle is known to be open, and handed to the worker: once a call is admitted the worker is
 * the sole owner of the duplicate and of the data handle, and closes both on its own thread, inside its
 * body, before the slot is freed (a worker blocked in a ReadFile closes them after the OS returns, and
 * only then frees the slot). A call whose worker never runs (`Busy`, `Abandoned`, `Rejected`, or a
 * budget already spent) closes its unused duplicate on the calling thread; no data handle exists then.
 *
 * `cancel` is a flag from make_hash_cancel_flag(), read before the first query, before the data-right open and before every chunk; the
 * call's own stop point (its deadline) is read before the data-right open and before every chunk. Once
 * `cancel` is set the call ends with `cancelled` at the next of those points, with no digest; a cancel
 * that comes after the last chunk does not discard a digest that is finished and stamp-verified. A worker
 * still blocked in the OS yuzu::shared::kGiveUpGrace after `cancel` was set is left behind: the call answers
 * `TimedOut`. A null
 * `cancel` is never cancelled.
 *
 * A HANDLE THAT IS NOT A DISK FILE. A handle that answers both queries and is not a disk file (a pipe) answers
 * `not_regular`, with no data-right open. A handle whose attribute or stamp query fails answers `unknown` with
 * the OS code, with no data-right open: those queries run before the disk-file test. A null or invalid handle, or one that cannot be
 * duplicated, answers `unknown` or the mapped refusal with the OS code, before any slot is taken.
 *
 * THE RESULT. `status` says whether the call completed (BoundedStatus); every other field is empty
 * unless it is Completed. For a Completed call `outcome` is the typed cause and is never collapsed:
 * `hex` is a digest only when `outcome` is `ok`, and an OS error that is not mapped keeps its code in
 * `os_error`. A timed-out, cancelled or refused hash is never an empty or zero digest.
 *
 * NO PRIVILEGE, NO LOGGING. The call enables no privilege and opens without backup intent, so the
 * rights of the account the agent runs as decide every open, with whatever its token holds already.
 * It logs nothing per failure: the typed result is the report.
 *
 * NON-WINDOWS builds answer Completed with `unsupported` before any worker starts.
 */

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include <file_search_governor.hpp> // GovernorLimits (agents/shared)
#include <fs_read.hpp>              // fs_read::FileStamp (agents/shared)

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {
class SingleFlightSlot; // bounded_single_flight.hpp: agent-core and test images only
}

namespace yuzu::agent::win {

/// The caller's I/O policy for the whole call. `background` runs the worker's I/O at background
/// priority (Windows THREAD_MODE_BACKGROUND_BEGIN for the worker thread only).
enum class HashIoMode { normal, background };

/// Why a Completed call ended. Never collapsed: each cause keeps its own value.
enum class HandleHashOutcome {
    ok,                ///< `hex` holds the digest of the whole file
    cancelled,         ///< `cancel` was set
    timeout,           ///< the call's own deadline passed between two chunks
    oversize,          ///< the file is larger than `max_bytes`
    not_regular,       ///< a directory, a device or not a disk file
    link,              ///< a reparse point that is not a placeholder
    placeholder,       ///< an offline or recall-on-open or recall-on-data-access file
    changed,           ///< the stamp moved, the file ended short of it or ran past it, or the data handle is another file
    sharing_violation, ///< refused because another handle holds the file (ERROR_SHARING_VIOLATION or ERROR_LOCK_VIOLATION), at an open, a query or a read
    access_denied,     ///< refused for the account's rights (ERROR_ACCESS_DENIED), at an open, a query or a read
    read_failed,       ///< a read failed for any other cause; `os_error` is its code
    reopen_failed,     ///< the one data-right open failed for another cause; `os_error` is its code
    unsupported,       ///< this build has no handle to hash, or the worker thread could not be given the exposed cloud-files view (nothing was read)
    unknown,           ///< a failure no other value names (an invalid handle, a failed attribute query); `os_error` is its code
};

struct HandleHashResult {
    BoundedStatus status = BoundedStatus::Rejected;
    HandleHashOutcome outcome = HandleHashOutcome::unknown; ///< meaningful only when status is Completed
    std::uint32_t os_error = 0;                             ///< the OS code of a failure, else 0
    std::string hex;                                        ///< lowercase hex SHA-256, only when outcome is ok
    std::uint64_t bytes_hashed = 0;                         ///< bytes read before the call ended
    yuzu::shared::fs_read::FileStamp stamp;                 ///< the file's stamp, only when outcome is ok
};

/// The call's deadline for a file of `size_bytes`: a base for the opens and the two stamps, plus the
/// size over the slowest healthy rate a read may fall to, never more than the ceiling. Never zero, and
/// never smaller for a larger file. A caller sizes its deadline with this; the call clamps it to the
/// ceiling. ADR-3008 D6 wants each constant at least 4x the worst healthy time on a real host. Measured
/// on an idle host (a debug build, cold and warm files, paths inside and outside the antivirus exclusion, in
/// both HashIoMode values, each figure the slowest of either): the slowest healthy 1 MiB call took 0.023 s
/// and the slowest healthy large file ran at 34 MiB/s, so the
/// base is about 87x and the floor about 8.6x inside that bar. A saturated disk can fall below the floor
/// and then times out; a release build, a spinning disk, a network share and ReFS are not measured. The
/// ADR records the figures and the limit.
inline constexpr std::chrono::milliseconds kHandleHashBaseDeadline{2000};
inline constexpr std::uint64_t kHandleHashFloorBytesPerSecond = 4ull * 1024 * 1024;
inline constexpr std::chrono::milliseconds kHandleHashDeadlineCeiling{30 * 60 * 1000};

[[nodiscard]] constexpr std::chrono::milliseconds handle_hash_deadline(std::uint64_t size_bytes) noexcept {
    constexpr std::uint64_t rate = kHandleHashFloorBytesPerSecond;
    // The whole seconds, then the remainder rounded up to a whole millisecond: no product here can
    // overflow (the remainder is below 2^22, the seconds below 2^42).
    const std::uint64_t ms = (size_bytes / rate) * 1000 + ((size_bytes % rate) * 1000 + rate - 1) / rate;
    const auto base = static_cast<std::uint64_t>(kHandleHashBaseDeadline.count());
    const auto ceiling = static_cast<std::uint64_t>(kHandleHashDeadlineCeiling.count());
    return std::chrono::milliseconds{static_cast<std::chrono::milliseconds::rep>(
        ms >= ceiling - base ? ceiling : base + ms)};
}

/// The cancel flag for hash_file_handle_bounded, made here so the code that destroys it is agent-core's.
/// The worker holds a copy of the pointer and can outlive the call, so the last release may run on the
/// worker after the caller's module is unloaded: a flag whose control block was made in plugin text would
/// then be destroyed by code that is gone (ADR-3008 D1, D3). A plugin takes its flag from this function
/// and never makes one itself (tests/test_bounded_os_call_lexical.py). The flag starts false. Out-of-line
/// (agent-core only), on every OS: the shared flag is the plugin's whatever the platform.
[[nodiscard]] YUZU_EXPORT std::shared_ptr<std::atomic<bool>> make_hash_cancel_flag();

/// SHA-256 of the file behind `file_handle` (a HANDLE the caller holds open and keeps open for the call;
/// null or INVALID_HANDLE_VALUE is `unknown`), at most `max_bytes` of it, waiting at most `deadline`
/// (clamped to kHandleHashDeadlineCeiling; a budget that is not positive is `TimedOut` at once, with no
/// worker, unless a call in flight answers `Busy` or `Abandoned` first). No default argument and no
/// std::function: see ADR-3008 D5. The worker is paced by `pace` before each read: a SliceGovernor over the
/// device's load (the duty nap and the busy pause), inside `deadline`. Out-of-line (agent-core only).
/// `slot` is the one in-flight hash of the caller's own scope: a hash that never returns holds that slot and
/// no other, and a slot another call holds is never passed in (the call would find it held and answer `Busy`).
[[nodiscard]] YUZU_EXPORT HandleHashResult hash_file_handle_bounded(
    SingleFlightSlot& slot, void* file_handle, std::uint64_t max_bytes, std::chrono::milliseconds deadline,
    std::shared_ptr<const std::atomic<bool>> cancel, HashIoMode io_mode,
    const yuzu::shared::file_search::GovernorLimits& pace);

/// What one handle says about its file: its FILE_ATTRIBUTE_* bits, whether it is a disk file, and its stamp.
struct HandleHashFacts {
    std::uint32_t attributes = 0;
    bool disk_file = false;
    yuzu::shared::fs_read::FileStamp stamp;
};

/// The OS calls the worker makes, injected by a test. Each answers its failure as an OS error code, in a
/// std::expected. The closures own everything they touch: they run on a worker that can outlive the call.
struct HandleHashOps {
    using Facts = std::function<std::expected<HandleHashFacts, std::uint32_t>()>;
    Facts held_facts;                       ///< of the caller's file, through the duplicate
    std::function<std::uint32_t()> reopen;  ///< the ONE data-right open: 0, or the OS error
    Facts data_facts;                       ///< of the data handle, once it is open
    /// One sequential read of at most `len` bytes at offset `at` of the data handle: the count read (0 at the end of the file).
    std::function<std::expected<std::size_t, std::uint32_t>(std::uint64_t at, char* buf, std::size_t len)> read;
};

/// Test seam: the same driver, flow and result as hash_file_handle_bounded, over injected ops (non-null,
/// handed over: the worker destroys them before it frees the slot, a call that never runs destroys them on
/// the calling thread) and a slot of the test's own (it must outlive any abandoned worker: never destroy
/// it). For test binaries only. No default arguments (see keychain_read.hpp).
YUZU_EXPORT HandleHashResult hash_file_handle_for_test(SingleFlightSlot& slot, std::unique_ptr<HandleHashOps> ops,
                                                      std::uint64_t max_bytes,
                                                      std::chrono::milliseconds deadline,
                                                      std::shared_ptr<const std::atomic<bool>> cancel,
                                                      const yuzu::shared::file_search::GovernorLimits& pace);

/// Test seam: the same call as hash_file_handle_for_test, on a worker whose thread cannot be given the exposed
/// cloud-files view: the answer is `unsupported` and not one op ran.
YUZU_EXPORT HandleHashResult hash_file_handle_unexposed_for_test(SingleFlightSlot& slot,
                                                                std::unique_ptr<HandleHashOps> ops,
                                                                std::uint64_t max_bytes,
                                                                std::chrono::milliseconds deadline,
                                                                std::shared_ptr<const std::atomic<bool>> cancel,
                                                                const yuzu::shared::file_search::GovernorLimits& pace);

/// Test seam: runs before every read the production worker makes (null: none). For test binaries only.
YUZU_EXPORT void set_handle_hash_read_hook_for_test(void (*hook)()) noexcept;

/// Test seam for the setup: the same call as hash_file_handle_for_test, but the ops come from `setup`, run on
/// the calling thread. A setup that throws, or returns no ops, is `Rejected` and no worker runs.
YUZU_EXPORT HandleHashResult hash_file_handle_setup_for_test(
    SingleFlightSlot& slot, const std::function<std::unique_ptr<HandleHashOps>()>& setup, std::uint64_t max_bytes,
    std::chrono::milliseconds deadline, std::shared_ptr<const std::atomic<bool>> cancel,
    const yuzu::shared::file_search::GovernorLimits& pace);

} // namespace yuzu::agent::win
