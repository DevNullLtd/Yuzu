#pragma once

/**
 * file_content_read.hpp -- agent core's bounded read of ONE chunk of a file's content: path and refused mounts
 * in, copied bytes plus a stamp of the file out. A caller that wants more than one chunk joins calls with
 * yuzu::shared::fs_read::read_bounded (agents/shared/fs_read.hpp), which owns the byte budget, the between-chunk
 * deadline, the stop hook and the check that the file did not change.
 *
 * ONE BOUNDED CALL PER CHUNK (ADR-3008). The open and the read block (a dead mount, a stuck volume), so they run
 * on an agent-core worker behind the single-flight driver, with a process-wide slot of its own, and the caller
 * gets its thread back within the deadline it passes. The worker owns copies of every argument and of every
 * descriptor or handle it opens, and returns copied bytes. One deadline covers the whole call: the path
 * acquisition, the open or opens, the two stamps and one read of at most 1 MiB. Every call opens the file again
 * through the walker's legs (fs_walk_posix.hpp, fs_walk_win.hpp), hop by hop, so a file swapped between two
 * chunks is a different file the stamp then shows (`changed`), never a stale handle.
 *
 * WHAT A CHUNK READS. Regular files only, no link or reparse point followed at any hop, no special file (a FIFO,
 * device node or socket is typed before the open and refused; a FIFO, device node or directory swapped in for a regular
 * file between the typing and the open is opened non-blocking, closed and refused, with no read; a socket's open
 * fails and reads `io`), and on Windows only a file on a fixed local
 * volume. On POSIX the path is judged against `refused_mounts` on one spelling before anything is opened, and
 * the filesystem of the OPENED file is judged too, before any stamp or read: a network, FUSE or pseudo
 * filesystem (/proc, /sys) is `mount_refused` whatever the list says or however the path was spelled. A request
 * of 0 bytes, or an offset the OS offset type cannot hold with the request added, is `invalid` before any
 * open. The chunk is at most 1 MiB. The file is stamped on its own handle before and after the read
 * (fs_read::stamped_chunk), so a rewrite during the read is `changed` and no bytes are returned; eof is a short
 * read, never the stamped size.
 *
 * THE BYTES ARE A WIPING TYPE. The chunk's bytes are a SecretBytes (agents/shared/secret_bytes.hpp), allocated in the
 * worker and moved through the single-flight driver to the caller, so the one block is zeroed when its last owner is
 * destroyed.
 *
 * DEVICE LOAD IS THE CALLER'S. This call checks no device load and yields to none: a caller that must back off a
 * busy device passes fs_read::read_bounded a stop hook (file_search::LoadTracker is the existing one), asked
 * before every chunk.
 *
 * WHY A CHUNK WAS REFUSED, per OS (the full tables are the banners of fs_walk_posix.hpp and fs_walk_win.hpp):
 *   POSIX    mount_refused (the path is, or lies under, a refused mount; or the opened file is on a network,
 *            FUSE or pseudo filesystem), link, not_found, permission_denied, placeholder (macOS: a dataless file,
 *            EDEADLK), not_regular (a socket included; one swapped in after the typing cannot be opened and reads
 *            io), invalid (a relative path, a "." or ".." component anywhere in the path, refused before any
 *            directory is opened and before the mount judgement, a NUL, or a kernel EINVAL or ENAMETOOLONG),
 *            busy (EMFILE, ENFILE, ENOMEM, ESTALE, ETIMEDOUT, EBUSY, EAGAIN, EINTR), io. On macOS the read runs
 *            with dataless materialisation switched OFF for the worker thread, from before the open until after
 *            the read; when that cannot be done the chunk is `refused` and nothing is opened.
 *   Windows  not_found, mount_refused (a volume that is not a fixed local disk), permission_denied (the open was
 *            denied), busy (a sharing violation, a delete-pending file, a device not ready, or a byte-range lock
 *            over the range read), placeholder, not_regular, link (a leaf reparse point), io, and `refused` for
 *            every other cause of a failed open: a reparse point at an ancestor, a directory leaf and a name the
 *            NT open cannot spell.
 * Any call that did not complete (timed out, busy, abandoned, rejected) is `unanswered` (chunk_of).
 * A multi-chunk read (fs_read::read_bounded) that ends at its byte budget, its deadline or its stop hook before
 * end of file keeps its bytes, answers `partial` and resumes at next_offset; only a read that reached end of file
 * answers `ok`. No single chunk is ever `partial`.
 *
 * WINDOWS OPEN ORDER AND WHAT IT GIVES, BY CONSTRUCTION ONLY. An ATTRIBUTE-ONLY handle (FILE_READ_ATTRIBUTES |
 * SYNCHRONIZE) is opened first and must show a plain local file; no data right is requested for a file whose
 * attributes show a recall or offline bit. The data handle is then opened and checked again before any
 * ReadFile. This header makes NO measured claim about recall.
 *
 * RESIDUALS.
 *   - The attribute probe is closed and the path is opened again with data rights, so a file swapped for a cloud
 *     placeholder between the two gets a data-capable open before the recheck refuses it.
 *   - Whether an attribute-only open of a recall-on-open file recalls it is unmeasured (#8755).
 *   - A file that becomes a placeholder between the data-handle check and the ReadFile is read.
 *   - In the default view a hydrated cloud file reads as a plain file.
 *   - Change detection is by stamp (device, file id, size, mtime and the OS's change time: the status-change time
 *     on POSIX, ChangeTime on Windows). A metadata-only change during a read (mode, owner, link count, a rename;
 *     attributes or an ACL on Windows) reads `changed`, the safe direction. Not seen: a same-size rewrite inside
 *     one timestamp tick of the volume; any rewrite on a volume that keeps no change time (FAT, exFAT), where
 *     size and mtime are all there is; a mapped write whose times have not moved yet; and, on Windows, a writer
 *     that sets the change time back (fs_read.hpp).
 *   - The refused-mount list is a test of spelling (on macOS folded by the NFC-plus-case-fold name rule, each entry
 *     judged in both its Data-volume spellings). A mount nobody listed, or a spelling that fold does not equate,
 *     is opened before the descriptor check refuses the read: a hang guard only, and a hang holds this call's
 *     slot until the OS returns (fs_walk_posix.hpp, REFUSED MOUNTS).
 *   - A multi-chunk read can run one chunk call past its own deadline (fs_read.hpp); this call is bounded by
 *     kFileContentDeadline.
 *   - Each chunk opens by full path (hop by hop; on Windows two opens, plus one thread hand-off): fine for a
 *     certificate-sized file, a cost a bulk reader would feel.
 */

#include <fs_read.hpp>

#include <yuzu/agent/bounded_status.hpp> // types only: a plugin includes this header (ADR-3008 D5)
#include <yuzu/plugin.h>                 // YUZU_EXPORT

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::agent {

/// Bounds one chunk call: the open or opens, two stamps and a read of at most 1 MiB. ADR-3008 D6 sizes a call's
/// deadline at 4x the worst healthy read, so a host that measures a chunk over 1,250 ms raises this.
inline constexpr std::chrono::milliseconds kFileContentDeadline{5000};

/// What one call answered. Unless `status` is Completed, `chunk` has nothing readable.
struct FileContentRead {
    BoundedStatus status = BoundedStatus::Rejected;
    yuzu::shared::fs_read::Chunk chunk;
};

/// One chunk of the file at `path` (absolute, in the walker's form: `/` separated, and on Windows `X:/dir/file`
/// as WTF-8) from `offset`, at most min(max_bytes, 1 MiB) bytes, waiting at most `deadline`. `refused_mounts` are
/// mount points the call never opens or looks under (POSIX; ignored on Windows, which reads fixed local volumes
/// only).
[[nodiscard]] YUZU_EXPORT FileContentRead read_file_content_chunk(const std::string& path,
                                                                  const std::vector<std::string>& refused_mounts,
                                                                  std::uint64_t offset, std::size_t max_bytes,
                                                                  std::chrono::milliseconds deadline);

/// A refused-mount list prepared once, for a caller that reads many chunks over one list: opaque, immutable, and shared
/// with every worker that reads with it.
class RefusedMounts;
[[nodiscard]] YUZU_EXPORT std::shared_ptr<const RefusedMounts> prepare_refused_mounts(std::vector<std::string> mounts);

/// The same call over a prepared list: no list is copied or spelled per chunk. The set comes first so that a braced
/// empty list still names the vector form. A null set is `invalid`: it is not an empty list.
[[nodiscard]] YUZU_EXPORT FileContentRead read_file_content_chunk(std::shared_ptr<const RefusedMounts> refused,
                                                                  const std::string& path, std::uint64_t offset,
                                                                  std::size_t max_bytes,
                                                                  std::chrono::milliseconds deadline);

/// The chunk a caller hands fs_read::read_bounded: the answer when the call completed, else an `unanswered` chunk
/// whose cause is the call's (bounded_cause). The chunk moves out of `read`: its bytes have one owner at a time.
[[nodiscard]] inline yuzu::shared::fs_read::Chunk chunk_of(FileContentRead&& read) {
    if (read.status == BoundedStatus::Completed)
        return std::move(read.chunk);
    yuzu::shared::fs_read::Chunk none;
    none.status = yuzu::shared::fs_read::ReadStatus::unanswered;
    none.cause = bounded_cause(read.status);
    return none;
}

namespace detail {

using FileContentFn = yuzu::shared::fs_read::Chunk (*)(const std::string& path, std::uint64_t offset,
                                                       std::size_t max_bytes);

/// TEST SEAM: `enable=true` makes the bounded worker run `fn(path, offset, max_bytes)` in place of the OS open and
/// read, on agent core's worker thread (a null `fn` leaves the real read); `enable=false` restores the real read.
/// Test-only, never reachable by an operator. Callers MUST restore (`enable=false`) before the test ends. The
/// installed function must not throw and must touch only state that outlives the worker; a test that blocks one
/// must release it and wait for the slot to recover before it ends.
YUZU_EXPORT void set_file_content_for_test(FileContentFn fn, bool enable) noexcept;

/// TEST SEAM: how many refused-mount lists this process has prepared.
[[nodiscard]] YUZU_EXPORT std::size_t refused_mounts_prepared_for_test() noexcept;

/// TEST SEAM: makes the macOS worker behave as if switching dataless materialisation off had failed, which
/// `setiopolicy_np` cannot be made to do on a healthy host. A no-op on every other OS. It can only make the
/// read refuse.
YUZU_EXPORT void set_dataless_guard_failure_for_test(bool fail) noexcept;

/// TEST SEAM: sets the wipe hook of agent core's image (agents/shared/secret_bytes.hpp). A SecretBytes destroyed in
/// agent core text, such as the late chunk of an abandoned read, runs this image's copy of the hook, which a test
/// image cannot reach by name. Null restores production. It is the only store to the hook under agents/.
YUZU_EXPORT void set_secret_wipe_hook_for_test(yuzu::shared::detail::WipedHook hook) noexcept;

} // namespace detail

} // namespace yuzu::agent
