/**
 * fs_read.hpp -- the pure bounded content reader: a loop that joins ranged chunk reads of ONE file into
 * a byte range under a byte budget, a deadline, a stop hook and a stamp that must not move.
 *
 * Pure header, STL only: no OS header, no file, no thread, no clock of its own. The chunk function and the
 * clock are injected, so the unit tests (tests/unit/test_fs_read.cpp) run over a fake source and a fake
 * clock. The OS part is one exported agent-core call per chunk (read_file_content_chunk,
 * agents/core/include/yuzu/agent/file_content_read.hpp), which opens the file again on every call through
 * the walker's legs (fs_walk_posix.hpp, fs_walk_win.hpp). Nothing here opens, reads or names a path.
 *
 * STATUSES. A chunk is `ok` or says why not: not_found, link (a link at any hop, or a leaf reparse point),
 * not_regular (a directory, FIFO, device node or socket on POSIX; a Windows directory leaf is `refused`),
 * placeholder (a cloud placeholder or offline file, or a macOS dataless file), mount_refused (a refused mount,
 * a network, FUSE or pseudo filesystem under an opened POSIX file, or a Windows volume that is not a fixed
 * local disk), permission_denied, refused (the leg refused it for a reason it cannot tell apart: see the
 * Windows table in fs_walk_win.hpp, or a macOS read whose dataless guard could not be set), io, busy (the OS had
 * no descriptor, memory or answer to give this call right now, or the file was held: a later try may succeed;
 * the POSIX table is posix_detail::kReadStatusRows in fs_walk_posix.hpp), unanswered
 * (the bounded call did not complete), changed (the file's stamp moved while this chunk was read) and invalid
 * (the request, or the chunk function's answer, broke the contract). `partial` is no chunk's status: it is the
 * status of a ReadResult that ended before end of file (below), and a chunk that answers it is `invalid`.
 *
 * ONE CHUNK, STAMPED BEFORE AND AFTER (stamped_chunk). A chunk function stamps the handle it reads from,
 * reads, and stamps the same handle again. Two stamps that differ are `changed` with no bytes, so a file
 * rewritten during a one-chunk read, or during the last chunk, never reads as complete. The stamp is the device,
 * the file id, the size, the modification time and the change time the OS reports (the status-change time on
 * POSIX, ChangeTime on Windows), so a writer that restores size and mtime is still seen where the volume keeps
 * a change time, and a metadata-only change during a read (mode, owner, link count, a rename; attributes or an
 * ACL on Windows) also reads `changed`: the safe direction. What it cannot see: a same-size rewrite inside one
 * timestamp tick of the volume; any rewrite the volume's change time does not record (FAT and exFAT keep none,
 * so size and mtime are all there is); a mapped write whose times have not moved yet; and, on Windows, a writer
 * that sets the change time back. The walker's legs (FileView::unchanged) stamp size and mtime only.
 *
 * ONE READ (read_bounded). Before EVERY chunk it asks, in this order, the stop hook (stopped), the clock
 * against the deadline (budget_time) and the byte budget (budget_bytes), then asks the chunk function for
 * min(chunk_bytes, kMaxChunkBytes, bytes left). Every chunk's stamp must equal the first one's, or `expect`
 * when the caller resumes an earlier read: a difference ends the read `failed`, status `changed`, with no
 * bytes. A chunk that is not ok ends the read `failed` with its status (`changed` for a changed one), NO bytes:
 * a partial answer is never returned as if it were whole, and next_offset and stamp go back to the call's own
 * offset and `expect`, so a resume can never skip what that read discarded. A budget, deadline or stop end
 * keeps the bytes read so far, answers status `partial` (only a read that reached end of file answers `ok`) and
 * sets next_offset, so a caller resumes at next_offset with expect = stamp and reassembles the file byte for
 * byte; nothing is truncated. A read that ends before its first chunk (a stop, a
 * deadline already passed, a zero byte budget) has seen no file: its stamp is empty, and an empty stamp passed
 * back as `expect` is no expectation. Every answer of the chunk function is validated before it is used: more
 * bytes than asked, no bytes without end of file, end of file with as many bytes as were asked (end of file is a
 * short read), or bytes that would carry the offset past UINT64_MAX end the read failed/invalid.
 *
 * THE BYTES ARE A WIPING TYPE. A chunk's bytes and a read's assembled bytes are SecretBytes (secret_bytes.hpp): the
 * block zeroes itself, whole capacity, when its owner is destroyed, on a return, a refusal and a throw alike. A
 * read that fails answers a result with no bytes, and the block the reader held is zeroed when the reader's own
 * result is destroyed. A caller that copies bytes out of a view into a std::string owns that copy, and the type
 * does not cover it.
 *
 * THE DEADLINE IS A BETWEEN-CHUNK CHECK. The loop never interrupts a chunk in flight and keeps its answer,
 * so the worst case past the deadline is ONE chunk call, which the chunk function bounds itself
 * (kFileContentDeadline for the agent-core call). The remaining time is deliberately NOT passed down as
 * that call's deadline: ADR-3008 D6 sizes a call's deadline at 4x the worst healthy read, and a shorter one
 * abandons a healthy worker and holds the slot. A caller that needs a hard bound sets its deadline one chunk
 * deadline early.
 */
#pragma once

#include <secret_bytes.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::shared::fs_read {

enum class ReadStatus {
    ok,
    not_found,
    link,
    not_regular,
    placeholder,
    mount_refused,
    permission_denied,
    refused,
    io,
    busy, // no resource or answer for this call right now (descriptors, memory, a stale handle, a held file): retryable
    partial, // a ReadResult only: the read ended before end of file (stop hook, deadline, byte budget); bytes kept
    unanswered,
    changed, // the file's stamp moved while this chunk was read
    invalid, // the request, or the chunk function's answer, broke the contract
};

[[nodiscard]] constexpr std::string_view to_token(ReadStatus s) noexcept {
    switch (s) {
    case ReadStatus::ok: return "ok";
    case ReadStatus::not_found: return "not_found";
    case ReadStatus::link: return "link";
    case ReadStatus::not_regular: return "not_regular";
    case ReadStatus::placeholder: return "placeholder";
    case ReadStatus::mount_refused: return "mount_refused";
    case ReadStatus::permission_denied: return "permission_denied";
    case ReadStatus::refused: return "refused";
    case ReadStatus::io: return "io";
    case ReadStatus::busy: return "busy";
    case ReadStatus::partial: return "partial";
    case ReadStatus::unanswered: return "unanswered";
    case ReadStatus::changed: return "changed";
    case ReadStatus::invalid: return "invalid";
    }
    return "invalid"; // unreachable for a valid enumerator
}

/// What an open file says about itself: the identity, and the size and times a rewrite moves. The change time is
/// whatever the OS reports (POSIX status-change time, Windows ChangeTime); two stamps are equal only when the
/// seven fields before `birth_s` are, so that equality is the whole change contract. `birth_s` is the file's
/// creation time in whole seconds where the OS reports one (macOS, Windows, Linux with statx and a filesystem
/// that records it) and absent otherwise, never a stand-in such as the modification time. `owner` (the POSIX uid of
/// the open file) and `links` (its hard-link count) follow it on the same terms: both are absent where the leg reports
/// none (a Windows leg, an injected test leg), and a caller that needs either must treat an absent value as unknown.
/// The three trailing fields are information about the file, not a sign of change: a rewrite does not move them, a
/// chown or a new link moves the change time, which IS compared, and a filesystem that begins to report one must not
/// make two stamps of the same file unequal, so they are out of the comparison and out of the torn-read check of
/// stamped_chunk. They are last, so a positional initialiser written before they existed keeps its meaning.
struct FileStamp {
    std::uint64_t dev{0};
    std::uint64_t id{0};
    std::uint64_t size{0};
    std::int64_t mtime_s{0};
    std::int64_t mtime_ns{0};
    std::int64_t ctime_s{0};
    std::int64_t ctime_ns{0};
    std::optional<std::int64_t> birth_s{};
    std::optional<std::uint64_t> owner{}; ///< the POSIX uid of the open file; information only
    std::optional<std::uint64_t> links{}; ///< its hard-link count; information only
    [[nodiscard]] bool operator==(const FileStamp& o) const noexcept {
        return dev == o.dev && id == o.id && size == o.size && mtime_s == o.mtime_s && mtime_ns == o.mtime_ns &&
               ctime_s == o.ctime_s && ctime_ns == o.ctime_ns;
    }
};

/// One ranged read. `bytes` and `eof` mean something only when `status` is ok; `stamp` is the stamp both
/// before and after the read, which stamped_chunk proves equal.
struct Chunk {
    ReadStatus status{ReadStatus::unanswered};
    yuzu::shared::SecretBytes bytes; // wiped when the chunk is destroyed
    FileStamp stamp;
    bool eof{false}; // a short read: fewer bytes than asked
    /// Why a chunk that did not answer did not: a token with static storage (a string literal), empty when the
    /// reader gives no reason. Set only with status `unanswered`; read_bounded carries it to the result.
    std::string_view cause{};
};

/// The most any one chunk asks for, whatever the budget says.
inline constexpr std::size_t kMaxChunkBytes = 1024 * 1024;

/// Reads at most `max_bytes` from `offset`. Must answer within its own bound (the agent-core call's deadline).
using ReadChunkFn = std::function<Chunk(std::uint64_t offset, std::size_t max_bytes)>;

/// The budget of one read_bounded call. `deadline` is checked BETWEEN chunks only: a chunk in flight is never
/// interrupted and its answer is kept, so a read can end one chunk call past it. The remaining time is NOT
/// passed to the chunk function (ADR-3008 D6 sizes a call's deadline at 4x the worst healthy read, and a
/// shorter one abandons a healthy worker and holds its slot); a caller that needs a hard bound sets its
/// deadline one chunk deadline early.
struct ReadBudget {
    std::uint64_t max_bytes{0};
    std::size_t chunk_bytes{256 * 1024};
    std::chrono::steady_clock::time_point deadline{};
};

enum class ReadStop {
    complete,      // end of file reached
    budget_bytes,  // the byte budget is spent; resume at next_offset
    budget_time,   // the deadline passed between chunks; resume at next_offset
    stopped,       // the stop hook said so; resume at next_offset
    failed,        // a chunk was not ok or the stamp moved (status says why: `changed` for a moved stamp); no bytes
};

struct ReadResult {
    ReadStop stop{ReadStop::failed};
    // ok only for `complete`; partial for a stopped, budget_time or budget_bytes end; else why the read failed
    ReadStatus status{ReadStatus::unanswered};
    SecretBytes bytes;                         // only for complete, budget_bytes, budget_time and stopped
    /// The cause of the chunk that ended a failed read, as the chunk gave it (static storage); empty for every other end.
    std::string_view cause{};
    std::uint64_t next_offset{0};              // the first byte not yet read; a failed read: `offset`
    /// The file's stamp: pass it back as `expect` to resume. Empty until a chunk was read or `expect` was given
    /// (a read that ended before its first chunk has seen no file), and `expect` again after a failed end, so the
    /// pair (next_offset, stamp) always resumes the read from where the caller's own state left off.
    std::optional<FileStamp> stamp;
};

/// One chunk from a stamp function and a read function: stamp(), read(), stamp(), in that order, on the same
/// handle. A missing stamp or read is `io`; two stamps that differ are `changed` with no bytes; otherwise `ok`
/// with that stamp and eof = fewer bytes than `asked`.
template <class StampFn, class ReadFn>
[[nodiscard]] Chunk stamped_chunk(StampFn&& stamp, ReadFn&& read, std::size_t asked) {
    Chunk c;
    const std::optional<FileStamp> before = stamp();
    if (!before) {
        c.status = ReadStatus::io;
        return c;
    }
    std::optional<yuzu::shared::SecretBytes> bytes = read();
    if (!bytes) {
        c.status = ReadStatus::io;
        return c;
    }
    const std::optional<FileStamp> after = stamp();
    if (!after) {
        c.status = ReadStatus::io;
        return c;
    }
    if (*before != *after) {
        c.status = ReadStatus::changed;
        return c;
    }
    c.status = ReadStatus::ok;
    c.stamp = *after;
    c.eof = bytes->size() < asked;
    c.bytes = std::move(*bytes);
    return c;
}

/// Reads from `offset` until end of file, the byte budget, the deadline or `should_stop`. `now` is the clock
/// (injected); `should_stop`, when set, is asked before every chunk (cancel, device-load yield);
/// `expect`, when set, is the stamp an earlier call returned: the first chunk must carry it. A read that ends
/// failed or changed has consumed nothing: next_offset is `offset` and stamp is `expect` again.
[[nodiscard]] inline ReadResult read_bounded(const ReadChunkFn& read_chunk, std::uint64_t offset,
                                             const ReadBudget& budget,
                                             const std::function<std::chrono::steady_clock::time_point()>& now,
                                             const std::function<bool()>& should_stop = {},
                                             std::optional<FileStamp> expect = {}) {
    ReadResult out;
    out.next_offset = offset;
    out.stamp = expect;
    // A failed read is not resumable past the bytes it discards: it returns to where it began. It answers a fresh
    // result with no bytes and never touches `out`, whose block is zeroed when `out` is destroyed.
    const auto fail = [&](ReadStatus status, std::string_view cause = {}) {
        ReadResult failed; // stop is `failed` by default
        failed.status = status;
        failed.cause = cause;
        failed.next_offset = offset;
        failed.stamp = expect;
        return failed;
    };
    if (budget.chunk_bytes == 0)
        return fail(ReadStatus::invalid);

    std::uint64_t left = budget.max_bytes;
    for (;;) {
        if (should_stop && should_stop()) {
            out.stop = ReadStop::stopped;
            out.status = ReadStatus::partial;
            return out;
        }
        if (now() >= budget.deadline) {
            out.stop = ReadStop::budget_time;
            out.status = ReadStatus::partial;
            return out;
        }
        if (left == 0) {
            out.stop = ReadStop::budget_bytes;
            out.status = ReadStatus::partial;
            return out;
        }
        const std::size_t asked = static_cast<std::size_t>(
            (std::min)({static_cast<std::uint64_t>(budget.chunk_bytes), static_cast<std::uint64_t>(kMaxChunkBytes), left}));

        Chunk c = read_chunk(out.next_offset, asked);
        if (c.status == ReadStatus::partial) // a status of a whole read, never of one chunk
            return fail(ReadStatus::invalid);
        if (c.status != ReadStatus::ok)
            return fail(c.status, c.cause); // `changed` included: a chunk that says the stamp moved ends the read like any other
        // The answer is validated before it is used: a chunk function is a boundary. End of file is a SHORT read
        // (Chunk::eof), so one that claims it with all the bytes asked for contradicts itself.
        if (c.bytes.size() > asked || (c.bytes.empty() && !c.eof) || (c.eof && c.bytes.size() == asked) ||
            c.bytes.size() > (std::numeric_limits<std::uint64_t>::max)() - out.next_offset)
            return fail(ReadStatus::invalid);
        if (!out.stamp)
            out.stamp = c.stamp; // the first chunk of a read that did not come with `expect`
        else if (c.stamp != *out.stamp)
            return fail(ReadStatus::changed);

        out.bytes.append(c.bytes.view());
        out.next_offset += c.bytes.size();
        left -= c.bytes.size();
        if (c.eof) {
            out.stop = ReadStop::complete;
            out.status = ReadStatus::ok;
            return out;
        }
    }
}

} // namespace yuzu::shared::fs_read
