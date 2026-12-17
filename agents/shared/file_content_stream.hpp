// file_content_stream.hpp -- streams one file's content through agent core's bounded one-chunk
// read, handing each piece to the caller and, for digest_content, hashing it (SHA-256).
//
// The chunk function and the clock are injected: this file makes no OS call. The loop is
// fs_read::read_bounded one chunk at a time, so nothing is held beyond one chunk and every rule of
// that reader applies (the stamp across chunks, the answer validation, the deadline checked between
// chunks).
//
// THE CAP IS INCLUSIVE. The allowance is cap + 1 bytes: a file of exactly `max_bytes` ends on the
// short (or zero-byte) probe read and is complete; one byte more is too_large. A first stamp whose
// size is over the cap is too_large before a second chunk.
#pragma once

#include <fs_read.hpp>
#include <sha256.hpp>

#include <yuzu/agent/file_content_read.hpp>

#include <algorithm>
#include <array>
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

/// How a streamed read ended.
enum class StreamEnd {
    ok,         ///< the whole file was delivered
    changed,    ///< the file is not the listed one, or its stamp moved between chunks
    too_large,  ///< over the cap
    timed_out,  ///< the deadline passed between chunks, or a chunk call hit its own
    stopped,    ///< the stop hook or the consumer asked to stop
    busy,       ///< no chunk call could be made or answered now: retryable
    unreadable, ///< the chunk was refused; `cause` says why
};

/// One chunk from agent core (read_file_content_chunk, or a fake).
using ContentChunkFn =
    std::function<yuzu::agent::FileContentRead(std::uint64_t offset, std::size_t max_bytes)>;

struct StreamLimits {
    std::uint64_t max_bytes{0};
    std::chrono::steady_clock::time_point deadline{}; ///< checked between chunks
    std::size_t chunk_bytes{kMaxChunkBytes};
    std::uint64_t listed_dev{0}; ///< the identity the listing gave; a zero device or file id is
    std::uint64_t listed_id{0};  ///< unknown and compares nothing
};

struct StreamResult {
    StreamEnd end{StreamEnd::unreadable};
    ReadStatus cause{
        ReadStatus::ok};    ///< the refusing chunk's status (`unreadable`, `busy`, `changed`)
    /// The chunk call's own status: not Completed when the call was not answered, which a caller
    /// reports with that status's cause (ADR-3008 D4).
    yuzu::agent::BoundedStatus call{yuzu::agent::BoundedStatus::Completed};
    std::uint64_t bytes{0}; ///< delivered to the consumer
    std::optional<FileStamp> stamp; ///< of the file read, once a chunk was delivered
};

/// Delivers the content in order to `consume` (false: stop here).
[[nodiscard]] inline StreamResult
stream_content(const ContentChunkFn& read, const StreamLimits& limits,
               const std::function<std::chrono::steady_clock::time_point()>& now,
               const std::function<bool()>& should_stop,
               const std::function<bool(std::string_view)>& consume) {
    using yuzu::agent::BoundedStatus;
    StreamResult out;
    const auto ended = [&out](StreamEnd end) {
        out.end = end;
        return out;
    };
    BoundedStatus answered = BoundedStatus::Completed;
    const ReadChunkFn chunk = [&](std::uint64_t offset, std::size_t max_bytes) {
        yuzu::agent::FileContentRead r = read(offset, max_bytes);
        answered = r.status;
        return yuzu::agent::chunk_of(std::move(r));
    };
    const std::uint64_t allowance = limits.max_bytes < (std::numeric_limits<std::uint64_t>::max)()
                                        ? limits.max_bytes + 1
                                        : limits.max_bytes;
    const std::size_t step = std::clamp<std::size_t>(limits.chunk_bytes, 1, kMaxChunkBytes);
    for (;;) {
        // Asked once before each chunk, not by read_bounded: it also asks after a chunk, which
        // would drop the bytes just read.
        if (should_stop && should_stop())
            return ended(StreamEnd::stopped);
        const auto want =
            static_cast<std::size_t>((std::min<std::uint64_t>)(step, allowance - out.bytes));
        const ReadResult slice =
            read_bounded(chunk, out.bytes, {want, step, limits.deadline}, now, {}, out.stamp);
        if (slice.stop == ReadStop::budget_time)
            return ended(StreamEnd::timed_out);
        if (slice.stop == ReadStop::failed) {
            out.cause = slice.status;
            out.call = answered;
            if (answered == BoundedStatus::TimedOut)
                return ended(StreamEnd::timed_out);
            if (answered != BoundedStatus::Completed || slice.status == ReadStatus::busy)
                return ended(StreamEnd::busy);
            return ended(slice.status == ReadStatus::changed ? StreamEnd::changed
                                                             : StreamEnd::unreadable);
        }
        // A complete or budget end has read a chunk, so it carries a stamp.
        if (!out.stamp && limits.listed_dev != 0 && limits.listed_id != 0 &&
            (slice.stamp->dev != limits.listed_dev || slice.stamp->id != limits.listed_id))
            return ended(StreamEnd::changed);
        if ((!out.stamp && slice.stamp->size > limits.max_bytes) ||
            slice.next_offset > limits.max_bytes)
            return ended(StreamEnd::too_large);
        out.stamp = slice.stamp;
        out.bytes = slice.next_offset;
        if (!consume(slice.bytes.view()))
            return ended(StreamEnd::stopped);
        if (slice.stop == ReadStop::complete)
            return ended(StreamEnd::ok);
    }
}

/// Hands `on_line` every line of the content that `piece` closes with a '\n' (the '\n' dropped), joined to what
/// `carry` held, and keeps the rest in `carry`. After the last piece a non-empty `carry` is the last line, so the
/// lines are the ones std::getline gives.
template <class OnLine>
void feed_lines(std::string& carry, std::string_view piece, OnLine&& on_line) {
    for (std::size_t end = piece.find('\n'); end != std::string_view::npos; end = piece.find('\n')) {
        carry += piece.substr(0, end);
        piece.remove_prefix(end + 1);
        on_line(std::string_view{carry});
        carry.clear();
    }
    carry += piece;
}

struct DigestResult {
    StreamResult read;
    std::array<unsigned char, 32> sha256{}; ///< set only when read.end is ok
};

/// The SHA-256 of the whole content, or how the read ended without one.
[[nodiscard]] inline DigestResult
digest_content(const ContentChunkFn& read, const StreamLimits& limits,
               const std::function<std::chrono::steady_clock::time_point()>& now,
               const std::function<bool()>& should_stop = {}) {
    Sha256 sha;
    DigestResult out;
    out.read = stream_content(read, limits, now, should_stop, [&sha](std::string_view piece) {
        sha.update(piece.data(), piece.size());
        return true;
    });
    if (out.read.end == StreamEnd::ok)
        out.sha256 = sha.raw_digest();
    return out;
}

} // namespace yuzu::shared::fs_read
