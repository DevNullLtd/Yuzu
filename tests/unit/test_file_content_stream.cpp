/**
 * test_file_content_stream.cpp -- unit tests for agents/shared/file_content_stream.hpp: the
 * streaming bounded reader and its SHA-256, over a fake chunk function and clock. No file, thread
 * or wall clock.
 */
#include <catch2/catch_test_macros.hpp>

#include <file_content_stream.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace fr = yuzu::shared::fs_read;
using yuzu::agent::BoundedStatus;
using yuzu::agent::FileContentRead;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

namespace {

/// A file served in chunks. Stamp: device 1, file 2, the size of `data` (or `claimed`).
struct Source {
    std::string data;
    std::size_t claimed{0};
    BoundedStatus status{BoundedStatus::Completed};
    fr::ReadStatus chunk_status{fr::ReadStatus::ok};
    std::size_t touch_after{SIZE_MAX}; // from this call on, the stamp has another mtime
    std::size_t calls{0};
    std::string delivered;
    Clock::time_point clock{};
    std::chrono::milliseconds per_call{0};

    fr::DigestResult digest(fr::StreamLimits limits) {
        if (limits.deadline == Clock::time_point{})
            limits.deadline = Clock::time_point{} + 1h;
        return fr::digest_content(chunk(), limits, [this] { return clock; });
    }
    fr::StreamResult stream(fr::StreamLimits limits, const std::function<bool()>& stop = {}) {
        limits.deadline = Clock::time_point{} + 1h;
        return fr::stream_content(
            chunk(), limits, [this] { return clock; }, stop,
            [this](std::string_view piece) {
                delivered += piece;
                return true;
            });
    }
    fr::ContentChunkFn chunk() {
        return [this](std::uint64_t offset, std::size_t max_bytes) {
            FileContentRead r;
            r.status = status;
            r.chunk.status = chunk_status;
            r.chunk.stamp = {1, 2, claimed != 0 ? claimed : data.size(), 0, 0, 0, 0};
            r.chunk.stamp.mtime_ns = calls++ >= touch_after ? 1 : 0;
            const std::size_t from = static_cast<std::size_t>(offset) < data.size()
                                         ? static_cast<std::size_t>(offset)
                                         : data.size();
            const std::string_view piece = std::string_view(data).substr(from, max_bytes);
            r.chunk.bytes = yuzu::shared::SecretBytes(piece);
            r.chunk.eof = piece.size() < max_bytes;
            clock += per_call;
            return r;
        };
    }
};

std::string hex(const std::array<unsigned char, 32>& d) {
    std::string out;
    for (const unsigned char b : d) {
        out += "0123456789abcdef"[b >> 4];
        out += "0123456789abcdef"[b & 15];
    }
    return out;
}

} // namespace

TEST_CASE("file content stream: the digest of multi-chunk content", "[file_content_stream]") {
    Source s{.data = "abc"};
    const auto d = s.digest({.max_bytes = 100, .chunk_bytes = 1});
    CHECK(d.read.end == fr::StreamEnd::ok);
    CHECK(d.read.bytes == 3);
    CHECK(s.calls == 4); // three bytes and the end-of-file probe
    CHECK(hex(d.sha256) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    Source empty;
    const auto e = empty.digest({.max_bytes = 0});
    CHECK(e.read.end == fr::StreamEnd::ok);
    CHECK(hex(e.sha256) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST_CASE("file content stream: the listed identity and the stamp", "[file_content_stream]") {
    Source other{.data = "abcdef"};
    CHECK(other.stream({.max_bytes = 100, .chunk_bytes = 2, .listed_dev = 1, .listed_id = 9}).end ==
          fr::StreamEnd::changed);
    CHECK(other.delivered.empty());
    CHECK(other.calls == 1);

    for (const auto& [dev, id] : {std::pair{0, 9}, std::pair{9, 0}, std::pair{1, 2}}) {
        Source unknown{.data = "abcdef"};
        CHECK(unknown
                  .stream({.max_bytes = 100,
                           .chunk_bytes = 2,
                           .listed_dev = static_cast<std::uint64_t>(dev),
                           .listed_id = static_cast<std::uint64_t>(id)})
                  .end == fr::StreamEnd::ok);
        CHECK(unknown.delivered == "abcdef");
    }

    Source touched{.data = "abcdef", .touch_after = 1}; // no listed identity: the stamp still holds
    const auto r = touched.stream({.max_bytes = 100, .chunk_bytes = 2});
    CHECK(r.end == fr::StreamEnd::changed);
    CHECK(touched.delivered == "ab");
}

TEST_CASE("file content stream: the cap is inclusive, on a chunk boundary and off it",
          "[file_content_stream]") {
    for (const std::size_t cap : {std::size_t{8}, std::size_t{10}}) { // chunks of 4
        for (const std::size_t size : {cap - 1, cap, cap + 1}) {
            INFO("cap " << cap << " size " << size);
            // A stamp that understates the size: only the bytes read decide.
            Source s{.data = std::string(size, 'x'), .claimed = 1};
            const auto r = s.stream({.max_bytes = cap, .chunk_bytes = 4});
            CHECK(r.end == (size > cap ? fr::StreamEnd::too_large : fr::StreamEnd::ok));
            CHECK(s.delivered.size() <= cap);
            if (size <= cap)
                CHECK(s.delivered.size() == size);
        }
    }
    Source big{.data = std::string(20, 'x')};
    CHECK(big.stream({.max_bytes = 10, .chunk_bytes = 4}).end == fr::StreamEnd::too_large);
    CHECK(big.calls == 1);
    CHECK(big.delivered.empty());
}

TEST_CASE("file content stream: the deadline and the stop hook act between chunks",
          "[file_content_stream]") {
    Source slow{.data = std::string(12, 'x'), .per_call = 40min};
    CHECK(slow.digest({.max_bytes = 100, .chunk_bytes = 4}).read.end == fr::StreamEnd::timed_out);
    CHECK(slow.calls == 2);

    Source stopped{.data = std::string(12, 'x')};
    CHECK(stopped.stream({.max_bytes = 100, .chunk_bytes = 4}, [&] { return stopped.calls == 1; })
              .end == fr::StreamEnd::stopped);
    CHECK(stopped.delivered == "xxxx");
}

TEST_CASE("file content stream: a chunk that did not answer or was refused closes the outcome",
          "[file_content_stream]") {
    const auto end_of = [](BoundedStatus status, fr::ReadStatus chunk) {
        Source s{.data = "abc", .status = status, .chunk_status = chunk};
        const auto d = s.digest({.max_bytes = 100});
        CHECK(hex(d.sha256) == std::string(64, '0'));
        CHECK(d.read.call == status); // what a caller names the cause from
        return std::pair{d.read.end, d.read.cause};
    };
    for (const BoundedStatus s :
         {BoundedStatus::Busy, BoundedStatus::Abandoned, BoundedStatus::Rejected})
        CHECK(end_of(s, fr::ReadStatus::ok).first == fr::StreamEnd::busy);
    CHECK(end_of(BoundedStatus::TimedOut, fr::ReadStatus::ok).first == fr::StreamEnd::timed_out);
    CHECK(end_of(BoundedStatus::Completed, fr::ReadStatus::busy).first == fr::StreamEnd::busy);
    CHECK(end_of(BoundedStatus::Completed, fr::ReadStatus::changed).first ==
          fr::StreamEnd::changed);
    const auto denied = end_of(BoundedStatus::Completed, fr::ReadStatus::permission_denied);
    CHECK(denied.first == fr::StreamEnd::unreadable);
    CHECK(denied.second == fr::ReadStatus::permission_denied);
}
