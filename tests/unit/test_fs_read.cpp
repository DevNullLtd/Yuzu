/**
 * test_fs_read.cpp -- unit tests for agents/shared/fs_read.hpp: the pure bounded content reader and the
 * one-chunk stamp rule. The chunk function and the clock are fakes: no file, no thread, no wall clock.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - budget: asking for more than min(chunk_bytes, 1 MiB, bytes left), or not ending at the byte budget, fails
 *    the budget and request-size cases; a resume that does not reassemble byte for byte fails the resume case.
 *  - deadline: checking the clock after a chunk instead of before it, or discarding a chunk that came back
 *    late, fails the two deadline cases.
 *  - stop hook: not asking it before every chunk fails the stop cases.
 *  - failure: returning the bytes read before a failed or changed chunk fails the no-bytes assertions.
 *  - stamps: comparing no stamp between chunks, or ignoring `expect`, fails the continuity cases; a
 *    stamped_chunk that stamps once, or reads before the first stamp, fails the order case, and one that
 *    does not compare the two stamps fails the changed cases, also on a short read; a stamp that leaves out the
 *    change time (ctime_s or ctime_ns) fails the change-time cases in stamped_chunk and read_bounded.
 *  - validation: trusting the chunk function's answer fails the invalid cases (more bytes than asked, no
 *    bytes and no end of file, an offset past UINT64_MAX, a zero chunk size).
 */
#include <catch2/catch_test_macros.hpp>

#include "secret_wipe_probe.hpp"

#include <file_search_load.hpp>
#include <fs_read.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fr = yuzu::shared::fs_read;
namespace ys = yuzu::shared;
namespace fsl = yuzu::shared::file_search;
using Clock = std::chrono::steady_clock;
using yuzu::test::WipeProbe;
using namespace std::chrono_literals;

namespace {

constexpr std::size_t kKiB = 1024;
constexpr std::size_t kMiB = 1024 * 1024;

[[nodiscard]] std::string pattern(std::size_t n) {
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i)
        s[i] = static_cast<char>('a' + (i * 7 + i / 251) % 26);
    return s;
}

/// A fake file read in chunks. `script` may replace the chunk for call number `n` (0-based).
struct Source {
    std::string data;
    std::vector<std::pair<std::uint64_t, std::size_t>> calls; // (offset, asked) of every call
    std::function<std::optional<fr::Chunk>(std::size_t n)> script;
    std::function<void(std::size_t n)> on_call;

    [[nodiscard]] fr::FileStamp stamp() const { return {1, 2, data.size(), 1700000000, 0, 1700000000, 0}; }

    [[nodiscard]] fr::Chunk ok_chunk(std::uint64_t off, std::size_t asked) const {
        fr::Chunk c;
        c.status = fr::ReadStatus::ok;
        c.stamp = stamp();
        if (off < data.size())
            c.bytes = ys::SecretBytes(std::string_view(data).substr(static_cast<std::size_t>(off), asked));
        c.eof = c.bytes.size() < asked;
        return c;
    }

    [[nodiscard]] fr::ReadChunkFn fn() {
        return [this](std::uint64_t off, std::size_t asked) {
            const std::size_t n = calls.size();
            calls.emplace_back(off, asked);
            if (on_call)
                on_call(n);
            if (script)
                if (auto c = script(n))
                    return std::move(*c);
            return ok_chunk(off, asked);
        };
    }
};

struct FakeClock {
    Clock::time_point t{Clock::time_point{} + 1000s};
    [[nodiscard]] std::function<Clock::time_point()> fn() {
        return [this] { return t; };
    }
};

[[nodiscard]] fr::ReadBudget budget(std::uint64_t max_bytes, const FakeClock& clock, std::size_t chunk = 256 * kKiB,
                                    std::chrono::seconds window = 3600s) {
    return {max_bytes, chunk, clock.t + window};
}

[[nodiscard]] fr::Chunk bad(fr::ReadStatus s) {
    fr::Chunk c;
    c.status = s;
    return c;
}

} // namespace

TEST_CASE("fs_read: a 3 MiB source read in chunks is byte-identical and ends complete", "[fs_read]") {
    Source src{pattern(3 * kMiB + 17), {}, {}, {}};
    FakeClock clock;
    const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn());
    CHECK(r.stop == fr::ReadStop::complete);
    CHECK(r.status == fr::ReadStatus::ok);
    CHECK(r.bytes == src.data);
    CHECK(r.next_offset == src.data.size());
    CHECK(r.stamp == src.stamp());
    CHECK(src.calls.size() == 13); // twelve full chunks, then the short one that holds the end
    for (const auto& [off, asked] : src.calls)
        CHECK(asked == 256 * kKiB);
}

TEST_CASE("fs_read: a byte budget ends budget_bytes at next_offset and a resume reassembles the same bytes",
          "[fs_read]") {
    Source src{pattern(2 * kMiB + 5), {}, {}, {}};
    FakeClock clock;
    const fr::ReadResult first = fr::read_bounded(src.fn(), 0, budget(600 * kKiB, clock), clock.fn());
    CHECK(first.stop == fr::ReadStop::budget_bytes);
    CHECK(first.status == fr::ReadStatus::partial);
    CHECK(first.bytes.size() == 600 * kKiB);
    CHECK(first.next_offset == 600 * kKiB);
    REQUIRE(src.calls.size() == 3);
    CHECK(src.calls[2].second == 600 * kKiB - 2 * 256 * kKiB); // the last request is what is left of the budget

    const fr::ReadResult rest =
        fr::read_bounded(src.fn(), first.next_offset, budget(8 * kMiB, clock), clock.fn(), {}, first.stamp);
    CHECK(rest.stop == fr::ReadStop::complete);
    CHECK(std::string(first.bytes.view()) + std::string(rest.bytes.view()) == src.data);
    CHECK(rest.next_offset == src.data.size());
}

TEST_CASE("fs_read: a deadline ends budget_time before the next chunk is asked for", "[fs_read]") {
    Source src{pattern(4 * kMiB), {}, {}, {}};
    FakeClock clock;
    src.on_call = [&](std::size_t) { clock.t += 1s; };
    const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock, 256 * kKiB, 2s), clock.fn());
    // The clock reads t0, t0+1s, t0+2s before the three checks: the third is AT the deadline, so two chunks
    // were asked for.
    CHECK(r.stop == fr::ReadStop::budget_time);
    CHECK(r.status == fr::ReadStatus::partial);
    CHECK(src.calls.size() == 2);
    CHECK(r.bytes.size() == 2 * 256 * kKiB);
    CHECK(r.next_offset == 2 * 256 * kKiB);
    CHECK(r.bytes == src.data.substr(0, r.bytes.size()));
}

TEST_CASE("fs_read: the deadline is checked between chunks only (P5): a chunk that returns after it is kept",
          "[fs_read]") {
    Source src{pattern(2 * kMiB), {}, {}, {}};
    FakeClock clock;
    src.on_call = [&](std::size_t) { clock.t += 10s; }; // the one chunk call runs past the 1 s deadline
    const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock, 256 * kKiB, 1s), clock.fn());
    CHECK(r.stop == fr::ReadStop::budget_time);
    CHECK(src.calls.size() == 1); // never a second call
    CHECK(r.bytes.size() == 256 * kKiB); // the late answer is kept, not discarded
    CHECK(r.next_offset == 256 * kKiB);
}

TEST_CASE("fs_read: should_stop is asked before every chunk and ends the read stopped", "[fs_read]") {
    Source src{pattern(2 * kMiB), {}, {}, {}};
    FakeClock clock;
    std::size_t asks = 0;
    const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn(), [&] { return ++asks == 3; });
    CHECK(r.stop == fr::ReadStop::stopped);
    CHECK(r.status == fr::ReadStatus::partial);
    CHECK(asks == 3);
    CHECK(src.calls.size() == 2); // the chunk function is not called again
    CHECK(r.bytes.size() == 2 * 256 * kKiB);
    CHECK(r.next_offset == r.bytes.size());
}

TEST_CASE("fs_read: a hook wired to LoadTracker over a busy LoadReader ends the read once yield is due", "[fs_read]") {
    Source src{pattern(4 * kMiB), {}, {}, {}};
    FakeClock clock;
    std::size_t reads = 0;
    fsl::LoadTracker tracker({}, [&reads]() -> yuzu::shared::DeviceLoadReading {
        ++reads;
        return {99.0, 99.0, 99.0, {yuzu::shared::PowerSource::no_battery, -1}};
    }, 0);
    const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn(), [&] {
        tracker.sample();
        return tracker.yield_due();
    });
    CHECK(r.stop == fr::ReadStop::stopped);
    CHECK(reads == 3);            // yield_after readings in a row
    CHECK(src.calls.size() == 2); // the third ask ended it before a third chunk
}

TEST_CASE("fs_read: each non-ok chunk status ends failed with that status and no bytes", "[fs_read]") {
    using S = fr::ReadStatus;
    for (const S s : {S::not_regular, S::placeholder, S::link, S::mount_refused, S::permission_denied, S::not_found,
                      S::refused, S::io, S::busy, S::unanswered, S::changed, S::invalid}) {
        INFO(fr::to_token(s));
        for (const std::size_t good : {std::size_t{0}, std::size_t{2}}) { // the failing chunk is first, or follows good ones
            Source src{pattern(2 * kMiB), {}, {}, {}};
            FakeClock clock;
            src.script = [&](std::size_t n) -> std::optional<fr::Chunk> {
                if (n == good)
                    return bad(s);
                return std::nullopt;
            };
            const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn());
            CHECK(r.stop == fr::ReadStop::failed);
            CHECK(r.status == s);
            CHECK(r.bytes.empty());
        }
    }
}

TEST_CASE("fs_read: the cause of an unanswered chunk ends the read with it, and no other end carries one", "[fs_read]") {
    constexpr std::string_view kCause = "call_in_progress";
    for (const std::size_t good : {std::size_t{0}, std::size_t{2}}) { // the failing chunk is first, or follows good ones
        Source src{pattern(2 * kMiB), {}, {}, {}};
        FakeClock clock;
        src.script = [&](std::size_t n) -> std::optional<fr::Chunk> {
            if (n == good) {
                fr::Chunk c = bad(fr::ReadStatus::unanswered);
                c.cause = kCause;
                return c;
            }
            return std::nullopt;
        };
        const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn());
        CHECK(r.stop == fr::ReadStop::failed);
        CHECK(r.status == fr::ReadStatus::unanswered);
        CHECK(r.cause == kCause);
        CHECK(r.bytes.empty());
    }
    { // a failed chunk that gives no cause leaves none
        Source src{pattern(100), {}, {}, {}};
        FakeClock clock;
        src.script = [](std::size_t) -> std::optional<fr::Chunk> { return bad(fr::ReadStatus::unanswered); };
        CHECK(fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn()).cause.empty());
    }
    { // every end that is not a failed chunk carries none
        Source src{pattern(2 * kMiB), {}, {}, {}};
        FakeClock clock;
        const fr::ReadResult complete = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn());
        CHECK(complete.stop == fr::ReadStop::complete);
        CHECK(complete.cause.empty());
        const fr::ReadResult spent = fr::read_bounded(src.fn(), 0, budget(1 * kKiB, clock), clock.fn());
        CHECK(spent.stop == fr::ReadStop::budget_bytes);
        CHECK(spent.cause.empty());
    }
}

TEST_CASE("fs_read: a chunk whose own status is changed ends the read failed/changed with no bytes (P1)", "[fs_read]") {
    // As a one-chunk read, as the last chunk, and after good chunks.
    for (const std::size_t size : {std::size_t{100}, 256 * kKiB, 3 * 256 * kKiB}) {
        Source src{pattern(size), {}, {}, {}};
        FakeClock clock;
        const std::size_t changed_call = size / (256 * kKiB); // the call that would have held the last bytes
        src.script = [&](std::size_t n) -> std::optional<fr::Chunk> {
            if (n == changed_call)
                return bad(fr::ReadStatus::changed);
            return std::nullopt;
        };
        const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn());
        INFO("size " << size);
        CHECK(r.stop == fr::ReadStop::failed);
        CHECK(r.status == fr::ReadStatus::changed);
        CHECK(r.bytes.empty());
    }
}

TEST_CASE("fs_read: a failed or changed read returns to where it began, and a resume skips nothing", "[fs_read]") {
    // ok, ok, then the third chunk fails (an io status, a chunk that says changed, a stamp that moved): the two
    // good chunks are discarded, so next_offset and stamp must be the call's own, never past them.
    enum class Third { io, changed, stamp_moved };
    for (const Third third : {Third::io, Third::changed, Third::stamp_moved}) {
        for (const std::uint64_t offset : {std::uint64_t{0}, std::uint64_t{4096}}) {
            for (const bool with_expect : {false, true}) {
                Source src{pattern(2 * kMiB), {}, {}, {}};
                FakeClock clock;
                src.script = [&](std::size_t n) -> std::optional<fr::Chunk> {
                    if (n != 2)
                        return std::nullopt;
                    if (third == Third::io)
                        return bad(fr::ReadStatus::io);
                    if (third == Third::changed)
                        return bad(fr::ReadStatus::changed);
                    fr::Chunk c = src.ok_chunk(src.calls[n].first, src.calls[n].second);
                    c.stamp.mtime_ns += 1;
                    return c;
                };
                const std::optional<fr::FileStamp> expect =
                    with_expect ? std::optional<fr::FileStamp>{src.stamp()} : std::nullopt;
                const fr::ReadResult r =
                    fr::read_bounded(src.fn(), offset, budget(8 * kMiB, clock), clock.fn(), {}, expect);
                INFO("third " << static_cast<int>(third) << " offset " << offset << " expect " << with_expect);
                REQUIRE(src.calls.size() == 3);
                CHECK(r.stop == fr::ReadStop::failed);
                CHECK(r.status == (third == Third::io ? fr::ReadStatus::io : fr::ReadStatus::changed));
                CHECK(r.bytes.empty());
                CHECK(r.next_offset == offset);
                CHECK(r.stamp == expect);

                // The documented resume of what it returned reads the whole range, byte for byte.
                src.script = nullptr;
                const fr::ReadResult again =
                    fr::read_bounded(src.fn(), r.next_offset, budget(8 * kMiB, clock), clock.fn(), {}, r.stamp);
                CHECK(again.stop == fr::ReadStop::complete);
                CHECK(again.bytes == src.data.substr(static_cast<std::size_t>(offset)));
            }
        }
    }
}

TEST_CASE("fs_read: a read that ends before its first chunk has no stamp, and its resume completes", "[fs_read]") {
    // An immediate stop (the device-load yield path), a deadline that has already passed and a zero byte budget
    // each end before any chunk was read: no file was seen, so there is no stamp to hand back, and handing back
    // what the result holds must not read an untouched file as `changed`.
    FakeClock clock;
    struct Early {
        fr::ReadStop stop;
        fr::ReadBudget budget;
        std::function<bool()> should_stop;
    };
    const std::vector<Early> early = {
        {fr::ReadStop::stopped, budget(8 * kMiB, clock), [] { return true; }},
        {fr::ReadStop::budget_time, fr::ReadBudget{8 * kMiB, 256 * kKiB, clock.t}, {}},
        {fr::ReadStop::budget_bytes, budget(0, clock), {}},
    };
    for (const Early& e : early) {
        Source src{pattern(kMiB + 3), {}, {}, {}};
        const fr::ReadResult r = fr::read_bounded(src.fn(), 0, e.budget, clock.fn(), e.should_stop);
        INFO("stop " << static_cast<int>(e.stop));
        CHECK(r.stop == e.stop);
        CHECK(r.status == fr::ReadStatus::partial);
        CHECK(r.bytes.empty());
        CHECK(r.next_offset == 0);
        CHECK_FALSE(r.stamp.has_value());
        CHECK(src.calls.empty());

        const fr::ReadResult resumed =
            fr::read_bounded(src.fn(), r.next_offset, budget(8 * kMiB, clock), clock.fn(), {}, r.stamp);
        CHECK(resumed.stop == fr::ReadStop::complete);
        CHECK(resumed.bytes == src.data);
        CHECK(resumed.stamp == src.stamp());
    }
}

TEST_CASE("fs_read: every exit of stamped_chunk wipes the buffer it read", "[fs_read][wipe]") {
    const fr::FileStamp a{1, 2, 10, 100, 0, 100, 0};
    fr::FileStamp b = a;
    b.mtime_ns += 1;
    struct Exit {
        const char* what;
        bool first_stamp;   // the first stamp answers
        bool read_answers;  // the read answers
        bool second_stamp;  // the second stamp answers
        bool same;          // and equals the first
        bool second_throws; // the second stamp call throws
        bool keeps;         // the chunk keeps the bytes (only ok does)
    };
    const Exit exits[] = {
        {"no first stamp", false, true, true, true, false, false},
        {"the read answers nothing", true, false, true, true, false, false},
        {"no second stamp", true, true, false, true, false, false},
        {"the stamps differ", true, true, true, false, false, false},
        {"ok", true, true, true, true, false, true},
        {"the second stamp call throws", true, true, true, true, true, false},
    };
    for (const Exit& e : exits) {
        INFO(e.what);
        WipeProbe probe;
        const void* block = nullptr;
        int stamps = 0;
        const auto stamp = [&]() -> std::optional<fr::FileStamp> {
            if (++stamps == 1)
                return e.first_stamp ? std::optional<fr::FileStamp>{a} : std::nullopt;
            if (e.second_throws)
                throw std::runtime_error("stamp");
            if (!e.second_stamp)
                return std::nullopt;
            return e.same ? a : b;
        };
        const auto read = [&]() -> std::optional<ys::SecretBytes> {
            if (!e.read_answers)
                return std::nullopt;
            ys::SecretBytes bytes(std::string_view("abcd"));
            block = bytes.data();
            return std::optional<ys::SecretBytes>{std::move(bytes)};
        };
        {
            std::optional<fr::Chunk> chunk;
            if (e.second_throws) {
                CHECK_THROWS(chunk = fr::stamped_chunk(stamp, read, 8));
            } else {
                chunk = fr::stamped_chunk(stamp, read, 8);
                CHECK((chunk->status == fr::ReadStatus::ok) == e.keeps);
            }
            if (block != nullptr) {
                // a refused read has been wiped by now; a kept one is wiped when the chunk is
                CHECK(WipeProbe::wiped_once(block, 4) == !e.keeps);
            }
        }
        if (block != nullptr)
            CHECK(WipeProbe::wiped_once(block, 4));
        else
            CHECK(WipeProbe::count() == 0);
    }
}

TEST_CASE("fs_read: stamped_chunk stamps before and after the read, in that order (P1)", "[fs_read]") {
    const fr::FileStamp a{1, 2, 10, 100, 0, 100, 0};
    std::string order;
    const auto stamp_a = [&]() -> std::optional<fr::FileStamp> {
        order += 's';
        return a;
    };
    const auto read_ok = [&]() -> std::optional<ys::SecretBytes> {
        order += 'r';
        return ys::SecretBytes(std::string_view("abcd"));
    };

    SECTION("an untouched file is ok, with eof on a short read") {
        const fr::Chunk c = fr::stamped_chunk(stamp_a, read_ok, 8);
        CHECK(order == "srs");
        CHECK(c.status == fr::ReadStatus::ok);
        CHECK(c.bytes == "abcd");
        CHECK(c.stamp == a);
        CHECK(c.eof); // 4 < 8
        order.clear();
        const fr::Chunk full = fr::stamped_chunk(stamp_a, read_ok, 4);
        CHECK(full.status == fr::ReadStatus::ok);
        CHECK_FALSE(full.eof); // exactly what was asked is not the end
    }
    SECTION("a stamp that moves inside the read is changed with no bytes, also on a short read") {
        int n = 0;
        const auto moving = [&]() -> std::optional<fr::FileStamp> {
            fr::FileStamp s = a;
            if (++n == 2)
                s.size += 1;
            return s;
        };
        for (const std::size_t asked : {std::size_t{4}, std::size_t{8}}) { // exactly filled, and short (end of file)
            n = 0;
            const fr::Chunk c = fr::stamped_chunk(moving, read_ok, asked);
            CHECK(c.status == fr::ReadStatus::changed);
            CHECK(c.bytes.empty());
        }
    }
    SECTION("a change time that moves alone is changed, in the seconds or in the nanoseconds") {
        for (const auto field : {&fr::FileStamp::ctime_s, &fr::FileStamp::ctime_ns}) {
            int n = 0;
            const auto moving = [&]() -> std::optional<fr::FileStamp> {
                fr::FileStamp s = a;
                if (++n == 2)
                    s.*field += 1;
                return s;
            };
            for (const std::size_t asked : {std::size_t{4}, std::size_t{8}}) {
                n = 0;
                const fr::Chunk c = fr::stamped_chunk(moving, read_ok, asked);
                CHECK(c.status == fr::ReadStatus::changed);
                CHECK(c.bytes.empty());
            }
        }
    }
    SECTION("a failed first stamp, a failed read or a failed second stamp is io") {
        order.clear();
        const auto no_stamp = [&]() -> std::optional<fr::FileStamp> {
            order += 's';
            return std::nullopt;
        };
        CHECK(fr::stamped_chunk(no_stamp, read_ok, 8).status == fr::ReadStatus::io);
        CHECK(order == "s"); // nothing was read

        order.clear();
        const auto no_read = [&]() -> std::optional<ys::SecretBytes> {
            order += 'r';
            return std::nullopt;
        };
        CHECK(fr::stamped_chunk(stamp_a, no_read, 8).status == fr::ReadStatus::io);
        CHECK(order == "sr");

        int n = 0;
        const auto second_fails = [&]() -> std::optional<fr::FileStamp> {
            if (++n == 2)
                return std::nullopt;
            return a;
        };
        CHECK(fr::stamped_chunk(second_fails, read_ok, 8).status == fr::ReadStatus::io);
    }
}

TEST_CASE("fs_read: the creation time is carried by a stamp but is no part of its change contract", "[fs_read]") {
    const fr::FileStamp a{1, 2, 10, 100, 0, 100, 0};
    fr::FileStamp with_birth = a;
    with_birth.birth_s = 1600000000;
    // equal whether or not either reports one: it is information about the file, not a sign it was rewritten
    CHECK(a == with_birth);
    CHECK_FALSE(a != with_birth);
    fr::FileStamp other_birth = a;
    other_birth.birth_s = 1;
    CHECK(with_birth == other_birth);
    // every other field still decides, birth or no birth
    for (const auto field : {&fr::FileStamp::dev, &fr::FileStamp::id, &fr::FileStamp::size}) {
        fr::FileStamp moved = with_birth;
        moved.*field += 1;
        CHECK(moved != with_birth);
    }
    for (const auto field : {&fr::FileStamp::mtime_s, &fr::FileStamp::mtime_ns, &fr::FileStamp::ctime_s,
                             &fr::FileStamp::ctime_ns}) {
        fr::FileStamp moved = with_birth;
        moved.*field += 1;
        CHECK(moved != with_birth);
    }
    // the torn-read check does not see it, and the chunk hands it on
    int n = 0;
    const auto stamp = [&]() -> std::optional<fr::FileStamp> { return ++n == 1 ? a : with_birth; };
    const fr::Chunk c = fr::stamped_chunk(stamp, [] { return std::optional<ys::SecretBytes>(ys::SecretBytes(std::string_view("abcd"))); }, 4);
    CHECK(c.status == fr::ReadStatus::ok);
    REQUIRE(c.stamp.birth_s.has_value());
    CHECK(*c.stamp.birth_s == 1600000000);
    // a positional initialiser of the seven original fields leaves it absent
    CHECK_FALSE(a.birth_s.has_value());
}

TEST_CASE("fs_read: the owner and the link count are information: stamps that differ only in them are equal and not a torn read",
          "[fs_read]") {
    const fr::FileStamp a{1, 2, 10, 100, 0, 100, 0};
    CHECK_FALSE(a.owner.has_value());
    CHECK_FALSE(a.links.has_value());
    fr::FileStamp with_owner = a;
    with_owner.owner = 1000;
    fr::FileStamp with_links = a;
    with_links.links = 2;
    fr::FileStamp with_both = a;
    with_both.owner = 0;
    with_both.links = 1;
    // equal whether or not either reports them, and whatever they say: a chown or a new link moves the change time,
    // which is compared; the two values themselves are not a sign the content changed
    CHECK(a == with_owner);
    CHECK(a == with_links);
    CHECK(a == with_both);
    CHECK(with_owner == with_both);
    CHECK_FALSE(with_links != with_both);
    // every compared field still decides
    for (const auto field : {&fr::FileStamp::dev, &fr::FileStamp::id, &fr::FileStamp::size}) {
        fr::FileStamp moved = with_both;
        moved.*field += 1;
        CHECK(moved != with_both);
    }
    // the torn-read check does not see them, and the chunk hands them on
    int n = 0;
    const auto stamp = [&]() -> std::optional<fr::FileStamp> { return ++n == 1 ? a : with_both; };
    const fr::Chunk c = fr::stamped_chunk(stamp, [] { return std::optional<ys::SecretBytes>(ys::SecretBytes(std::string_view("abcd"))); }, 4);
    CHECK(c.status == fr::ReadStatus::ok);
    CHECK(c.stamp.owner == 0);
    CHECK(c.stamp.links == 1);
}

TEST_CASE("fs_read: a stamp that changes between chunks, or differs from expect, ends failed/changed with no bytes",
          "[fs_read]") {
    FakeClock clock;
    SECTION("between chunks") {
        Source src{pattern(2 * kMiB), {}, {}, {}};
        src.script = [&](std::size_t n) -> std::optional<fr::Chunk> {
            if (n != 2)
                return std::nullopt;
            fr::Chunk c = src.ok_chunk(src.calls[n].first, src.calls[n].second);
            c.stamp.mtime_ns += 1;
            return c;
        };
        const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn());
        CHECK(r.stop == fr::ReadStop::failed);
        CHECK(r.status == fr::ReadStatus::changed);
        CHECK(r.bytes.empty());
    }
    SECTION("between chunks, in the change time alone") {
        for (const auto field : {&fr::FileStamp::ctime_s, &fr::FileStamp::ctime_ns}) {
            Source src{pattern(2 * kMiB), {}, {}, {}};
            src.script = [&](std::size_t n) -> std::optional<fr::Chunk> {
                if (n != 2)
                    return std::nullopt;
                fr::Chunk c = src.ok_chunk(src.calls[n].first, src.calls[n].second);
                c.stamp.*field += 1;
                return c;
            };
            const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn());
            CHECK(r.stop == fr::ReadStop::failed);
            CHECK(r.status == fr::ReadStatus::changed);
            CHECK(r.bytes.empty());
        }
    }
    SECTION("against expect, on the first chunk") {
        Source src{pattern(kMiB), {}, {}, {}};
        fr::FileStamp other = src.stamp();
        other.id += 1;
        const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn(), {}, other);
        CHECK(r.stop == fr::ReadStop::failed);
        CHECK(r.status == fr::ReadStatus::changed);
        CHECK(r.bytes.empty());
        CHECK(src.calls.size() == 1);
    }
    SECTION("against expect, in the change time alone") {
        for (const auto field : {&fr::FileStamp::ctime_s, &fr::FileStamp::ctime_ns}) {
            Source src{pattern(kMiB), {}, {}, {}};
            fr::FileStamp other = src.stamp();
            other.*field += 1;
            const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock), clock.fn(), {}, other);
            CHECK(r.stop == fr::ReadStop::failed);
            CHECK(r.status == fr::ReadStatus::changed);
            CHECK(r.bytes.empty());
            CHECK(src.calls.size() == 1);
        }
    }
}

TEST_CASE("fs_read: a zero chunk size ends failed/invalid and the chunk function is never called (P4)", "[fs_read]") {
    Source src{pattern(100), {}, {}, {}};
    FakeClock clock;
    const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock, 0), clock.fn());
    CHECK(r.stop == fr::ReadStop::failed);
    CHECK(r.status == fr::ReadStatus::invalid);
    CHECK(src.calls.empty());
}

TEST_CASE("fs_read: an answer that breaks the contract ends failed/invalid with no bytes (P4)", "[fs_read]") {
    FakeClock clock;
    const auto run = [&](Source& src, std::uint64_t offset, std::uint64_t max_bytes) {
        return fr::read_bounded(src.fn(), offset, budget(max_bytes, clock, 1000), clock.fn());
    };
    SECTION("more bytes than asked") {
        Source src{pattern(100), {}, {}, {}};
        src.script = [&](std::size_t) {
            fr::Chunk c = src.ok_chunk(0, 100);
            c.bytes.resize(11);
            return std::optional<fr::Chunk>{std::move(c)};
        };
        const fr::ReadResult r = run(src, 0, 10);
        CHECK(r.stop == fr::ReadStop::failed);
        CHECK(r.status == fr::ReadStatus::invalid);
        CHECK(r.bytes.empty());
    }
    SECTION("no bytes and no end of file") {
        Source src{pattern(100), {}, {}, {}};
        src.script = [&](std::size_t) {
            fr::Chunk c = src.ok_chunk(0, 100);
            c.bytes.clear();
            c.eof = false;
            return std::optional<fr::Chunk>{std::move(c)};
        };
        const fr::ReadResult r = run(src, 0, 100);
        CHECK(r.status == fr::ReadStatus::invalid);
        CHECK(src.calls.size() == 1); // not asked again: a loop that makes no progress is refused
    }
    SECTION("end of file claimed with as many bytes as were asked") {
        Source src{pattern(100), {}, {}, {}};
        src.script = [&](std::size_t) {
            fr::Chunk c = src.ok_chunk(0, 10);
            c.eof = true; // ten bytes asked and ten delivered: not a short read
            return std::optional<fr::Chunk>{std::move(c)};
        };
        const fr::ReadResult r = run(src, 0, 10);
        CHECK(r.stop == fr::ReadStop::failed);
        CHECK(r.status == fr::ReadStatus::invalid);
        CHECK(r.bytes.empty());
        CHECK(r.next_offset == 0);
    }
    SECTION("end of file claimed with one byte fewer than asked is a complete read") {
        Source src{pattern(100), {}, {}, {}};
        src.script = [&](std::size_t) {
            fr::Chunk c = src.ok_chunk(0, 9);
            c.eof = true;
            return std::optional<fr::Chunk>{std::move(c)};
        };
        const fr::ReadResult r = run(src, 0, 10);
        CHECK(r.stop == fr::ReadStop::complete);
        CHECK(r.bytes.size() == 9);
    }
    SECTION("bytes that would carry the offset past UINT64_MAX") {
        Source src{pattern(100), {}, {}, {}};
        src.script = [&](std::size_t) {
            fr::Chunk c = src.ok_chunk(0, 4);
            c.eof = false;
            return std::optional<fr::Chunk>{std::move(c)};
        };
        const std::uint64_t near_end = std::numeric_limits<std::uint64_t>::max() - 2;
        const fr::ReadResult r = run(src, near_end, 4);
        CHECK(r.stop == fr::ReadStop::failed);
        CHECK(r.status == fr::ReadStatus::invalid);
        CHECK(r.bytes.empty());
    }
}

TEST_CASE("fs_read: a zero byte budget calls the chunk function never, and a request never exceeds the limits",
          "[fs_read]") {
    FakeClock clock;
    {
        Source src{pattern(100), {}, {}, {}};
        const fr::ReadResult r = fr::read_bounded(src.fn(), 77, budget(0, clock), clock.fn());
        CHECK(r.stop == fr::ReadStop::budget_bytes);
        CHECK(r.next_offset == 77);
        CHECK(r.bytes.empty());
        CHECK(src.calls.empty());
    }
    {
        Source src{pattern(3 * kMiB), {}, {}, {}};
        const fr::ReadResult big = fr::read_bounded(src.fn(), 0, budget(8 * kMiB, clock, 4 * kMiB), clock.fn());
        CHECK(big.stop == fr::ReadStop::complete);
        for (const auto& [off, asked] : src.calls)
            CHECK(asked <= fr::kMaxChunkBytes); // chunk_bytes 4 MiB is cut to 1 MiB
        CHECK(src.calls.front().second == fr::kMaxChunkBytes);

        Source small{pattern(5000), {}, {}, {}};
        const fr::ReadResult r = fr::read_bounded(small.fn(), 0, budget(8 * kMiB, clock, 1000), clock.fn());
        CHECK(r.bytes == small.data);
        for (const auto& [off, asked] : small.calls)
            CHECK(asked <= 1000);
    }
}

TEST_CASE("fs_read: an empty file is complete with no bytes", "[fs_read]") {
    Source src{"", {}, {}, {}};
    FakeClock clock;
    const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(kMiB, clock), clock.fn());
    CHECK(r.stop == fr::ReadStop::complete);
    CHECK(r.status == fr::ReadStatus::ok);
    CHECK(r.bytes.empty());
    CHECK(r.next_offset == 0);
    CHECK(r.stamp == src.stamp());
}

TEST_CASE("fs_read: only a read that reached end of file answers ok; a stop, a deadline or a budget answers partial",
          "[fs_read]") {
    struct Row {
        const char* name;
        fr::ReadStop stop;
        fr::ReadStatus status;
        std::function<fr::ReadResult(Source&, FakeClock&)> run;
    };
    const auto read = [](Source& src, FakeClock& clock, const fr::ReadBudget& b, std::function<bool()> stop = {}) {
        return fr::read_bounded(src.fn(), 0, b, clock.fn(), stop);
    };
    const Row rows[] = {
        {"complete", fr::ReadStop::complete, fr::ReadStatus::ok,
         [&](Source& src, FakeClock& clock) { return read(src, clock, budget(8 * kMiB, clock)); }},
        {"a zero byte budget", fr::ReadStop::budget_bytes, fr::ReadStatus::partial,
         [&](Source& src, FakeClock& clock) { return read(src, clock, budget(0, clock)); }},
        {"a byte budget spent mid-file", fr::ReadStop::budget_bytes, fr::ReadStatus::partial,
         [&](Source& src, FakeClock& clock) { return read(src, clock, budget(300 * kKiB, clock)); }},
        {"a deadline already passed", fr::ReadStop::budget_time, fr::ReadStatus::partial,
         [&](Source& src, FakeClock& clock) {
             return read(src, clock, fr::ReadBudget{8 * kMiB, 256 * kKiB, clock.t});
         }},
        {"a stop hook true on the first ask", fr::ReadStop::stopped, fr::ReadStatus::partial,
         [&](Source& src, FakeClock& clock) { return read(src, clock, budget(8 * kMiB, clock), [] { return true; }); }},
        {"a stop hook true after one chunk", fr::ReadStop::stopped, fr::ReadStatus::partial,
         [&](Source& src, FakeClock& clock) {
             std::size_t asks = 0;
             return read(src, clock, budget(8 * kMiB, clock), [&asks] { return ++asks == 2; });
         }},
    };
    for (const Row& row : rows) {
        INFO(row.name);
        Source src{pattern(kMiB), {}, {}, {}};
        FakeClock clock;
        const fr::ReadResult r = row.run(src, clock);
        CHECK(r.stop == row.stop);
        CHECK(r.status == row.status);
    }
    CHECK(fr::to_token(fr::ReadStatus::partial) == "partial");
}

TEST_CASE("fs_read: a chunk that answers partial is a contract break, not a status of one chunk", "[fs_read]") {
    Source src{pattern(100), {}, {}, {}};
    FakeClock clock;
    src.script = [](std::size_t) { return std::optional<fr::Chunk>{bad(fr::ReadStatus::partial)}; };
    const fr::ReadResult r = fr::read_bounded(src.fn(), 0, budget(100, clock), clock.fn());
    CHECK(r.stop == fr::ReadStop::failed);
    CHECK(r.status == fr::ReadStatus::invalid);
    CHECK(r.bytes.empty());
}

TEST_CASE("fs_read: every status has its own token", "[fs_read]") {
    using S = fr::ReadStatus;
    CHECK(fr::to_token(S::ok) == "ok");
    CHECK(fr::to_token(S::changed) == "changed");
    CHECK(fr::to_token(S::invalid) == "invalid");
    CHECK(fr::to_token(S::placeholder) == "placeholder");
    CHECK(fr::to_token(S::mount_refused) == "mount_refused");
    CHECK(fr::to_token(S::busy) == "busy");
}

TEST_CASE("fs_read: every exit of read_bounded wipes every block it held", "[fs_read][wipe]") {
    struct Block {
        const void* p;
        std::size_t cap;
    };
    // the chunk function a read is given: it records the block of every chunk it hands out
    const auto tracked = [](Source& src, std::vector<Block>& blocks) -> fr::ReadChunkFn {
        return [&src, &blocks, inner = src.fn()](std::uint64_t off, std::size_t asked) {
            fr::Chunk c = inner(off, asked);
            if (c.bytes.data() != nullptr)
                blocks.push_back({c.bytes.data(), c.bytes.capacity()});
            return c;
        };
    };
    using Run = std::function<fr::ReadResult(Source&, FakeClock&, const fr::ReadChunkFn&)>;
    struct Exit {
        std::string what;
        bool assembled; // at least one chunk was appended before the exit, so the result held a block
        bool throws;
        Run run;
    };
    constexpr std::size_t kChunk = 64 * kKiB;
    const auto plain = [](std::uint64_t max_bytes, std::size_t chunk, std::function<bool()> stop = {}) -> Run {
        return [=](Source&, FakeClock& clock, const fr::ReadChunkFn& fn) {
            return fr::read_bounded(fn, 0, budget(max_bytes, clock, chunk), clock.fn(), stop);
        };
    };
    // a script that answers every call but number `at` in the ordinary way
    const auto at_call = [&](std::size_t at, std::function<fr::Chunk(Source&, std::uint64_t, std::size_t)> make) -> Run {
        return [=](Source& src, FakeClock& clock, const fr::ReadChunkFn& fn) {
            src.script = [&src, at, make](std::size_t n) -> std::optional<fr::Chunk> {
                if (n != at)
                    return std::nullopt;
                return make(src, n * kChunk, kChunk);
            };
            return fr::read_bounded(fn, 0, budget(8 * kMiB, clock, kChunk), clock.fn());
        };
    };
    std::vector<Exit> exits;
    exits.push_back({"an invalid chunk size", false, false, plain(8 * kMiB, 0)});
    exits.push_back({"a stop before the first chunk", false, false, plain(8 * kMiB, kChunk, [] { return true; })});
    exits.push_back({"a stop after one chunk", true, false, [&](Source&, FakeClock& clock, const fr::ReadChunkFn& fn) {
                         std::size_t asks = 0;
                         return fr::read_bounded(fn, 0, budget(8 * kMiB, clock, kChunk), clock.fn(),
                                                 [&asks] { return ++asks == 2; });
                     }});
    exits.push_back({"the time budget spent after one chunk", true, false,
                     [](Source& src, FakeClock& clock, const fr::ReadChunkFn& fn) {
                         src.on_call = [&clock](std::size_t) { clock.t += 7200s; };
                         return fr::read_bounded(fn, 0, budget(8 * kMiB, clock, kChunk), clock.fn());
                     }});
    exits.push_back({"the byte budget", true, false, plain(100 * kKiB, kChunk)});
    exits.push_back({"a complete read", true, false, plain(8 * kMiB, kChunk)});
    for (const auto s : {fr::ReadStatus::not_found, fr::ReadStatus::link, fr::ReadStatus::not_regular,
                         fr::ReadStatus::placeholder, fr::ReadStatus::mount_refused, fr::ReadStatus::permission_denied,
                         fr::ReadStatus::refused, fr::ReadStatus::io, fr::ReadStatus::busy, fr::ReadStatus::partial,
                         fr::ReadStatus::unanswered, fr::ReadStatus::changed, fr::ReadStatus::invalid})
        exits.push_back({"a chunk that answers " + std::string(fr::to_token(s)) + " after one good chunk", true, false,
                         at_call(1, [s](Source&, std::uint64_t, std::size_t) { return bad(s); })});
    exits.push_back({"a chunk with more bytes than asked", true, false,
                     at_call(1, [](Source& src, std::uint64_t off, std::size_t asked) { return src.ok_chunk(off, asked * 2); })});
    exits.push_back({"a chunk with no bytes and no end of file", true, false,
                     at_call(1, [](Source& src, std::uint64_t off, std::size_t asked) {
                         fr::Chunk c = src.ok_chunk(off, asked);
                         c.bytes = ys::SecretBytes{};
                         c.eof = false;
                         return c;
                     })});
    exits.push_back({"a chunk that claims the end with as many bytes as were asked", true, false,
                     at_call(1, [](Source& src, std::uint64_t off, std::size_t asked) {
                         fr::Chunk c = src.ok_chunk(off, asked);
                         c.eof = true;
                         return c;
                     })});
    exits.push_back({"a chunk that carries the offset past the largest one", false, false,
                     [](Source& src, FakeClock& clock, const fr::ReadChunkFn& fn) {
                         src.script = [&src](std::size_t) {
                             fr::Chunk c = src.ok_chunk(0, 4);
                             c.eof = false;
                             return std::optional<fr::Chunk>{std::move(c)};
                         };
                         return fr::read_bounded(fn, (std::numeric_limits<std::uint64_t>::max)() - 2,
                                                 budget(4, clock, 4), clock.fn());
                     }});
    exits.push_back({"a stamp that differs between chunks", true, false,
                     at_call(1, [](Source& src, std::uint64_t off, std::size_t asked) {
                         fr::Chunk c = src.ok_chunk(off, asked);
                         c.stamp.mtime_ns += 1;
                         return c;
                     })});
    exits.push_back({"a chunk function that throws on the first call", false, true,
                     at_call(0, [](Source&, std::uint64_t, std::size_t) -> fr::Chunk { throw std::runtime_error("chunk"); })});
    exits.push_back({"a chunk function that throws on a later call", true, true,
                     at_call(2, [](Source&, std::uint64_t, std::size_t) -> fr::Chunk { throw std::runtime_error("chunk"); })});
    exits.push_back({"a stop hook that throws", true, true, [](Source&, FakeClock& clock, const fr::ReadChunkFn& fn) {
                         std::size_t asks = 0;
                         return fr::read_bounded(fn, 0, budget(8 * kMiB, clock, kChunk), clock.fn(), [&asks] {
                             if (++asks == 2)
                                 throw std::runtime_error("stop");
                             return false;
                         });
                     }});
    exits.push_back({"a clock that throws", true, true, [](Source&, FakeClock& clock, const fr::ReadChunkFn& fn) {
                         std::size_t reads = 0;
                         const std::function<Clock::time_point()> now = [&reads, &clock]() -> Clock::time_point {
                             if (++reads == 2)
                                 throw std::runtime_error("clock");
                             return clock.t;
                         };
                         return fr::read_bounded(fn, 0, budget(8 * kMiB, clock, kChunk), now);
                     }});

    for (const Exit& e : exits) {
        INFO(e.what);
        WipeProbe probe;
        Source src{pattern(200 * kKiB), {}, {}, {}};
        FakeClock clock;
        std::vector<Block> blocks;
        const fr::ReadChunkFn chunk = tracked(src, blocks);
        bool threw = false;
        try {
            const fr::ReadResult r = e.run(src, clock, chunk);
            (void)r; // the result goes out of scope here, and the block it holds with it
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CHECK(threw == e.throws);
        for (const Block& b : blocks)
            CHECK(WipeProbe::wiped(b.p)); // every chunk the reader was handed
        CHECK(WipeProbe::every_record_zero());
        // the control: a block was held, so the log has the chunks and, when one was appended, the assembled block
        CHECK(WipeProbe::count() >= blocks.size() + (e.assembled ? 1 : 0));
    }
}
