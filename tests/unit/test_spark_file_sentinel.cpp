// test_spark_file_sentinel.cpp - the pure half of the File mechanism's parent-directory watch
// (agents/core/src/spark_file_sentinel.hpp, #7877 step F2). Cross-platform: the header names no
// Windows type, so these cases run on Linux and macOS as well as Windows. They prove the pure
// functions only (the record walker's bounds, the tagged completion key, the debt arithmetic,
// the member index and the admission decisions). They do NOT prove that spark_file.cpp calls
// those functions at the right sites: that wiring is under `#ifdef _WIN32` and is covered by the
// real-mechanism cases in test_spark_mechanism.cpp on Windows.
//
// Every case is tagged [f2sentinel] and never [7877]: the F2 cases have a shard of their own.
// Times are synthetic steady-clock points built from a fixed origin; no case reads a clock.
//
// Each case names the mutation that would break it.

#include "spark_file_sentinel.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

using namespace yuzu::agent::file_sentinel;

namespace {

// Windows notify actions (FILE_ACTION_*), as plain numbers: the walker passes them through.
constexpr std::uint32_t kActionAdded = 1;
constexpr std::uint32_t kActionRemoved = 2;
constexpr std::uint32_t kActionRenamedOld = 4;
constexpr std::uint32_t kActionRenamedNew = 5;

void put_u32(std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
    std::memcpy(b.data() + off, &v, sizeof v);
}
void put_u64(std::vector<std::byte>& b, std::size_t off, std::uint64_t v) {
    std::memcpy(b.data() + off, &v, sizeof v);
}

/// Append one record in the given layout, DWORD-padded the way the kernel pads it. The record is
/// left as the LAST one (next offset 0); appending another patches the previous next offset.
struct RecordBuilder {
    NotifyLayout layout;
    std::vector<std::byte> bytes;
    std::size_t last_off{0};
    bool any{false};

    explicit RecordBuilder(NotifyLayout l) : layout(l) {}

    [[nodiscard]] std::size_t header() const {
        return layout == NotifyLayout::Plain ? kPlainNameOff : kExNameOff;
    }

    void add(std::uint32_t action, std::u16string_view name, std::uint64_t file_id = 0) {
        const std::size_t off = bytes.size();
        if (any)
            put_u32(bytes, last_off, static_cast<std::uint32_t>(off - last_off));
        const std::size_t name_bytes = name.size() * 2;
        std::size_t extent = header() + name_bytes;
        extent = (extent + 3) & ~std::size_t{3};
        bytes.resize(off + extent, std::byte{0});
        put_u32(bytes, off + 4, action);
        if (layout == NotifyLayout::Plain) {
            put_u32(bytes, off + kPlainNameLenOff, static_cast<std::uint32_t>(name_bytes));
        } else {
            put_u64(bytes, off + kExFileIdOff, file_id);
            put_u32(bytes, off + kExNameLenOff, static_cast<std::uint32_t>(name_bytes));
        }
        for (std::size_t i = 0; i < name.size(); ++i) {
            bytes[off + header() + 2 * i] = static_cast<std::byte>(name[i] & 0xFF);
            bytes[off + header() + 2 * i + 1] = static_cast<std::byte>((name[i] >> 8) & 0xFF);
        }
        last_off = off;
        any = true;
    }
};

struct Seen {
    std::uint32_t action;
    bool has_id;
    std::uint64_t id;
    std::u16string name;
};

/// Walk `buf` and collect every yielded record, decoding each name through copy_name_units (so
/// every name byte the walker hands out is read).
WalkResult collect(std::span<const std::byte> buf, NotifyLayout layout, std::vector<Seen>& out) {
    return walk_notify_records(buf, layout, [&out](const NotifyRecord& r) noexcept {
        std::u16string name(name_units(r), u'\0');
        const std::size_t n = copy_name_units(r.name, std::span<char16_t>(name));
        if (n == kNameDoesNotFit)
            name.clear();
        out.push_back(Seen{r.action, r.has_file_id, r.file_id, std::move(name)});
    });
}

/// A copy of `v` in a heap block of EXACTLY v.size() bytes, so a read one byte past the end is a
/// heap-buffer-overflow under AddressSanitizer rather than a read of vector slack.
struct ExactBuffer {
    std::unique_ptr<std::byte[]> mem;
    std::size_t size;
    explicit ExactBuffer(const std::vector<std::byte>& v)
        : mem(v.empty() ? nullptr : new std::byte[v.size()]), size(v.size()) {
        if (!v.empty())
            std::memcpy(mem.get(), v.data(), v.size());
    }
    [[nodiscard]] std::span<const std::byte> span() const { return {mem.get(), size}; }
};

} // namespace

// ── Constants ────────────────────────────────────────────────────────────────────────────────

TEST_CASE(
    "File sentinel: the floor is a fixed positive constant and the caps are the planned values",
    "[spark][mechanism][f2sentinel]") {
    // Mutation: a zero floor turns every record into an immediate verify (a hot loop under an
    // overflow storm). The header also static_asserts it; this is the runtime twin.
    CHECK(kSentinelFloor.count() == 5'000);
    CHECK(kSentinelFloor.count() > 0);
    CHECK(kSentinelBufBytes == 8u * 1024u);
    CHECK(kSentinelBufMinBytes == 512u);
    CHECK(kSentinelRetiringCap == 64u);
    CHECK(kSentinelArmConcurrency == 4u);
    CHECK(kShelterInvalidatePerPass == 8u);
    CHECK(kSentinelDebtStarvedFloors == 3);
    static_assert(std::is_signed_v<decltype(kSentinelDebtStarvedFloors)>,
                  "a floor count compared with a signed time difference must be signed");
    CHECK(kMaxLeafUnits == 255u);
}

// ── Tagged completion key ────────────────────────────────────────────────────────────────────

TEST_CASE("File sentinel: a tagged completion key round-trips and is never a watch address",
          "[spark][mechanism][f2sentinel]") {
    SECTION("encode then decode returns the id, for small and large ids") {
        // Mutation: decode without the shift -> the id lookup misses every completion.
        for (const std::uint64_t id :
             {std::uint64_t{1}, std::uint64_t{2}, std::uint64_t{0x1234'5678},
              std::uint64_t{0x7FFF'FFFF'FFFF'FFFE}, kMaxSentinelId}) {
            const std::uint64_t key = sentinel_key(id);
            CHECK(is_sentinel_key(key));
            CHECK(sentinel_id_of(key) == id);
        }
    }
    SECTION(
        "the low bit is the tag: an aligned address and the control key are not sentinel keys") {
        // Mutation: the tag bit dropped from the encoder -> a sentinel completion is cast to a
        // watch pointer (the use-after-free the tag exists to prevent).
        CHECK_FALSE(is_sentinel_key(0)); // the control key
        for (const std::uint64_t addr : {std::uint64_t{0x1000}, std::uint64_t{0x7FFE'1234'5678},
                                         std::uint64_t{8}, std::uint64_t{2}})
            CHECK_FALSE(is_sentinel_key(addr));
        CHECK((sentinel_key(1) & 1u) == 1u);
        CHECK(sentinel_key(1) == 3u);
    }
    SECTION("distinct ids give distinct keys") {
        CHECK(sentinel_key(5) != sentinel_key(6));
        CHECK(sentinel_key(5) != sentinel_key(5 + (std::uint64_t{1} << 40)));
    }
}

// ── Record walker (L1) ───────────────────────────────────────────────────────────────────────

TEST_CASE("File sentinel walker: the four-record rename round trip is read in both layouts",
          "[spark][mechanism][f2sentinel]") {
    // Away and back: old name, new name, then the reverse pair.
    for (const NotifyLayout layout : {NotifyLayout::Plain, NotifyLayout::Extended}) {
        CAPTURE(static_cast<int>(layout));
        RecordBuilder b(layout);
        b.add(kActionRenamedOld, u"watched", 0x1111);
        b.add(kActionRenamedNew, u"watched.away", 0x1111);
        b.add(kActionRenamedOld, u"watched.away", 0x1111);
        b.add(kActionRenamedNew, u"watched", 0x1111);
        const ExactBuffer buf(b.bytes);

        std::vector<Seen> seen;
        const WalkResult r = collect(buf.span(), layout, seen);
        // Mutation: the walker stops after the first record -> records == 1.
        CHECK(r.end == WalkEnd::Clean);
        CHECK(r.records == 4);
        REQUIRE(seen.size() == 4);
        CHECK(seen[0].action == kActionRenamedOld);
        CHECK(seen[0].name == u"watched");
        CHECK(seen[1].action == kActionRenamedNew);
        CHECK(seen[1].name == u"watched.away");
        CHECK(seen[2].action == kActionRenamedOld);
        CHECK(seen[2].name == u"watched.away");
        CHECK(seen[3].action == kActionRenamedNew);
        CHECK(seen[3].name == u"watched");
        for (const Seen& s : seen) {
            // Mutation: the plain layout reports a file id (read from name bytes) -> a false
            // id match; the extended layout drops it -> an alias rename is missed.
            CHECK(s.has_id == (layout == NotifyLayout::Extended));
            CHECK(s.id == (layout == NotifyLayout::Extended ? 0x1111u : 0u));
        }
    }
}

TEST_CASE("File sentinel walker: the extended layout reads the fixed offsets legacy uses",
          "[spark][mechanism][f2sentinel]") {
    // The offsets are those of FILE_NOTIFY_EXTENDED_INFORMATION (guard_file.cpp reads the same
    // three). Mutation: any offset moved -> the id or the name is read from the wrong field.
    CHECK(kExFileIdOff == 64u);
    CHECK(kExNameLenOff == 80u);
    CHECK(kExNameOff == 84u);
    CHECK(kPlainNameLenOff == 8u);
    CHECK(kPlainNameOff == 12u);

    RecordBuilder b(NotifyLayout::Extended);
    b.add(kActionRemoved, u"X", 0xDEAD'BEEF'0000'0001);
    // Fill every header field the walker must NOT read as the id or the name length.
    for (std::size_t off = 8; off < kExFileIdOff; ++off)
        b.bytes[off] = std::byte{0xEE};
    for (std::size_t off = 72; off < kExNameLenOff; ++off) // ParentFileId
        b.bytes[off] = std::byte{0xDD};
    const ExactBuffer buf(b.bytes);
    std::vector<Seen> seen;
    const WalkResult r = collect(buf.span(), NotifyLayout::Extended, seen);
    CHECK(r.end == WalkEnd::Clean);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].action == kActionRemoved);
    CHECK(seen[0].has_id);
    CHECK(seen[0].id == 0xDEAD'BEEF'0000'0001);
    CHECK(seen[0].name == u"X");
}

TEST_CASE("File sentinel walker: an empty buffer is reported as Empty, never as a clean walk",
          "[spark][mechanism][f2sentinel]") {
    // bytes == 0 is the kernel's overflow signal. Mutation: Empty folded into Clean -> an
    // overflow reads as "no record named anyone" and creates no debt.
    for (const NotifyLayout layout : {NotifyLayout::Plain, NotifyLayout::Extended}) {
        std::vector<Seen> seen;
        const WalkResult r = collect(std::span<const std::byte>{}, layout, seen);
        CHECK(r.end == WalkEnd::Empty);
        CHECK(r.records == 0);
        CHECK(seen.empty());
    }
}

TEST_CASE("File sentinel walker: a truncated or non-advancing record stops the walk as Malformed",
          "[spark][mechanism][f2sentinel]") {
    for (const NotifyLayout layout : {NotifyLayout::Plain, NotifyLayout::Extended}) {
        CAPTURE(static_cast<int>(layout));
        const std::size_t header = layout == NotifyLayout::Plain ? kPlainNameOff : kExNameOff;
        const std::size_t len_off =
            layout == NotifyLayout::Plain ? kPlainNameLenOff : kExNameLenOff;

        SECTION("a buffer shorter than one header") {
            // Mutation: the header bound removed -> a read past the end (ASan).
            for (std::size_t n = 1; n < header; ++n) {
                std::vector<std::byte> raw(n, std::byte{0});
                const ExactBuffer buf(raw);
                std::vector<Seen> seen;
                const WalkResult r = collect(buf.span(), layout, seen);
                CHECK(r.end == WalkEnd::Malformed);
                CHECK(r.records == 0);
                CHECK(seen.empty());
            }
        }
        SECTION("a name length that runs past the end of the buffer") {
            // Mutation: the name bound removed -> the callback is handed bytes past the end.
            RecordBuilder b(layout);
            b.add(kActionAdded, u"abcd");
            put_u32(b.bytes, len_off, static_cast<std::uint32_t>(b.bytes.size())); // far too long
            const ExactBuffer buf(b.bytes);
            std::vector<Seen> seen;
            const WalkResult r = collect(buf.span(), layout, seen);
            CHECK(r.end == WalkEnd::Malformed);
            CHECK(seen.empty());
        }
        SECTION("a name length one unit past the end") {
            RecordBuilder b(layout);
            b.add(kActionAdded, u"abcd"); // 8 name bytes, already DWORD aligned in both layouts
            const std::size_t room = b.bytes.size() - header;
            put_u32(b.bytes, len_off, static_cast<std::uint32_t>(room + 2));
            const ExactBuffer buf(b.bytes);
            std::vector<Seen> seen;
            CHECK(collect(buf.span(), layout, seen).end == WalkEnd::Malformed);
            CHECK(seen.empty());
        }
        SECTION("a huge name length does not wrap the bound check") {
            RecordBuilder b(layout);
            b.add(kActionAdded, u"ab");
            put_u32(b.bytes, len_off, 0xFFFF'FFFEu);
            const ExactBuffer buf(b.bytes);
            std::vector<Seen> seen;
            CHECK(collect(buf.span(), layout, seen).end == WalkEnd::Malformed);
            CHECK(seen.empty());
        }
        SECTION("an odd name byte count") {
            // A UTF-16 name is a whole number of units. Mutation: accepted -> half a unit is
            // read as a name and the last byte is dropped silently.
            RecordBuilder b(layout);
            b.add(kActionAdded, u"abcd");
            put_u32(b.bytes, len_off, 7);
            const ExactBuffer buf(b.bytes);
            std::vector<Seen> seen;
            CHECK(collect(buf.span(), layout, seen).end == WalkEnd::Malformed);
            CHECK(seen.empty());
        }
        SECTION("a next offset smaller than a header (non-advancing)") {
            // Mutation: accepted -> the walk re-reads overlapping bytes; a next offset that
            // wrapped to the same record would never terminate.
            RecordBuilder b(layout);
            b.add(kActionAdded, u"first");
            b.add(kActionAdded, u"second");
            for (const std::uint32_t bad :
                 {std::uint32_t{1}, std::uint32_t{4}, static_cast<std::uint32_t>(header - 1)}) {
                auto raw = b.bytes;
                put_u32(raw, 0, bad);
                const ExactBuffer buf(raw);
                std::vector<Seen> seen;
                const WalkResult r = collect(buf.span(), layout, seen);
                CHECK(r.end == WalkEnd::Malformed);
                CHECK(seen.empty());
            }
        }
        SECTION("a next offset that lands inside this record's own name") {
            RecordBuilder b(layout);
            b.add(kActionAdded, u"a-long-enough-name");
            b.add(kActionAdded, u"second");
            auto raw = b.bytes;
            put_u32(raw, 0, static_cast<std::uint32_t>(header + 4));
            const ExactBuffer buf(raw);
            std::vector<Seen> seen;
            CHECK(collect(buf.span(), layout, seen).end == WalkEnd::Malformed);
            CHECK(seen.empty());
        }
        SECTION("a next offset at or past the end of the buffer") {
            // Mutation: the next bound removed -> the next header is read past the end (ASan).
            RecordBuilder b(layout);
            b.add(kActionAdded, u"only");
            for (const std::size_t next :
                 {b.bytes.size(), b.bytes.size() + 4, std::size_t{0x7FFF'FFF0}}) {
                auto raw = b.bytes;
                put_u32(raw, 0, static_cast<std::uint32_t>(next));
                const ExactBuffer buf(raw);
                std::vector<Seen> seen;
                const WalkResult r = collect(buf.span(), layout, seen);
                CHECK(r.end == WalkEnd::Malformed);
                CHECK(seen.empty());
            }
        }
        SECTION("the records before a malformed one are still yielded, and the stop is reported") {
            // The caller turns Malformed into debt for every member, so a partial walk must
            // never look like a clean one. Mutation: Malformed reported as Clean.
            RecordBuilder b(layout);
            b.add(kActionRenamedOld, u"good");
            b.add(kActionRenamedNew, u"tail");
            auto raw = b.bytes;
            put_u32(raw, b.last_off + len_off, 0xFFFF'FFF0u);
            const ExactBuffer buf(raw);
            std::vector<Seen> seen;
            const WalkResult r = collect(buf.span(), layout, seen);
            CHECK(r.end == WalkEnd::Malformed);
            CHECK(r.records == 1);
            REQUIRE(seen.size() == 1);
            CHECK(seen[0].name == u"good");
        }
        SECTION("a second record with only part of its header present") {
            RecordBuilder b(layout);
            b.add(kActionAdded, u"first");
            const std::size_t first = b.bytes.size();
            auto raw = b.bytes;
            raw.resize(first + header - 1, std::byte{0}); // one byte short of a header
            put_u32(raw, 0, static_cast<std::uint32_t>(first));
            const ExactBuffer buf(raw);
            std::vector<Seen> seen;
            const WalkResult r = collect(buf.span(), layout, seen);
            CHECK(r.end == WalkEnd::Malformed);
            CHECK(r.records == 1);
        }
    }
}

TEST_CASE("File sentinel walker: a 255-unit leaf and an empty name are both read whole",
          "[spark][mechanism][f2sentinel]") {
    for (const NotifyLayout layout : {NotifyLayout::Plain, NotifyLayout::Extended}) {
        std::u16string longest(kMaxLeafUnits, u'\0');
        for (std::size_t i = 0; i < longest.size(); ++i)
            longest[i] =
                static_cast<char16_t>(0x4E00 + i); // non-ASCII: both bytes of a unit matter
        RecordBuilder b(layout);
        b.add(kActionAdded, longest, 7);
        b.add(kActionRemoved, u"", 8);
        const ExactBuffer buf(b.bytes);
        std::vector<Seen> seen;
        const WalkResult r = collect(buf.span(), layout, seen);
        CHECK(r.end == WalkEnd::Clean);
        REQUIRE(seen.size() == 2);
        // Mutation: the unit decode reads one byte per unit -> the high byte is lost.
        CHECK(seen[0].name == longest);
        CHECK(seen[1].name.empty());
    }
}

TEST_CASE("File sentinel walker: copy_name_units refuses a name that does not fit and never writes "
          "past the output",
          "[spark][mechanism][f2sentinel]") {
    RecordBuilder b(NotifyLayout::Plain);
    b.add(kActionAdded, u"abcdef");
    const ExactBuffer buf(b.bytes);
    bool called = false;
    const WalkResult r =
        walk_notify_records(buf.span(), NotifyLayout::Plain, [&](const NotifyRecord& rec) noexcept {
            called = true;
            CHECK(name_units(rec) == 6);
            std::array<char16_t, 8> out{};
            out.fill(u'#');
            // Fits exactly: 6 units into a 6-unit window; the sentinels behind it are untouched.
            CHECK(copy_name_units(rec.name, std::span<char16_t>(out.data(), 6)) == 6);
            CHECK(std::u16string_view(out.data(), 6) == u"abcdef");
            CHECK(out[6] == u'#');
            CHECK(out[7] == u'#');
            // One unit short. Mutation: a truncating copy -> "abcde" would match a different
            // member's leaf; the caller treats "does not fit" as unattributable instead.
            std::array<char16_t, 5> tight{};
            tight.fill(u'#');
            CHECK(copy_name_units(rec.name, std::span<char16_t>(tight)) == kNameDoesNotFit);
            for (const char16_t c : tight)
                CHECK(c == u'#');
        });
    CHECK(r.end == WalkEnd::Clean);
    CHECK(called);
}

TEST_CASE("File sentinel walker: 10,000 seeded random buffers never read out of bounds",
          "[spark][mechanism][f2sentinel]") {
    // The seed is a fixed literal so a failure reproduces. Each buffer is an exact-size heap
    // block, so under AddressSanitizer any read past the end fails the run; without a sanitizer
    // the invariants below still hold (records stay inside the buffer, the walk terminates).
    std::mt19937 rng(0x7877'F2u);
    std::size_t clean = 0, malformed = 0, yielded = 0;
    for (int iter = 0; iter < 10'000; ++iter) {
        const NotifyLayout layout =
            (rng() & 1u) != 0 ? NotifyLayout::Extended : NotifyLayout::Plain;
        const std::size_t header = layout == NotifyLayout::Plain ? kPlainNameOff : kExNameOff;
        const std::size_t len_off =
            layout == NotifyLayout::Plain ? kPlainNameLenOff : kExNameLenOff;
        std::vector<std::byte> raw;
        const unsigned shape = rng() % 4;
        if (shape == 0) {
            // Pure noise of a random size.
            raw.resize(1 + rng() % 300);
            for (auto& x : raw)
                x = static_cast<std::byte>(rng() & 0xFF);
        } else {
            // A well-formed chain, then (shapes 2 and 3) one field corrupted.
            RecordBuilder b(layout);
            const unsigned nrec = 1 + rng() % 5;
            for (unsigned i = 0; i < nrec; ++i) {
                std::u16string name(rng() % 40, u'\0');
                for (auto& c : name)
                    c = static_cast<char16_t>(rng() & 0xFFFF);
                // Named locals: two rng() calls in one argument list have an unspecified order.
                const std::uint32_t action = 1 + static_cast<std::uint32_t>(rng() % 5);
                const std::uint64_t file_id = rng();
                b.add(action, name, file_id);
            }
            raw = b.bytes;
            if (shape == 2) {
                const std::size_t at = (rng() % 2 == 0) ? 0 : len_off;
                put_u32(raw, at, static_cast<std::uint32_t>(rng()));
            } else if (shape == 3) {
                raw.resize(1 + rng() % raw.size()); // truncate anywhere
            }
        }
        const ExactBuffer buf(raw);
        const std::byte* const begin = buf.span().data();
        const std::byte* const end = begin + buf.span().size();
        std::size_t local = 0;
        std::uint64_t sink = 0;
        const WalkResult r =
            walk_notify_records(buf.span(), layout, [&](const NotifyRecord& rec) noexcept {
                ++local;
                // Every yielded name lies wholly inside the buffer, after a full header.
                const bool inside = rec.name.empty() || (rec.name.data() >= begin + header &&
                                                         rec.name.data() + rec.name.size() <= end);
                if (!inside)
                    sink = ~std::uint64_t{0};
                for (const std::byte x : rec.name) // touch every byte (ASan)
                    sink += static_cast<std::uint8_t>(x);
                if (rec.name.size() % 2 != 0)
                    sink = ~std::uint64_t{0};
            });
        REQUIRE(sink != ~std::uint64_t{0});
        REQUIRE(r.records == local);
        REQUIRE(r.end != WalkEnd::Empty); // no buffer here is empty
        REQUIRE(local <= raw.size() / header + 1);
        if (shape == 1)
            REQUIRE(r.end == WalkEnd::Clean); // an untouched chain always walks clean
        (r.end == WalkEnd::Clean ? clean : malformed) += 1;
        yielded += local;
    }
    // Not vacuous: both outcomes occur and records are really yielded.
    CHECK(clean > 1'000);
    CHECK(malformed > 1'000);
    CHECK(yielded > 5'000);
}

// ── Reconciliation debt (L2) ─────────────────────────────────────────────────────────────────

namespace {

using std::chrono::milliseconds;

/// A fixed synthetic origin well away from the clock's epoch; no case reads a clock.
constexpr TimePoint kT0{std::chrono::hours(1'000)};
constexpr milliseconds kFloor = kSentinelFloor;
constexpr milliseconds kSeed{1'000};       // the admission seed the mechanism passes in
constexpr milliseconds kRetryCap{300'000}; // the mechanism's backend retry cap

[[nodiscard]] constexpr TimePoint at(std::int64_t ms) {
    return kT0 + milliseconds(ms);
}

/// Stage a verify and start it, the way a pass that found a free lane slot does.
void stage_and_launch(SentinelDebt& d, TimePoint now) {
    stage_verify(d, now, kSeed);
    launch_started(d, now);
}

} // namespace

TEST_CASE("File sentinel debt: a debt-creating fact is owed until a decided verify covers it",
          "[spark][mechanism][f2sentinel]") {
    SentinelDebt d;
    CHECK_FALSE(owed(d));
    CHECK_FALSE(sentinel_due(d, at(0)));

    SECTION(
        "every cause but Establish is resync-worthy and is due at once when nothing ran before") {
        for (const DebtCause c :
             {DebtCause::Event, DebtCause::Overflow, DebtCause::Failed, DebtCause::Rearm}) {
            SentinelDebt x;
            note_debt(x, c, at(10), kFloor);
            CHECK(owed(x));
            CHECK(x.gen == 1);
            CHECK(x.resync_low == 1);
            CHECK(x.resync_high == 1);
            CHECK(x.establish_gen == 0);
            CHECK(x.due_at == at(10)); // isolated event: launched at the next pass
            CHECK(sentinel_due(x, at(10)));
        }
    }
    SECTION("a record inside the floor is due one floor after the last launch, not at once") {
        // Mutation M4: the floor dropped from the due time -> a rename loop launches a verify
        // per record.
        note_debt(d, DebtCause::Event, at(0), kFloor);
        stage_and_launch(d, at(0));
        CHECK(harvest_same(d, kFloor, false).stage_resync);
        CHECK_FALSE(owed(d));
        note_debt(d, DebtCause::Event, at(1'000), kFloor);
        CHECK(d.due_at == at(0) + kFloor);
        CHECK_FALSE(sentinel_due(d, at(4'999)));
        CHECK(sentinel_due(d, at(5'000)));
    }
    SECTION("a second fact while debt is already owed does not move the due time") {
        note_debt(d, DebtCause::Event, at(0), kFloor);
        const TimePoint due = d.due_at;
        note_debt(d, DebtCause::Overflow, at(3), kFloor);
        CHECK(d.gen == 2);
        CHECK(d.due_at == due);
        CHECK(d.resync_low == 1);  // the LOWEST unsettled worthy gen stays
        CHECK(d.resync_high == 2); // the highest moves
    }
    SECTION("the floor is honoured whatever the periodic interval is: no input carries it") {
        // The functions take the floor and nothing else. With the periodic check off there is
        // no other clock in play, so "interval 0" is this same call sequence.
        note_debt(d, DebtCause::Event, at(0), kFloor);
        stage_and_launch(d, at(0));
        (void)harvest_same(d, kFloor, false);
        note_debt(d, DebtCause::Event, at(1), kFloor);
        CHECK(d.due_at - at(0) == kFloor);
        CHECK(kFloor.count() > 0);
    }
}

TEST_CASE("File sentinel debt: staging stamps the due time first and snapshots the generation",
          "[spark][mechanism][f2sentinel]") {
    SentinelDebt d;
    note_debt(d, DebtCause::Event, at(0), kFloor);
    stage_verify(d, at(7), kSeed);
    // Mutation: due_at left untouched at staging -> a staging that then fails is due again at
    // once, a hot loop.
    CHECK(d.due_at > at(7));
    CHECK(d.due_at == at(7) + kSeed);
    CHECK(d.snap == 1);
    CHECK(owed(d)); // Mutation M6 (first half): staging settles the debt.
    CHECK(d.settled == 0);

    SECTION("a zero admission seed still moves the due time forward") {
        SentinelDebt z;
        note_debt(z, DebtCause::Event, at(0), kFloor);
        stage_verify(z, at(7), milliseconds{0});
        CHECK(z.due_at > at(7));
    }
    SECTION("a started launch records the floor anchor") {
        launch_started(d, at(8));
        CHECK(d.last_launch_at == at(8));
    }
}

TEST_CASE("File sentinel debt: a refused or failed launch keeps the debt and backs off",
          "[spark][mechanism][f2sentinel]") {
    // Covers the refused launch, the failed launch, the pass that threw before the launch and
    // the launched-but-stale publish check: one function, one rule.
    SentinelDebt d;
    note_debt(d, DebtCause::Event, at(0), kFloor);
    stage_verify(d, at(0), kSeed);
    launch_not_started(d, at(2), kSeed);
    // Mutation M6: the debt cleared on a refused launch -> nothing is owed, so no fire follows.
    CHECK(owed(d));
    CHECK(d.gen == 1);
    CHECK(d.settled == 0);
    CHECK(d.resync_low == 1);
    CHECK(d.resync_high == 1);
    // Mutation M7: snap left set -> the stale snapshot would settle a record a later verify
    // never looked at.
    CHECK(d.snap == 0);
    CHECK(d.due_at == at(2) + kSeed);
    CHECK(d.due_at > at(2));
    CHECK(d.last_launch_at == TimePoint{}); // no launch started: the floor anchor did not move
    // The retry then launches, and its Same fires.
    stage_and_launch(d, at(1'002));
    CHECK(harvest_same(d, kFloor, false).stage_resync);
    CHECK_FALSE(owed(d));
}

TEST_CASE("File sentinel debt: a Same settles what its snapshot covers and stages the resync",
          "[spark][mechanism][f2sentinel]") {
    SentinelDebt d;

    SECTION("one record, one verify: settled, fire staged, nothing owed") {
        note_debt(d, DebtCause::Event, at(0), kFloor);
        stage_and_launch(d, at(0));
        const SameOutcome o = harvest_same(d, kFloor, false);
        // Mutation M2: a Same stages no resync.
        CHECK(o.stage_resync);
        CHECK(o.ends_flap_run);
        CHECK(d.settled == 1);
        CHECK(d.snap == 0);
        CHECK(d.resync_low == 0);
        CHECK(d.resync_high == 0);
        CHECK_FALSE(owed(d));
    }
    SECTION("a record after staging stays owed: the trailing recheck one floor after the launch") {
        note_debt(d, DebtCause::Event, at(0), kFloor);
        stage_and_launch(d, at(10));
        note_debt(d, DebtCause::Event, at(20), kFloor); // dequeued while the verify is in flight
        const SameOutcome o = harvest_same(d, kFloor, false);
        CHECK(o.stage_resync);
        // Mutation M3: settled = gen at a Same -> the second record is never re-checked.
        CHECK(d.settled == 1);
        CHECK(owed(d));
        // Mutation M4: the trailing recheck due at once instead of one floor after the launch.
        CHECK(d.due_at == at(10) + kFloor);
        CHECK_FALSE(sentinel_due(d, at(10) + kFloor - milliseconds{1}));
        CHECK(sentinel_due(d, at(10) + kFloor));
    }
    SECTION("B1: two records around one harvest, the FIRST Same stages the fire") {
        // Record 1 is covered by the snapshot; record 2 lands before the harvest. Mutation M34:
        // the fire keyed on the HIGHEST worthy gen -> 2 <= 1 is false and nothing is staged,
        // although the verify re-opened the path after record 1.
        note_debt(d, DebtCause::Event, at(0), kFloor);
        stage_and_launch(d, at(0));
        note_debt(d, DebtCause::Event, at(30), kFloor);
        REQUIRE(d.snap == 1);
        REQUIRE(d.resync_high == 2);
        const SameOutcome first = harvest_same(d, kFloor, false);
        CHECK(first.stage_resync);
        CHECK(d.resync_low == 2); // re-seeded to snap + 1
        CHECK(d.resync_high == 2);
        // The trailing verify covers record 2 and fires once more.
        stage_and_launch(d, at(0) + kFloor);
        const SameOutcome second = harvest_same(d, kFloor, false);
        CHECK(second.stage_resync);
        CHECK_FALSE(owed(d));
        CHECK(d.resync_low == 0);
        CHECK(d.resync_high == 0);
    }
    SECTION("a stream of records never defers the fire past the first covering Same") {
        note_debt(d, DebtCause::Event, at(0), kFloor);
        TimePoint t = at(0);
        for (int cycle = 0; cycle < 5; ++cycle) {
            stage_and_launch(d, t);
            note_debt(d, DebtCause::Event, t + milliseconds{10}, kFloor); // inside the window
            CHECK(harvest_same(d, kFloor, false).stage_resync);
            CHECK(owed(d));
            t += kFloor;
        }
    }
    SECTION("a periodic Same with nothing in its snapshot stages nothing") {
        // Mutation: every Same stages a resync -> the periodic check becomes a periodic fire.
        for (int i = 0; i < 5; ++i) {
            stage_and_launch(d, at(i * 5'000));
            const SameOutcome o = harvest_same(d, kFloor, true);
            CHECK_FALSE(o.stage_resync);
            CHECK(o.ends_flap_run); // a periodic Same still proves the commit stood
            CHECK_FALSE(owed(d));
        }
        CHECK(d.settled == 0);
    }
    SECTION("a periodic Same that follows an unsettled record settles it and stages the fire") {
        note_debt(d, DebtCause::Event, at(0), kFloor);
        stage_and_launch(d, at(1)); // staged by the periodic path: the same snapshot
        const SameOutcome o = harvest_same(d, kFloor, true);
        CHECK(o.stage_resync);
        CHECK_FALSE(owed(d));
    }
    SECTION("a record dequeued after a periodic verify was staged is not settled by it") {
        stage_and_launch(d, at(0)); // snap == 0
        note_debt(d, DebtCause::Event, at(1), kFloor);
        const SameOutcome o = harvest_same(d, kFloor, true);
        CHECK_FALSE(o.stage_resync);
        CHECK(owed(d));
        CHECK(d.resync_low == 1);
    }
}

TEST_CASE("File sentinel debt: the confirming verify after an in-commit arm stages no resync",
          "[spark][mechanism][f2sentinel]") {
    SentinelDebt d;

    SECTION("Establish alone: owed, verified, no fire, and it does not end a flap run") {
        note_establish(d, at(0), kFloor, false);
        // Mutation M13: no Establish debt -> nothing is owed and no confirm verify launches.
        CHECK(owed(d));
        CHECK(d.establish_gen == 1);
        CHECK(d.resync_low == 0);
        CHECK(d.resync_high == 0);
        CHECK(sentinel_due(d, at(0)));
        stage_and_launch(d, at(0));
        const SameOutcome o = harvest_same(d, kFloor, false);
        // Mutation M14: Establish treated as resync-worthy -> every establishment fires.
        CHECK_FALSE(o.stage_resync);
        // Mutation M33: the confirm verify's Same ends a flap run -> the retry damping is
        // defeated at every re-establishment.
        CHECK_FALSE(o.ends_flap_run);
        CHECK_FALSE(owed(d));
    }
    SECTION("a record before the commit survives it and the confirm verify's Same fires for it") {
        note_debt(d, DebtCause::Event, at(0), kFloor);
        note_establish(d, at(5), kFloor, false); // commit never settles
        CHECK(d.gen == 2);
        CHECK(d.resync_low == 1);
        stage_and_launch(d, at(5));
        CHECK(harvest_same(d, kFloor, false).stage_resync);
        CHECK_FALSE(owed(d));
    }
    SECTION("a commit that staged its own resync covers the earlier records: no second fire") {
        note_debt(d, DebtCause::Event, at(0), kFloor);
        note_debt(d, DebtCause::Overflow, at(1), kFloor);
        note_establish(d, at(5), kFloor, true);
        CHECK(d.resync_low == 0);
        CHECK(d.resync_high == 0);
        CHECK(owed(d)); // the confirm verify is still owed
        stage_and_launch(d, at(5));
        CHECK_FALSE(harvest_same(d, kFloor, false).stage_resync);
        CHECK_FALSE(owed(d));
    }
    SECTION("a record after the Establish makes the Same worthy and ends the flap run") {
        note_establish(d, at(0), kFloor, false);
        note_debt(d, DebtCause::Event, at(1), kFloor);
        stage_and_launch(d, at(2));
        const SameOutcome o = harvest_same(d, kFloor, false);
        CHECK(o.stage_resync);
        CHECK(o.ends_flap_run);
    }
    SECTION("an Establish inside the floor waits for the floor") {
        note_establish(d, at(0), kFloor, false);
        stage_and_launch(d, at(0));
        (void)harvest_same(d, kFloor, false);
        note_establish(d, at(100), kFloor, false);
        CHECK(d.due_at == at(0) + kFloor);
    }
}

TEST_CASE("File sentinel debt: Lost, undecided and dropped results",
          "[spark][mechanism][f2sentinel]") {
    SentinelDebt d;
    note_debt(d, DebtCause::Event, at(0), kFloor);
    stage_and_launch(d, at(0));

    SECTION("Lost settles the snapshot: the loss route and the next commit take over") {
        note_debt(d, DebtCause::Event, at(1), kFloor);
        harvest_lost(d);
        CHECK(d.settled == 1);
        CHECK(d.snap == 0);
        CHECK(owed(d)); // the later record is still owed
    }
    SECTION("an undecided result keeps the debt and retries one floor after the launch") {
        harvest_undecided(d, kFloor);
        // Mutation: an undecided result settles -> a verify that could not decide clears debt.
        CHECK(owed(d));
        CHECK(d.settled == 0);
        CHECK(d.snap == 0);
        CHECK(d.resync_low == 1);
        CHECK(d.due_at == at(0) + kFloor);
    }
    SECTION("a result dropped because the watch is path-lost or ineligible keeps the debt") {
        const TimePoint due = d.due_at;
        harvest_dropped(d);
        CHECK(owed(d));
        CHECK(d.snap == 0);
        CHECK(d.settled == 0);
        CHECK(d.due_at == due);
    }
    SECTION("an Ancestor-mode commit or an unwatch settles everything: no handle to verify") {
        note_debt(d, DebtCause::Overflow, at(2), kFloor);
        settle_detached(d);
        CHECK_FALSE(owed(d));
        CHECK(d.settled == d.gen);
        CHECK(d.resync_low == 0);
        CHECK(d.resync_high == 0);
    }
}

TEST_CASE("File sentinel debt: is_flap ends a flap run on a decided check or on age",
          "[spark][mechanism][f2sentinel]") {
    // flap = after a loss commit, not yet verified since, and the commit is younger than the cap.
    CHECK(is_flap(true, false, at(1'000), at(0), kRetryCap));
    CHECK_FALSE(is_flap(false, false, at(1'000), at(0), kRetryCap)); // first loss of a run
    CHECK_FALSE(is_flap(true, true, at(1'000), at(0), kRetryCap));   // a decided check ended it
    // Mutation M38: the age term removed -> with only confirm verifies between losses the
    // retry ratchets to the cap for good.
    CHECK(is_flap(true, false, at(299'999), at(0), kRetryCap));
    CHECK_FALSE(is_flap(true, false, at(300'000), at(0), kRetryCap));
    CHECK_FALSE(is_flap(true, false, at(900'000), at(0), kRetryCap));
}

TEST_CASE("File sentinel debt: the gate restamp never returns a time at or before now",
          "[spark][mechanism][f2sentinel]") {
    // Mutation M35 (pure half): a gated due item keeps its due time -> a zero wait every pass.
    for (const std::int64_t cadence :
         {std::int64_t{50}, std::int64_t{1}, std::int64_t{0}, std::int64_t{-5}}) {
        const TimePoint t = gate_restamp(at(123), milliseconds{cadence});
        CHECK(t > at(123));
    }
    CHECK(gate_restamp(at(0), milliseconds{50}) == at(50));
}

TEST_CASE("File sentinel debt: a locally caught failure restamps with a doubling backoff",
          "[spark][mechanism][f2sentinel]") {
    constexpr milliseconds seed{1'000};
    constexpr milliseconds cap{30'000};
    // Mutation M41 (pure half): the due time left where it was -> a failure that is caught
    // inside a pass that otherwise succeeds is due again at once, a zero-timeout spin.
    CHECK(failure_restamp(at(0), seed, 1, cap) == at(1'000));
    CHECK(failure_restamp(at(0), seed, 2, cap) == at(2'000));
    CHECK(failure_restamp(at(0), seed, 3, cap) == at(4'000));
    CHECK(failure_restamp(at(0), seed, 5, cap) == at(16'000));
    // Saturates at the cap, and stays there however many attempts follow (no overflow).
    CHECK(failure_restamp(at(0), seed, 6, cap) == at(30'000));
    CHECK(failure_restamp(at(0), seed, 7, cap) == at(30'000));
    CHECK(failure_restamp(at(0), seed, 64, cap) == at(30'000));
    CHECK(failure_restamp(at(0), seed, 1'000'000u, cap) == at(30'000));
    // Monotone in attempts, strictly after now, for ordinary and degenerate inputs.
    for (const std::int64_t s :
         {std::int64_t{1'000}, std::int64_t{1}, std::int64_t{0}, std::int64_t{-7}})
        for (const std::int64_t c : {std::int64_t{30'000}, std::int64_t{0}, std::int64_t{-1}}) {
            TimePoint prev = at(500);
            for (unsigned attempts = 0; attempts <= 70; ++attempts) {
                const TimePoint t =
                    failure_restamp(at(500), milliseconds{s}, attempts, milliseconds{c});
                CHECK(t > at(500));
                CHECK(t >= prev);
                prev = t;
            }
        }
    // Attempt 0 (a caller that has not counted yet) is treated as the first attempt.
    CHECK(failure_restamp(at(0), seed, 0, cap) == at(1'000));
}

TEST_CASE("File sentinel maintenance: a completion may skip the sweep only before the owed "
          "deadline",
          "[spark][mechanism][f2sentinel]") {
    // With nothing owed (no deadline) unrelated noise never costs a sweep.
    CHECK(maintenance_skip_allowed(at(0), std::nullopt));
    CHECK(maintenance_skip_allowed(at(1'000'000), std::nullopt));
    const std::optional<TimePoint> deadline = at(50);
    CHECK(maintenance_skip_allowed(at(0), deadline));
    CHECK(maintenance_skip_allowed(at(49), deadline));
    // Mutation M40 (pure half): the skip always allowed -> completions arriving faster than
    // one cadence keep the worker out of the sweep for ever and a finished check is never
    // harvested.
    CHECK_FALSE(maintenance_skip_allowed(at(50), deadline));
    CHECK_FALSE(maintenance_skip_allowed(at(51), deadline));
    // The function takes the STORED deadline and computes none: a stream of calls with a
    // later and later now cannot extend it. Once refused, it stays refused until a pass that
    // swept stores a new deadline.
    bool allowed_after_refusal = false;
    bool refused = false;
    for (std::int64_t now = 0; now <= 500; now += 10) {
        const bool ok = maintenance_skip_allowed(at(now), deadline);
        CHECK(ok == (now < 50));
        refused = refused || !ok;
        allowed_after_refusal = allowed_after_refusal || (refused && ok);
    }
    CHECK(refused);
    CHECK_FALSE(allowed_after_refusal);
}

TEST_CASE("File sentinel revalidation: only a member still attached to the slot it was staged on",
          "[spark][mechanism][f2sentinel]") {
    // Attached at staging and still on the same slot: the parent identity is compared.
    CHECK(revalidation_applies(true, 7, std::uint64_t{7}));
    // Mutation M43 (pure half): a detached member revalidated -> with the parent persistently
    // refused, every floor makes a new stale episode, a new debt and a new fire.
    CHECK_FALSE(revalidation_applies(true, 7, std::nullopt));      // detached since
    CHECK_FALSE(revalidation_applies(true, 7, std::uint64_t{8}));  // re-attached elsewhere
    CHECK_FALSE(revalidation_applies(false, 0, std::nullopt));     // never attached
    CHECK_FALSE(revalidation_applies(false, 0, std::uint64_t{7})); // attached after staging
    CHECK_FALSE(revalidation_applies(false, 7, std::uint64_t{7})); // the staging fact rules
    // Id 0 is a member's "no slot": it never names a slot to compare against.
    CHECK_FALSE(revalidation_applies(true, 0, std::uint64_t{0}));
}

// ── Pull-forward of the retry for a lost directory (L3) ──────────────────────────────────────

TEST_CASE("File sentinel pull: a record pulls a far retry forward, once per floor",
          "[spark][mechanism][f2sentinel]") {
    SentinelDebt d;
    TimePoint next_retry = at(30'000);

    // Mutation M10 (pure half): no pull -> the retry stays at 30 s.
    REQUIRE(pull_retry(d, at(100), kFloor, next_retry));
    CHECK(next_retry == at(100));
    CHECK(d.last_pull_at == at(100));

    SECTION("a second record before the pulled retry has run is a no-op") {
        // Mutation M12: the pull not floor-bounded -> every record restamps the retry.
        const TimePoint before = next_retry;
        CHECK_FALSE(pull_retry(d, at(101), kFloor, next_retry));
        CHECK_FALSE(pull_retry(d, at(4'000), kFloor, next_retry));
        CHECK(next_retry == before);
        CHECK(d.last_pull_at == at(100));
    }
    SECTION("after the pulled retry ran, the next pull lands one floor after the last") {
        // The pulled retry ran and failed; the ordinary schedule set a new far retry.
        next_retry = at(60'000);
        // Mutation M12: the pull not floor-bounded -> a rename loop drives a retry per record.
        REQUIRE(pull_retry(d, at(1'000), kFloor, next_retry));
        CHECK(next_retry == at(100) + kFloor); // not at 1,000: one floor after the last pull
        next_retry = at(60'000);
        REQUIRE(pull_retry(d, at(5'200), kFloor, next_retry));
        CHECK(next_retry == at(100) + 2 * kFloor);
        // Five fast records: at most one pull lands per floor.
        int pulls = 0;
        TimePoint last = d.last_pull_at;
        for (int i = 0; i < 5; ++i) {
            next_retry = at(600'000);
            if (pull_retry(d, at(5'300 + i), kFloor, next_retry)) {
                CHECK(next_retry - last >= kFloor);
                last = next_retry;
                ++pulls;
            }
        }
        CHECK(pulls == 5); // each lands a full floor after the one before
        CHECK(d.last_pull_at == at(100) + 7 * kFloor);
    }
    SECTION("a pull never moves a retry later") {
        next_retry = at(102); // the existing retry is already sooner than one floor away
        const TimePoint before = next_retry;
        const TimePoint pulled_before = d.last_pull_at;
        CHECK_FALSE(pull_retry(d, at(101), kFloor, next_retry));
        CHECK(next_retry == before);
        CHECK(d.last_pull_at == pulled_before); // a refused pull does not consume the floor
    }
    SECTION("a retry that is already due is left alone") {
        next_retry = at(50);
        CHECK_FALSE(pull_retry(d, at(9'000), kFloor, next_retry));
        CHECK(next_retry == at(50));
    }
    SECTION("the pull anchor is never reset by the debt transitions a commit runs") {
        note_establish(d, at(200), kFloor, true);
        settle_detached(d);
        CHECK(d.last_pull_at == at(100));
    }
}

// ── Lane pick order (L4) ─────────────────────────────────────────────────────────────────────

TEST_CASE("File sentinel picks: sentinel-due watches order ahead of periodic ones",
          "[spark][mechanism][f2sentinel]") {
    const PickKey s_early{true, at(10), at(900)};
    const PickKey s_late{true, at(20), at(100)};
    const PickKey p_old{false, at(0), at(100)};
    const PickKey p_new{false, at(0), at(500)};

    // Mutation M30: the class not compared first -> a long-unverified periodic watch is
    // admitted ahead of an event verify.
    CHECK(pick_before(s_late, p_old));
    CHECK_FALSE(pick_before(p_old, s_late));
    // Within the sentinel class: earliest due first, whatever last_attempt_at says.
    CHECK(pick_before(s_early, s_late));
    CHECK_FALSE(pick_before(s_late, s_early));
    // Within the periodic class: least recently attempted first (#8187 item 13).
    CHECK(pick_before(p_old, p_new));
    CHECK_FALSE(pick_before(p_new, p_old));
    // Irreflexive: a strict order.
    CHECK_FALSE(pick_before(s_early, s_early));
    CHECK_FALSE(pick_before(p_old, p_old));
}

TEST_CASE("File sentinel picks: one slot is kept for periodic checks when both classes are due",
          "[spark][mechanism][f2sentinel]") {
    SECTION("no room, no picks") {
        const PickQuota q = pick_quota(0, 5, 5, true);
        CHECK(q.sentinel == 0);
        CHECK(q.periodic == 0);
        CHECK(q.sentinel_turn);
    }
    SECTION("only one class due: it takes all the room it can use") {
        CHECK(pick_quota(4, 9, 0, true).sentinel == 4);
        CHECK(pick_quota(4, 2, 0, true).sentinel == 2);
        CHECK(pick_quota(4, 0, 9, true).periodic == 4);
        CHECK(pick_quota(4, 0, 3, true).periodic == 3);
        CHECK(pick_quota(1, 3, 0, false).sentinel == 1); // no alternation when periodic is idle
        CHECK(pick_quota(1, 0, 3, true).periodic == 1);
    }
    SECTION("both due with room for two or more: room - 1 to the sentinel class") {
        // Mutation: no reservation -> a sustained overflow fan-out starves every periodic check.
        for (const std::size_t room : {std::size_t{2}, std::size_t{3}, std::size_t{4}}) {
            const PickQuota q = pick_quota(room, 100, 100, true);
            CHECK(q.sentinel == room - 1);
            CHECK(q.periodic == 1);
        }
        // Fewer sentinel-due than room - 1: periodic takes the rest.
        const PickQuota q = pick_quota(4, 1, 100, true);
        CHECK(q.sentinel == 1);
        CHECK(q.periodic == 3);
        CHECK(pick_quota(4, 100, 1, true).sentinel == 3);
    }
    SECTION("both due with room for one: the classes alternate") {
        // Mutation: no alternation -> with one free slot per pass one class never runs.
        bool turn = true;
        std::size_t sentinel = 0, periodic = 0;
        for (int pass = 0; pass < 6; ++pass) {
            const PickQuota q = pick_quota(1, 10, 10, turn);
            CHECK(q.sentinel + q.periodic == 1);
            sentinel += q.sentinel;
            periodic += q.periodic;
            CHECK(q.sentinel_turn != turn);
            turn = q.sentinel_turn;
        }
        CHECK(sentinel == 3);
        CHECK(periodic == 3);
    }
    SECTION("the quota never exceeds the room or what is due") {
        for (std::size_t room = 0; room <= 4; ++room)
            for (std::size_t s = 0; s <= 6; ++s)
                for (std::size_t p = 0; p <= 6; ++p)
                    for (const bool turn : {true, false}) {
                        const PickQuota q = pick_quota(room, s, p, turn);
                        CHECK(q.sentinel <= s);
                        CHECK(q.periodic <= p);
                        CHECK(q.sentinel + q.periodic <= room);
                        // Work-conserving: room is left idle only when nothing more is due.
                        CHECK(q.sentinel + q.periodic == (std::min)(room, s + p));
                    }
    }
}

// ── Admission gates (L5) ─────────────────────────────────────────────────────────────────────

TEST_CASE("File sentinel gates: the retiring bound refuses new sentinel arms only at the bound",
          "[spark][mechanism][f2sentinel]") {
    CHECK(sentinel_arm_admitted(0));
    CHECK(sentinel_arm_admitted(kSentinelRetiringCap - 1));
    // Mutation: an off-by-one or a missing bound -> the retiring list grows without limit
    // under arm and disarm churn.
    CHECK_FALSE(sentinel_arm_admitted(kSentinelRetiringCap));
    CHECK_FALSE(sentinel_arm_admitted(kSentinelRetiringCap + 100));
}

TEST_CASE("File sentinel gates: a re-arm job is refused while four WORKERS are alive, abandoned "
          "ones included",
          "[spark][mechanism][f2sentinel]") {
    // The argument is the re-arm lane's physical worker count. An abandoned call's worker is
    // still alive (parked in its open), so it still counts: the pure function cannot tell,
    // which is why the caller must pass the lane's count and never a count of attached calls
    // (the Windows churn case is the pin for that; mutation M42).
    for (std::size_t n = 0; n < kSentinelArmConcurrency; ++n)
        CHECK(rearm_admitted(n));
    CHECK_FALSE(rearm_admitted(kSentinelArmConcurrency));
    CHECK_FALSE(rearm_admitted(kSentinelArmConcurrency + 1));
}

TEST_CASE("File sentinel gates: shelter invalidation is capped per pass and held at half the "
          "retiring cap",
          "[spark][mechanism][f2sentinel]") {
    constexpr std::size_t cap = 256; // the mechanism's retiring cap
    CHECK(shelter_invalidation_gate(0, 0, cap) == ShelterGate::Admit);
    CHECK(shelter_invalidation_gate(kShelterInvalidatePerPass - 1, cap / 2 - 1, cap) ==
          ShelterGate::Admit);
    // Mutation M21-adjacent: no per-pass cap -> one overflow invalidates every shelter under
    // the parent in a single pass.
    CHECK(shelter_invalidation_gate(kShelterInvalidatePerPass, 0, cap) == ShelterGate::PerPassCap);
    // Mutation: no half-cap gate -> sentinel-driven invalidation can fill the retiring list
    // that gates new File watches.
    CHECK(shelter_invalidation_gate(0, cap / 2, cap) == ShelterGate::RetiringHalfFull);
    CHECK(shelter_invalidation_gate(0, cap, cap) == ShelterGate::RetiringHalfFull);
    // The retiring gate is reported first: it is the one that can last.
    CHECK(shelter_invalidation_gate(kShelterInvalidatePerPass, cap / 2, cap) ==
          ShelterGate::RetiringHalfFull);
    // A test-sized cap of 2: one undrained read holds the gate.
    CHECK(shelter_invalidation_gate(0, 0, 2) == ShelterGate::Admit);
    CHECK(shelter_invalidation_gate(0, 1, 2) == ShelterGate::RetiringHalfFull);
}

// ── Member index, id table and attach decision (L7) ──────────────────────────────────────────

namespace {

using Index = SentinelMemberIndex<std::u16string>;
using Hit = std::pair<MemberKind, std::u16string>;

/// The members a lookup visited, as owned copies (the views die with the callback).
struct Hits {
    std::vector<Hit> v;
    void operator()(MemberKind k, std::u16string_view key) noexcept {
        v.emplace_back(k, std::u16string(key));
    }
    [[nodiscard]] bool has(MemberKind k, std::u16string_view key) const {
        return std::find(v.begin(), v.end(), Hit{k, std::u16string(key)}) != v.end();
    }
};

} // namespace

TEST_CASE("File sentinel members: attach and detach move the refcount, and both are idempotent",
          "[spark][mechanism][f2sentinel]") {
    Index idx;
    CHECK(idx.refcount() == 0);
    CHECK(idx.empty());

    CHECK(idx.attach(u"alpha", MemberKind::Target, u"c:\\p\\alpha", 0x11));
    CHECK(idx.refcount() == 1);
    CHECK(idx.contains(u"alpha", MemberKind::Target, u"c:\\p\\alpha"));
    // A second attach of the same member is not a second reference. Mutation: counted twice ->
    // the slot never retires (M17's shape from the other side).
    CHECK_FALSE(idx.attach(u"alpha", MemberKind::Target, u"c:\\p\\alpha", 0x11));
    CHECK(idx.refcount() == 1);

    CHECK(idx.attach(u"beta", MemberKind::Target, u"c:\\p\\beta", 0x22));
    CHECK(idx.refcount() == 2);

    // Mutation M17: the refcount never decremented -> the slot is never retired.
    CHECK(idx.detach(u"alpha", MemberKind::Target, u"c:\\p\\alpha"));
    CHECK(idx.refcount() == 1);
    CHECK_FALSE(idx.contains(u"alpha", MemberKind::Target, u"c:\\p\\alpha"));
    // Mutation M16: the slot emptied at the first detach -> the surviving sibling is dropped.
    CHECK(idx.contains(u"beta", MemberKind::Target, u"c:\\p\\beta"));
    // Detach is idempotent: a second call, and a call for a member never attached, do nothing.
    CHECK_FALSE(idx.detach(u"alpha", MemberKind::Target, u"c:\\p\\alpha"));
    CHECK_FALSE(idx.detach(u"gamma", MemberKind::Shelter, u"c:\\p\\gamma"));
    CHECK(idx.refcount() == 1);

    CHECK(idx.detach(u"beta", MemberKind::Target, u"c:\\p\\beta"));
    CHECK(idx.refcount() == 0);
    CHECK(idx.empty());
    // Nothing lingers in either lookup after the last detach.
    Hits h;
    CHECK(idx.for_leaf(u"alpha", h) == 0);
    CHECK(idx.for_leaf(u"beta", h) == 0);
    CHECK(idx.for_file_id(0x11, h) == 0);
    CHECK(idx.for_file_id(0x22, h) == 0);
    CHECK(idx.for_each(h) == 0);
    CHECK(h.v.empty());
}

TEST_CASE("File sentinel members: two kinds can share one leaf and are told apart",
          "[spark][mechanism][f2sentinel]") {
    // P\a is watched, and P\a also shelters an absent P\a\b: a Target and a Shelter under "a".
    Index idx;
    CHECK(idx.attach(u"a", MemberKind::Target, u"c:\\p\\a", 0x77));
    CHECK(idx.attach(u"a", MemberKind::Shelter, u"c:\\p\\a", 0x77));
    CHECK(idx.refcount() == 2);

    Hits h;
    CHECK(idx.for_leaf(u"a", h) == 2);
    CHECK(h.has(MemberKind::Target, u"c:\\p\\a"));
    CHECK(h.has(MemberKind::Shelter, u"c:\\p\\a"));

    // Detaching one kind leaves the other. Mutation: detach matches on the map key alone.
    CHECK(idx.detach(u"a", MemberKind::Target, u"c:\\p\\a"));
    CHECK(idx.refcount() == 1);
    CHECK_FALSE(idx.contains(u"a", MemberKind::Target, u"c:\\p\\a"));
    CHECK(idx.contains(u"a", MemberKind::Shelter, u"c:\\p\\a"));
    Hits after;
    CHECK(idx.for_file_id(0x77, after) == 1);
    CHECK(after.has(MemberKind::Shelter, u"c:\\p\\a"));

    // The other order: with both present, detaching the Shelter (attached second) must not
    // take the Target that shares its leaf and map key.
    Index other;
    REQUIRE(other.attach(u"a", MemberKind::Target, u"c:\\p\\a", 0x77));
    REQUIRE(other.attach(u"a", MemberKind::Shelter, u"c:\\p\\a", 0x77));
    CHECK(other.detach(u"a", MemberKind::Shelter, u"c:\\p\\a"));
    CHECK(other.contains(u"a", MemberKind::Target, u"c:\\p\\a"));
    CHECK_FALSE(other.contains(u"a", MemberKind::Shelter, u"c:\\p\\a"));
    Hits left;
    CHECK(other.for_file_id(0x77, left) == 1);
    CHECK(left.has(MemberKind::Target, u"c:\\p\\a"));
}

TEST_CASE("File sentinel members: a record resolves by leaf name or by file id, each member once",
          "[spark][mechanism][f2sentinel]") {
    Index idx;
    REQUIRE(idx.attach(u"watched", MemberKind::Target, u"c:\\p\\watched", 0xA1));
    REQUIRE(idx.attach(u"other", MemberKind::Target, u"c:\\p\\other", 0xB2));
    REQUIRE(idx.attach(u"noid", MemberKind::Shelter, u"c:\\p\\noid", std::nullopt));

    SECTION("by leaf") {
        Hits h;
        CHECK(idx.for_leaf(u"watched", h) == 1);
        CHECK(h.has(MemberKind::Target, u"c:\\p\\watched"));
        Hits none;
        // The index compares exactly: folding is the caller's job, before the lookup.
        CHECK(idx.for_leaf(u"WATCHED", none) == 0);
        CHECK(idx.for_leaf(u"watche", none) == 0);
        CHECK(idx.for_leaf(u"", none) == 0);
    }
    SECTION("by file id") {
        Hits h;
        CHECK(idx.for_file_id(0xB2, h) == 1);
        CHECK(h.has(MemberKind::Target, u"c:\\p\\other"));
        Hits none;
        CHECK(idx.for_file_id(0xFFFF, none) == 0);
        // A member with no usable id is never an id match, even for id 0.
        CHECK(idx.for_file_id(0, none) == 0);
    }
    SECTION("a record under an alias matches by id although the name matches nothing") {
        // Mutation M29 (pure half): the id match removed -> a rename made through a short name
        // resolves no member.
        Hits h;
        const MatchCount m = idx.for_match(u"watche~1", std::uint64_t{0xA1}, h);
        CHECK(m.total == 1);
        // The match came through the id alone: this is what the id-only counter counts, and
        // what tells a real alias report from a record that also carried the long name.
        CHECK(m.id_only == 1);
        CHECK(h.has(MemberKind::Target, u"c:\\p\\watched"));
    }
    SECTION("a record matching by name AND by id visits the member once") {
        // Mutation: the two lookups simply concatenated -> the member's debt is bumped twice.
        Hits h;
        const MatchCount m = idx.for_match(u"watched", std::uint64_t{0xA1}, h);
        CHECK(m.total == 1);
        // A leaf match is not an id-only match, although the id matches too. Mutation: every
        // id hit counted -> the id-only counter moves on ordinary records and proves nothing.
        CHECK(m.id_only == 0);
        CHECK(h.v.size() == 1);
    }
    SECTION("a record whose name is one member and whose id is another visits both") {
        // The held object of `other` was moved onto the name `watched`.
        Hits h;
        const MatchCount m = idx.for_match(u"watched", std::uint64_t{0xB2}, h);
        CHECK(m.total == 2);
        CHECK(m.id_only == 1); // `other`, reached by id only
        CHECK(h.has(MemberKind::Target, u"c:\\p\\watched"));
        CHECK(h.has(MemberKind::Target, u"c:\\p\\other"));
    }
    SECTION("a plain record (no id) matches by name only") {
        Hits h;
        CHECK(idx.for_match(u"noid", std::nullopt, h).total == 1);
        CHECK(idx.for_match(u"noid", std::nullopt, h).id_only == 0);
        CHECK(h.has(MemberKind::Shelter, u"c:\\p\\noid"));
        Hits none;
        CHECK(idx.for_match(u"unrelated", std::nullopt, none).total == 0);
    }
    SECTION("an unrelated record matches nobody") {
        // Mutation M9: every record matches -> unrelated children of the parent create debt.
        Hits none;
        CHECK(idx.for_match(u"sibling", std::uint64_t{0xC3}, none).total == 0);
        CHECK(idx.for_match(u"sibling", std::uint64_t{0xC3}, none).id_only == 0);
        CHECK(none.v.empty());
    }
    SECTION("an overflow reaches every member") {
        Hits h;
        CHECK(idx.for_each(h) == 3);
        CHECK(h.has(MemberKind::Target, u"c:\\p\\watched"));
        CHECK(h.has(MemberKind::Target, u"c:\\p\\other"));
        CHECK(h.has(MemberKind::Shelter, u"c:\\p\\noid"));
    }
}

TEST_CASE("File sentinel members: re-attaching with a new file id replaces the old id",
          "[spark][mechanism][f2sentinel]") {
    // A re-established directory is a new object with a new id under the same leaf.
    Index idx;
    REQUIRE(idx.attach(u"x", MemberKind::Target, u"c:\\p\\x", 0x01));
    CHECK_FALSE(idx.attach(u"x", MemberKind::Target, u"c:\\p\\x", 0x02));
    CHECK(idx.refcount() == 1);
    Hits old_id, new_id;
    // Mutation: the stale id left in the id lookup -> a record about the OLD object (now some
    // unrelated directory) is attributed to this member for ever.
    CHECK(idx.for_file_id(0x01, old_id) == 0);
    CHECK(idx.for_file_id(0x02, new_id) == 1);
    // And an id can be dropped (a re-establishment on a volume whose ids are too wide).
    CHECK_FALSE(idx.attach(u"x", MemberKind::Target, u"c:\\p\\x", std::nullopt));
    Hits none;
    CHECK(idx.for_file_id(0x02, none) == 0);
    CHECK(idx.refcount() == 1);
    CHECK(idx.detach(u"x", MemberKind::Target, u"c:\\p\\x"));
    CHECK(idx.empty());
}

TEST_CASE("File sentinel members: churn leaves no residue", "[spark][mechanism][f2sentinel]") {
    // The pure twin of the Windows arm and disarm churn case: the refcount returns to 0 and
    // neither lookup keeps an entry.
    Index idx;
    for (int cycle = 0; cycle < 200; ++cycle) {
        const bool first = cycle % 2 == 0;
        REQUIRE(idx.attach(first ? u"a" : u"b", MemberKind::Target, first ? u"k\\a" : u"k\\b",
                           static_cast<std::uint64_t>(cycle + 1)));
        if (cycle % 3 == 0)
            REQUIRE(idx.attach(u"a", MemberKind::Shelter, u"k\\a", std::uint64_t{9'999}));
        REQUIRE(idx.detach(first ? u"a" : u"b", MemberKind::Target, first ? u"k\\a" : u"k\\b"));
        if (cycle % 3 == 0)
            REQUIRE(idx.detach(u"a", MemberKind::Shelter, u"k\\a"));
        REQUIRE(idx.refcount() == 0);
    }
    Hits h;
    CHECK(idx.for_each(h) == 0);
    for (std::uint64_t id = 0; id <= 201; ++id)
        CHECK(idx.for_file_id(id, h) == 0);
    CHECK(idx.for_file_id(9'999, h) == 0);
}

TEST_CASE("File sentinel id table: a completion key resolves only a live slot",
          "[spark][mechanism][f2sentinel]") {
    struct Slot {
        int tag;
    };
    SentinelIdTable<Slot> table;
    Slot a{1}, b{2};

    SECTION("a reserved id resolves by id and by tagged key") {
        table.reserve_entry(7, &a);
        table.reserve_entry(8, &b);
        CHECK(table.size() == 2);
        CHECK(table.find(7) == &a);
        CHECK(table.find(8) == &b);
        CHECK(table.resolve_key(sentinel_key(7)) == &a);
        CHECK(table.resolve_key(sentinel_key(8)) == &b);
    }
    SECTION("a stale back-reference resolves to nothing") {
        // A member remembers its slot by id. After the slot is freed the id is gone and never
        // reused, so the lookup misses. Mutation: erase forgotten -> a freed slot's pointer is
        // handed back (a use-after-free in the mechanism).
        table.reserve_entry(7, &a);
        table.erase(7);
        CHECK(table.find(7) == nullptr);
        CHECK(table.resolve_key(sentinel_key(7)) == nullptr);
        CHECK(table.size() == 0);
        table.erase(7); // idempotent
        CHECK(table.size() == 0);
    }
    SECTION("an unknown id, id 0 and a key without the tag resolve to nothing") {
        table.reserve_entry(7, &a);
        CHECK(table.find(99) == nullptr);
        CHECK(table.find(0) == nullptr); // 0 is a member's "no slot"
        // An untagged key is a watch address or the control key: never looked up. 14 is the
        // tagged key of id 7 with the tag bit cleared.
        // Mutation M28 (pure half): the tag not checked -> a watch address is treated as an id.
        CHECK(table.resolve_key(14) == nullptr);
        CHECK(table.resolve_key(0) == nullptr);
        CHECK(table.resolve_key(sentinel_key(99)) == nullptr);
    }
    SECTION("id 0 and a null slot are refused") {
        CHECK_FALSE(table.reserve_entry(0, &a));
        CHECK_FALSE(table.reserve_entry(5, nullptr));
        CHECK(table.size() == 0);
        // A second reservation of a live id is refused and does not replace the first.
        CHECK(table.reserve_entry(5, &a));
        CHECK_FALSE(table.reserve_entry(5, &b));
        CHECK(table.find(5) == &a);
    }
}

TEST_CASE("File sentinel attach decision: reuse, replace, create or refuse",
          "[spark][mechanism][f2sentinel]") {
    // Inputs: {fresh_identity_valid, has_slot, slot_removing, same_identity, backlog}.
    SECTION("no slot at the path: create") {
        const AttachDecision d = attach_decision({true, false, false, false, false});
        CHECK(d.action == AttachAction::Create);
        CHECK(d.reason == UnarmedReason::None);
    }
    SECTION("a live slot on the same directory: reuse, even with a retiring backlog") {
        // Reuse arms nothing new, so the backlog bound does not apply to it.
        for (const bool backlog : {false, true}) {
            const AttachDecision d = attach_decision({true, true, false, true, backlog});
            CHECK(d.action == AttachAction::Reuse);
            CHECK(d.reason == UnarmedReason::None);
        }
    }
    SECTION("a live slot on a DIFFERENT directory at the same path: replace") {
        // Mutation M15: the slot reused by path with the identity ignored -> the sentinel
        // stays on the renamed parent and is deaf to the new directory.
        const AttachDecision d = attach_decision({true, true, false, false, false});
        CHECK(d.action == AttachAction::Replace);
        CHECK(d.reason == UnarmedReason::None);
    }
    SECTION("a parent with no valid identity is never armed") {
        for (const bool has_slot : {false, true})
            for (const bool backlog : {false, true}) {
                const AttachDecision d = attach_decision({false, has_slot, false, false, backlog});
                CHECK(d.action == AttachAction::Refuse);
                CHECK(d.reason == UnarmedReason::NoIdentity);
            }
    }
    SECTION("a slot still draining at the path key refuses the attach") {
        // Mutation: treated as absent -> a second slot is inserted under a key that is taken.
        for (const bool same : {false, true}) {
            const AttachDecision d = attach_decision({true, true, true, same, false});
            CHECK(d.action == AttachAction::Refuse);
            CHECK(d.reason == UnarmedReason::Backlog);
        }
    }
    SECTION("at the retiring bound a NEW arm is refused, by create and by replace alike") {
        const AttachDecision create = attach_decision({true, false, false, false, true});
        CHECK(create.action == AttachAction::Refuse);
        CHECK(create.reason == UnarmedReason::Backlog);
        const AttachDecision replace = attach_decision({true, true, false, false, true});
        CHECK(replace.action == AttachAction::Refuse);
        CHECK(replace.reason == UnarmedReason::Backlog);
    }
    SECTION("the backlog input is the retiring gate") {
        CHECK(attach_decision(
                  {true, false, false, false, !sentinel_arm_admitted(kSentinelRetiringCap)})
                  .action == AttachAction::Refuse);
        CHECK(attach_decision(
                  {true, false, false, false, !sentinel_arm_admitted(kSentinelRetiringCap - 1)})
                  .action == AttachAction::Create);
    }
}

TEST_CASE("File sentinel unarmed reasons: every reason has a token and a retry class",
          "[spark][mechanism][f2sentinel]") {
    // The eleven reasons, in counter order. A new reason must be added here, to the token
    // table and to the retry table; kUnarmedReasonCount sizes the per-reason counter array.
    const std::array<UnarmedReason, 11> all{
        UnarmedReason::Denied,  UnarmedReason::NotFound,   UnarmedReason::NoIdentity,
        UnarmedReason::Root,    UnarmedReason::Remote,     UnarmedReason::Budget,
        UnarmedReason::Backlog, UnarmedReason::ReadFailed, UnarmedReason::Stale,
        UnarmedReason::Error,   UnarmedReason::Disabled};
    CHECK(kUnarmedReasonCount == all.size() + 1); // plus None
    std::vector<std::string_view> tokens;
    for (const UnarmedReason r : all) {
        const std::string_view t = unarmed_reason_token(r);
        CHECK_FALSE(t.empty());
        CHECK(t != "none");
        CHECK(std::find(tokens.begin(), tokens.end(), t) == tokens.end()); // distinct
        tokens.push_back(t);
        CHECK(static_cast<std::size_t>(r) < kUnarmedReasonCount);
    }
    CHECK(unarmed_reason_token(UnarmedReason::None) == "none");
    CHECK(unarmed_reason_token(UnarmedReason::Denied) == "denied");
    CHECK(unarmed_reason_token(UnarmedReason::NoIdentity) == "no_identity");
    CHECK(unarmed_reason_token(UnarmedReason::ReadFailed) == "read_failed");

    // Structural reasons are not retried by a timed job; the next establishment decides again.
    for (const UnarmedReason r :
         {UnarmedReason::None, UnarmedReason::NoIdentity, UnarmedReason::Root,
          UnarmedReason::Remote, UnarmedReason::Disabled})
        CHECK(rearm_retry_class(r) == RearmRetry::Never);
    // A denied parent open is retried at a flat ten times the retry base. Mutation: Never ->
    // an access-control fix is not picked up without a restart.
    CHECK(rearm_retry_class(UnarmedReason::Denied) == RearmRetry::FlatTenBase);
    for (const UnarmedReason r : {UnarmedReason::NotFound, UnarmedReason::Budget,
                                  UnarmedReason::ReadFailed, UnarmedReason::Error})
        CHECK(rearm_retry_class(r) == RearmRetry::Doubling);
    // A stale slot is re-armed at once, then on the doubling schedule.
    CHECK(rearm_retry_class(UnarmedReason::Stale) == RearmRetry::ImmediateThenDoubling);
    // A backlog refusal is an admission refusal, not an attempt.
    CHECK(rearm_retry_class(UnarmedReason::Backlog) == RearmRetry::Admission);
}

TEST_CASE("File sentinel extended read: only a resource-class refusal is held back from the "
          "name-only downgrade (#7877 F2 UP-8)",
          "[spark][mechanism][f2sentinel]") {
    // The four resource-class Win32 errors: memory, memory, system resources, quota.
    for (const std::uint32_t e : {8u, 14u, 1450u, 1816u})
        CHECK(extended_refusal_is_transient(e));
    // Everything else downgrades as before: no error code of a filesystem without the extended
    // record was measured, so none is guessed. Neighbours of the four and the common codes.
    for (const std::uint32_t e : {0u, 1u, 5u, 7u, 9u, 13u, 15u, 50u, 87u, 1449u, 1451u, 1815u,
                                  1817u, 0xFFFFFFFFu})
        CHECK_FALSE(extended_refusal_is_transient(e));
    // Mutation: the predicate always true -> a filesystem that cannot read the extended record
    // never arms at all; always false -> a transient refusal downgrades a slot for life.
}

TEST_CASE("File sentinel extended read: a resource-class refusal is retried only up to the strike "
          "bound, then the slot downgrades like any other refusal (#7877 F2 SG-G8-3)",
          "[spark][mechanism][f2sentinel]") {
    // Three consecutive resource-class refusals are retried; the fourth falls through. The bound
    // is the named constant, so a change to it is a change to this case.
    static_assert(kSentinelExtendedTransientStrikes == 3);
    for (const std::uint32_t e : {8u, 14u, 1450u, 1816u}) {
        for (unsigned prior = 0; prior < kSentinelExtendedTransientStrikes; ++prior)
            CHECK(extended_refusal_is_retried(e, prior));
        // Mutation: the strike bound removed (the predicate ignores prior_strikes) -> this is red.
        CHECK_FALSE(extended_refusal_is_retried(e, kSentinelExtendedTransientStrikes));
        CHECK_FALSE(extended_refusal_is_retried(e, kSentinelExtendedTransientStrikes + 1));
        CHECK_FALSE(extended_refusal_is_retried(e, 1000u));
    }
    // A refusal that is not resource-class is never retried, at any strike count.
    for (const std::uint32_t e : {0u, 50u, 87u, 1451u})
        for (unsigned prior = 0; prior <= kSentinelExtendedTransientStrikes + 1; ++prior)
            CHECK_FALSE(extended_refusal_is_retried(e, prior));
}

TEST_CASE("File sentinel re-arm schedule: every retry class names a kind at both moments, and an "
          "unknown class is never guessed as doubling (#7877 F2 CA-4)",
          "[spark][mechanism][f2sentinel]") {
    // Rows: class, kind when the member is marked unarmed, kind when its re-arm job is staged.
    struct Row {
        RearmRetry cls;
        RearmWhen unarmed;
        RearmWhen staged;
    };
    const std::array<Row, 5> rows{{
        {RearmRetry::Never, RearmWhen::Unscheduled, RearmWhen::Unscheduled},
        {RearmRetry::FlatTenBase, RearmWhen::Flat, RearmWhen::Flat},
        {RearmRetry::Doubling, RearmWhen::Doubling, RearmWhen::Doubling},
        {RearmRetry::ImmediateThenDoubling, RearmWhen::Now, RearmWhen::Doubling},
        {RearmRetry::Admission, RearmWhen::Admission, RearmWhen::Doubling},
    }};
    // Mutation: a row dropped or a kind swapped (a flat class falling into doubling is the
    // collapse the review found at the staging site).
    for (const Row& r : rows) {
        CHECK(rearm_when(r.cls, false) == r.unarmed);
        CHECK(rearm_when(r.cls, true) == r.staged);
    }
    // Every enumerator is in the table: the header's count comes from its trailing enumerator
    // (Count_), so a class added before it without a row here changes the count and fails this,
    // and each ordinal below the count must be the class the row at that index names, in order.
    // Mutation: a class added before Count_ with no row -> the size check goes red.
    CHECK(kRearmRetryCount == rows.size());
    for (std::size_t i = 0; i < kRearmRetryCount && i < rows.size(); ++i)
        CHECK(static_cast<std::size_t>(rows[i].cls) == i);
    // The same for the kinds a class maps to: every kind is produced by some row.
    for (std::size_t k = 0; k < kRearmWhenCount; ++k) {
        bool produced = false;
        for (const Row& r : rows)
            produced = produced || static_cast<std::size_t>(r.unarmed) == k ||
                       static_cast<std::size_t>(r.staged) == k;
        CHECK(produced);
    }
    // A value outside the enum is not scheduled, never doubling.
    const auto unknown = static_cast<RearmRetry>(250);
    CHECK(rearm_when(unknown, false) == RearmWhen::Unscheduled);
    CHECK(rearm_when(unknown, true) == RearmWhen::Unscheduled);
    // And the classes the reasons map to are the ones the rows above describe.
    CHECK(rearm_when(rearm_retry_class(UnarmedReason::Denied), true) == RearmWhen::Flat);
    CHECK(rearm_when(rearm_retry_class(UnarmedReason::Stale), false) == RearmWhen::Now);
    CHECK(rearm_when(rearm_retry_class(UnarmedReason::Root), false) == RearmWhen::Unscheduled);
}

TEST_CASE("File sentinel retiring list: the bound warns once and is re-armed only below half "
          "(#7877 F2 SR2-4)",
          "[spark][mechanism][f2sentinel]") {
    bool latched = false;
    std::size_t warns = 0;
    const auto observe = [&](std::size_t n) {
        const RetiringEdge e = retiring_cap_edge(latched, n);
        latched = e.latched;
        warns += e.warn ? 1u : 0u;
    };
    for (std::size_t n = 0; n < kSentinelRetiringCap; ++n)
        observe(n);
    CHECK(warns == 0); // below the bound: silent
    observe(kSentinelRetiringCap);
    CHECK(warns == 1);
    // Hovering at and just under the bound, and anywhere above half, never warns again.
    // Mutation: the latch cleared when the list drops below the bound (not below half) -> one
    // warning per oscillation.
    for (int i = 0; i < 10; ++i) {
        observe(kSentinelRetiringCap - 1);
        observe(kSentinelRetiringCap);
        observe(kSentinelRetiringCap / 2);
    }
    CHECK(warns == 1);
    CHECK(latched);
    observe(kSentinelRetiringCap / 2 - 1); // below half: re-armed
    CHECK_FALSE(latched);
    CHECK(warns == 1);
    observe(kSentinelRetiringCap); // the next time it fills is news again
    CHECK(warns == 2);
    // Mutation: a bound of zero or an unlatched warning -> the first loop above would warn.
}
