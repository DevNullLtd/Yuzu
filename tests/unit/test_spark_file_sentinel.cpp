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

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <string_view>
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
    CHECK(kSentinelDebtStarvedFloors == 3u);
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
            std::array<char16_t, 5> small{};
            small.fill(u'#');
            CHECK(copy_name_units(rec.name, std::span<char16_t>(small)) == kNameDoesNotFit);
            for (const char16_t c : small)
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
                b.add(1 + rng() % 5, name, rng());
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
