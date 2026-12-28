/**
 * test_ntfs_usn_parsers.cpp -- agents/shared/ntfs_usn_parsers.hpp: the decoders for the output of
 * FSCTL_ENUM_USN_DATA and of FileHardLinkInformation, and the volume-name grammar.
 *
 * Pure and portable: the buffers are built here byte by byte at the offsets the kernel documents,
 * so a decoder that reads a different offset fails a case. The layouts themselves are confirmed
 * against real NTFS by test_win_ntfs_enum.cpp's Windows cases.
 */

#include <catch2/catch_test_macros.hpp>

#include <ntfs_usn_parsers.hpp>

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ntfs = yuzu::shared::ntfs;
using ntfs::UsnParseError;

namespace {

using Bytes = std::vector<std::byte>;

void put_at(Bytes& b, std::size_t off, std::uint64_t v, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i)
        b[off + i] = static_cast<std::byte>((v >> (8 * i)) & 0xFF);
}

std::size_t round8(std::size_t n) { return (n + 7) / 8 * 8; }

void put_name(Bytes& b, std::size_t off, std::u16string_view name) {
    for (std::size_t i = 0; i < name.size(); ++i)
        put_at(b, off + 2 * i, name[i], 2);
}

/// A V2 record: header 60 bytes, the name at 60, padded to 8.
Bytes v2(std::uint64_t frn, std::uint64_t parent, std::uint32_t attrs, std::u16string_view name) {
    Bytes r(round8(60 + 2 * name.size()));
    put_at(r, 0, r.size(), 4);
    put_at(r, 4, 2, 2);
    put_at(r, 8, frn, 8);
    put_at(r, 16, parent, 8);
    put_at(r, 52, attrs, 4);
    put_at(r, 56, 2 * name.size(), 2);
    put_at(r, 58, 60, 2);
    put_name(r, 60, name);
    return r;
}

/// A V3 record: 128-bit ids, header 76 bytes, the name at 76, padded to 8.
Bytes v3(std::uint64_t frn_lo, std::uint64_t frn_hi, std::uint64_t parent_lo,
         std::uint64_t parent_hi, std::uint32_t attrs, std::u16string_view name) {
    Bytes r(round8(76 + 2 * name.size()));
    put_at(r, 0, r.size(), 4);
    put_at(r, 4, 3, 2);
    put_at(r, 8, frn_lo, 8);
    put_at(r, 16, frn_hi, 8);
    put_at(r, 24, parent_lo, 8);
    put_at(r, 32, parent_hi, 8);
    put_at(r, 68, attrs, 4);
    put_at(r, 72, 2 * name.size(), 2);
    put_at(r, 74, 76, 2);
    put_name(r, 76, name);
    return r;
}

/// Fills the change fields of a V2 or V3 record at the offsets the kernel documents.
Bytes journalled(Bytes r, std::uint64_t usn, std::uint64_t timestamp, std::uint32_t reason,
                 std::uint32_t source) {
    const bool is_v3 = std::to_integer<int>(r[4]) == 3;
    put_at(r, is_v3 ? 40 : 24, usn, 8);
    put_at(r, is_v3 ? 48 : 32, timestamp, 8);
    put_at(r, is_v3 ? 56 : 40, reason, 4);
    put_at(r, is_v3 ? 60 : 44, source, 4);
    return r;
}

/// An enumeration buffer: the next start id, then the records.
Bytes page(std::uint64_t next, std::initializer_list<Bytes> records) {
    Bytes b(8);
    put_at(b, 0, next, 8);
    for (const Bytes& r : records)
        b.insert(b.end(), r.begin(), r.end());
    return b;
}

/// A FILE_LINKS_INFORMATION buffer with `claimed` as EntriesReturned.
Bytes links(std::uint32_t claimed,
            std::initializer_list<std::pair<std::uint64_t, std::u16string_view>> entries) {
    Bytes b(8);
    put_at(b, 4, claimed, 4);
    std::size_t n = 0;
    for (const auto& [parent, name] : entries) {
        Bytes e(round8(20 + 2 * name.size()));
        ++n;
        put_at(e, 0, n == entries.size() ? 0 : e.size(), 4); // NextEntryOffset, 0 for the last
        put_at(e, 8, parent, 8);
        put_at(e, 16, name.size(), 4); // in UTF-16 units
        put_name(e, 20, name);
        b.insert(b.end(), e.begin(), e.end());
    }
    return b;
}

constexpr std::uint32_t kDirectory = 0x10;

std::span<const std::byte> as_span(const Bytes& b) { return {b.data(), b.size()}; }

} // namespace

TEST_CASE("a V2 page decodes frn, parent, attributes and name", "[ntfs_usn]") {
    const auto r = ntfs::parse_usn_enum_output(
        as_span(page(0x1234, {v2(0x0005000000000042ULL, 0x0005000000000005ULL, kDirectory,
                                 u"Windows")})));
    REQUIRE(r.has_value());
    CHECK(r->next_frn == 0x1234);
    REQUIRE(r->records.size() == 1);
    const auto& rec = r->records[0];
    CHECK(rec.major == 2);
    CHECK(rec.frn_lo == 0x0005000000000042ULL);
    CHECK(rec.frn_hi == 0);
    CHECK(rec.parent_lo == 0x0005000000000005ULL);
    CHECK(rec.parent_hi == 0);
    CHECK(rec.attributes == kDirectory);
    CHECK(rec.name == u"Windows");
}

TEST_CASE("a V3 page keeps both halves of a 128-bit id", "[ntfs_usn]") {
    const auto r = ntfs::parse_usn_enum_output(as_span(
        page(7, {v3(0x1111111111111111ULL, 0x2222222222222222ULL, 0x3333333333333333ULL,
                    0x4444444444444444ULL, 0x20, u"a.txt")})));
    REQUIRE(r.has_value());
    REQUIRE(r->records.size() == 1);
    const auto& rec = r->records[0];
    CHECK(rec.major == 3);
    CHECK(rec.frn_lo == 0x1111111111111111ULL);
    CHECK(rec.frn_hi == 0x2222222222222222ULL);
    CHECK(rec.parent_lo == 0x3333333333333333ULL);
    CHECK(rec.parent_hi == 0x4444444444444444ULL);
    CHECK(rec.attributes == 0x20);
    CHECK(rec.name == u"a.txt");
}

TEST_CASE("a mixed V2 and V3 page decodes in order", "[ntfs_usn]") {
    const auto r = ntfs::parse_usn_enum_output(
        as_span(page(1, {v2(10, 5, 0, u"one"), v3(11, 0, 5, 0, 0, u"two"), v2(12, 5, 0, u"three")})));
    REQUIRE(r.has_value());
    REQUIRE(r->records.size() == 3);
    CHECK(r->records[0].name == u"one");
    CHECK(r->records[0].major == 2);
    CHECK(r->records[1].name == u"two");
    CHECK(r->records[1].major == 3);
    CHECK(r->records[2].name == u"three");
    CHECK(r->records[2].frn_lo == 12);
}

TEST_CASE("next_frn is the first 8 bytes and an 8-byte buffer is zero records", "[ntfs_usn]") {
    const auto r = ntfs::parse_usn_enum_output(as_span(page(0xFEDCBA9876543210ULL, {})));
    REQUIRE(r.has_value());
    CHECK(r->next_frn == 0xFEDCBA9876543210ULL);
    CHECK(r->records.empty());
}

TEST_CASE("a buffer under 8 bytes is truncated", "[ntfs_usn]") {
    for (std::size_t n : {std::size_t{0}, std::size_t{7}}) {
        const Bytes b(n);
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::truncated);
    }
}

TEST_CASE("a bad RecordLength is refused with no records", "[ntfs_usn]") {
    SECTION("RecordLength 0 is malformed") {
        Bytes b = page(0, {v2(1, 5, 0, u"ab")});
        put_at(b, 8, 0, 4);
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("RecordLength not a multiple of 8 is malformed") {
        Bytes b = page(0, {v2(1, 5, 0, u"ab")});
        put_at(b, 8, 63, 4);
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("RecordLength past the buffer is truncated") {
        Bytes b = page(0, {v2(1, 5, 0, u"ab")});
        put_at(b, 8, 4096, 4);
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::truncated);
    }
    SECTION("RecordLength under the V2 header is malformed") {
        Bytes b = page(0, {v2(1, 5, 0, u"ab")});
        put_at(b, 8, 56, 4);
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("RecordLength under the V3 header is malformed") {
        // A V3 record is 76 bytes of header; 64 and 72 are multiples of 8 that clear the V2 header
        // (60) and lie inside the buffer, so only the V3 size check refuses them.
        for (const std::uint64_t len : {64u, 72u}) {
            INFO("RecordLength " << len);
            Bytes b = page(0, {v3(1, 0, 5, 0, 0, u"ab")});
            put_at(b, 8, len, 4);
            const auto r = ntfs::parse_usn_enum_output(as_span(b));
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == UsnParseError::malformed);
        }
    }
    SECTION("a trailing fragment too short to hold a record length is truncated") {
        Bytes b = page(0, {v2(1, 5, 0, u"ab")});
        b.resize(b.size() + 3);
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::truncated);
    }
}

TEST_CASE("a bad name field is malformed", "[ntfs_usn]") {
    SECTION("a name offset inside the fixed header") {
        Bytes b = page(0, {v2(1, 5, 0, u"ab")});
        put_at(b, 8 + 58, 56, 2);
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("a name running past RecordLength") {
        Bytes b = page(0, {v2(1, 5, 0, u"ab")});
        put_at(b, 8 + 56, 8, 2); // 60 + 8 > the record's 64
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("an odd name length") {
        Bytes b = page(0, {v2(1, 5, 0, u"ab")});
        put_at(b, 8 + 56, 3, 2);
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("a V3 name offset inside the fixed header") {
        Bytes b = page(0, {v3(1, 0, 5, 0, 0, u"ab")});
        put_at(b, 8 + 74, 60, 2); // inside V3's 76-byte header, though past V2's
        const auto r = ntfs::parse_usn_enum_output(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
}

TEST_CASE("256 name units is malformed and 255 is accepted", "[ntfs_usn]") {
    const auto ok = ntfs::parse_usn_enum_output(as_span(page(0, {v2(1, 5, 0, std::u16string(255, u'a'))})));
    REQUIRE(ok.has_value());
    CHECK(ok->records[0].name.size() == 255);

    const auto bad = ntfs::parse_usn_enum_output(as_span(page(0, {v2(1, 5, 0, std::u16string(256, u'a'))})));
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error() == UsnParseError::malformed);
}

TEST_CASE("a major version other than 2 or 3 is unsupported_version", "[ntfs_usn]") {
    Bytes b = page(0, {v2(1, 5, 0, u"ab")});
    put_at(b, 8 + 4, 4, 2);
    const auto r = ntfs::parse_usn_enum_output(as_span(b));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == UsnParseError::unsupported_version);
}

TEST_CASE("more than max_records records is limit_exceeded", "[ntfs_usn]") {
    const ntfs::Limits limits{.max_records = 2};
    const auto at_cap = ntfs::parse_usn_enum_output(
        as_span(page(0, {v2(1, 5, 0, u"a"), v2(2, 5, 0, u"b")})), limits);
    REQUIRE(at_cap.has_value());
    CHECK(at_cap->records.size() == 2);

    const auto over = ntfs::parse_usn_enum_output(
        as_span(page(0, {v2(1, 5, 0, u"a"), v2(2, 5, 0, u"b"), v2(3, 5, 0, u"c")})), limits);
    REQUIRE_FALSE(over.has_value());
    CHECK(over.error() == UsnParseError::limit_exceeded);
}

TEST_CASE("an unpaired surrogate is kept verbatim", "[ntfs_usn]") {
    const std::u16string name{u'a', static_cast<char16_t>(0xD800), u'b', static_cast<char16_t>(0xDC00)};
    const auto r = ntfs::parse_usn_enum_output(as_span(page(0, {v2(1, 5, 0, name)})));
    REQUIRE(r.has_value());
    CHECK(r->records[0].name == name);
}

TEST_CASE("a bad third record returns the error and no records", "[ntfs_usn]") {
    Bytes third = v2(3, 5, 0, u"c");
    put_at(third, 0, 0, 4); // RecordLength 0
    const auto r = ntfs::parse_usn_enum_output(
        as_span(page(9, {v2(1, 5, 0, u"a"), v2(2, 5, 0, u"b"), third})));
    REQUIRE_FALSE(r.has_value()); // an std::expected holding the error carries no page
    CHECK(r.error() == UsnParseError::malformed);
}

TEST_CASE("a journal page decodes the next USN and two chained V2 records", "[ntfs_usn]") {
    const auto r = ntfs::parse_usn_journal_output(as_span(page(
        900, {journalled(v2(10, 5, kDirectory, u"new"), 100, 111, ntfs::kUsnReasonFileCreate, 7),
              journalled(v2(11, 10, 0x20, u"a.txt"), 200, 222, ntfs::kUsnReasonClose, 0)})));
    REQUIRE(r.has_value());
    CHECK(r->next_usn == 900);
    REQUIRE(r->records.size() == 2);
    CHECK(r->records[0].frn_lo == 10);
    CHECK(r->records[0].parent_lo == 5);
    CHECK(r->records[0].attributes == kDirectory);
    CHECK(r->records[0].name == u"new");
    CHECK(r->records[0].usn == 100);
    CHECK(r->records[0].timestamp == 111);
    CHECK(r->records[0].reason == ntfs::kUsnReasonFileCreate);
    CHECK(r->records[0].source_info == 7);
    CHECK(r->records[1].name == u"a.txt");
    CHECK(r->records[1].usn == 200);
    CHECK(r->records[1].timestamp == 222);
    CHECK(r->records[1].reason == ntfs::kUsnReasonClose);
}

TEST_CASE("a V3 journal record keeps both halves of each 128-bit id", "[ntfs_usn]") {
    const auto r = ntfs::parse_usn_journal_output(as_span(page(
        1, {journalled(v3(0x1111111111111111ULL, 0x2222222222222222ULL, 0x3333333333333333ULL,
                          0x4444444444444444ULL, 0x20, u"b"),
                       50, 60, ntfs::kUsnReasonFileDelete, 3)})));
    REQUIRE(r.has_value());
    REQUIRE(r->records.size() == 1);
    const auto& rec = r->records[0];
    CHECK(rec.frn_lo == 0x1111111111111111ULL);
    CHECK(rec.frn_hi == 0x2222222222222222ULL);
    CHECK(rec.parent_lo == 0x3333333333333333ULL);
    CHECK(rec.parent_hi == 0x4444444444444444ULL);
    CHECK(rec.usn == 50);
    CHECK(rec.timestamp == 60);
    CHECK(rec.reason == ntfs::kUsnReasonFileDelete);
    CHECK(rec.source_info == 3);
}

TEST_CASE("a journal page under 8 bytes is truncated and 8 bytes is no records", "[ntfs_usn]") {
    const Bytes short_page(7);
    const auto bad = ntfs::parse_usn_journal_output(as_span(short_page));
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error() == UsnParseError::truncated);
    const auto empty = ntfs::parse_usn_journal_output(as_span(page(4321, {})));
    REQUIRE(empty.has_value());
    CHECK(empty->next_usn == 4321);
    CHECK(empty->records.empty());
}

TEST_CASE("one bad journal record fails the whole page", "[ntfs_usn]") {
    const Bytes good = journalled(v2(1, 5, 0, u"ab"), 1, 1, 0, 0);
    struct Case {
        const char* what;
        std::size_t at; // offset inside the second record
        std::uint64_t value;
        std::size_t width;
        UsnParseError error;
    };
    for (const Case& c : {Case{"length zero", 0, 0, 4, UsnParseError::malformed},
                          Case{"length unaligned", 0, 63, 4, UsnParseError::malformed},
                          Case{"length past the buffer", 0, 4096, 4, UsnParseError::truncated},
                          Case{"name past the record", 56, 8, 2, UsnParseError::malformed}}) {
        INFO(c.what);
        Bytes second = journalled(v2(2, 5, 0, u"cd"), 2, 2, 0, 0);
        put_at(second, c.at, c.value, c.width);
        const auto r = ntfs::parse_usn_journal_output(as_span(page(9, {good, second})));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == c.error);
    }
}

TEST_CASE("a reason of only EA change and close is EA-only", "[ntfs_usn]") {
    CHECK(ntfs::usn_reason_is_ea_only(ntfs::kUsnReasonEaChange));
    CHECK(ntfs::usn_reason_is_ea_only(ntfs::kUsnReasonEaChange | ntfs::kUsnReasonClose));
    CHECK(ntfs::usn_reason_is_ea_only(ntfs::kUsnReasonClose));
    CHECK_FALSE(ntfs::usn_reason_is_ea_only(ntfs::kUsnReasonEaChange | 0x2)); // DATA_EXTEND
    CHECK_FALSE(ntfs::usn_reason_is_ea_only(ntfs::kUsnReasonFileCreate));
    CHECK_FALSE(ntfs::usn_reason_is_ea_only(ntfs::kUsnReasonRenameNewName | ntfs::kUsnReasonClose));
}

TEST_CASE("file links: one entry and three chained entries", "[ntfs_usn]") {
    const auto one = ntfs::parse_file_links_information(as_span(links(1, {{5, u"only.txt"}})));
    REQUIRE(one.has_value());
    CHECK_FALSE(one->truncated);
    REQUIRE(one->links.size() == 1);
    CHECK(one->links[0].parent_id == 5);
    CHECK(one->links[0].name == u"only.txt");

    const auto three = ntfs::parse_file_links_information(
        as_span(links(3, {{5, u"a.txt"}, {6, u"b"}, {7, u"c.dat"}})));
    REQUIRE(three.has_value());
    REQUIRE(three->links.size() == 3);
    CHECK(three->links[0].name == u"a.txt");
    CHECK(three->links[1].parent_id == 6);
    CHECK(three->links[2].name == u"c.dat");
}

TEST_CASE("file links: a NextEntryOffset exactly at the end of its name is accepted", "[ntfs_usn]") {
    // A 2-unit name ends at entry byte 24, so the first entry's NextEntryOffset (24) equals
    // 20 + 2 * units: the boundary of the overlap refusal. The next entry starts at the first
    // byte after the name, not inside it, so both links decode.
    const auto r = ntfs::parse_file_links_information(as_span(links(2, {{5, u"ab"}, {6, u"b"}})));
    REQUIRE(r.has_value());
    REQUIRE(r->links.size() == 2);
    CHECK(r->links[0].parent_id == 5);
    CHECK(r->links[0].name == u"ab");
    CHECK(r->links[1].parent_id == 6);
    CHECK(r->links[1].name == u"b");
}

TEST_CASE("file links: a buffer that returns no entries is no links", "[ntfs_usn]") {
    const auto r = ntfs::parse_file_links_information(as_span(links(0, {})));
    REQUIRE(r.has_value());
    CHECK(r->links.empty());
    CHECK_FALSE(r->truncated);
}

TEST_CASE("file links: a broken chain is refused", "[ntfs_usn]") {
    SECTION("NextEntryOffset not a multiple of 8 is malformed") {
        Bytes b = links(2, {{5, u"a"}, {6, u"b"}});
        put_at(b, 8, 20, 4);
        const auto r = ntfs::parse_file_links_information(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("NextEntryOffset inside its own entry's name is malformed") {
        // An 8-unit name ends at entry byte 36, so a next entry at 24 or 32 would start inside it.
        // A well-formed last entry is planted there, so a decoder that only bounds the offset
        // (a multiple of 8, inside the buffer) would read it as the second link and succeed.
        for (const std::uint32_t next : {24u, 32u}) {
            INFO("NextEntryOffset " << next);
            Bytes b = links(2, {{5, u"abcdefgh"}, {6, u"b"}});
            put_at(b, 8, next, 4);
            const std::size_t at = 8 + next; // the first entry starts at byte 8
            put_at(b, at, 0, 4);             // NextEntryOffset: the last entry
            put_at(b, at + 8, 99, 8);        // ParentFileId
            put_at(b, at + 16, 1, 4);        // FileNameLength in units
            put_name(b, at + 20, u"z");
            const auto r = ntfs::parse_file_links_information(as_span(b));
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == UsnParseError::malformed);
        }
    }
    SECTION("NextEntryOffset past the buffer is truncated") {
        Bytes b = links(2, {{5, u"a"}, {6, u"b"}});
        put_at(b, 8, 4096, 4);
        const auto r = ntfs::parse_file_links_information(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::truncated);
    }
    SECTION("fewer entries than EntriesReturned is malformed") {
        const auto r = ntfs::parse_file_links_information(
            as_span(links(4, {{5, u"a"}, {6, u"b"}, {7, u"c"}})));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("more entries than EntriesReturned is malformed") {
        const auto r = ntfs::parse_file_links_information(
            as_span(links(2, {{5, u"a"}, {6, u"b"}, {7, u"c"}})));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("a name running past the buffer is truncated") {
        Bytes b = links(1, {{5, u"abcd"}});
        put_at(b, 8 + 16, 200, 4); // 200 units from offset 28
        const auto r = ntfs::parse_file_links_information(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::truncated);
    }
    SECTION("a name over max_name_units is malformed") {
        const auto r = ntfs::parse_file_links_information(
            as_span(links(1, {{5, std::u16string(256, u'a')}})));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::malformed);
    }
    SECTION("an entry cut inside its fixed header is truncated") {
        // One entry claimed, with fewer than the 20 bytes of header (next, parent, name length).
        for (const std::size_t entry_bytes : {4u, 19u}) {
            INFO("entry bytes " << entry_bytes);
            Bytes b(8 + entry_bytes);
            put_at(b, 4, 1, 4);
            const auto r = ntfs::parse_file_links_information(as_span(b));
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == UsnParseError::truncated);
        }
    }
    SECTION("a buffer under 8 bytes is truncated") {
        const Bytes b(7);
        const auto r = ntfs::parse_file_links_information(as_span(b));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == UsnParseError::truncated);
    }
}

TEST_CASE("file links: more than max_links keeps the first max_links and sets truncated",
          "[ntfs_usn]") {
    const ntfs::Limits limits{.max_links = 2};
    const auto r = ntfs::parse_file_links_information(
        as_span(links(3, {{5, u"a"}, {6, u"b"}, {7, u"c"}})), limits);
    REQUIRE(r.has_value());
    CHECK(r->truncated);
    REQUIRE(r->links.size() == 2);
    CHECK(r->links[1].name == u"b");
}

TEST_CASE("valid_volume_name accepts a drive and a volume GUID name", "[ntfs_usn]") {
    CHECK(ntfs::valid_volume_name("C:"));
    CHECK(ntfs::valid_volume_name("z:"));
    CHECK(ntfs::valid_volume_name("Volume{01234567-89ab-cdef-0123-456789abcdef}"));
    CHECK(ntfs::valid_volume_name("Volume{01234567-89AB-CDEF-0123-456789ABCDEF}"));
}

TEST_CASE("valid_volume_name refuses everything else", "[ntfs_usn]") {
    for (const std::string_view bad : {
             "", "C", ":", "1:", "C:\\", "C:/", "\\\\.\\C:", "\\\\?\\C:", "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}",
             "\\\\server\\share", "C:\\Windows", "CC:", "Volume{}", "volume{01234567-89ab-cdef-0123-456789abcdef}",
             "Volume{01234567-89ab-cdef-0123-456789abcdef", "Volume{01234567-89ab-cdef-0123-456789abcdeg}",
             "Volume{0123456789ab-cdef-0123-456789abcdef-}", "Volume{01234567-89ab-cdef-0123-456789abcdef}\\",
             "GLOBALROOT"}) {
        INFO("name: " << bad);
        CHECK_FALSE(ntfs::valid_volume_name(bad));
    }
}
