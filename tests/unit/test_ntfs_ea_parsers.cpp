/**
 * test_ntfs_ea_parsers.cpp -- agents/shared/ntfs_ea_parsers.hpp: the bytes of one NTFS extended attribute
 * record and the status an attribute call answers.
 *
 * Pure and portable: the expected records are written here byte by byte at the offsets the kernel documents,
 * so an encoder or decoder that uses another offset fails a case. The layouts themselves are confirmed
 * against a real volume by test_win_file_ea.cpp's Windows cases.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - encode: a length byte, a missing NUL or a value written at another offset fails the layout cases; a
 *    name or value past its length field that is truncated instead of refused fails the refusal case.
 *  - decode: reading a length field without checking it against the bytes given fails the truncation sweep and
 *    the length case; a name compare that is case-sensitive, or that accepts another name, fails the name
 *    cases; a zero-length value that is not an empty view fails the zero-length case.
 *  - status: a status that moves to another class, or an unlisted one that is not `other`, fails the table;
 *    only success and no_attribute may lead to a value or to an absence.
 *  - returned_prefix: clamping a count past the buffer instead of refusing it, or returning more than the
 *    count, fails the prefix case.
 */

#include <catch2/catch_test_macros.hpp>

#include <ntfs_ea_parsers.hpp>

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ea = yuzu::shared::ntfs_ea;

namespace {

std::string bytes_of(std::initializer_list<unsigned char> v) {
    std::string out;
    for (const unsigned char b : v)
        out.push_back(static_cast<char>(b));
    return out;
}

} // namespace

TEST_CASE("[ntfs_ea] encode_full_ea lays out offset, flags, name length, value length, name, NUL, value",
          "[ntfs_ea][agent]") {
    const auto record = ea::encode_full_ea("AB", "xyz");
    REQUIRE(record.has_value());
    CHECK(*record == bytes_of({0, 0, 0, 0, 0, 2, 3, 0, 'A', 'B', 0, 'x', 'y', 'z'}));

    // A value longer than 255 bytes needs the high length byte.
    const std::string big(300, 'v');
    const auto wide = ea::encode_full_ea("N", big);
    REQUIRE(wide.has_value());
    CHECK(wide->size() == 8 + 1 + 1 + 300);
    CHECK(static_cast<unsigned char>((*wide)[6]) == (300 & 0xFF));
    CHECK(static_cast<unsigned char>((*wide)[7]) == (300 >> 8));
}

TEST_CASE("[ntfs_ea] encode_get_ea lays out offset, name length, name, NUL", "[ntfs_ea][agent]") {
    const auto record = ea::encode_get_ea("AB");
    REQUIRE(record.has_value());
    CHECK(*record == bytes_of({0, 0, 0, 0, 2, 'A', 'B', 0}));
}

TEST_CASE("[ntfs_ea] an encoder refuses what its length fields cannot hold, never truncating", "[ntfs_ea][agent]") {
    CHECK_FALSE(ea::encode_full_ea("", "v").has_value());
    CHECK_FALSE(ea::encode_full_ea(std::string(256, 'n'), "v").has_value());
    CHECK(ea::encode_full_ea(std::string(255, 'n'), "v").has_value());
    CHECK_FALSE(ea::encode_full_ea("N", std::string(65536, 'v')).has_value());
    CHECK(ea::encode_full_ea("N", std::string(65535, 'v')).has_value());
    CHECK_FALSE(ea::encode_get_ea("").has_value());
    CHECK_FALSE(ea::encode_get_ea(std::string(256, 'n')).has_value());
}

TEST_CASE("[ntfs_ea] a record round-trips; the name matches without regard to ASCII case", "[ntfs_ea][agent]") {
    const auto record = ea::encode_full_ea("YUZU.IMPRINT", "payload");
    REQUIRE(record.has_value());
    for (const std::string_view name : {"YUZU.IMPRINT", "yuzu.imprint", "Yuzu.Imprint"}) {
        const auto value = ea::decode_full_ea(*record, name);
        REQUIRE(value.has_value());
        CHECK(*value == "payload");
    }
    // The value is a view into the bytes given, not a copy.
    const auto value = ea::decode_full_ea(*record, "YUZU.IMPRINT");
    REQUIRE(value.has_value());
    CHECK(value->data() == record->data() + 8 + 12 + 1);
}

TEST_CASE("[ntfs_ea] the Flags byte and NextEntryOffset of the first record are not read: its value decodes",
          "[ntfs_ea][agent]") {
    // Offset 0 is NextEntryOffset (4 bytes) and offset 4 is Flags: the decoder reads the lengths, the name and
    // the value of the first record only.
    for (const auto& [offset_byte, flags] : {std::pair<unsigned char, unsigned char>{1, 0},
                                             {0, 0x80},
                                             {0xFF, 0xFF}}) {
        auto record = *ea::encode_full_ea("AB", "xyz");
        record[0] = static_cast<char>(offset_byte);
        record[4] = static_cast<char>(flags);
        const auto value = ea::decode_full_ea(record, "AB");
        REQUIRE(value.has_value());
        CHECK(*value == "xyz");
    }
}

TEST_CASE("[ntfs_ea] every truncation of a record is refused and nothing past the input is read",
          "[ntfs_ea][agent]") {
    const auto record = *ea::encode_full_ea("YUZU.IMPRINT", "payload");
    for (std::size_t n = 0; n < record.size(); ++n) {
        // Exactly n bytes in their own allocation, so a read past n is a read past the allocation.
        const std::vector<char> exact(record.begin(), record.begin() + static_cast<std::ptrdiff_t>(n));
        const auto r = ea::decode_full_ea(std::string_view(exact.data(), exact.size()), "YUZU.IMPRINT");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ea::EaDecodeError::malformed);
    }
}

TEST_CASE("[ntfs_ea] a name length or value length that runs past the buffer is refused", "[ntfs_ea][agent]") {
    auto record = *ea::encode_full_ea("N", "v");
    SECTION("a name length reaching past the end") {
        record[5] = static_cast<char>(200);
    }
    SECTION("a value length reaching past the end") {
        record[6] = static_cast<char>(0xFF);
        record[7] = static_cast<char>(0xFF);
    }
    SECTION("no NUL after the name") {
        record[8 + 1] = 'X';
    }
    const auto r = ea::decode_full_ea(record, "N");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == ea::EaDecodeError::malformed);
}

TEST_CASE("[ntfs_ea] another name is refused; a zero-length value is absent", "[ntfs_ea][agent]") {
    const auto other = ea::decode_full_ea(*ea::encode_full_ea("OTHER", "v"), "YUZU.IMPRINT");
    REQUIRE_FALSE(other.has_value());
    CHECK(other.error() == ea::EaDecodeError::other_name);

    // A name that is a prefix of ours, and one that extends ours, are other names.
    CHECK(ea::decode_full_ea(*ea::encode_full_ea("YUZU", "v"), "YUZU.IMPRINT").error() ==
          ea::EaDecodeError::other_name);
    CHECK(ea::decode_full_ea(*ea::encode_full_ea("YUZU.IMPRINT2", "v"), "YUZU.IMPRINT").error() ==
          ea::EaDecodeError::other_name);

    const auto empty = ea::decode_full_ea(*ea::encode_full_ea("YUZU.IMPRINT", ""), "YUZU.IMPRINT");
    REQUIRE(empty.has_value());
    CHECK(empty->empty());
}

TEST_CASE("[ntfs_ea] returned_prefix answers exactly the returned bytes of a larger buffer, an empty view for "
          "zero, and refuses a count past the buffer",
          "[ntfs_ea][agent]") {
    std::vector<std::byte> storage(16);
    for (std::size_t i = 0; i < storage.size(); ++i)
        storage[i] = static_cast<std::byte>('a' + i);

    const auto some = ea::returned_prefix(storage, 5);
    REQUIRE(some.has_value());
    CHECK(*some == "abcde");

    const auto none = ea::returned_prefix(storage, 0);
    REQUIRE(none.has_value());
    CHECK(none->empty());

    const auto all = ea::returned_prefix(storage, 16);
    REQUIRE(all.has_value());
    CHECK(all->size() == 16);

    const auto past = ea::returned_prefix(storage, 17);
    REQUIRE_FALSE(past.has_value());
    CHECK(past.error() == ea::EaDecodeError::returned_past_buffer);
    CHECK_FALSE(ea::returned_prefix(storage, ~std::uint64_t{0}).has_value());
}

TEST_CASE("[ntfs_ea] classify_ea_status: each listed NTSTATUS maps to its class and an unlisted one is other",
          "[ntfs_ea][agent]") {
    using S = ea::EaStatus;
    struct Row {
        std::uint32_t status;
        S expected;
    };
    const Row rows[] = {
        {0x00000000, S::success},          {0xC0000052, S::no_attribute},
        {0xC0000051, S::no_attribute},     {0x80000005, S::overflow},
        {0xC0000023, S::overflow},         {0xC0000050, S::space_full},
        {0xC000004F, S::not_supported},    {0xC0000010, S::not_supported},
        {0xC0000022, S::access_denied},    {0xC0000043, S::sharing_violation},
        {0xC00000A2, S::write_protected},
    };
    for (const auto& row : rows)
        CHECK(ea::classify_ea_status(row.status) == row.expected);
    // The constants carry the values the table is written in.
    static_assert(ea::kNtNoEasOnFile == 0xC0000052 && ea::kNtEaTooLarge == 0xC0000050);
    // Neighbours of listed values and the usual failures are `other`, so none can read as success or absent.
    for (const std::uint32_t unlisted : {0x00000001u, 0x80000013u, 0xC0000001u, 0xC0000053u, 0xC000000Du,
                                         0xC00000BBu, 0xC0000034u, 0xFFFFFFFFu})
        CHECK(ea::classify_ea_status(unlisted) == S::other);
}
