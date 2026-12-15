/**
 * test_file_tag_codec.cpp -- the tag a file carries (agents/shared/file_tag_codec.hpp): pure, no key
 * held by the codec.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - layout: a tag that is not version, flags, digest, MAC in that order and 50 bytes fails the round trip.
 *  - decode: a length check that accepts fewer or more than 50 bytes, or a version or reserved-flag check
 *    that is dropped, fails its refusal case; a generation above 3 that is masked instead of refused fails
 *    the generation case.
 */

#include <catch2/catch_test_macros.hpp>

#include <file_tag_codec.hpp>

#include <string>
#include <string_view>

namespace ft = yuzu::shared::file_tag;

namespace {

ft::Tag sample_tag(std::uint8_t generation = 2) {
    ft::Tag t;
    t.generation = generation;
    for (std::size_t i = 0; i < t.sha256.size(); ++i)
        t.sha256[i] = static_cast<unsigned char>(0x10 + i);
    for (std::size_t i = 0; i < t.mac.size(); ++i)
        t.mac[i] = static_cast<unsigned char>(0xA0 + i);
    return t;
}

std::string as_string(const ft::TagBytes& bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

} // namespace

TEST_CASE("[file_tag] a tag round-trips and is exactly 50 bytes", "[file_tag][agent]") {
    static_assert(ft::kTagBytes == 50);
    const auto encoded = ft::encode(sample_tag());
    REQUIRE(encoded.has_value());
    CHECK(encoded->size() == 50);
    CHECK((*encoded)[0] == 1);
    CHECK((*encoded)[1] == 2);
    CHECK((*encoded)[2] == 0x10);
    CHECK((*encoded)[33] == 0x2F);
    CHECK((*encoded)[34] == 0xA0);
    CHECK((*encoded)[49] == 0xAF);

    const auto decoded = ft::decode(as_string(*encoded));
    REQUIRE(decoded.has_value());
    const auto expect = sample_tag();
    CHECK(decoded->generation == expect.generation);
    CHECK(decoded->sha256 == expect.sha256);
    CHECK(decoded->mac == expect.mac);
}

TEST_CASE("[file_tag] every truncation is short and one extra byte is oversize", "[file_tag][agent]") {
    const std::string whole = as_string(*ft::encode(sample_tag()));
    for (std::size_t n = 0; n < whole.size(); ++n) {
        const auto r = ft::decode(std::string_view(whole).substr(0, n));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ft::TagError::short_tag);
    }
    const auto longer = ft::decode(whole + '\0');
    REQUIRE_FALSE(longer.has_value());
    CHECK(longer.error() == ft::TagError::oversize);
}

TEST_CASE("[file_tag] a version that is not 1 and any reserved flag bit are refused", "[file_tag][agent]") {
    const std::string whole = as_string(*ft::encode(sample_tag()));
    for (unsigned v = 0; v < 256; ++v) {
        if (v == ft::kVersion)
            continue;
        std::string bytes = whole;
        bytes[0] = static_cast<char>(v);
        const auto r = ft::decode(bytes);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ft::TagError::bad_version);
    }
    for (unsigned bit = 2; bit < 8; ++bit) {
        std::string bytes = whole;
        bytes[1] = static_cast<char>(static_cast<unsigned char>(bytes[1]) | (1u << bit));
        const auto r = ft::decode(bytes);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ft::TagError::reserved_flags);
    }
    for (unsigned g = 0; g <= 3; ++g) {
        std::string bytes = whole;
        bytes[1] = static_cast<char>(g);
        const auto r = ft::decode(bytes);
        REQUIRE(r.has_value());
        CHECK(r->generation == g);
    }
}

TEST_CASE("[file_tag] a generation above 3 is refused by encode, never masked", "[file_tag][agent]") {
    for (unsigned g = 4; g < 256; ++g) {
        const auto r = ft::encode(sample_tag(static_cast<std::uint8_t>(g)));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ft::TagError::bad_generation);
    }
}
