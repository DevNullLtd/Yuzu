// imprint_find.hpp / imprint_rows.hpp: the pure core of imprint.find and imprint.status (ADR-3019 D7, D11-D13).
// No store and no filesystem: every case feeds the code a request text or a snapshot.

#include "imprint_find.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

using namespace yuzu::imprint;

namespace {

/// The hex of a digest whose bytes are all `b`: 64 characters.
std::string hex_of_byte(unsigned b, bool upper = false) {
    static constexpr char kLower[] = "0123456789abcdef";
    static constexpr char kUpper[] = "0123456789ABCDEF";
    const char* digits = upper ? kUpper : kLower;
    std::string out;
    for (int i = 0; i < 32; ++i) {
        out += digits[(b >> 4) & 0xF];
        out += digits[b & 0xF];
    }
    return out;
}

} // namespace

TEST_CASE("imprint find: one digest and sixty-four digests parse, sixty-five are refused", "[imprint][find]") {
    CHECK(kMaxDigests == 64);
    const auto one = parse_find_request(hex_of_byte(0xAB));
    REQUIRE(one);
    CHECK(one->digests.size() == 1);
    CHECK(one->digests[0][0] == 0xAB);

    std::string many;
    for (unsigned i = 0; i < 64; ++i)
        many += hex_of_byte(i);
    const auto sixty_four = parse_find_request(many);
    REQUIRE(sixty_four);
    CHECK(sixty_four->digests.size() == 64);
    CHECK(many.size() == 4096);

    const auto over = parse_find_request(many + hex_of_byte(64));
    REQUIRE_FALSE(over);
    CHECK(over.error() == FindFault::too_many_digests);
}

TEST_CASE("imprint find: an empty request and a length that is not whole digests are refused", "[imprint][find]") {
    CHECK(parse_find_request("").error() == FindFault::no_digests);
    CHECK(parse_find_request(hex_of_byte(1).substr(1)).error() == FindFault::bad_digests);        // 63
    CHECK(parse_find_request(hex_of_byte(1) + "a").error() == FindFault::bad_digests);            // 65
    CHECK(parse_find_request(hex_of_byte(1) + hex_of_byte(2).substr(2)).error() == FindFault::bad_digests);
}

TEST_CASE("imprint find: a character that is not hex is refused before anything is decoded", "[imprint][find]") {
    for (const char bad : {'g', ' ', 'G', '-', '\n', '\0', static_cast<char>(0xC3), static_cast<char>(0xFF)}) {
        auto text = hex_of_byte(0x11);
        text[17] = bad;
        const auto parsed = parse_find_request(std::string_view{text.data(), text.size()});
        REQUIRE_FALSE(parsed);
        CHECK(parsed.error() == FindFault::bad_digests);
    }
}

TEST_CASE("imprint find: upper and lower case name one digest and a repeated digest is read once", "[imprint][find]") {
    const auto lower = parse_find_request(hex_of_byte(0xCD));
    const auto upper = parse_find_request(hex_of_byte(0xCD, true));
    REQUIRE(lower);
    REQUIRE(upper);
    CHECK(lower->digests == upper->digests);

    const auto repeated = parse_find_request(hex_of_byte(0xCD) + hex_of_byte(0x01) + hex_of_byte(0xCD, true));
    REQUIRE(repeated);
    CHECK(repeated->digests.size() == 2);
    CHECK(repeated->digests[0][0] == 0xCD);
    CHECK(repeated->digests[1][0] == 0x01);
}

TEST_CASE("imprint find: a refusal is a closed token that holds no byte of the request", "[imprint][find]") {
    const std::string secret = "zz-the-request-text-zz";
    for (const auto& text : {secret, secret + hex_of_byte(1), std::string{}}) {
        const auto parsed = parse_find_request(text);
        REQUIRE_FALSE(parsed);
        const std::string token = to_string(parsed.error());
        CHECK(token.find("zz") == std::string::npos);
        CHECK(token.find(secret) == std::string::npos);
    }
}
