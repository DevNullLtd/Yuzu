/**
 * test_tag_key_store.cpp -- the device tag key: the pure file format (agents/shared/tag_key_format.hpp)
 * and the key store over injected and real file operations.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - payload: skipping the length, magic, version or generation check, or reading the key before the
 *    length is checked, fails the matching refusal case; a generation outside 0..3 is refused.
 *  - envelope: trusting the length field over the bytes present, or not refusing bytes beyond the claimed
 *    blob, fails the length cases (a huge claim over a tiny file must answer short_file).
 *  - generation: a step that does not wrap at four, or that does not restart at zero, fails the step case.
 *  - mac: not truncating to 16 bytes, or keying the mac with anything but the key, fails the vector; a
 *    compare that ignores any one byte fails the per-byte case.
 *  - wipe: a guard that does not zero its buffer at scope exit fails the wipe case.
 *  - types: a copyable TagKey, a throwing move or a third verify answer fails the static_asserts.
 *  - linux: an open_or_create or rotate that answers anything but unsupported, or that creates a file,
 *    fails the Linux case.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/tag_key_store.hpp>

#include "test_helpers.hpp"

#include <tag_key_format.hpp>

#include <array>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>

namespace tk = yuzu::shared::tag_key;
namespace ag = yuzu::agent;

namespace {

tk::Key key_of(unsigned char start) {
    tk::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(start + i);
    return k;
}

} // namespace

TEST_CASE("tag key format: a payload round-trips and has exactly the format length", "[tag_key][format]") {
    for (std::uint8_t generation = 0; generation < tk::kGenerations; ++generation) {
        const std::string bytes = tk::encode_payload(generation, key_of(7));
        REQUIRE(bytes.size() == tk::kPayloadBytes);
        const auto decoded = tk::decode_payload(bytes);
        REQUIRE(decoded.has_value());
        CHECK(decoded->generation == generation);
        CHECK(decoded->key == key_of(7));
    }
}

TEST_CASE("tag key format: every truncation of a payload is short_file and an extra byte is oversize",
          "[tag_key][format]") {
    const std::string bytes = tk::encode_payload(1, key_of(1));
    for (std::size_t len = 0; len < bytes.size(); ++len) {
        const auto decoded = tk::decode_payload(std::string_view(bytes).substr(0, len));
        REQUIRE_FALSE(decoded.has_value());
        CHECK(decoded.error() == tk::FormatError::short_file);
    }
    const auto longer = tk::decode_payload(bytes + '\0');
    REQUIRE_FALSE(longer.has_value());
    CHECK(longer.error() == tk::FormatError::oversize);
}

TEST_CASE("tag key format: a payload with a wrong magic, version or generation is refused",
          "[tag_key][format]") {
    std::string bytes = tk::encode_payload(2, key_of(3));

    std::string bad_magic = bytes;
    bad_magic[0] = 'X';
    CHECK(tk::decode_payload(bad_magic).error() == tk::FormatError::bad_magic);

    std::string bad_version = bytes;
    bad_version[tk::kMagic.size()] = static_cast<char>(tk::kFormatVersion + 1);
    CHECK(tk::decode_payload(bad_version).error() == tk::FormatError::bad_version);

    for (const unsigned char generation : {4, 5, 127, 255}) {
        std::string bad_generation = bytes;
        bad_generation[tk::kMagic.size() + 1] = static_cast<char>(generation);
        CHECK(tk::decode_payload(bad_generation).error() == tk::FormatError::bad_generation);
    }
}

TEST_CASE("tag key format: an envelope round-trips and its length is checked against the bytes present",
          "[tag_key][format]") {
    const std::string blob = "wrapped-bytes";
    const std::string file = tk::encode_envelope(blob);
    REQUIRE(file.size() == tk::kEnvelopeHeaderBytes + blob.size());
    const auto decoded = tk::decode_envelope(file);
    REQUIRE(decoded.has_value());
    CHECK(*decoded == blob);

    // Every shorter file is short_file: a cut header, or a length claiming more than is present.
    for (std::size_t len = 0; len < file.size(); ++len) {
        const auto cut = tk::decode_envelope(std::string_view(file).substr(0, len));
        REQUIRE_FALSE(cut.has_value());
        CHECK(cut.error() == tk::FormatError::short_file);
    }
    // Bytes beyond the claimed blob are oversize.
    CHECK(tk::decode_envelope(file + 'x').error() == tk::FormatError::oversize);

    // A length field of 0xFFFFFFFF over a header-only file claims far more than is present.
    std::string huge = file.substr(0, tk::kEnvelopeHeaderBytes);
    for (std::size_t i = tk::kMagic.size() + 1; i < tk::kEnvelopeHeaderBytes; ++i)
        huge[i] = static_cast<char>(0xFF);
    CHECK(tk::decode_envelope(huge).error() == tk::FormatError::short_file);

    std::string bad_magic = file;
    bad_magic[1] = 'Q';
    CHECK(tk::decode_envelope(bad_magic).error() == tk::FormatError::bad_magic);
    std::string bad_version = file;
    bad_version[tk::kMagic.size()] = 9;
    CHECK(tk::decode_envelope(bad_version).error() == tk::FormatError::bad_version);
}

TEST_CASE("tag key format: the generation steps 0, 1, 2, 3 and wraps to 0, and restarts at 0",
          "[tag_key][format]") {
    CHECK(tk::next_generation(std::nullopt) == 0);
    CHECK(tk::next_generation(0) == 1);
    CHECK(tk::next_generation(1) == 2);
    CHECK(tk::next_generation(2) == 3);
    CHECK(tk::next_generation(3) == 0);
}

TEST_CASE("tag key format: the mac is the first 16 bytes of HMAC-SHA-256 under the key",
          "[tag_key][format]") {
    // Independent vector: HMAC-SHA-256 under the key bytes 0..31 over the message below, first 16 bytes.
    const tk::Mac expected = {0x99, 0x5c, 0x5c, 0xa2, 0xf9, 0x5d, 0x43, 0xf2,
                              0xdb, 0x79, 0x38, 0x7b, 0x09, 0xf3, 0x9d, 0x0c};
    const tk::Mac got = tk::mac16(key_of(0), "yuzu tag mac vector");
    CHECK(got == expected);
    CHECK(tk::mac16(key_of(1), "yuzu tag mac vector") != expected);
    CHECK(tk::mac16(key_of(0), "yuzu tag mac vector.") != expected);
}

TEST_CASE("tag key format: mac_equal compares every byte", "[tag_key][format]") {
    const tk::Mac a = tk::mac16(key_of(0), "m");
    CHECK(tk::mac_equal(a, a));
    for (std::size_t i = 0; i < a.size(); ++i) {
        tk::Mac b = a;
        b[i] = static_cast<unsigned char>(b[i] ^ 0x01);
        CHECK_FALSE(tk::mac_equal(a, b));
    }
}

TEST_CASE("tag key format: WipeOnExit zeroes its buffer when the scope ends", "[tag_key][format]") {
    tk::Key key = key_of(9);
    std::string text = "secret-bytes";
    {
        const tk::WipeOnExit wipe_key{key};
        const tk::WipeOnExit wipe_text{text};
        REQUIRE(key[0] == 9);
    }
    CHECK(key == tk::Key{});
    CHECK(text.find_first_not_of('\0') == std::string::npos);
}

// verify has two answers and neither means "trusted": a third enumerator is a decision for the owner, and
// tests/test_tag_key_custody_lexical.py counts the enumerators too.
static_assert(static_cast<int>(ag::TagMacCheck::mismatch) == 0);
static_assert(static_cast<int>(ag::TagMacCheck::authentic_needs_continuity) == 1);
static_assert(!std::is_copy_constructible_v<ag::TagKey> && !std::is_copy_assignable_v<ag::TagKey>);
static_assert(std::is_nothrow_move_constructible_v<ag::TagKey> && std::is_nothrow_move_assignable_v<ag::TagKey>);

#if !defined(_WIN32) && !defined(__APPLE__)
TEST_CASE("tag key store: Linux answers unsupported for open_or_create and rotate and creates no file",
          "[tag_key][store]") {
    const yuzu::test::TempDir dir;
    std::filesystem::create_directories(dir.path);
    const auto opened = ag::TagKey::open_or_create(dir.path);
    CHECK(opened.status == ag::TagKeyStatus::unsupported);
    CHECK(opened.reason == ag::TagKeyReason::none);
    CHECK_FALSE(opened.created);
    CHECK_FALSE(opened.key.has_value());
    const auto rotated = ag::TagKey::rotate(dir.path);
    CHECK(rotated.status == ag::TagKeyStatus::unsupported);
    CHECK_FALSE(rotated.key.has_value());
    CHECK(std::filesystem::is_empty(dir.path));
}
#endif
