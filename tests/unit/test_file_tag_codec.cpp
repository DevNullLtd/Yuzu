/**
 * test_file_tag_codec.cpp -- the tag a file carries (agents/shared/file_tag_codec.hpp): pure, no key
 * held by the codec.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - layout: a tag that is not version, flags, digest, MAC in that order and 50 bytes fails the round trip.
 *  - decode: a length check that accepts fewer or more than 50 bytes, or a version or reserved-flag check
 *    that is dropped, fails its refusal case; a generation above 3 that is masked instead of refused fails
 *    the generation case.
 *  - message: a label, a field or an offset that moves fails the committed 94-byte message; a field the MAC
 *    does not cover fails the per-field case; a MAC that is not HMAC-SHA-256 of the message under the key,
 *    truncated to 16 bytes, fails the known-answer vector (computed with an independent HMAC).
 *  - open: a check that skips the generation or the MAC, or that answers a digest for a forged tag, fails
 *    the forgery, binding, key and generation cases.
 */

#include <catch2/catch_test_macros.hpp>

#include <file_tag_codec.hpp>
#include <tag_key_format.hpp>

#include <algorithm>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ft = yuzu::shared::file_tag;
namespace tk = yuzu::shared::tag_key;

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

std::string_view as_view(std::span<const std::byte> bytes) {
    return std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

/// The fixed test key: the bytes 0x00 to 0x1F.
tk::Key test_key(unsigned char first = 0) {
    tk::Key key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<unsigned char>(first + i);
    return key;
}

/// The MAC callable seal() takes, over `key`: the first 16 bytes of HMAC-SHA-256.
auto mac_under(const tk::Key& key) {
    return [key](std::span<const std::byte> message) { return tk::mac16(key, as_view(message)); };
}

/// The check callable open() takes, over `key`.
auto verify_under(const tk::Key& key) {
    return [key](std::span<const std::byte> message, std::span<const unsigned char, 16> mac) {
        tk::Mac given;
        std::copy(mac.begin(), mac.end(), given.begin());
        return tk::mac_equal(tk::mac16(key, as_view(message)), given);
    };
}

ft::Digest sample_digest() {
    ft::Digest d;
    for (std::size_t i = 0; i < d.size(); ++i)
        d[i] = static_cast<unsigned char>(0x10 + i);
    return d;
}

ft::Binding sample_binding() {
    ft::Binding b;
    b.volume = 0x0102030405060708ull;
    for (std::size_t i = 0; i < b.file_id.size(); ++i)
        b.file_id[i] = static_cast<unsigned char>(0xE0 + i);
    b.incarnation = 0x1112131415161718ull;
    b.size = 0x12345;
    b.mtime_s = 1765000000;
    b.mtime_ns = 123456789;
    return b;
}

// The committed message for sample_digest(), sample_binding() and generation 2, built from the banner's
// table by a separate script, not by the code under test.
constexpr unsigned char kCommittedMessage[94] = {
    0x59, 0x5A, 0x46, 0x49, 0x4C, 0x54, 0x41, 0x47, 0x01, 0x02, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
    0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03,
    0x02, 0x01, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED,
    0xEE, 0xEF, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x45, 0x23, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x40, 0xC3, 0x33, 0x69, 0x00, 0x00, 0x00, 0x00, 0x15, 0xCD, 0x5B, 0x07};

// The tag those inputs seal to under test_key(): the MAC is python3 hmac/hashlib HMAC-SHA-256 over the
// message above, first 16 bytes.
constexpr unsigned char kCommittedTag[50] = {
    0x01, 0x02, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
    0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D,
    0x2E, 0x2F, 0x13, 0x4B, 0xC4, 0x75, 0x8E, 0x1B, 0x95, 0x8E, 0xA6, 0xB6, 0x0A, 0x57, 0xD8, 0x25,
    0x10, 0x93};

std::string sealed_sample() {
    return as_string(*ft::seal(2, sample_digest(), sample_binding(), mac_under(test_key())));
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

TEST_CASE("[file_tag] the MAC message for one fixed input equals the committed 94 bytes",
          "[file_tag][agent]") {
    static_assert(ft::kMacMessageBytes == 94);
    const auto message = ft::mac_message(2, sample_digest(), sample_binding());
    REQUIRE(message.size() == 94);
    for (std::size_t i = 0; i < message.size(); ++i)
        CHECK(static_cast<unsigned char>(message[i]) == kCommittedMessage[i]);
    // The label, then each field at its stated offset.
    CHECK(as_view(std::span<const std::byte>(message).first(8)) == "YZFILTAG");
    CHECK(static_cast<unsigned char>(message[8]) == ft::kVersion);
    CHECK(static_cast<unsigned char>(message[9]) == 2);
    CHECK(static_cast<unsigned char>(message[10]) == 0x10);
    CHECK(static_cast<unsigned char>(message[41]) == 0x2F);
    CHECK(static_cast<unsigned char>(message[42]) == 0x08); // volume, little endian
    CHECK(static_cast<unsigned char>(message[49]) == 0x01);
    CHECK(static_cast<unsigned char>(message[50]) == 0xE0); // file id, as given
    CHECK(static_cast<unsigned char>(message[65]) == 0xEF);
    CHECK(static_cast<unsigned char>(message[66]) == 0x18); // incarnation
    CHECK(static_cast<unsigned char>(message[74]) == 0x45); // size
    CHECK(static_cast<unsigned char>(message[82]) == 0x40); // mtime seconds
    CHECK(static_cast<unsigned char>(message[90]) == 0x15); // mtime nanoseconds
    CHECK(static_cast<unsigned char>(message[93]) == 0x07);
}

TEST_CASE("[file_tag] a negative modification time is two's complement over eight bytes", "[file_tag][agent]") {
    auto binding = sample_binding();
    binding.mtime_s = -1;
    const auto message = ft::mac_message(0, sample_digest(), binding);
    for (std::size_t i = 82; i < 90; ++i)
        CHECK(static_cast<unsigned char>(message[i]) == 0xFF);
}

TEST_CASE("[file_tag] known-answer vectors: fixed key, digest and binding give the committed 50 bytes",
          "[file_tag][agent]") {
    const auto sealed = ft::seal(2, sample_digest(), sample_binding(), mac_under(test_key()));
    REQUIRE(sealed.has_value());
    for (std::size_t i = 0; i < sealed->size(); ++i)
        CHECK((*sealed)[i] == kCommittedTag[i]);

    const auto opened = ft::open(as_string(*sealed), sample_binding(), 2, verify_under(test_key()));
    REQUIRE(opened.has_value());
    CHECK(*opened == sample_digest());
}

TEST_CASE("[file_tag] a generation above 3 is refused by seal, never masked", "[file_tag][agent]") {
    const auto r = ft::seal(4, sample_digest(), sample_binding(), mac_under(test_key()));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == ft::TagError::bad_generation);
}

TEST_CASE("[file_tag] the MAC message changes with every field", "[file_tag][agent]") {
    const auto base = ft::mac_message(2, sample_digest(), sample_binding());
    std::vector<ft::MacMessage> variants;
    variants.push_back(ft::mac_message(1, sample_digest(), sample_binding()));
    for (std::size_t i = 0; i < ft::kDigestBytes; ++i) {
        auto d = sample_digest();
        d[i] ^= 1;
        variants.push_back(ft::mac_message(2, d, sample_binding()));
    }
    auto with = [&](auto change) {
        auto b = sample_binding();
        change(b);
        variants.push_back(ft::mac_message(2, sample_digest(), b));
    };
    with([](ft::Binding& b) { b.volume ^= 1; });
    for (std::size_t i = 0; i < 16; ++i)
        with([i](ft::Binding& b) { b.file_id[i] ^= 1; });
    with([](ft::Binding& b) { b.incarnation ^= 1; });
    with([](ft::Binding& b) { b.size ^= 1; });
    with([](ft::Binding& b) { b.mtime_s ^= 1; });
    with([](ft::Binding& b) { b.mtime_ns ^= 1; });
    for (const auto& v : variants) {
        CHECK(v.size() == 94);
        CHECK(v != base);
    }
}

TEST_CASE("[file_tag] a flipped bit in the version, flags, digest or MAC is refused", "[file_tag][agent]") {
    const std::string whole = sealed_sample();
    const auto verify = verify_under(test_key());
    for (std::size_t at = 0; at < whole.size(); ++at) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            std::string bytes = whole;
            bytes[at] = static_cast<char>(static_cast<unsigned char>(bytes[at]) ^ (1u << bit));
            const auto r = ft::open(bytes, sample_binding(), 2, verify);
            REQUIRE_FALSE(r.has_value());
            if (at == 0)
                CHECK(r.error() == ft::TagError::bad_version);
            else if (at == 1 && bit < 2)
                CHECK(r.error() == ft::TagError::other_generation);
            else if (at == 1)
                CHECK(r.error() == ft::TagError::reserved_flags);
            else
                CHECK(r.error() == ft::TagError::mac_mismatch);
        }
    }
}

TEST_CASE("[file_tag] a change of volume, file id, incarnation, size or mtime is mac_mismatch",
          "[file_tag][agent]") {
    const std::string whole = sealed_sample();
    const auto verify = verify_under(test_key());
    const auto refused = [&](auto change) {
        auto b = sample_binding();
        change(b);
        const auto r = ft::open(whole, b, 2, verify);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ft::TagError::mac_mismatch);
    };
    refused([](ft::Binding& b) { b.volume ^= 1; });
    refused([](ft::Binding& b) { b.volume ^= std::uint64_t{1} << 32; }); // the high half of a 64-bit serial
    for (std::size_t i = 0; i < 16; ++i)
        refused([i](ft::Binding& b) { b.file_id[i] ^= 1; });
    refused([](ft::Binding& b) { b.incarnation ^= 1; });
    refused([](ft::Binding& b) { b.size ^= 1; });
    refused([](ft::Binding& b) { b.mtime_s ^= 1; });
    refused([](ft::Binding& b) { b.mtime_ns ^= 1; });
}

TEST_CASE("[file_tag] a tag sealed under another key is mac_mismatch; under another generation it is "
          "other_generation",
          "[file_tag][agent]") {
    const std::string whole = sealed_sample();
    const auto other_key = ft::open(whole, sample_binding(), 2, verify_under(test_key(1)));
    REQUIRE_FALSE(other_key.has_value());
    CHECK(other_key.error() == ft::TagError::mac_mismatch);

    for (std::uint8_t held = 0; held <= 3; ++held) {
        if (held == 2)
            continue;
        const auto r = ft::open(whole, sample_binding(), held, verify_under(test_key()));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ft::TagError::other_generation);
    }
}
