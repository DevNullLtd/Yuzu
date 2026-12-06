/**
 * test_sealed_token.cpp -- the keyed token primitives of agents/shared/sealed_token.hpp: the mac, the
 * compare, the keystream and the whole-token seal and open. Pure.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - mac: not truncating to 16 bytes, or keying the mac with anything but the key, fails the vector.
 *  - keystream: a keystream that is not self-inverse, or does not depend on the label or the mac, fails
 *    the keystream case.
 *  - open: skipping the mac check, checking it before the unseal, accepting another prefix, label or key,
 *    accepting a token over max_bytes or a non-strict body, or returning a body for an unset key, each
 *    fails one of the refusal cases.
 *  - seal: a body readable in the token, or two equal bodies sealing to different tokens, fails the
 *    sealing case.
 */

#include <catch2/catch_test_macros.hpp>

#include <sealed_token.hpp>

#include <cctype>
#include <string>
#include <string_view>

namespace st = yuzu::shared::sealed_token;

namespace {

st::Key key_of(unsigned char fill) {
    st::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(fill + i);
    return k;
}

constexpr std::string_view kPrefix = "tk1";
constexpr std::string_view kLabel = "yuzu.test.seal";
constexpr std::size_t kMax = 4096;

} // namespace

TEST_CASE("sealed_token: the mac is the first 16 bytes of the keyed HMAC and the compare is exact",
          "[sealed_token]") {
    const auto key = key_of(1);
    const std::string mac = st::mac16_hex(key, "message");
    CHECK(mac.size() == st::kMacHexBytes);
    CHECK(mac == yuzu::shared::hmac_sha256_hex(
                     std::string_view(reinterpret_cast<const char*>(key.data()), key.size()), "message")
                     .substr(0, st::kMacHexBytes));
    CHECK(mac != st::mac16_hex(key_of(2), "message"));
    CHECK(mac != st::mac16_hex(key, "messagf"));
    CHECK(st::mac_equal(mac, mac));
    CHECK_FALSE(st::mac_equal(mac, mac.substr(1)));
    std::string flipped = mac;
    flipped.back() = flipped.back() == '0' ? '1' : '0';
    CHECK_FALSE(st::mac_equal(mac, flipped));
}

TEST_CASE("sealed_token: the keystream is self-inverse and depends on the key, the label and the mac",
          "[sealed_token]") {
    const std::string plain = std::string(200, 'a') + "tail";
    std::string body = plain;
    st::xor_keystream(key_of(1), kLabel, "mac", body);
    CHECK(body != plain);
    CHECK(body.size() == plain.size());
    st::xor_keystream(key_of(1), kLabel, "mac", body);
    CHECK(body == plain);
    std::string other_key = plain, other_label = plain, other_mac = plain;
    st::xor_keystream(key_of(2), kLabel, "mac", other_key);
    st::xor_keystream(key_of(1), "another.label", "mac", other_label);
    st::xor_keystream(key_of(1), kLabel, "mac2", other_mac);
    std::string reference = plain;
    st::xor_keystream(key_of(1), kLabel, "mac", reference);
    CHECK(other_key != reference);
    CHECK(other_label != reference);
    CHECK(other_mac != reference);
}

TEST_CASE("sealed_token: seal then open round-trips, empty and binary bodies included", "[sealed_token]") {
    const auto key = key_of(7);
    std::string binary;
    for (int i = 0; i < 300; ++i)
        binary += static_cast<char>(i * 7);
    for (const std::string& body : {std::string{}, std::string("x"), std::string("a longer body 1234"), binary}) {
        const std::string token = st::seal(kPrefix, kLabel, body, key);
        REQUIRE_FALSE(token.empty());
        CHECK(token.starts_with("tk1."));
        const auto opened = st::open(kPrefix, kLabel, token, key, kMax);
        REQUIRE(opened.has_value());
        CHECK(*opened == body);
    }
}

TEST_CASE("sealed_token: equal bodies seal to equal tokens and the body is not readable without the key",
          "[sealed_token]") {
    const auto key = key_of(7);
    const std::string body = "the directory names that must not leak: /home/someone/private";
    const std::string a = st::seal(kPrefix, kLabel, body, key);
    CHECK(a == st::seal(kPrefix, kLabel, body, key));
    CHECK(a != st::seal(kPrefix, kLabel, body + "!", key));
    CHECK(a.find("someone") == std::string::npos);
    CHECK(a.find(yuzu::shared::base64_encode(body)) == std::string::npos);
}

TEST_CASE("sealed_token: any flipped byte, another key, prefix or label, or an over-long token is refused",
          "[sealed_token]") {
    const auto key = key_of(7);
    const std::string token = st::seal(kPrefix, kLabel, "a body long enough to span blocks 0123456789", key);
    REQUIRE(st::open(kPrefix, kLabel, token, key, kMax).has_value());

    for (std::size_t i = 0; i < token.size(); ++i) {
        std::string bad = token;
        bad[i] = bad[i] == 'A' ? 'B' : 'A';
        INFO("flipped byte " << i);
        CHECK_FALSE(st::open(kPrefix, kLabel, bad, key, kMax).has_value());
    }
    CHECK_FALSE(st::open(kPrefix, kLabel, token, key_of(8), kMax).has_value());
    CHECK_FALSE(st::open("tk2", kLabel, token, key, kMax).has_value());
    CHECK_FALSE(st::open(kPrefix, "another.label", token, key, kMax).has_value());
    CHECK_FALSE(st::open(kPrefix, kLabel, token, key, token.size() - 1).has_value());
    CHECK(st::open(kPrefix, kLabel, token, key, token.size()).has_value());
    CHECK_FALSE(st::open(kPrefix, kLabel, token + ".", key, kMax).has_value());
    CHECK_FALSE(st::open(kPrefix, kLabel, token.substr(0, token.size() - 1), key, kMax).has_value());
    CHECK_FALSE(st::open(kPrefix, kLabel, "", key, kMax).has_value());
    CHECK_FALSE(st::open(kPrefix, kLabel, "tk1.", key, kMax).has_value());
    // an uppercase mac, a short mac and a body that is not strict base64 are not spellings of a token
    const auto dot = token.rfind('.');
    std::string upper = token;
    for (std::size_t i = dot + 1; i < upper.size(); ++i)
        upper[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(upper[i])));
    CHECK_FALSE(st::open(kPrefix, kLabel, upper, key, kMax).has_value());
    CHECK_FALSE(st::open(kPrefix, kLabel, token.substr(0, dot) + ".abcd", key, kMax).has_value());
}

TEST_CASE("sealed_token: an unset key and an unusable prefix seal nothing and open nothing",
          "[sealed_token]") {
    const st::Key zero{};
    CHECK(st::seal(kPrefix, kLabel, "body", zero).empty());
    const auto key = key_of(7);
    CHECK(st::seal("", kLabel, "body", key).empty());
    CHECK(st::seal("a.b", kLabel, "body", key).empty());
    const std::string token = st::seal(kPrefix, kLabel, "body", key);
    CHECK_FALSE(st::open(kPrefix, kLabel, token, zero, kMax).has_value());
}
