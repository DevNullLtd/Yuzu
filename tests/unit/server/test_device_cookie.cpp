// The pure half of the known-device cookie (#8307): what `device_cookie::verify` refuses. No
// I/O and no clock. A value is re-signed with the real MAC wherever the case is about a field,
// so the refusal is the field's and not the signature's.

#include "device_cookie.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

namespace dc = yuzu::server::device_cookie;

namespace {

dc::Key test_key(std::int64_t id = 1) {
    yuzu::server::SecureBuffer secret(dc::kKeyBytes);
    for (std::size_t i = 0; i < secret.size(); ++i)
        secret.data()[i] = static_cast<std::uint8_t>(i + 1);
    return {id, std::move(secret)};
}

/// `body` with the MAC `key` would put on it.
std::string signed_value(const dc::Key& key, const std::string& body) {
    return body + "." + dc::detail::hmac_hex(key, "yuzu.device.cookie.v1", body);
}

constexpr std::int64_t kNow = 1'800'000'000;

} // namespace

TEST_CASE("device cookie verify: a minted value, and its lifetime and skew boundaries",
          "[device_cookie][8307]") {
    const auto key = test_key();
    const auto value = dc::mint(key, 42, "stored-hash", kNow);
    REQUIRE_FALSE(value.empty());
    const auto claim = dc::verify(key, value, kNow);
    REQUIRE(claim.has_value());
    CHECK(claim->user_id == 42);
    CHECK(claim->issued == kNow);
    CHECK(claim->pw_tag == dc::password_tag(key, "stored-hash"));

    CHECK(dc::verify(key, value, kNow + dc::kLifetimeSecs - 1).has_value());
    CHECK_FALSE(dc::verify(key, value, kNow + dc::kLifetimeSecs).has_value());
    CHECK(dc::verify(key, value, kNow - dc::kClockSkewSecs).has_value());
    CHECK_FALSE(dc::verify(key, value, kNow - dc::kClockSkewSecs - 1).has_value());
}

TEST_CASE("device cookie verify: size, field count, key id and version", "[device_cookie][8307]") {
    const auto key = test_key();
    const std::string tail = "." + std::to_string(kNow) + ".abcd";
    CHECK(dc::verify(key, signed_value(key, "v1.1.42" + tail), kNow).has_value());

    CHECK_FALSE(dc::verify(key, "", kNow).has_value());
    // Correctly signed, one byte over the longest value ever parsed, and exactly at it.
    const std::string head = "v1.1.42." + std::to_string(kNow) + ".";
    const std::size_t mac = 1 + 64; // ".<hex sha256>"
    const auto at =
        signed_value(key, head + std::string(dc::kMaxValueBytes - mac - head.size(), 'a'));
    REQUIRE(at.size() == dc::kMaxValueBytes);
    CHECK(dc::verify(key, at, kNow).has_value());
    const auto over =
        signed_value(key, head + std::string(dc::kMaxValueBytes + 1 - mac - head.size(), 'a'));
    REQUIRE(over.size() == dc::kMaxValueBytes + 1);
    CHECK_FALSE(dc::verify(key, over, kNow).has_value());

    CHECK_FALSE(dc::verify(key, signed_value(key, "v1.1.42." + std::to_string(kNow)), kNow));
    CHECK_FALSE(dc::verify(key, signed_value(key, "v1.1.42" + tail + ".extra"), kNow));
    CHECK_FALSE(dc::verify(key, signed_value(key, "v2.1.42" + tail), kNow));
    CHECK_FALSE(dc::verify(key, signed_value(key, "v1.2.42" + tail), kNow));
    // The same secret under another key id refuses a genuine value.
    CHECK_FALSE(dc::verify(test_key(2), dc::mint(key, 42, "stored-hash", kNow), kNow));
}
