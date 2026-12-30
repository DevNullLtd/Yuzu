#pragma once

/// @file device_cookie.hpp
///
/// The known-device cookie (#8307): the mint and verify halves, pure (no I/O, no clock, never
/// throws on input). It says "this browser completed a full sign-in to account N" and buys ONLY
/// a small extra password-hash lane and its own login rate-limit bucket. It is never a
/// credential: `resolve_session` and the request credential pin do not read it.
///
///   v1.<key_id>.<user_id>.<issued>.<pw_tag>.<mac>
///
/// `mac` is HMAC-SHA256 over a domain label and everything before it. The username is NOT in it:
/// it is in the request body, which is unread when the rate limiter runs. `pw_tag` is a
/// truncated HMAC of the account's stored password hash, so a password change or reset ends the
/// cookie with no per-account state.

#include "secure_buffer.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::server::device_cookie {

inline constexpr std::int64_t kLifetimeSecs = 30 * 24 * 60 * 60;
/// How far in the future `issued` may lie (clock difference between replicas).
inline constexpr std::int64_t kClockSkewSecs = 300;
/// Longest cookie value ever parsed (a minted one is under 150 bytes).
inline constexpr std::size_t kMaxValueBytes = 256;
inline constexpr std::size_t kKeyBytes = 32;

struct Key {
    std::int64_t id{0};
    SecureBuffer secret; ///< move-only, wiped on destruction
};

struct Claim {
    std::int64_t user_id{0};

    std::int64_t issued{0};
    std::string pw_tag;
};

/// The key of a claim's limiter bucket and lane state: the account AND the password tag, so a
/// cookie for an older password spends nothing that belongs to the current one.
inline std::string account_key(const Claim& c) {
    return std::to_string(c.user_id) + ":" + c.pw_tag;
}

/// `__Host-` needs Secure, which a browser refuses on plain HTTP (same rule as the OIDC bind
/// cookie).
[[nodiscard]] inline const char* cookie_name(bool https) {
    return https ? "__Host-yuzu_device" : "yuzu_device";
}

[[nodiscard]] inline std::string set_cookie_header(bool https, const std::string& value) {
    return std::string(cookie_name(https)) + "=" + value +
           "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" + std::to_string(kLifetimeSecs) +
           (https ? "; Secure" : "");
}

namespace detail {

/// Lower-case hex of HMAC-SHA256(key, label || data); empty on any OpenSSL failure.
[[nodiscard]] inline std::string hmac_hex(const Key& key, std::string_view label,
                                          std::string_view data) {
    std::string msg;
    msg.reserve(label.size() + data.size() + 1);
    msg.append(label);
    msg.push_back('\0');
    msg.append(data);
    std::array<unsigned char, EVP_MAX_MD_SIZE> out{};
    unsigned int len = 0;
    if (key.secret.size() != kKeyBytes ||
        !HMAC(EVP_sha256(), key.secret.data(), static_cast<int>(key.secret.size()),
              reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), out.data(), &len))
        return {};
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(len * 2u);
    for (unsigned int i = 0; i < len; ++i) {
        hex.push_back(kHex[out[i] >> 4]);
        hex.push_back(kHex[out[i] & 0xf]);
    }
    return hex;
}

[[nodiscard]] inline bool equal_const_time(std::string_view a, std::string_view b) {
    return !a.empty() && a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

[[nodiscard]] inline std::optional<std::int64_t> parse_int(std::string_view s) {
    std::int64_t v = 0;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (s.empty() || ec != std::errc{} || p != s.data() + s.size() || v < 0)
        return std::nullopt;
    return v;
}

} // namespace detail

[[nodiscard]] inline std::string password_tag(const Key& key, std::string_view password_hash) {
    auto hex = detail::hmac_hex(key, "yuzu.device.pwtag.v1", password_hash);
    if (hex.size() > 32)
        hex.resize(32);
    return hex;
}

/// The cookie value, or empty when it cannot be computed.
[[nodiscard]] inline std::string mint(const Key& key, std::int64_t user_id,
                                      std::string_view password_hash, std::int64_t now_secs) {
    const auto tag = password_tag(key, password_hash);
    if (tag.empty())
        return {};
    const std::string body = "v1." + std::to_string(key.id) + "." + std::to_string(user_id) + "." +
                             std::to_string(now_secs) + "." + tag;
    const auto mac = detail::hmac_hex(key, "yuzu.device.cookie.v1", body);
    return mac.empty() ? std::string{} : body + "." + mac;
}

/// The claim of a genuine, unexpired cookie under `key`, else nullopt. No database: whether the
/// account and password still match is the caller's check.
[[nodiscard]] inline std::optional<Claim> verify(const Key& key, std::string_view value,
                                                 std::int64_t now_secs) {
    if (value.empty() || value.size() > kMaxValueBytes)
        return std::nullopt;
    const auto last = value.rfind('.');
    if (last == std::string_view::npos)
        return std::nullopt;
    const auto body = value.substr(0, last);
    if (!detail::equal_const_time(value.substr(last + 1),
                                  detail::hmac_hex(key, "yuzu.device.cookie.v1", body)))
        return std::nullopt;
    std::array<std::string_view, 5> f{};
    std::size_t at = 0;
    for (std::size_t i = 0; i < f.size(); ++i) {
        const auto dot = body.find('.', at);
        if ((dot == std::string_view::npos) != (i + 1 == f.size()))
            return std::nullopt;
        f[i] = body.substr(at, dot == std::string_view::npos ? std::string_view::npos : dot - at);
        at = dot + 1;
    }
    const auto kid = detail::parse_int(f[1]);
    const auto uid = detail::parse_int(f[2]);
    const auto issued = detail::parse_int(f[3]);
    if (f[0] != "v1" || !kid || *kid != key.id || !uid || !issued ||
        *issued > now_secs + kClockSkewSecs || now_secs - *issued >= kLifetimeSecs)
        return std::nullopt;
    return Claim{*uid, *issued, std::string(f[4])};
}

} // namespace yuzu::server::device_cookie
