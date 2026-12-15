/**
 * sealed_token.hpp -- the keyed primitives behind an agent-issued resume token: a truncated
 * HMAC-SHA-256 mac, a compare that never exits early, and a self-inverse keystream XOR.
 * Hoisted, in meaning and bytes, from file_search_volumes.hpp (the fsv1 cursor), which now
 * forwards here: EXTEND, never fork.
 *
 *   mac16_hex     first 16 bytes (32 lowercase hex digits) of HMAC-SHA-256 under the per-process key.
 *   mac_equal     every byte compared, no early exit.
 *   xor_keystream the body XORed against HMAC-SHA-256 blocks, block n = HMAC(K_seal, <mac>.<n>),
 *                 K_seal = HMAC(key, label). The mac of the whole plaintext token is the nonce, so
 *                 equal tokens seal to equal tokens and distinct ones never share a keystream.
 *                 Self-inverse. It hides a body from a reader without the key; it is not a second
 *                 authenticator and protects nothing once the issuing process's key is known.
 *
 *   seal / open   a whole token, `<prefix>.<base64 sealed body>.<mac>`: the mac is over the plaintext
 *                 token `<prefix>.<base64 body>`, so a token is valid only under the key that issued
 *                 it, for the prefix and label it was issued under; `open` unseals, rebuilds the
 *                 plaintext token and checks the mac before it returns a byte, so a fault in the seal
 *                 can only refuse a token, never admit one. The cert discover cursor (cd1) is one.
 *
 * The key is drawn once per process by the caller, never persisted or logged; all-zero means
 * "never set": `seal` and `open` refuse it.
 */
#pragma once

#include <base64.hpp>
#include <hmac_sha256.hpp>
#include <secret_bytes.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::shared::sealed_token {

inline constexpr std::size_t kKeyBytes = 32;
using Key = std::array<unsigned char, kKeyBytes>;

inline constexpr std::size_t kMacHexBytes = 32; // 16 bytes of HMAC-SHA-256, lowercase hex

[[nodiscard]] inline std::string mac16_hex(const Key& key, std::string_view message) {
    // unsigned char to char: the aliasing every byte API permits; `key` outlives the call and the view is
    // not kept.
    return hmac_sha256_hex(std::string_view(reinterpret_cast<const char*>(key.data()), key.size()), message)
        .substr(0, kMacHexBytes);
}

/// Both strings are kMacHexBytes long when the token split. Every byte is compared: no early exit.
[[nodiscard]] inline bool mac_equal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size())
        return false;
    unsigned diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i)
        diff |= static_cast<unsigned>(static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]));
    return diff == 0;
}

/// `body` XORed in place against the keystream derived under `label` and nonced by `mac`.
inline void xor_keystream(const Key& key, std::string_view label, std::string_view mac, std::string& body) {
    const SecretArray<32> seal_key{
        hmac_sha256_raw(std::string_view(reinterpret_cast<const char*>(key.data()), key.size()), label)};
    const std::string_view k(reinterpret_cast<const char*>(seal_key.value.data()), seal_key.value.size());
    std::size_t block = 0;
    for (std::size_t at = 0; at < body.size(); at += seal_key.value.size(), ++block) {
        const SecretArray<32> pad{hmac_sha256_raw(k, std::string(mac) + "." + std::to_string(block))};
        for (std::size_t i = 0; i < pad.value.size() && at + i < body.size(); ++i)
            body[at + i] = static_cast<char>(static_cast<unsigned char>(body[at + i]) ^ pad.value[i]);
    }
}

[[nodiscard]] inline bool key_is_set(const Key& key) noexcept {
    return std::ranges::any_of(key, [](unsigned char b) { return b != 0; });
}

/// The sealed token for `body`, or empty when the key is unset or the prefix is empty or holds a dot.
[[nodiscard]] inline std::string seal(std::string_view prefix, std::string_view label, std::string_view body,
                                      const Key& key) {
    if (!key_is_set(key) || prefix.empty() || prefix.find('.') != std::string_view::npos)
        return {};
    const std::string mac = mac16_hex(key, std::string(prefix) + "." + base64_encode(body));
    std::string sealed(body);
    xor_keystream(key, label, mac, sealed);
    return std::string(prefix) + "." + base64_encode(sealed) + "." + mac;
}

/// The plaintext body of a token `seal` issued under the same prefix, label and key, else nullopt. A
/// token longer than `max_bytes`, an unset key, a body that is not strict base64, a mac that is not 32
/// lowercase hex digits or does not verify are all refused; the mac is checked before the body is returned.
[[nodiscard]] inline std::optional<std::string> open(std::string_view prefix, std::string_view label,
                                                     std::string_view token, const Key& key,
                                                     std::size_t max_bytes) {
    if (!key_is_set(key) || prefix.empty() || token.size() > max_bytes || !token.starts_with(prefix) ||
        token.size() < prefix.size() + 1 || token[prefix.size()] != '.')
        return std::nullopt;
    const std::string_view rest = token.substr(prefix.size() + 1);
    const std::size_t dot = rest.rfind('.');
    if (dot == std::string_view::npos)
        return std::nullopt;
    const std::string_view sealed_b64 = rest.substr(0, dot);
    const std::string_view mac = rest.substr(dot + 1);
    if (mac.size() != kMacHexBytes ||
        !std::ranges::all_of(mac, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }) ||
        sealed_b64.find('.') != std::string_view::npos)
        return std::nullopt;
    auto body = base64_decode(sealed_b64);
    if (!body)
        return std::nullopt;
    xor_keystream(key, label, mac, *body);
    if (!mac_equal(mac, mac16_hex(key, std::string(prefix) + "." + base64_encode(*body))))
        return std::nullopt;
    return body;
}

} // namespace yuzu::shared::sealed_token
