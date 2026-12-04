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
 * The key is drawn once per process by the caller, never persisted or logged; all-zero means
 * "never set" and is the caller's refusal to make.
 */
#pragma once

#include <hmac_sha256.hpp>

#include <array>
#include <cstddef>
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
    const auto seal_key =
        hmac_sha256_raw(std::string_view(reinterpret_cast<const char*>(key.data()), key.size()), label);
    const std::string_view k(reinterpret_cast<const char*>(seal_key.data()), seal_key.size());
    std::size_t block = 0;
    for (std::size_t at = 0; at < body.size(); at += seal_key.size(), ++block) {
        const auto pad = hmac_sha256_raw(k, std::string(mac) + "." + std::to_string(block));
        for (std::size_t i = 0; i < pad.size() && at + i < body.size(); ++i)
            body[at + i] = static_cast<char>(static_cast<unsigned char>(body[at + i]) ^ pad[i]);
    }
}

} // namespace yuzu::shared::sealed_token
