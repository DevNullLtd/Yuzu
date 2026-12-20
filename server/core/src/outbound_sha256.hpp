#pragma once

/// @file outbound_sha256.hpp
/// A checked SHA-256 of a byte string as 32 raw bytes (PR 1.5). nullopt when the digest provider
/// fails: never a digest of zeros, so a caller that compares two digests cannot treat a failure as
/// a match (the reason sha256_hex.hpp exists too). Pure: OpenSSL's one-shot EVP call, no state.

#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace yuzu::server::outbound {

using Sha256Digest = std::array<std::uint8_t, 32>;

[[nodiscard]] inline std::optional<Sha256Digest> sha256_bytes(std::string_view data) {
    Sha256Digest out{};
    unsigned int length = 0;
    if (EVP_Digest(data.data(), data.size(), out.data(), &length, EVP_sha256(), nullptr) != 1 ||
        length != out.size())
        return std::nullopt;
    return out;
}

} // namespace yuzu::server::outbound
