/**
 * file_tag_codec.hpp -- the bytes of the tag a file carries. Pure and header-only: no OS call, no log, no
 * file access, so every host tests it. The codec holds no key: sealing and opening take the MAC as a callable.
 *
 *   tag   version (1 byte, 1) | flags (1 byte) | SHA-256 of the file's content (32 bytes) | MAC (16 bytes).
 *         Exactly kTagBytes (50) bytes.
 *   flags bits 0 and 1 are the generation of the key that made the MAC (0 to 3); bits 2 to 7 must be zero.
 *
 * A decode answers a typed TagError and never reads past the bytes it was given: fewer than kTagBytes is
 * short_tag, more is oversize, a version byte that is not 1 is bad_version, a set bit among flags bits 2 to 7
 * is reserved_flags. A generation above 3 is refused by encode and never masked.
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string_view>

namespace yuzu::shared::file_tag {

inline constexpr unsigned char kVersion = 1;
inline constexpr std::size_t kDigestBytes = 32;
inline constexpr std::size_t kMacBytes = 16;
inline constexpr std::size_t kTagBytes = 1 + 1 + kDigestBytes + kMacBytes;
inline constexpr unsigned char kGenerationMask = 0x03;

using Digest = std::array<unsigned char, kDigestBytes>;
using Mac = std::array<unsigned char, kMacBytes>;
using TagBytes = std::array<unsigned char, kTagBytes>;

enum class TagError { short_tag, oversize, bad_version, reserved_flags, bad_generation };

/// A decoded tag: the key generation, the content digest and the MAC, none of them checked.
struct Tag {
    std::uint8_t generation = 0;
    Digest sha256{};
    Mac mac{};
};

[[nodiscard]] inline std::expected<TagBytes, TagError> encode(const Tag& tag) noexcept {
    if (tag.generation > kGenerationMask)
        return std::unexpected(TagError::bad_generation);
    TagBytes out{};
    out[0] = kVersion;
    out[1] = tag.generation;
    std::size_t at = 2;
    for (const unsigned char b : tag.sha256)
        out[at++] = b;
    for (const unsigned char b : tag.mac)
        out[at++] = b;
    return out;
}

[[nodiscard]] inline std::expected<Tag, TagError> decode(std::string_view bytes) noexcept {
    if (bytes.size() < kTagBytes)
        return std::unexpected(TagError::short_tag);
    if (bytes.size() > kTagBytes)
        return std::unexpected(TagError::oversize);
    if (static_cast<unsigned char>(bytes[0]) != kVersion)
        return std::unexpected(TagError::bad_version);
    const auto flags = static_cast<unsigned char>(bytes[1]);
    if ((flags & ~kGenerationMask) != 0)
        return std::unexpected(TagError::reserved_flags);
    Tag out;
    out.generation = flags;
    std::size_t at = 2;
    for (unsigned char& b : out.sha256)
        b = static_cast<unsigned char>(bytes[at++]);
    for (unsigned char& b : out.mac)
        b = static_cast<unsigned char>(bytes[at++]);
    return out;
}

} // namespace yuzu::shared::file_tag
