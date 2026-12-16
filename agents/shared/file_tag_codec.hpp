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
 * is reserved_flags. A generation above 3 is refused by encode and seal and never masked.
 *
 * The MAC binds the tag to one file. It covers a fixed kMacMessageBytes (94) byte message, every integer
 * little endian at a fixed width:
 *
 *   [0, 8)    kMacLabel, the ASCII bytes YZFILTAG (no terminator)
 *   [8]       version (kVersion)
 *   [9]       flags (the generation)
 *   [10, 42)  SHA-256 of the file's content
 *   [42, 50)  volume serial number (u64)
 *   [50, 66)  file id, the 16 bytes the caller gives
 *   [66, 74)  incarnation (u64)
 *   [74, 82)  size in bytes (u64)
 *   [82, 90)  modification time, seconds (i64)
 *   [90, 94)  modification time, nanoseconds (u32)
 *
 * A tag copied to another file, or kept after the file's size or modification time changed, therefore fails
 * its MAC. seal() takes the MAC as a callable over the message and open() takes the check as a callable, so
 * this header names no key type. open() answers the content digest or a typed refusal; it never answers
 * "trusted": a MAC that verifies says the tag was made under the key of that generation for this binding,
 * and the caller still decides what the digest is worth.
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>

namespace yuzu::shared::file_tag {

inline constexpr unsigned char kVersion = 1;
inline constexpr std::size_t kDigestBytes = 32;
inline constexpr std::size_t kMacBytes = 16;
inline constexpr std::size_t kTagBytes = 1 + 1 + kDigestBytes + kMacBytes;
inline constexpr unsigned char kGenerationMask = 0x03;
/// The eight ASCII bytes that open the MAC message (no terminator), beside the key file's own magic.
inline constexpr std::string_view kMacLabel = "YZFILTAG";
inline constexpr std::size_t kMacMessageBytes = 8 + 1 + 1 + kDigestBytes + 8 + 16 + 8 + 8 + 8 + 4;

static_assert(kMacLabel.size() == 8);
static_assert(kMacMessageBytes == 94);

using Digest = std::array<unsigned char, kDigestBytes>;
using Mac = std::array<unsigned char, kMacBytes>;
using TagBytes = std::array<unsigned char, kTagBytes>;
using MacMessage = std::array<std::byte, kMacMessageBytes>;

enum class TagError {
    short_tag,
    oversize,
    bad_version,
    reserved_flags,
    bad_generation,
    other_generation, ///< the tag was made under another key generation than the key held
    mac_mismatch,     ///< the MAC does not verify for this binding
};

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

/// The file a tag is bound to: what the MAC covers beside the digest.
struct Binding {
    std::uint64_t volume = 0;
    std::array<unsigned char, 16> file_id{};
    std::uint64_t incarnation = 0;
    std::uint64_t size = 0;
    std::int64_t mtime_s = 0;
    std::uint32_t mtime_ns = 0;
};

/// The message the MAC covers (layout in the banner). `generation` is written as given: seal() refuses
/// one above 3 before it gets here, and a decoded tag never holds one.
[[nodiscard]] inline MacMessage mac_message(std::uint8_t generation, const Digest& digest,
                                            const Binding& binding) noexcept {
    MacMessage out{};
    std::size_t at = 0;
    const auto put_u8 = [&](unsigned char v) { out[at++] = static_cast<std::byte>(v); };
    const auto put_le = [&](std::uint64_t v, unsigned bytes) {
        for (unsigned i = 0; i < bytes; ++i)
            put_u8(static_cast<unsigned char>((v >> (8 * i)) & 0xFFu));
    };
    for (const char c : kMacLabel)
        put_u8(static_cast<unsigned char>(c));
    put_u8(kVersion);
    put_u8(generation);
    for (const unsigned char b : digest)
        put_u8(b);
    put_le(binding.volume, 8);
    for (const unsigned char b : binding.file_id)
        put_u8(b);
    put_le(binding.incarnation, 8);
    put_le(binding.size, 8);
    put_le(static_cast<std::uint64_t>(binding.mtime_s), 8);
    put_le(binding.mtime_ns, 4);
    return out;
}

/// The tag for `digest` bound to `binding`, made under the key of `generation` (0 to 3). `mac_fn` takes the
/// message as a std::span<const std::byte> and returns the 16-byte MAC.
template <typename MacFn>
[[nodiscard]] std::expected<TagBytes, TagError> seal(std::uint8_t generation, const Digest& digest,
                                                     const Binding& binding, MacFn&& mac_fn) {
    if (generation > kGenerationMask)
        return std::unexpected(TagError::bad_generation);
    const MacMessage message = mac_message(generation, digest, binding);
    Tag tag;
    tag.generation = generation;
    tag.sha256 = digest;
    tag.mac = mac_fn(std::span<const std::byte>(message));
    return encode(tag);
}

/// The content digest of a tag whose MAC verifies for `binding` under the key of `key_generation`.
/// `verify_fn` takes the message and the MAC (std::span<const unsigned char, 16>) and returns true when
/// the MAC is the key's MAC of that message. Every refusal is a TagError.
template <typename VerifyFn>
[[nodiscard]] std::expected<Digest, TagError> open(std::string_view bytes, const Binding& binding,
                                                   std::uint8_t key_generation, VerifyFn&& verify_fn) {
    const auto tag = decode(bytes);
    if (!tag)
        return std::unexpected(tag.error());
    if (tag->generation != key_generation)
        return std::unexpected(TagError::other_generation);
    const MacMessage message = mac_message(tag->generation, tag->sha256, binding);
    if (!verify_fn(std::span<const std::byte>(message), std::span<const unsigned char, kMacBytes>(tag->mac)))
        return std::unexpected(TagError::mac_mismatch);
    return tag->sha256;
}

} // namespace yuzu::shared::file_tag
