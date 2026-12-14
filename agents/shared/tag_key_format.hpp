/**
 * tag_key_format.hpp -- the bytes of the device tag key file and the MAC made under that key. Pure and
 * header-only: no OS call, no log, no file access, so every host tests it.
 *
 *   payload    "YZTAGKEY" | format version (1 byte) | generation (1 byte, 0..3) | 32 key bytes.
 *              macOS stores it as the file. Windows wraps it with DPAPI first, so the generation sits
 *              inside the wrapped blob and cannot be flipped without the machine.
 *   envelope   "YZTAGKEY" | format version | blob length (4 bytes, little endian) | blob. The Windows file;
 *              the blob is the DPAPI output for the payload. The length is checked against the bytes
 *              present before the blob is touched.
 *   mac16      the first 16 bytes of HMAC-SHA-256 (hmac_sha256.hpp) over the message under the key.
 *   mac_equal  sealed_token::mac_equal over the raw bytes: every byte compared, no early exit.
 *
 * A decode answers a typed FormatError and never reads past the bytes it was given. A buffer holding the
 * key is wiped by WipeOnExit, which the caller builds on the line after the buffer is acquired; a Payload
 * wipes its own key when it is destroyed.
 */
#pragma once

#include <hmac_sha256.hpp>
#include <sealed_token.hpp>
#include <secret_bytes.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::shared::tag_key {

using Key = sealed_token::Key; // 32 bytes
using Mac = std::array<unsigned char, 16>;

inline constexpr std::size_t kKeyBytes = sealed_token::kKeyBytes;
inline constexpr unsigned kGenerations = 4; // a 2-bit generation
inline constexpr std::string_view kMagic = "YZTAGKEY";
inline constexpr unsigned char kFormatVersion = 1;
inline constexpr std::size_t kPayloadBytes = 8 + 1 + 1 + kKeyBytes;
inline constexpr std::size_t kEnvelopeHeaderBytes = 8 + 1 + 4;
/// No key file is larger than this: a bigger one is refused without being read to the end.
inline constexpr std::size_t kMaxFileBytes = 4096;

static_assert(kMagic.size() == 8);
static_assert(kPayloadBytes <= kMaxFileBytes);

enum class FormatError { short_file, oversize, bad_magic, bad_version, bad_generation };

/// Zeroes `n` bytes at `p` with stores the optimiser cannot drop (the idiom of yuzu::secure_zero).
inline void wipe(void* p, std::size_t n) noexcept {
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    for (std::size_t i = 0; i < n; ++i)
        v[i] = 0;
}

/// A decoded payload. The key it holds is wiped when the Payload is destroyed, so every copy (the decoder's
/// result, the one returned from it, the one a caller assigns) is wiped at the end of its own life. The copy
/// operations are defaulted on purpose: a copy is a new Payload with its own wipe.
struct Payload {
    std::uint8_t generation = 0;
    Key key{};

    Payload() = default;
    Payload(const Payload&) = default;
    Payload& operator=(const Payload&) = default;
    ~Payload() { wipe(key.data(), key.size()); }
};

/// Wipes `buffer` (a std::string or a std::array of bytes) when the scope ends, by return or by an
/// exception. Build it on the line after the buffer is acquired.
template <typename Buffer>
class WipeOnExit {
public:
    explicit WipeOnExit(Buffer& buffer) noexcept : buffer_(buffer) {}
    WipeOnExit(const WipeOnExit&) = delete;
    WipeOnExit& operator=(const WipeOnExit&) = delete;
    ~WipeOnExit() { wipe(buffer_.data(), buffer_.size()); }

private:
    Buffer& buffer_;
};

/// The generation after `old`: 0 when there is none to follow, else one step, wrapping at kGenerations.
[[nodiscard]] constexpr std::uint8_t next_generation(std::optional<std::uint8_t> old) noexcept {
    return old ? static_cast<std::uint8_t>((*old + 1) % kGenerations) : std::uint8_t{0};
}

/// The payload for `generation` (0..3) and `key`: exactly kPayloadBytes.
/// The result is the wiping type, sized once before the key is appended, so the key sits in one block.
[[nodiscard]] inline SecretBytes encode_payload(std::uint8_t generation, const Key& key) {
    SecretBytes out;
    out.reserve(kPayloadBytes);
    out.append(kMagic);
    const char header[2] = {static_cast<char>(kFormatVersion), static_cast<char>(generation)};
    out.append(std::string_view(header, sizeof header));
    out.append(std::string_view(reinterpret_cast<const char*>(key.data()), key.size()));
    return out;
}

[[nodiscard]] inline std::expected<Payload, FormatError> decode_payload(std::string_view bytes) {
    if (bytes.size() < kPayloadBytes)
        return std::unexpected(FormatError::short_file);
    if (bytes.size() > kPayloadBytes)
        return std::unexpected(FormatError::oversize);
    if (bytes.substr(0, kMagic.size()) != kMagic)
        return std::unexpected(FormatError::bad_magic);
    if (static_cast<unsigned char>(bytes[kMagic.size()]) != kFormatVersion)
        return std::unexpected(FormatError::bad_version);
    const auto generation = static_cast<unsigned char>(bytes[kMagic.size() + 1]);
    if (generation >= kGenerations)
        return std::unexpected(FormatError::bad_generation);
    Payload out;
    out.generation = generation;
    std::copy_n(bytes.data() + kMagic.size() + 2, kKeyBytes, reinterpret_cast<char*>(out.key.data()));
    return out;
}

/// The Windows file for a wrapped `blob`, in the wiping type like the payload it wraps.
[[nodiscard]] inline SecretBytes encode_envelope(std::string_view blob) {
    SecretBytes out;
    out.reserve(kEnvelopeHeaderBytes + blob.size());
    out.append(kMagic);
    char header[5] = {static_cast<char>(kFormatVersion)};
    for (unsigned i = 0; i < 4; ++i)
        header[1 + i] = static_cast<char>((blob.size() >> (8 * i)) & 0xFFu);
    out.append(std::string_view(header, sizeof header));
    out.append(blob);
    return out;
}

/// The wrapped blob inside a Windows file, a view into `file`. The length field is checked against the
/// bytes present: more claimed than present is short_file, bytes beyond the claim are oversize.
[[nodiscard]] inline std::expected<std::string_view, FormatError> decode_envelope(std::string_view file) {
    if (file.size() < kEnvelopeHeaderBytes)
        return std::unexpected(FormatError::short_file);
    if (file.substr(0, kMagic.size()) != kMagic)
        return std::unexpected(FormatError::bad_magic);
    if (static_cast<unsigned char>(file[kMagic.size()]) != kFormatVersion)
        return std::unexpected(FormatError::bad_version);
    std::uint64_t length = 0;
    for (unsigned i = 0; i < 4; ++i)
        length |= static_cast<std::uint64_t>(static_cast<unsigned char>(file[kMagic.size() + 1 + i]))
                  << (8 * i);
    const std::size_t present = file.size() - kEnvelopeHeaderBytes;
    if (length > present)
        return std::unexpected(FormatError::short_file);
    if (length < present)
        return std::unexpected(FormatError::oversize);
    return file.substr(kEnvelopeHeaderBytes);
}

/// The first 16 bytes of HMAC-SHA-256 of `message` under `key`.
[[nodiscard]] inline Mac mac16(const Key& key, std::string_view message) {
    const auto full = hmac_sha256_raw(
        std::string_view(reinterpret_cast<const char*>(key.data()), key.size()), message);
    Mac out;
    std::copy_n(full.begin(), out.size(), out.begin());
    return out;
}

[[nodiscard]] inline bool mac_equal(const Mac& a, const Mac& b) noexcept {
    return sealed_token::mac_equal(std::string_view(reinterpret_cast<const char*>(a.data()), a.size()),
                                   std::string_view(reinterpret_cast<const char*>(b.data()), b.size()));
}

} // namespace yuzu::shared::tag_key
