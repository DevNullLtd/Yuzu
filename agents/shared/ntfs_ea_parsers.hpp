/**
 * ntfs_ea_parsers.hpp -- the bytes of one NTFS extended attribute, and the status its calls answer. Pure and
 * header-only: no OS call, no log, no file access, so every host tests it.
 *
 *   FILE_FULL_EA_INFORMATION (what NtSetEaFile takes and NtQueryEaFile returns)
 *     [0, 4)  NextEntryOffset (u32, 0 for the last record)   [4]  Flags (u8)
 *     [5]     EaNameLength (u8)      [6, 8)  EaValueLength (u16)
 *     [8, 8 + EaNameLength)  name    then one NUL byte, then EaValueLength bytes of value.
 *   FILE_GET_EA_INFORMATION (the list NtQueryEaFile takes to name the attributes it wants)
 *     [0, 4)  NextEntryOffset (u32, 0 for the last record)   [4]  EaNameLength (u8)
 *     [5, 5 + EaNameLength)  name    then one NUL byte.
 *
 * The decoder is bounds-checked and reads the FIRST record only. It decodes the bytes it is handed, and a
 * caller hands it only the bytes the OS says it returned: returned_prefix() cuts a storage buffer to that
 * count and refuses a count past the buffer, so the rest of a fixed buffer is never read as a record.
 * Names match without regard to ASCII case (NTFS keeps attribute names in upper case).
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace yuzu::shared::ntfs_ea {

inline constexpr std::size_t kFullHeaderBytes = 8;
inline constexpr std::size_t kGetHeaderBytes = 5;
inline constexpr std::size_t kMaxNameBytes = 255;   ///< EaNameLength is one byte
inline constexpr std::size_t kMaxValueBytes = 65535; ///< EaValueLength is two bytes

enum class EaDecodeError {
    malformed,             ///< shorter than its header, or a length that reaches past the bytes given, or no NUL
    other_name,            ///< the first record names another attribute
    returned_past_buffer,  ///< the OS reported more returned bytes than the buffer holds
};

namespace detail {

inline void put_u32(std::string& out, std::uint32_t v) {
    for (unsigned i = 0; i < 4; ++i)
        out.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
}

[[nodiscard]] inline bool same_name(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto up = [](char c) { return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c; };
        if (up(a[i]) != up(b[i]))
            return false;
    }
    return true;
}

} // namespace detail

/// One FILE_FULL_EA_INFORMATION record (the last: NextEntryOffset 0, Flags 0). nullopt when the name is empty
/// or longer than 255 bytes or the value is longer than 65535: nothing is truncated.
[[nodiscard]] inline std::optional<std::string> encode_full_ea(std::string_view name, std::string_view value) {
    if (name.empty() || name.size() > kMaxNameBytes || value.size() > kMaxValueBytes)
        return std::nullopt;
    std::string out;
    out.reserve(kFullHeaderBytes + name.size() + 1 + value.size());
    detail::put_u32(out, 0);
    out.push_back('\0'); // Flags
    out.push_back(static_cast<char>(name.size()));
    out.push_back(static_cast<char>(value.size() & 0xFFu));
    out.push_back(static_cast<char>((value.size() >> 8) & 0xFFu));
    out.append(name);
    out.push_back('\0');
    out.append(value);
    return out;
}

/// One FILE_GET_EA_INFORMATION record (the last). nullopt when the name is empty or longer than 255 bytes.
[[nodiscard]] inline std::optional<std::string> encode_get_ea(std::string_view name) {
    if (name.empty() || name.size() > kMaxNameBytes)
        return std::nullopt;
    std::string out;
    out.reserve(kGetHeaderBytes + name.size() + 1);
    detail::put_u32(out, 0);
    out.push_back(static_cast<char>(name.size()));
    out.append(name);
    out.push_back('\0');
    return out;
}

/// The value of the first record in `bytes`, a view into `bytes`, when that record is the attribute `name`.
/// An empty view is a zero-length value, which the OS answers for an attribute that is not there.
[[nodiscard]] inline std::expected<std::string_view, EaDecodeError> decode_full_ea(std::string_view bytes,
                                                                                   std::string_view name) {
    if (bytes.size() < kFullHeaderBytes)
        return std::unexpected(EaDecodeError::malformed);
    const std::size_t name_len = static_cast<unsigned char>(bytes[5]);
    const std::size_t value_len = static_cast<std::size_t>(static_cast<unsigned char>(bytes[6])) |
                                  (static_cast<std::size_t>(static_cast<unsigned char>(bytes[7])) << 8);
    // header + name + NUL + value, summed in size_t from fields that cannot overflow it
    if (kFullHeaderBytes + name_len + 1 + value_len > bytes.size())
        return std::unexpected(EaDecodeError::malformed);
    if (bytes[kFullHeaderBytes + name_len] != '\0')
        return std::unexpected(EaDecodeError::malformed);
    if (!detail::same_name(bytes.substr(kFullHeaderBytes, name_len), name))
        return std::unexpected(EaDecodeError::other_name);
    return bytes.substr(kFullHeaderBytes + name_len + 1, value_len);
}

/// Exactly the first `returned` bytes of `storage`: what the OS says it wrote. A count past the buffer is
/// refused, never clamped: it says the answer cannot be trusted.
[[nodiscard]] inline std::expected<std::string_view, EaDecodeError>
returned_prefix(std::span<const std::byte> storage, std::uint64_t returned) {
    if (returned > storage.size())
        return std::unexpected(EaDecodeError::returned_past_buffer);
    return std::string_view(reinterpret_cast<const char*>(storage.data()), static_cast<std::size_t>(returned));
}

} // namespace yuzu::shared::ntfs_ea
