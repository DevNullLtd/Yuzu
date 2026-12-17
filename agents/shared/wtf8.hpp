/**
 * wtf8.hpp -- the one UTF-16 <-> WTF-8 codec. WTF-8 is UTF-8 with an unpaired surrogate written as its own
 * three-byte sequence, so a Windows file name (any sequence of 16-bit units) survives a round trip through a
 * `std::string` unchanged. Pure and portable: no Windows header, no I/O.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::shared::wtf8 {

/// One code point as WTF-8 (a unit in D800..DFFF is an unpaired surrogate: the three-byte form) into `buf`; the byte
/// count, 1 to 4.
[[nodiscard]] constexpr std::size_t wtf8_encode(std::uint32_t cp, char (&buf)[4]) noexcept {
    if (cp < 0x80) {
        buf[0] = static_cast<char>(cp);
        return 1;
    }
    if (cp < 0x800) {
        buf[0] = static_cast<char>(0xC0 | (cp >> 6));
        buf[1] = static_cast<char>(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        buf[0] = static_cast<char>(0xE0 | (cp >> 12));
        buf[1] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        buf[2] = static_cast<char>(0x80 | (cp & 0x3F));
        return 3;
    }
    buf[0] = static_cast<char>(0xF0 | (cp >> 18));
    buf[1] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
    buf[2] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    buf[3] = static_cast<char>(0x80 | (cp & 0x3F));
    return 4;
}

/// The code point at `in[i]` (a valid surrogate pair is one), advancing `i` past it; an unpaired surrogate is its own.
[[nodiscard]] constexpr std::uint32_t next_code_point(std::u16string_view in, std::size_t& i) noexcept {
    const std::uint32_t u = in[i++];
    if (u >= 0xD800 && u <= 0xDBFF && i < in.size() && in[i] >= 0xDC00 && in[i] <= 0xDFFF)
        return 0x10000 + ((u - 0xD800) << 10) + (static_cast<std::uint32_t>(in[i++]) - 0xDC00);
    return u;
}

/// UTF-16 to WTF-8: well-formed UTF-8, except that an unpaired surrogate is written as its own
/// three-byte sequence (ED A0..BF xx) instead of being replaced.
[[nodiscard]] inline std::string wtf8_from_utf16(std::u16string_view in) {
    std::string out;
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size();) {
        char enc[4];
        const std::uint32_t cp = next_code_point(in, i);
        out.append(enc, wtf8_encode(cp, enc));
    }
    return out;
}

/// WTF-8 to UTF-16; the exact inverse of wtf8_from_utf16. nullopt for anything that function cannot
/// have produced: a stray or missing continuation byte, an overlong form, a value past U+10FFFF, and a
/// high surrogate written three-byte directly before a low one (that pair has one valid spelling, four
/// bytes). The leg refuses such a name, it never guesses.
[[nodiscard]] inline std::optional<std::u16string> utf16_from_wtf8(std::string_view in) {
    std::u16string out;
    out.reserve(in.size());
    const auto byte_at = [&in](std::size_t i) { return static_cast<std::uint8_t>(in[i]); };
    const auto cont = [&](std::size_t i) { return i < in.size() && (byte_at(i) & 0xC0) == 0x80; };
    for (std::size_t i = 0; i < in.size();) {
        const std::uint8_t b = byte_at(i);
        std::uint32_t cp = 0;
        std::size_t n = 0;
        if (b < 0x80) {
            cp = b;
            n = 1;
        } else if (b >= 0xC2 && b <= 0xDF) {
            if (!cont(i + 1))
                return std::nullopt;
            cp = (static_cast<std::uint32_t>(b & 0x1F) << 6) | (byte_at(i + 1) & 0x3F);
            n = 2;
        } else if (b >= 0xE0 && b <= 0xEF) {
            if (!cont(i + 1) || !cont(i + 2))
                return std::nullopt;
            cp = (static_cast<std::uint32_t>(b & 0x0F) << 12) | (static_cast<std::uint32_t>(byte_at(i + 1) & 0x3F) << 6) |
                 (byte_at(i + 2) & 0x3F);
            if (cp < 0x800)
                return std::nullopt; // overlong
            n = 3;
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 5 < in.size() && byte_at(i + 3) == 0xED &&
                (byte_at(i + 4) & 0xF0) == 0xB0 && cont(i + 5))
                return std::nullopt; // a surrogate pair spelled as two three-byte sequences
        } else if (b >= 0xF0 && b <= 0xF4) {
            if (!cont(i + 1) || !cont(i + 2) || !cont(i + 3))
                return std::nullopt;
            cp = (static_cast<std::uint32_t>(b & 0x07) << 18) | (static_cast<std::uint32_t>(byte_at(i + 1) & 0x3F) << 12) |
                 (static_cast<std::uint32_t>(byte_at(i + 2) & 0x3F) << 6) | (byte_at(i + 3) & 0x3F);
            if (cp < 0x10000 || cp > 0x10FFFF)
                return std::nullopt; // overlong, or past the last code point
            n = 4;
        } else {
            return std::nullopt;
        }
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out += static_cast<char16_t>(0xD800 + (cp >> 10));
            out += static_cast<char16_t>(0xDC00 + (cp & 0x3FF));
        } else {
            out += static_cast<char16_t>(cp);
        }
        i += n;
    }
    return out;
}

/// Pure. Whether `units` holds a surrogate that is not half of a valid pair: a name Windows allows and no UTF-8 string
/// can spell, so a consumer that matches or places names by their UTF-8 form cannot judge it.
[[nodiscard]] constexpr bool has_unpaired_surrogate(std::u16string_view units) noexcept {
    for (std::size_t i = 0; i < units.size();) {
        const std::uint32_t cp = next_code_point(units, i);
        if (cp >= 0xD800 && cp <= 0xDFFF)
            return true;
    }
    return false;
}

} // namespace yuzu::shared::wtf8
