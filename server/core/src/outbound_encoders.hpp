#pragma once

/// @file outbound_encoders.hpp
/// Position-specific encoders and path canonicalisation for the outbound REST engine (PR 1.1,
/// gold plan §6.3). Pure functions, header-only: no I/O, no store, no transport, no secret type.
///
/// Every caller must pass a pack variable through one of these, chosen by the position it lands
/// in. The renderer (outbound_render.hpp) is the first caller and passes each of its variables
/// through one of these, except an Integer or Boolean body value, which it writes as its
/// canonical text (checked before rendering); no lexical gate enforces it for any other caller. A
/// variable must never reach the scheme, host, port, a header name or the structure of the body:
/// those are pack or connection constants, and this file has no encoder for a variable in any of
/// those places.
///
///   - encode_path_segment: one path segment. Unreserved bytes (RFC 3986 §2.3) pass, every other
///     byte becomes %HH with uppercase hex. Refused rather than encoded (build plan D5): an empty
///     value, '/' or '\', a "." segment or any ".." (raw), and any %HH triplet already in the
///     input, so "%2e%2e", "%2F" and "%252F" never reach the path in any spelling.
///   - encode_query_value: one query value. Same encoding, space is %20 (never '+'), so '&', '=',
///     '#', '+', '?' and '/' cannot start a second parameter or a fragment. A '%' in the value is
///     data and is encoded as %25.
///   - check_query_name: a query name is a pack constant; it must be non-empty and unreserved.
///   - check_header_value: no CTL (CR, LF, NUL, HTAB, the rest of C0, DEL). obs-text policy: every
///     byte >= 0x80 is refused, valid UTF-8 included (RFC 9110 §5.5: new fields use visible
///     US-ASCII), so a value means the same thing to every receiver. Leading or trailing SP is
///     refused because a receiver strips it, and the bytes sent must be the bytes stored.
///   - join_and_canonicalise / check_path_within_prefix: the joined path is checked segment by
///     segment against the connection's prefix. Refused: dot segments raw or encoded, encoded
///     '/' or '\' in any case, double encoding (%25 followed by two hex digits), an encoded
///     control byte, a percent-encoded unreserved byte or lowercase hex (not canonical), a
///     malformed triplet, and any raw byte that is not unreserved. Every caller must pass a pack
///     constant used as a path segment to join_and_canonicalise. It then gets only these checks:
///     they do not test the bytes of a %HH at or above 0x80 as UTF-8, so a constant "%C0%AF" is
///     accepted. Encoder output has also passed the UTF-8 check. The renderer does this for its
///     path constants; no lexical gate enforces it for any other caller.
///   - kWireKeyCharset / kMaxWireKeyLen / is_wire_key: the charset and the length bound (64 bytes)
///     a wire key is drawn from. Both are defined here once; the registry, the definitions and
///     the wire-key derivation include them and never restate them.
///   - is_token: an RFC 9110 token (tchar), the shape of a header name; 1 to 256 bytes.
///   - is_key_filter_field / build_equality_filter: the field name a pack gives a key filter (a
///     letter, then letters, digits and '_', at most kMaxKeyFilterFieldLen bytes) and the text
///     `field=key` built from it and a wire key. The result is NOT encoded: the caller passes it
///     through encode_query_value, so the '=' reaches the wire as %3D inside one query value.
///
/// C0 and DEL detection is url_has_control_bytes (outbound_url_policy.hpp); UTF-8
/// well-formedness is yuzu::utf8_sequence_length (log_token.hpp, PostgreSQL's UTF8 set: no
/// overlong form, no surrogate, nothing above U+10FFFF). Deliberately NOT one of the local
/// url_encode copies elsewhere in the tree: those encode for other positions and are not
/// consolidated here.
///
/// No cap is applied here to the length of a variable value: per-type variable caps belong to the
/// renderer. The only length bounds in this file are kMaxWireKeyLen and the 256 bytes of is_token.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>

#include <yuzu/log_token.hpp> // utf8_sequence_length: the one UTF-8 rule

#include "outbound_url_policy.hpp" // url_has_control_bytes: the one C0/DEL rule

namespace yuzu::server::outbound {

/// Why an encoder or a value check refused its input.
enum class EncodeFault : std::uint8_t {
    ControlByte,          ///< a byte below 0x20 or DEL (CR, LF, NUL, HTAB included)
    InvalidUtf8,          ///< not well-formed UTF-8 (overlong, surrogate, truncated, stray byte)
    EmptySegment,         ///< an empty path segment value
    PathSeparator,        ///< '/' or '\' in a path segment value (D5: refused, not encoded)
    DotSegment,           ///< a path segment value that is "." or contains ".."
    PercentTriplet,       ///< a path segment value already holds %HH (pre-encoded input)
    InvalidQueryName,     ///< a query name that is empty or holds a byte outside unreserved
    NonAsciiHeaderByte,   ///< a header value byte >= 0x80 (obs-text and UTF-8 alike)
    HeaderEdgeWhitespace, ///< a header value with leading or trailing SP
    InvalidFilterField,   ///< a key filter field that is not is_key_filter_field
    InvalidWireKey,       ///< a key filter was given a wire key that is not is_wire_key
};

inline constexpr std::array kAllEncodeFaults = {
    EncodeFault::ControlByte,          EncodeFault::InvalidUtf8,
    EncodeFault::EmptySegment,         EncodeFault::PathSeparator,
    EncodeFault::DotSegment,           EncodeFault::PercentTriplet,
    EncodeFault::InvalidQueryName,     EncodeFault::NonAsciiHeaderByte,
    EncodeFault::HeaderEdgeWhitespace, EncodeFault::InvalidFilterField,
    EncodeFault::InvalidWireKey,
};

/// Why a path join or a prefix check refused.
enum class PathFault : std::uint8_t {
    InvalidPrefix,       ///< the connection prefix has no leading '/' or a segment fails the rules
    EmptySegment,        ///< "//", a trailing '/', or an empty segment
    DotSegment,          ///< "." or "..", raw or with %2E / %2e
    EncodedSeparator,    ///< %2F or %5C, either case
    DoubleEncoding,      ///< %25 followed by two hex digits
    EncodedControl,      ///< %00-%1F or %7F, either case
    NonCanonicalPercent, ///< lowercase hex, or an unreserved byte percent-encoded
    MalformedPercent,    ///< '%' not followed by two hex digits
    InvalidSegmentByte,  ///< a raw byte that is neither unreserved nor '%'
    OutsidePrefix,       ///< the path is not the prefix or below it
};

inline constexpr std::array kAllPathFaults = {
    PathFault::InvalidPrefix,       PathFault::EmptySegment,     PathFault::DotSegment,
    PathFault::EncodedSeparator,    PathFault::DoubleEncoding,   PathFault::EncodedControl,
    PathFault::NonCanonicalPercent, PathFault::MalformedPercent, PathFault::InvalidSegmentByte,
    PathFault::OutsidePrefix,
};

[[nodiscard]] constexpr std::string_view encode_fault_name(EncodeFault f) noexcept {
    switch (f) {
    case EncodeFault::ControlByte:
        return "control_byte";
    case EncodeFault::InvalidUtf8:
        return "invalid_utf8";
    case EncodeFault::EmptySegment:
        return "empty_segment";
    case EncodeFault::PathSeparator:
        return "path_separator";
    case EncodeFault::DotSegment:
        return "dot_segment";
    case EncodeFault::PercentTriplet:
        return "percent_triplet";
    case EncodeFault::InvalidQueryName:
        return "invalid_query_name";
    case EncodeFault::NonAsciiHeaderByte:
        return "non_ascii_header_byte";
    case EncodeFault::HeaderEdgeWhitespace:
        return "header_edge_whitespace";
    case EncodeFault::InvalidFilterField:
        return "invalid_filter_field";
    case EncodeFault::InvalidWireKey:
        return "invalid_wire_key";
    }
    return "unknown";
}

[[nodiscard]] constexpr std::string_view path_fault_name(PathFault f) noexcept {
    switch (f) {
    case PathFault::InvalidPrefix:
        return "invalid_prefix";
    case PathFault::EmptySegment:
        return "path_empty_segment";
    case PathFault::DotSegment:
        return "path_dot_segment";
    case PathFault::EncodedSeparator:
        return "encoded_separator";
    case PathFault::DoubleEncoding:
        return "double_encoding";
    case PathFault::EncodedControl:
        return "encoded_control";
    case PathFault::NonCanonicalPercent:
        return "non_canonical_percent";
    case PathFault::MalformedPercent:
        return "malformed_percent";
    case PathFault::InvalidSegmentByte:
        return "invalid_segment_byte";
    case PathFault::OutsidePrefix:
        return "outside_prefix";
    }
    return "unknown";
}

/// RFC 3986 §2.3 unreserved: ALPHA / DIGIT / "-" / "." / "_" / "~".
[[nodiscard]] constexpr bool is_unreserved(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '.' || c == '_' || c == '~';
}

/// The charset a wire key is drawn from (build plan D13). Descriptive form; is_wire_key_byte is
/// the predicate and the two are pinned together by test.
inline constexpr std::string_view kWireKeyCharset = "A-Za-z0-9-_";

[[nodiscard]] constexpr bool is_wire_key_byte(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '_';
}

/// The longest wire key, in bytes. Not a cap on any variable value (those belong to the renderer).
inline constexpr std::size_t kMaxWireKeyLen = 64;

/// True for a string of 1 to kMaxWireKeyLen bytes drawn only from kWireKeyCharset.
[[nodiscard]] constexpr bool is_wire_key(std::string_view s) noexcept {
    if (s.empty() || s.size() > kMaxWireKeyLen)
        return false;
    for (const char ch : s) {
        if (!is_wire_key_byte(static_cast<unsigned char>(ch)))
            return false;
    }
    return true;
}

/// The longest key filter field name, in bytes.
inline constexpr std::size_t kMaxKeyFilterFieldLen = 64;

/// True for `[A-Za-z][A-Za-z0-9_]{0,63}`: the name a pack gives the field a key filter compares
/// with the wire key. A letter first, so a field is never a number or a separator.
[[nodiscard]] constexpr bool is_key_filter_field(std::string_view s) noexcept {
    if (s.empty() || s.size() > kMaxKeyFilterFieldLen)
        return false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const auto c = static_cast<unsigned char>(s[i]);
        const bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        const bool other = (c >= '0' && c <= '9') || c == '_';
        if (!(letter || (i > 0 && other)))
            return false;
    }
    return true;
}

/// RFC 9110 §5.6.2 tchar: "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" /
/// "`" / "|" / "~" / DIGIT / ALPHA.
[[nodiscard]] constexpr bool is_tchar(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '!' ||
           c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' ||
           c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

/// Longest token is_token accepts, in bytes.
inline constexpr std::size_t kMaxTokenLen = 256;

/// True for a string of 1 to kMaxTokenLen bytes that is all tchar: the shape of a header name.
/// Says nothing about reserved names; that is the caller's list.
[[nodiscard]] constexpr bool is_token(std::string_view s) noexcept {
    if (s.empty() || s.size() > kMaxTokenLen)
        return false;
    for (const char ch : s) {
        if (!is_tchar(static_cast<unsigned char>(ch)))
            return false;
    }
    return true;
}

namespace detail {

[[nodiscard]] constexpr int hex_digit_value(char c) noexcept {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

[[nodiscard]] constexpr bool is_lower_hex_letter(char c) noexcept {
    return c >= 'a' && c <= 'f';
}

/// True when s[i] is '%' followed by two hex digits (either case).
[[nodiscard]] constexpr bool is_percent_triplet(std::string_view s, std::size_t i) noexcept {
    return i + 2 < s.size() && s[i] == '%' && hex_digit_value(s[i + 1]) >= 0 &&
           hex_digit_value(s[i + 2]) >= 0;
}

/// Unreserved bytes as is, every other byte %HH uppercase. Refuses control bytes and malformed
/// UTF-8; the caller has applied any position-specific refusal first.
[[nodiscard]] inline std::expected<std::string, EncodeFault> percent_encode(std::string_view s) {
    if (url_has_control_bytes(s))
        return std::unexpected(EncodeFault::ControlByte);
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    const auto put = [&](unsigned char b) {
        out.push_back('%');
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    };
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            if (is_unreserved(c))
                out.push_back(static_cast<char>(c));
            else
                put(c);
            ++i;
            continue;
        }
        const std::size_t len = ::yuzu::utf8_sequence_length(s, i);
        if (len == 0)
            return std::unexpected(EncodeFault::InvalidUtf8);
        for (std::size_t k = 0; k < len; ++k)
            put(static_cast<unsigned char>(s[i + k]));
        i += len;
    }
    return out;
}

/// "." or ".." once %2E / %2e is read as '.'.
[[nodiscard]] constexpr bool is_dot_segment(std::string_view seg) noexcept {
    std::size_t dots = 0;
    for (std::size_t i = 0; i < seg.size();) {
        if (seg[i] == '.') {
            ++i;
        } else if (i + 2 < seg.size() && seg[i] == '%' && seg[i + 1] == '2' &&
                   (seg[i + 2] == 'E' || seg[i + 2] == 'e')) {
            i += 3;
        } else {
            return false;
        }
        ++dots;
    }
    return dots == 1 || dots == 2;
}

/// The canonical-segment rules shared by the prefix, the joined segments and a full path.
[[nodiscard]] constexpr std::expected<void, PathFault>
check_canonical_segment(std::string_view seg) noexcept {
    if (seg.empty())
        return std::unexpected(PathFault::EmptySegment);
    if (is_dot_segment(seg))
        return std::unexpected(PathFault::DotSegment);
    for (std::size_t i = 0; i < seg.size(); ++i) {
        const auto c = static_cast<unsigned char>(seg[i]);
        if (is_unreserved(c))
            continue;
        if (c != '%')
            return std::unexpected(PathFault::InvalidSegmentByte);
        if (!is_percent_triplet(seg, i))
            return std::unexpected(PathFault::MalformedPercent);
        const auto decoded = static_cast<unsigned char>(hex_digit_value(seg[i + 1]) * 16 +
                                                        hex_digit_value(seg[i + 2]));
        if (decoded == '/' || decoded == '\\')
            return std::unexpected(PathFault::EncodedSeparator);
        if (decoded < 0x20 || decoded == 0x7F)
            return std::unexpected(PathFault::EncodedControl);
        if (decoded == '%' && i + 4 < seg.size() && hex_digit_value(seg[i + 3]) >= 0 &&
            hex_digit_value(seg[i + 4]) >= 0)
            return std::unexpected(PathFault::DoubleEncoding);
        if (is_lower_hex_letter(seg[i + 1]) || is_lower_hex_letter(seg[i + 2]) ||
            is_unreserved(decoded))
            return std::unexpected(PathFault::NonCanonicalPercent);
        i += 2;
    }
    return {};
}

/// Validates a connection prefix and returns it without a trailing '/'. "" and "/" are the root,
/// returned as "".
[[nodiscard]] constexpr std::expected<std::string_view, PathFault>
canonical_prefix(std::string_view prefix) noexcept {
    if (prefix.empty() || prefix == "/")
        return std::string_view{};
    if (prefix.front() != '/')
        return std::unexpected(PathFault::InvalidPrefix);
    if (prefix.back() == '/')
        prefix.remove_suffix(1);
    std::string_view rest = prefix.substr(1);
    while (true) {
        const auto slash = rest.find('/');
        if (!check_canonical_segment(rest.substr(0, slash)))
            return std::unexpected(PathFault::InvalidPrefix);
        if (slash == std::string_view::npos)
            break;
        rest.remove_prefix(slash + 1);
    }
    return prefix;
}

} // namespace detail

/// One path segment from a variable. See the file comment for the refusals.
[[nodiscard]] inline std::expected<std::string, EncodeFault>
encode_path_segment(std::string_view value) {
    if (value.empty())
        return std::unexpected(EncodeFault::EmptySegment);
    if (url_has_control_bytes(value))
        return std::unexpected(EncodeFault::ControlByte);
    if (value.find_first_of("/\\") != std::string_view::npos)
        return std::unexpected(EncodeFault::PathSeparator);
    if (value == "." || value.find("..") != std::string_view::npos)
        return std::unexpected(EncodeFault::DotSegment);
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (detail::is_percent_triplet(value, i))
            return std::unexpected(EncodeFault::PercentTriplet);
    }
    return detail::percent_encode(value);
}

/// One query value from a variable. Empty is allowed and encodes to "".
[[nodiscard]] inline std::expected<std::string, EncodeFault>
encode_query_value(std::string_view value) {
    return detail::percent_encode(value);
}

/// A query name (a pack constant): non-empty, unreserved bytes only.
[[nodiscard]] constexpr std::expected<void, EncodeFault>
check_query_name(std::string_view name) noexcept {
    if (name.empty())
        return std::unexpected(EncodeFault::InvalidQueryName);
    for (const char ch : name) {
        if (!is_unreserved(static_cast<unsigned char>(ch)))
            return std::unexpected(EncodeFault::InvalidQueryName);
    }
    return {};
}

/// The text `field=key` of an equality filter on a wire key. `field` is a pack constant and must
/// satisfy is_key_filter_field, `wire_key` must satisfy is_wire_key; the field is checked first.
/// The result is NOT encoded: the caller encodes it as one query value (encode_query_value).
[[nodiscard]] inline std::expected<std::string, EncodeFault>
build_equality_filter(std::string_view field, std::string_view wire_key) {
    if (!is_key_filter_field(field))
        return std::unexpected(EncodeFault::InvalidFilterField);
    if (!is_wire_key(wire_key))
        return std::unexpected(EncodeFault::InvalidWireKey);
    std::string out;
    out.reserve(field.size() + 1 + wire_key.size());
    out.append(field);
    out.push_back('=');
    out.append(wire_key);
    return out;
}

/// A header value from a variable: SP and visible US-ASCII only, no leading or trailing SP.
/// Empty is allowed.
[[nodiscard]] inline std::expected<void, EncodeFault>
check_header_value(std::string_view value) noexcept {
    if (url_has_control_bytes(value))
        return std::unexpected(EncodeFault::ControlByte);
    for (const char ch : value) {
        if (static_cast<unsigned char>(ch) >= 0x80)
            return std::unexpected(EncodeFault::NonAsciiHeaderByte);
    }
    if (!value.empty() && (value.front() == ' ' || value.back() == ' '))
        return std::unexpected(EncodeFault::HeaderEdgeWhitespace);
    return {};
}

/// True (empty expected) when `path` is canonical and is `prefix` or below it, compared segment
/// by segment and case-sensitively ("/api/v1/recordsx" is not below "/api/v1/records").
[[nodiscard]] constexpr std::expected<void, PathFault>
check_path_within_prefix(std::string_view prefix, std::string_view path) noexcept {
    const auto canon = detail::canonical_prefix(prefix);
    if (!canon)
        return std::unexpected(canon.error());
    if (path.empty() || path.front() != '/')
        return std::unexpected(PathFault::OutsidePrefix);
    if (path != "/") {
        std::string_view rest = path.substr(1);
        while (true) {
            const auto slash = rest.find('/');
            if (const auto seg = detail::check_canonical_segment(rest.substr(0, slash)); !seg)
                return seg;
            if (slash == std::string_view::npos)
                break;
            rest.remove_prefix(slash + 1);
        }
    }
    const std::string_view p = *canon;
    if (p.empty())
        return {};
    if (!path.starts_with(p) || (path.size() > p.size() && path[p.size()] != '/'))
        return std::unexpected(PathFault::OutsidePrefix);
    return {};
}

/// Joins encoded segments (encoder output or pack constants) under the connection prefix, then
/// checks the result with check_path_within_prefix. With no segments the result is the prefix
/// ("/" for the root).
[[nodiscard]] inline std::expected<std::string, PathFault>
join_and_canonicalise(std::string_view prefix, std::span<const std::string> segments) {
    const auto canon = detail::canonical_prefix(prefix);
    if (!canon)
        return std::unexpected(canon.error());
    std::string out{*canon};
    for (const auto& seg : segments) {
        if (const auto r = detail::check_canonical_segment(seg); !r)
            return std::unexpected(r.error());
        out.push_back('/');
        out.append(seg);
    }
    if (out.empty())
        out = "/";
    if (const auto r = check_path_within_prefix(prefix, out); !r)
        return std::unexpected(r.error());
    return out;
}

} // namespace yuzu::server::outbound
