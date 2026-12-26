/**
 * cert_der.hpp -- the pure, bounds-checked DER reader of the certificate extractor, and the walk of an
 * X.509 certificate built on it. No libcrypto header, no I/O: it is the closure the fuzz harness
 * (tests/fuzz/fuzz_cert_der.cpp) drives, so every byte of an untrusted certificate is read here first.
 *
 * READER. One span-based TLV reader (`der::read`, `der::Reader`): definite lengths only (an indefinite
 * length is refused), a tag of at most three octets, a length of at most four octets, every offset and
 * length checked against the enclosing limit before it is used, and no pointer arithmetic outside it.
 * Nesting is capped at `der::kMaxDepth` (32) by `der::check_structure`; the typed decoders below
 * descend a fixed, small number of levels. A length written in a longer form than needed is accepted and
 * recorded (`Tlv::minimal`), because the extractor keeps BER input with a `ber` note.
 *
 * WALK. `walk_certificate` frames the object, finds the tbsCertificate span, and walks the structure in
 * order, recording for every value the Span of its encoded value inside the object: the content octets
 * of the value's TLV (a bit string's span leaves out its leading unused-bits octet; an extension's span is
 * the content of its extnValue OCTET STRING). A value computed from others (a fingerprint, a rendered DN
 * is NOT computed: it carries the span of the Name) carries no span. Every typed extension below is
 * decoded here, not through a library type, so one code path reads each byte, its spans come for free and
 * the result is the same on every OS leg: basic constraints, key usage, extended key usage, subject and
 * issuer alternative names, subject and authority key identifiers, CRL distribution points and freshest
 * CRL, authority and subject information access, certificate policies with qualifiers, policy mappings and
 * constraints, inhibit anyPolicy, name constraints, private key usage period, TLS feature, subject
 * directory attributes, QC statements, Microsoft template (v1 and v2), application policies, CA version
 * and SID, Netscape type and comment, CT poison and the SCT list. An extension this walk has no decoder
 * for keeps its OID, critical flag, order and value span with decode `raw`; a typed decode that fails
 * keeps its record with decode `failed`.
 *
 * A walk that stops early (truncated, malformed) returns what it read up to there, `complete == false`
 * and `error` naming where; the extension records read before the stop are kept. The caller (cert_x509.hpp)
 * decides the decode status of the object.
 */
#pragma once

#include <sha256.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace yuzu::shared::cert {

// ---- the model basics every layer shares ----

/// Where a value's encoded bytes sit inside the object: `len` bytes at `off`.
struct Span {
    std::size_t off{0};
    std::size_t len{0};
    bool operator==(const Span&) const = default;
};

enum class FieldType : std::uint8_t { text, integer, time, oid, bytes, boolean };

[[nodiscard]] constexpr std::string_view field_type_name(FieldType t) noexcept {
    switch (t) {
    case FieldType::text: return "text";
    case FieldType::integer: return "int";
    case FieldType::time: return "time";
    case FieldType::oid: return "oid";
    case FieldType::bytes: return "bytes";
    case FieldType::boolean: return "bool";
    }
    return "text";
}

/// One decoded value under a stable dotted key. `span` is empty for a computed value.
struct Field {
    std::string key;
    FieldType type{FieldType::text};
    std::string value;
    std::optional<Span> span;
};

enum class DecodeStatus : std::uint8_t { ok, failed, skipped, unsupported, raw };

[[nodiscard]] constexpr std::string_view decode_status_name(DecodeStatus s) noexcept {
    switch (s) {
    case DecodeStatus::ok: return "ok";
    case DecodeStatus::failed: return "failed";
    case DecodeStatus::skipped: return "skipped";
    case DecodeStatus::unsupported: return "unsupported";
    case DecodeStatus::raw: return "raw";
    }
    return "failed";
}

/// One extension, in order. `value` is the content of its extnValue OCTET STRING.
struct ExtRecord {
    std::size_t order{0};
    std::string oid;
    bool critical{false};
    DecodeStatus decode{DecodeStatus::raw};
    Span value;
};

/// One attribute of a subject or issuer name, in order. `value` is UTF-8 text for a string type, else
/// `#` and the hex of the value's whole encoding. `span` is the content of the value.
struct NameAttr {
    std::string which; // "subject" or "issuer"
    std::size_t rdn{0};
    std::size_t attr{0};
    std::string oid;
    std::string string_type;
    std::string value;
    Span span;
};

/// One GeneralName of a subject (`which` "subject") or issuer ("issuer") alternative name.
struct San {
    std::string which;
    std::size_t index{0};
    std::string type; // dns email uri ip dir rid other x400 edi
    std::string value;
    Span span;
};

namespace der {

inline constexpr std::size_t kMaxDepth = 32;

/// The most records (fields, name attributes, alternative names and extension records, counted together) one
/// walk keeps. The input is bounded by the caller, but a record costs several times the bytes it came from (a
/// two-byte GeneralName is two heap-backed records), so the input alone does not bound the model. Past this
/// the walk stops with the note `walk_stopped:record_cap` and the object is still delivered with what was read.
inline constexpr std::size_t kMaxWalkRecords = 65536;

struct RecordBudget {
    std::size_t used = 0;
    bool capped = false;
    /// One record's room; false (and `capped`) once the budget is spent.
    [[nodiscard]] bool take() noexcept {
        if (used >= kMaxWalkRecords) {
            capped = true;
            return false;
        }
        ++used;
        return true;
    }
};

inline constexpr unsigned kUniversal = 0;
inline constexpr unsigned kContext = 2;

inline constexpr std::uint32_t kBoolean = 1, kInteger = 2, kBitString = 3, kOctetString = 4, kNull = 5,
                               kOid = 6, kUtf8 = 12, kSequence = 16, kSet = 17, kNumeric = 18,
                               kPrintable = 19, kT61 = 20, kVideotex = 21, kIa5 = 22, kUtcTime = 23,
                               kGenTime = 24, kGraphic = 25, kVisible = 26, kGeneral = 27,
                               kUniversalString = 28, kBmp = 30;

/// One tag-length-value. All offsets are into the buffer the reader was given.
struct Tlv {
    unsigned cls{0}; // 0 universal, 1 application, 2 context, 3 private
    bool constructed{false};
    std::uint32_t tag{0};
    std::size_t off{0}; // first octet of the header
    std::size_t content_off{0};
    std::size_t content_len{0};
    bool minimal{true}; // the length and the tag number are in their shortest form

    [[nodiscard]] std::size_t end() const noexcept { return content_off + content_len; }
    [[nodiscard]] Span content() const noexcept { return {content_off, content_len}; }
    [[nodiscard]] Span whole() const noexcept { return {off, end() - off}; }
    [[nodiscard]] bool is(unsigned c, std::uint32_t t) const noexcept { return cls == c && tag == t; }
    [[nodiscard]] bool is_universal(std::uint32_t t) const noexcept { return cls == kUniversal && tag == t; }
};

/// The tag and length of the TLV that starts at `off`, the header inside `limit` (and the buffer's end); the
/// content may run past `limit`. nullopt for a truncated header, an indefinite length, or a tag or length over
/// the supported size. Reads nothing outside [off, limit).
[[nodiscard]] inline std::optional<Tlv> read_header(std::span<const unsigned char> b, std::size_t off, std::size_t limit) {
    limit = (std::min)(limit, b.size());
    if (off >= limit)
        return std::nullopt;
    Tlv t;
    t.off = off;
    std::size_t p = off;
    const unsigned char id = b[p++];
    t.cls = static_cast<unsigned>(id >> 6);
    t.constructed = (id & 0x20u) != 0;
    std::uint32_t tag = id & 0x1fu;
    if (tag == 0x1fu) {
        tag = 0;
        for (int n = 0;; ++n) {
            if (p >= limit || n >= 3)
                return std::nullopt;
            const unsigned char c = b[p++];
            if (n == 0 && c == 0x80)
                return std::nullopt;
            tag = (tag << 7) | (c & 0x7fu);
            if ((c & 0x80u) == 0)
                break;
        }
        if (tag < 0x1fu)
            t.minimal = false;
    }
    t.tag = tag;
    if (p >= limit)
        return std::nullopt;
    const unsigned char l = b[p++];
    std::size_t len = 0;
    if (l < 0x80) {
        len = l;
    } else {
        const std::size_t n = l & 0x7fu;
        if (n == 0 || n > 4 || n > limit - p)
            return std::nullopt; // indefinite, or a length wider than four octets, or truncated
        for (std::size_t i = 0; i < n; ++i)
            len = (len << 8) | b[p + i];
        if (b[p] == 0 || len < 0x80)
            t.minimal = false;
        p += n;
    }
    t.content_off = p;
    t.content_len = len;
    return t;
}

/// The TLV that starts at `off`, with its end at or before `limit` (and the buffer's end). nullopt for a
/// truncated header, an indefinite length, a tag or length over the supported size, or a length that runs
/// past `limit`. Reads nothing outside [off, limit).
[[nodiscard]] inline std::optional<Tlv> read(std::span<const unsigned char> b, std::size_t off, std::size_t limit) {
    limit = (std::min)(limit, b.size());
    auto t = read_header(b, off, limit);
    if (!t || t->content_len > limit - t->content_off)
        return std::nullopt;
    return t;
}

/// Reads the TLVs of [off, end) one after another. A failed read stops it and sets `failed()`.
class Reader {
public:
    Reader(std::span<const unsigned char> b, std::size_t off, std::size_t end) noexcept
        : b_(b), pos_(off), end_((std::min)(end, b.size())) {}

    [[nodiscard]] static Reader children(std::span<const unsigned char> b, const Tlv& t) noexcept {
        return Reader(b, t.content_off, t.end());
    }
    [[nodiscard]] bool empty() const noexcept { return pos_ >= end_; }
    [[nodiscard]] bool failed() const noexcept { return failed_; }
    [[nodiscard]] std::size_t pos() const noexcept { return pos_; }

    [[nodiscard]] std::optional<Tlv> peek() {
        if (empty())
            return std::nullopt;
        auto t = read(b_, pos_, end_);
        if (!t)
            failed_ = true;
        return t;
    }
    std::optional<Tlv> next() {
        auto t = peek();
        if (t)
            pos_ = t->end();
        else
            pos_ = end_;
        return t;
    }
    /// The next TLV only when it is the one named; otherwise nothing is consumed.
    std::optional<Tlv> next_if(unsigned cls, std::uint32_t tag) {
        auto t = peek();
        if (!t || !t->is(cls, tag))
            return std::nullopt;
        pos_ = t->end();
        return t;
    }

private:
    std::span<const unsigned char> b_;
    std::size_t pos_;
    std::size_t end_;
    bool failed_{false};
};

struct Structure {
    bool ok{true};      // every TLV of the object reads, to the depth cap
    bool minimal{true}; // every length and tag number is in its shortest form
};

/// A structural pass over [off, end): every TLV is read, every constructed one is entered, the depth is
/// capped at kMaxDepth, and the enclosing end is never passed. Reads no content.
[[nodiscard]] inline Structure check_structure(std::span<const unsigned char> b, std::size_t off, std::size_t end,
                                               std::size_t depth = 0) {
    Structure s;
    if (depth > kMaxDepth) {
        s.ok = false;
        return s;
    }
    Reader r(b, off, end);
    while (!r.empty()) {
        const auto t = r.next();
        if (!t) {
            s.ok = false;
            return s;
        }
        s.minimal = s.minimal && t->minimal;
        if (t->constructed) {
            const Structure inner = check_structure(b, t->content_off, t->end(), depth + 1);
            s.ok = s.ok && inner.ok;
            s.minimal = s.minimal && inner.minimal;
            if (!s.ok)
                return s;
        }
    }
    return s;
}

/// The total length of the object that starts at byte 0, when its first TLV is a constructed universal
/// SEQUENCE with a definite length that fits: the framing of a certificate. nullopt otherwise.
[[nodiscard]] inline std::optional<std::size_t> frame_object(std::span<const unsigned char> b) {
    const auto t = read(b, 0, b.size());
    if (!t || !t->constructed || !t->is_universal(kSequence))
        return std::nullopt;
    return t->end();
}

// ---- small value decoders ----

[[nodiscard]] inline std::string hex(std::span<const unsigned char> b) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (const unsigned char c : b) {
        out += kDigits[c >> 4];
        out += kDigits[c & 0xFu];
    }
    return out;
}

[[nodiscard]] inline std::span<const unsigned char> content_of(std::span<const unsigned char> b, const Tlv& t) noexcept {
    return b.subspan(t.content_off, t.content_len);
}

/// The longest dotted OID text this reader produces; a longer OID is refused, so a row that names one is
/// bounded.
inline constexpr std::size_t kMaxOidChars = 256;

/// Dotted-decimal text of an OBJECT IDENTIFIER's content octets. The first sub-identifier must fit 64
/// bits, later arcs may be any length up to 24 octets, and the text may not exceed kMaxOidChars. nullopt
/// for an empty, truncated, non-minimal or over-long OID.
[[nodiscard]] inline std::optional<std::string> oid_to_string(std::span<const unsigned char> c) {
    if (c.empty() || (c.back() & 0x80u) != 0)
        return std::nullopt;
    std::string out;
    bool first = true;
    std::size_t i = 0;
    while (i < c.size()) {
        std::size_t groups = 0;
        const std::size_t start = i;
        if (c[i] == 0x80)
            return std::nullopt; // a leading 0x80 octet is not minimal
        while (i < c.size() && (c[i] & 0x80u) != 0) {
            ++i;
            ++groups;
        }
        ++i; // the last octet of the sub-identifier
        ++groups;
        if (groups > 24)
            return std::nullopt;
        if (first) {
            if (groups > 9)
                return std::nullopt;
            std::uint64_t v = 0;
            for (std::size_t k = start; k < i; ++k)
                v = (v << 7) | (c[k] & 0x7fu);
            const std::uint64_t arc0 = v < 40 ? 0 : (v < 80 ? 1 : 2);
            out = std::to_string(arc0) + "." + std::to_string(v - arc0 * 40);
            first = false;
            continue;
        }
        std::string dec = "0";
        for (std::size_t k = start; k < i; ++k) {
            unsigned carry = c[k] & 0x7fu;
            for (std::size_t d = dec.size(); d-- > 0;) {
                const unsigned v = static_cast<unsigned>(dec[d] - '0') * 128u + carry;
                dec[d] = static_cast<char>('0' + v % 10u);
                carry = v / 10u;
            }
            while (carry != 0) {
                dec.insert(dec.begin(), static_cast<char>('0' + carry % 10u));
                carry /= 10u;
            }
        }
        while (dec.size() > 1 && dec.front() == '0')
            dec.erase(dec.begin());
        out += "." + dec;
        if (out.size() > kMaxOidChars)
            return std::nullopt;
    }
    return out;
}

/// An INTEGER's value as an unsigned magnitude: its content without leading zero octets.
[[nodiscard]] inline std::span<const unsigned char> magnitude(std::span<const unsigned char> c) noexcept {
    std::size_t i = 0;
    while (i < c.size() && c[i] == 0)
        ++i;
    return c.subspan(i);
}

[[nodiscard]] inline std::size_t bit_length(std::span<const unsigned char> mag) noexcept {
    if (mag.empty())
        return 0;
    unsigned top = mag[0];
    std::size_t bits = 8;
    while ((top & 0x80u) == 0) {
        top <<= 1;
        --bits;
    }
    return (mag.size() - 1) * 8 + bits;
}

/// Uppercase hex of the magnitude with no leading zero digit pair; "0" for zero.
[[nodiscard]] inline std::string canonical_hex(std::span<const unsigned char> c) {
    const auto mag = magnitude(c);
    if (mag.empty())
        return "0";
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out;
    for (const unsigned char v : mag) {
        out += kDigits[v >> 4];
        out += kDigits[v & 0xFu];
    }
    if (out.size() > 1 && out.front() == '0')
        out.erase(out.begin()); // 0x05 is "5", not "05"
    return out;
}

/// A two's-complement INTEGER of at most eight octets.
[[nodiscard]] inline std::optional<std::int64_t> small_int(std::span<const unsigned char> c) noexcept {
    if (c.empty() || c.size() > 8)
        return std::nullopt;
    std::uint64_t v = (c[0] & 0x80u) != 0 ? ~std::uint64_t{0} : 0;
    for (const unsigned char byte : c)
        v = (v << 8) | byte;
    return static_cast<std::int64_t>(v);
}

struct Time {
    std::int64_t epoch{0};
    std::string rfc3339;
};

[[nodiscard]] inline std::int64_t days_from_civil(std::int64_t y, unsigned m, unsigned d) noexcept {
    y -= m <= 2;
    const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

/// RFC 3339 UTC text of a Unix time, whole seconds.
[[nodiscard]] inline std::string rfc3339_from_epoch(std::int64_t epoch) {
    std::int64_t days = epoch / 86400;
    std::int64_t secs = epoch % 86400;
    if (secs < 0) {
        secs += 86400;
        --days;
    }
    const std::int64_t z = days + 719468;
    const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const std::int64_t y = static_cast<std::int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    const std::int64_t year = y + (m <= 2);
    std::string out;
    const auto put = [&out](std::int64_t v, std::size_t width) { // zero-padded to `width`, a sign counting in it
        if (v < 0) {
            out += '-';
            v = -v;
            --width;
        }
        char digits[24];
        const auto n = static_cast<std::size_t>(std::to_chars(digits, digits + sizeof digits, v).ptr - digits);
        out.append(n < width ? width - n : 0, '0');
        out.append(digits, n);
    };
    put(year, 4);
    out += '-';
    put(m, 2);
    out += '-';
    put(d, 2);
    out += 'T';
    put(secs / 3600, 2);
    out += ':';
    put(secs % 3600 / 60, 2);
    out += ':';
    put(secs % 60, 2);
    out += 'Z';
    return out;
}

/// A UTCTime or GeneralizedTime in the DER form (`...Z`, seconds present). nullopt for any other spelling,
/// an impossible date or a leap second: the caller reports `unknown`, never a valid date.
[[nodiscard]] inline std::optional<Time> parse_time(std::uint32_t tag, std::span<const unsigned char> c) {
    const std::size_t digits = tag == kUtcTime ? 12 : 14;
    if ((tag != kUtcTime && tag != kGenTime) || c.size() != digits + 1 || c[digits] != 'Z')
        return std::nullopt;
    auto num = [&](std::size_t at, std::size_t n) -> std::optional<unsigned> {
        unsigned v = 0;
        for (std::size_t i = 0; i < n; ++i) {
            if (c[at + i] < '0' || c[at + i] > '9')
                return std::nullopt;
            v = v * 10 + (c[at + i] - '0');
        }
        return v;
    };
    std::int64_t year = 0;
    std::size_t at = 0;
    if (tag == kUtcTime) {
        const auto yy = num(0, 2);
        if (!yy)
            return std::nullopt;
        year = *yy < 50 ? 2000 + *yy : 1900 + *yy;
        at = 2;
    } else {
        const auto yyyy = num(0, 4);
        if (!yyyy)
            return std::nullopt;
        year = *yyyy;
        at = 4;
    }
    const auto mo = num(at, 2), d = num(at + 2, 2), h = num(at + 4, 2), mi = num(at + 6, 2), s = num(at + 8, 2);
    if (!mo || !d || !h || !mi || !s || *mo < 1 || *mo > 12 || *d < 1 || *h > 23 || *mi > 59 || *s > 59)
        return std::nullopt;
    static constexpr unsigned kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if (*d > kDays[*mo - 1] + (*mo == 2 && leap ? 1u : 0u))
        return std::nullopt;
    Time t;
    t.epoch = days_from_civil(year, *mo, *d) * 86400 + static_cast<std::int64_t>(*h) * 3600 +
              static_cast<std::int64_t>(*mi) * 60 + *s;
    t.rfc3339 = rfc3339_from_epoch(t.epoch);
    return t;
}

inline void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp < 0x80) {
        out += static_cast<char>(cp);
    } else if (cp < 0x800) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

[[nodiscard]] inline bool valid_utf8(std::span<const unsigned char> c) noexcept {
    std::size_t i = 0;
    while (i < c.size()) {
        const unsigned char b0 = c[i];
        std::size_t n = 0;
        std::uint32_t cp = 0;
        if (b0 < 0x80) {
            ++i;
            continue;
        }
        if (b0 >= 0xC2 && b0 <= 0xDF) {
            n = 1;
            cp = b0 & 0x1Fu;
        } else if (b0 >= 0xE0 && b0 <= 0xEF) {
            n = 2;
            cp = b0 & 0x0Fu;
        } else if (b0 >= 0xF0 && b0 <= 0xF4) {
            n = 3;
            cp = b0 & 0x07u;
        } else {
            return false;
        }
        if (n > c.size() - i - 1)
            return false;
        for (std::size_t k = 1; k <= n; ++k) {
            if ((c[i + k] & 0xC0u) != 0x80u)
                return false;
            cp = (cp << 6) | (c[i + k] & 0x3Fu);
        }
        if ((n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000) || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += n + 1;
    }
    return true;
}

/// UTF-8 text of a string value of the named universal tag; nullopt when the bytes are not valid for the
/// type (the caller then keeps the value as hex).
[[nodiscard]] inline std::optional<std::string> to_utf8(std::uint32_t tag, std::span<const unsigned char> c) {
    std::string out;
    switch (tag) {
    case kUtf8:
        if (!valid_utf8(c))
            return std::nullopt;
        return std::string(c.begin(), c.end());
    case kNumeric:
    case kPrintable:
    case kIa5:
    case kVisible:
        for (const unsigned char b : c) {
            if (b > 0x7F)
                return std::nullopt;
            out += static_cast<char>(b);
        }
        return out;
    case kT61:
    case kVideotex:
    case kGraphic:
    case kGeneral:
        for (const unsigned char b : c)
            append_utf8(out, b);
        return out;
    case kUniversalString:
        if (c.size() % 4 != 0)
            return std::nullopt;
        for (std::size_t i = 0; i < c.size(); i += 4) {
            const std::uint32_t cp = (std::uint32_t{c[i]} << 24) | (std::uint32_t{c[i + 1]} << 16) |
                                     (std::uint32_t{c[i + 2]} << 8) | c[i + 3];
            if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
                return std::nullopt;
            append_utf8(out, cp);
        }
        return out;
    case kBmp:
        if (c.size() % 2 != 0)
            return std::nullopt;
        for (std::size_t i = 0; i < c.size(); i += 2) {
            std::uint32_t cp = (std::uint32_t{c[i]} << 8) | c[i + 1];
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (i + 3 >= c.size())
                    return std::nullopt;
                const std::uint32_t lo = (std::uint32_t{c[i + 2]} << 8) | c[i + 3];
                if (lo < 0xDC00 || lo > 0xDFFF)
                    return std::nullopt;
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                i += 2;
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                return std::nullopt;
            }
            append_utf8(out, cp);
        }
        return out;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] inline bool is_string_tag(std::uint32_t tag) noexcept {
    switch (tag) {
    case kUtf8: case kNumeric: case kPrintable: case kT61: case kVideotex: case kIa5:
    case kGraphic: case kVisible: case kGeneral: case kUniversalString: case kBmp:
        return true;
    default:
        return false;
    }
}

[[nodiscard]] inline std::string string_type_name(const Tlv& t) {
    if (t.cls != kUniversal)
        return "tag" + std::to_string(t.tag);
    switch (t.tag) {
    case kUtf8: return "utf8";
    case kNumeric: return "numeric";
    case kPrintable: return "printable";
    case kT61: return "teletex";
    case kVideotex: return "videotex";
    case kIa5: return "ia5";
    case kGraphic: return "graphic";
    case kVisible: return "visible";
    case kGeneral: return "general";
    case kUniversalString: return "universal";
    case kBmp: return "bmp";
    default: return "tag" + std::to_string(t.tag);
    }
}

/// A value of a string type as text, or `#` and the hex of its content when it is not one or is not valid
/// for its type.
[[nodiscard]] inline std::string text_or_hex(std::span<const unsigned char> b, const Tlv& t) {
    if (t.cls == kUniversal && is_string_tag(t.tag))
        if (auto s = to_utf8(t.tag, content_of(b, t)))
            return *s;
    return "#" + hex(content_of(b, t));
}

/// RFC 5952 text of an IPv6 address, dotted text of an IPv4 one; a name-constraint pair (8 or 32 octets)
/// is `address/mask`. Any other length is `#` and hex.
[[nodiscard]] inline std::string ip_text(std::span<const unsigned char> c) {
    const auto v4 = [](std::span<const unsigned char> a) {
        return std::to_string(a[0]) + "." + std::to_string(a[1]) + "." + std::to_string(a[2]) + "." +
               std::to_string(a[3]);
    };
    const auto v6 = [](std::span<const unsigned char> a) {
        unsigned g[8];
        for (int i = 0; i < 8; ++i)
            g[i] = (static_cast<unsigned>(a[2 * i]) << 8) | a[2 * i + 1];
        int best = -1, best_len = 0;
        for (int i = 0; i < 8;) {
            if (g[i] != 0) {
                ++i;
                continue;
            }
            int j = i;
            while (j < 8 && g[j] == 0)
                ++j;
            if (j - i > best_len) {
                best = i;
                best_len = j - i;
            }
            i = j;
        }
        if (best_len < 2)
            best = -1;
        std::string out;
        for (int i = 0; i < 8; ++i) {
            if (i == best) {
                out += "::";
                i += best_len - 1;
                continue;
            }
            if (!out.empty() && out.back() != ':')
                out += ':';
            char buf[8];
            out.append(buf, static_cast<std::size_t>(std::to_chars(buf, buf + sizeof buf, g[i], 16).ptr - buf));
        }
        return out;
    };
    switch (c.size()) {
    case 4: return v4(c);
    case 16: return v6(c);
    case 8: return v4(c.first(4)) + "/" + v4(c.subspan(4));
    case 32: return v6(c.first(16)) + "/" + v6(c.subspan(16));
    default: return "#" + hex(c);
    }
}

// ---- names ----

/// RFC 4514 escaping of an attribute value already in UTF-8.
[[nodiscard]] inline std::string rfc4514_escape(std::string_view s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        const bool edge = (i == 0 && (c == ' ' || c == '#')) || (i + 1 == s.size() && c == ' ');
        if (c == '\0') {
            out += "\\00";
        } else if (edge || c == '"' || c == '+' || c == ',' || c == ';' || c == '<' || c == '>' || c == '\\') {
            out += '\\';
            out += c;
        } else {
            out += c;
        }
    }
    return out;
}

/// The nine attribute types RFC 4514 gives a short name; every other type is written as its dotted OID.
[[nodiscard]] inline std::string_view dn_short_name(std::string_view oid) noexcept {
    struct Entry {
        std::string_view oid, name;
    };
    static constexpr Entry kNames[] = {
        {"2.5.4.3", "CN"},  {"2.5.4.7", "L"},   {"2.5.4.8", "ST"},
        {"2.5.4.10", "O"},  {"2.5.4.11", "OU"}, {"2.5.4.6", "C"},
        {"2.5.4.9", "STREET"}, {"0.9.2342.19200300.100.1.25", "DC"}, {"0.9.2342.19200300.100.1.1", "UID"},
    };
    for (const auto& e : kNames)
        if (e.oid == oid)
            return e.name;
    return {};
}

/// Walks one Name (a SEQUENCE OF RDN) and renders it as RFC 4514 (RDNs last to first, multi-valued RDNs
/// joined by `+`, a type with no short name and every non-string value as `type=#hex-of-the-value`). When
/// `out` is given, appends one NameAttr per attribute in order. false when the structure does not read, or
/// when `budget` (the walk's record budget; nullptr is unbounded) has no room for another attribute.
[[nodiscard]] inline bool walk_name(std::span<const unsigned char> b, const Tlv& name, std::string_view which,
                                    std::vector<NameAttr>* out, std::string& dn, RecordBudget* budget = nullptr) {
    dn.clear();
    if (!name.is_universal(kSequence) || !name.constructed)
        return false;
    std::vector<std::string> rdns;
    Reader rr = Reader::children(b, name);
    std::size_t rdn_index = 0;
    while (!rr.empty()) {
        const auto rdn = rr.next();
        if (!rdn || !rdn->is_universal(kSet) || !rdn->constructed)
            return false;
        std::string rendered;
        Reader ar = Reader::children(b, *rdn);
        std::size_t attr_index = 0;
        while (!ar.empty()) {
            const auto atv = ar.next();
            if (!atv || !atv->is_universal(kSequence) || !atv->constructed)
                return false;
            Reader pr = Reader::children(b, *atv);
            const auto type = pr.next();
            const auto value = pr.next();
            if (!type || !value || !type->is_universal(kOid) || !pr.empty())
                return false;
            if (budget && !budget->take())
                return false;
            const auto oid = oid_to_string(content_of(b, *type));
            if (!oid)
                return false;
            const bool text = value->cls == kUniversal && is_string_tag(value->tag) &&
                              to_utf8(value->tag, content_of(b, *value)).has_value();
            const std::string plain = text ? *to_utf8(value->tag, content_of(b, *value))
                                           : "#" + hex(b.subspan(value->off, value->end() - value->off));
            if (out)
                out->push_back({std::string(which), rdn_index, attr_index, *oid, string_type_name(*value), plain,
                                value->content()});
            const std::string_view short_name = dn_short_name(*oid);
            if (!rendered.empty())
                rendered += '+';
            rendered += short_name.empty() ? *oid : std::string(short_name);
            rendered += '=';
            rendered += (text && !short_name.empty()) ? rfc4514_escape(plain)
                                                      : "#" + hex(b.subspan(value->off, value->end() - value->off));
            ++attr_index;
        }
        if (ar.failed())
            return false;
        rdns.push_back(std::move(rendered));
        ++rdn_index;
    }
    if (rr.failed())
        return false;
    for (std::size_t i = rdns.size(); i-- > 0;) {
        dn += rdns[i];
        if (i != 0)
            dn += ',';
    }
    return true;
}

// ---- algorithm and key tables ----

inline constexpr std::string_view kOidRsa = "1.2.840.113549.1.1.1";
inline constexpr std::string_view kOidRsaPss = "1.2.840.113549.1.1.10";
inline constexpr std::string_view kOidMgf1 = "1.2.840.113549.1.1.8";
inline constexpr std::string_view kOidSha1 = "1.3.14.3.2.26";
inline constexpr std::string_view kOidEc = "1.2.840.10045.2.1";
inline constexpr std::string_view kOidDsa = "1.2.840.10040.4.1";

/// One named elliptic curve: its OID, its name and the bit length of its group order (the key size).
struct CurveEntry {
    std::string_view oid, name;
    std::size_t order_bits;
};

/// The named curves of SEC 2 (secp, sect), ANSI X9.62 (prime, c2) and RFC 5639 (brainpool). ONE table gives a
/// curve its name and its size, so no weak curve has a name but no size. tests/unit/test_cert_x509_decode.cpp
/// checks every row against libcrypto's own order size (skipping a curve the linked build lacks), so a
/// hand-typed number cannot be wrong unseen.
inline constexpr CurveEntry kCurves[] = {
    {"1.2.840.10045.3.0.1", "c2pnb163v1", 163}, {"1.2.840.10045.3.0.2", "c2pnb163v2", 162},
    {"1.2.840.10045.3.0.3", "c2pnb163v3", 162}, {"1.2.840.10045.3.0.4", "c2pnb176v1", 161},
    {"1.2.840.10045.3.0.5", "c2tnb191v1", 191}, {"1.2.840.10045.3.0.6", "c2tnb191v2", 190},
    {"1.2.840.10045.3.0.7", "c2tnb191v3", 189}, {"1.2.840.10045.3.0.10", "c2pnb208w1", 193},
    {"1.2.840.10045.3.0.11", "c2tnb239v1", 238}, {"1.2.840.10045.3.0.12", "c2tnb239v2", 237},
    {"1.2.840.10045.3.0.13", "c2tnb239v3", 236}, {"1.2.840.10045.3.0.16", "c2pnb272w1", 257},
    {"1.2.840.10045.3.0.17", "c2pnb304w1", 289}, {"1.2.840.10045.3.0.18", "c2tnb359v1", 353},
    {"1.2.840.10045.3.0.19", "c2pnb368w1", 353}, {"1.2.840.10045.3.0.20", "c2tnb431r1", 418},
    {"1.2.840.10045.3.1.1", "prime192v1", 192}, {"1.2.840.10045.3.1.2", "prime192v2", 192},
    {"1.2.840.10045.3.1.3", "prime192v3", 192}, {"1.2.840.10045.3.1.4", "prime239v1", 239},
    {"1.2.840.10045.3.1.5", "prime239v2", 239}, {"1.2.840.10045.3.1.6", "prime239v3", 239},
    {"1.2.840.10045.3.1.7", "prime256v1", 256}, {"1.3.36.3.3.2.8.1.1.1", "brainpoolP160r1", 160},
    {"1.3.36.3.3.2.8.1.1.2", "brainpoolP160t1", 160}, {"1.3.36.3.3.2.8.1.1.3", "brainpoolP192r1", 192},
    {"1.3.36.3.3.2.8.1.1.4", "brainpoolP192t1", 192}, {"1.3.36.3.3.2.8.1.1.5", "brainpoolP224r1", 224},
    {"1.3.36.3.3.2.8.1.1.6", "brainpoolP224t1", 224}, {"1.3.36.3.3.2.8.1.1.7", "brainpoolP256r1", 256},
    {"1.3.36.3.3.2.8.1.1.8", "brainpoolP256t1", 256}, {"1.3.36.3.3.2.8.1.1.9", "brainpoolP320r1", 320},
    {"1.3.36.3.3.2.8.1.1.10", "brainpoolP320t1", 320}, {"1.3.36.3.3.2.8.1.1.11", "brainpoolP384r1", 384},
    {"1.3.36.3.3.2.8.1.1.12", "brainpoolP384t1", 384}, {"1.3.36.3.3.2.8.1.1.13", "brainpoolP512r1", 512},
    {"1.3.36.3.3.2.8.1.1.14", "brainpoolP512t1", 512}, {"1.3.132.0.1", "sect163k1", 163},
    {"1.3.132.0.2", "sect163r1", 162}, {"1.3.132.0.3", "sect239k1", 238}, {"1.3.132.0.4", "sect113r1", 113},
    {"1.3.132.0.5", "sect113r2", 113}, {"1.3.132.0.6", "secp112r1", 112}, {"1.3.132.0.7", "secp112r2", 110},
    {"1.3.132.0.8", "secp160r1", 161}, {"1.3.132.0.9", "secp160k1", 161}, {"1.3.132.0.10", "secp256k1", 256},
    {"1.3.132.0.15", "sect163r2", 163}, {"1.3.132.0.16", "sect283k1", 281}, {"1.3.132.0.17", "sect283r1", 282},
    {"1.3.132.0.22", "sect131r1", 131}, {"1.3.132.0.23", "sect131r2", 131}, {"1.3.132.0.24", "sect193r1", 193},
    {"1.3.132.0.25", "sect193r2", 193}, {"1.3.132.0.26", "sect233k1", 232}, {"1.3.132.0.27", "sect233r1", 233},
    {"1.3.132.0.28", "secp128r1", 128}, {"1.3.132.0.29", "secp128r2", 126}, {"1.3.132.0.30", "secp160r2", 161},
    {"1.3.132.0.31", "secp192k1", 192}, {"1.3.132.0.32", "secp224k1", 225}, {"1.3.132.0.33", "secp224r1", 224},
    {"1.3.132.0.34", "secp384r1", 384}, {"1.3.132.0.35", "secp521r1", 521}, {"1.3.132.0.36", "sect409k1", 407},
    {"1.3.132.0.37", "sect409r1", 409}, {"1.3.132.0.38", "sect571k1", 570}, {"1.3.132.0.39", "sect571r1", 570},
};

/// A name for an algorithm, hash or curve OID from a fixed table (so a name is the same on every OS leg
/// whatever library is linked), or the dotted OID itself when the table does not know it.
[[nodiscard]] inline std::string oid_name(std::string_view oid) {
    struct Entry {
        std::string_view oid, name;
    };
    static constexpr Entry kNames[] = {
        {"1.2.840.113549.1.1.1", "rsaEncryption"},
        {"1.2.840.113549.1.1.4", "md5WithRSAEncryption"},
        {"1.2.840.113549.1.1.5", "sha1WithRSAEncryption"},
        {"1.2.840.113549.1.1.10", "rsassaPss"},
        {"1.2.840.113549.1.1.11", "sha256WithRSAEncryption"},
        {"1.2.840.113549.1.1.12", "sha384WithRSAEncryption"},
        {"1.2.840.113549.1.1.13", "sha512WithRSAEncryption"},
        {"1.2.840.113549.1.1.14", "sha224WithRSAEncryption"},
        {"1.2.840.10045.2.1", "ecPublicKey"},
        {"1.2.840.10045.4.1", "ecdsa-with-SHA1"},
        {"1.2.840.10045.4.3.1", "ecdsa-with-SHA224"},
        {"1.2.840.10045.4.3.2", "ecdsa-with-SHA256"},
        {"1.2.840.10045.4.3.3", "ecdsa-with-SHA384"},
        {"1.2.840.10045.4.3.4", "ecdsa-with-SHA512"},
        {"1.2.840.10040.4.1", "dsa"},
        {"1.2.840.10040.4.3", "dsa-with-SHA1"},
        {"2.16.840.1.101.3.4.3.1", "dsa-with-SHA224"},
        {"2.16.840.1.101.3.4.3.2", "dsa-with-SHA256"},
        {"1.2.840.10046.2.1", "dhPublicNumber"},
        {"1.3.101.110", "X25519"},
        {"1.3.101.111", "X448"},
        {"1.3.101.112", "Ed25519"},
        {"1.3.101.113", "Ed448"},
        {"2.16.840.1.101.3.4.3.17", "ML-DSA-44"},
        {"2.16.840.1.101.3.4.3.18", "ML-DSA-65"},
        {"2.16.840.1.101.3.4.3.19", "ML-DSA-87"},
        {"1.3.14.3.2.26", "sha1"},
        {"2.16.840.1.101.3.4.2.4", "sha224"},
        {"2.16.840.1.101.3.4.2.1", "sha256"},
        {"2.16.840.1.101.3.4.2.2", "sha384"},
        {"2.16.840.1.101.3.4.2.3", "sha512"},
    };
    for (const auto& e : kNames)
        if (e.oid == oid)
            return std::string(e.name);
    for (const auto& e : kCurves)
        if (e.oid == oid)
            return std::string(e.name);
    return std::string(oid);
}

/// The bit length of a named curve's group order; 0 for a curve this table does not know.
[[nodiscard]] inline std::size_t curve_order_bits(std::string_view oid) noexcept {
    for (const auto& e : kCurves)
        if (e.oid == oid)
            return e.order_bits;
    return 0;
}

/// The key size of a keys whose size depends on the algorithm alone (RFC 8032, RFC 7748).
[[nodiscard]] inline std::size_t fixed_key_bits(std::string_view oid) noexcept {
    if (oid == "1.3.101.112") return 256; // Ed25519
    if (oid == "1.3.101.113") return 456; // Ed448
    if (oid == "1.3.101.110") return 255; // X25519
    if (oid == "1.3.101.111") return 448; // X448
    return 0;
}

} // namespace der

namespace detail {

namespace d = ::yuzu::shared::cert::der;

/// Accumulates the fields and alternative names of one walk.
struct Builder {
    std::span<const unsigned char> b;
    std::vector<Field>* fields{nullptr};
    std::vector<San>* sans{nullptr};
    d::RecordBudget budget; ///< shared by every record of the walk; a spent budget makes add() a no-op

    void add(std::string key, FieldType t, std::string value, std::optional<Span> sp = std::nullopt) {
        if (!budget.take())
            return;
        fields->push_back({std::move(key), t, std::move(value), sp});
    }
    void add_content(std::string key, FieldType t, std::string value, const d::Tlv& tlv) {
        add(std::move(key), t, std::move(value), tlv.content());
    }
    void add_oid(std::string key, const d::Tlv& tlv) {
        if (auto o = d::oid_to_string(d::content_of(b, tlv)))
            add_content(std::move(key), FieldType::oid, std::move(*o), tlv);
    }
};

/// A TLV that is the whole of [off, end).
[[nodiscard]] inline std::optional<d::Tlv> whole_tlv(std::span<const unsigned char> b, std::size_t off, std::size_t end) {
    auto t = d::read(b, off, end);
    if (!t || t->end() != end)
        return std::nullopt;
    return t;
}

/// A constructed universal SEQUENCE.
[[nodiscard]] inline bool is_sequence(const std::optional<d::Tlv>& t) noexcept {
    return t && t->is_universal(d::kSequence) && t->constructed;
}

struct GName {
    std::string type;
    std::string value;
    Span span;
};

/// One GeneralName: a context-tagged TLV. nullopt when it is not one.
[[nodiscard]] inline std::optional<GName> general_name(std::span<const unsigned char> b, const d::Tlv& t) {
    if (t.cls != d::kContext)
        return std::nullopt;
    GName g;
    g.span = t.content();
    const auto c = d::content_of(b, t);
    const auto ia5 = [&]() {
        return d::valid_utf8(c) ? std::string(c.begin(), c.end()) : "#" + d::hex(c);
    };
    switch (t.tag) {
    case 0: { // otherName: SEQUENCE { OID, [0] EXPLICIT ANY } (implicitly tagged, so these are its children)
        g.type = "other";
        d::Reader r = d::Reader::children(b, t);
        const auto oid = r.next();
        const auto wrap = r.next();
        if (!oid || !wrap || !oid->is_universal(d::kOid) || !wrap->is(d::kContext, 0) || !wrap->constructed)
            return std::nullopt;
        const auto o = d::oid_to_string(d::content_of(b, *oid));
        d::Reader ir = d::Reader::children(b, *wrap);
        const auto inner = ir.next();
        if (!o || !inner)
            return std::nullopt;
        g.value = *o + "=" + (inner->cls == d::kUniversal && d::is_string_tag(inner->tag)
                                  ? d::text_or_hex(b, *inner)
                                  : "#" + d::hex(b.subspan(inner->off, inner->end() - inner->off)));
        break;
    }
    case 1: g.type = "email"; g.value = ia5(); break;
    case 2: g.type = "dns"; g.value = ia5(); break;
    case 3: g.type = "x400"; g.value = "#" + d::hex(c); break;
    case 4: { // directoryName: EXPLICIT Name
        g.type = "dir";
        const auto name = whole_tlv(b, t.content_off, t.end());
        if (!name || !d::walk_name(b, *name, "", nullptr, g.value))
            return std::nullopt;
        break;
    }
    case 5: g.type = "edi"; g.value = "#" + d::hex(c); break;
    case 6: g.type = "uri"; g.value = ia5(); break;
    case 7: g.type = "ip"; g.value = d::ip_text(c); break;
    case 8: {
        g.type = "rid";
        const auto o = d::oid_to_string(c);
        if (!o)
            return std::nullopt;
        g.value = *o;
        break;
    }
    default: g.type = "tag" + std::to_string(t.tag); g.value = "#" + d::hex(c); break;
    }
    return g;
}

/// The children of `seq` (or of an implicitly tagged GeneralNames) as GeneralNames. `san_which` empty
/// records fields only; a name is a `san` row when it is not.
[[nodiscard]] inline bool general_names(Builder& bd, const d::Tlv& seq, std::string_view san_which,
                                        std::string_view key) {
    d::Reader r = d::Reader::children(bd.b, seq);
    std::size_t index = 0;
    while (!r.empty()) {
        const auto t = r.next();
        if (!t)
            return false;
        const auto g = general_name(bd.b, *t);
        if (!g)
            return false;
        if (!san_which.empty() && bd.sans) {
            if (!bd.budget.take())
                return false;
            bd.sans->push_back({std::string(san_which), index, g->type, g->value, g->span});
        }
        if (!key.empty())
            bd.add(std::string(key), FieldType::text, g->value, g->span);
        ++index;
    }
    return !r.failed();
}

[[nodiscard]] inline bool bit_set(std::span<const unsigned char> c, std::size_t i) noexcept {
    if (c.size() < 2)
        return false;
    const std::size_t total = (c.size() - 1) * 8 - (c[0] & 7u);
    return i < total && (c[1 + i / 8] & (0x80u >> (i % 8))) != 0;
}

/// The bits of a primitive bit-string-shaped value (whatever its tag): its content without the leading
/// unused-bits octet, which must be at most 7. nullopt for an empty or constructed value.
[[nodiscard]] inline std::optional<Span> bit_string_content(std::span<const unsigned char> b, const d::Tlv& t) {
    if (t.constructed || t.content_len == 0 || b[t.content_off] > 7)
        return std::nullopt;
    return Span{t.content_off + 1, t.content_len - 1};
}

[[nodiscard]] inline std::optional<Span> bit_string_bits(std::span<const unsigned char> b, const d::Tlv& t) {
    return t.is_universal(d::kBitString) ? bit_string_content(b, t) : std::nullopt;
}

/// An AlgorithmIdentifier: an OID and optional parameters.
struct AlgId {
    d::Tlv oid_tlv;
    std::string oid;
    std::optional<d::Tlv> params;
};

[[nodiscard]] inline std::optional<AlgId> read_algid(std::span<const unsigned char> b, const d::Tlv& seq) {
    if (!seq.is_universal(d::kSequence) || !seq.constructed)
        return std::nullopt;
    d::Reader r = d::Reader::children(b, seq);
    const auto oid = r.next();
    if (!oid || !oid->is_universal(d::kOid))
        return std::nullopt;
    AlgId a;
    a.oid_tlv = *oid;
    const auto o = d::oid_to_string(d::content_of(b, *oid));
    if (!o)
        return std::nullopt;
    a.oid = *o;
    if (!r.empty()) {
        a.params = r.next();
        if (!a.params || !r.empty())
            return std::nullopt;
    }
    return a;
}

/// RSASSA-PSS parameters (RFC 4055) as typed fields: hash, mask function, mask hash, salt length and
/// trailer, with the RFC's defaults for what is absent (a default carries no span).
inline void pss_fields(Builder& bd, const std::optional<d::Tlv>& params, const std::string& prefix) {
    std::string hash{d::kOidSha1}, mgf_hash{d::kOidSha1}, mgf{d::kOidMgf1};
    std::optional<Span> hash_sp, mgf_sp, mgf_hash_sp, salt_sp, trailer_sp;
    std::int64_t salt = 20, trailer = 1;
    if (params && params->is_universal(d::kSequence) && params->constructed) {
        d::Reader r = d::Reader::children(bd.b, *params);
        while (!r.empty()) {
            const auto t = r.next();
            if (!t || !t->constructed)
                break;
            d::Reader ir = d::Reader::children(bd.b, *t);
            const auto first = ir.next();
            if (!first)
                continue;
            if (t->is(d::kContext, 0)) {
                if (const auto a = read_algid(bd.b, *first)) {
                    hash = a->oid;
                    hash_sp = a->oid_tlv.content();
                }
            } else if (t->is(d::kContext, 1)) {
                if (const auto a = read_algid(bd.b, *first)) {
                    mgf = a->oid;
                    mgf_sp = a->oid_tlv.content();
                    if (a->params)
                        if (const auto h = read_algid(bd.b, *a->params)) {
                            mgf_hash = h->oid;
                            mgf_hash_sp = h->oid_tlv.content();
                        }
                }
            } else if (t->is(d::kContext, 2)) {
                if (const auto v = d::small_int(d::content_of(bd.b, *first))) {
                    salt = *v;
                    salt_sp = first->content();
                }
            } else if (t->is(d::kContext, 3)) {
                if (const auto v = d::small_int(d::content_of(bd.b, *first))) {
                    trailer = *v;
                    trailer_sp = first->content();
                }
            }
        }
    }
    bd.add(prefix + ".pss.hash", FieldType::oid, hash, hash_sp);
    bd.add(prefix + ".pss.mgf", FieldType::oid, mgf, mgf_sp);
    bd.add(prefix + ".pss.mgf_hash", FieldType::oid, mgf_hash, mgf_hash_sp);
    bd.add(prefix + ".pss.salt_length", FieldType::integer, std::to_string(salt), salt_sp);
    bd.add(prefix + ".pss.trailer", FieldType::integer, std::to_string(trailer), trailer_sp);
}

/// `oid_key` (the OID), `params_key` (the parameters' whole encoding) and, for RSASSA-PSS, the typed
/// parameter fields under `pss_prefix`.
inline void algid_fields(Builder& bd, const AlgId& a, const std::string& oid_key, const std::string& params_key,
                         const std::string& pss_prefix) {
    bd.add(oid_key, FieldType::oid, a.oid, a.oid_tlv.content());
    if (a.params)
        bd.add(params_key, FieldType::bytes, d::hex(bd.b.subspan(a.params->off, a.params->end() - a.params->off)),
               a.params->whole());
    if (a.oid == d::kOidRsaPss)
        pss_fields(bd, a.params, pss_prefix);
}

// ---- typed extension decoders ----

inline constexpr std::string_view kExtBasicConstraints = "2.5.29.19", kExtKeyUsage = "2.5.29.15",
    kExtEku = "2.5.29.37", kExtSan = "2.5.29.17", kExtIan = "2.5.29.18", kExtSki = "2.5.29.14",
    kExtAki = "2.5.29.35", kExtCdp = "2.5.29.31", kExtFreshest = "2.5.29.46",
    kExtAia = "1.3.6.1.5.5.7.1.1", kExtSia = "1.3.6.1.5.5.7.1.11", kExtPolicies = "2.5.29.32",
    kExtPolicyMappings = "2.5.29.33", kExtPolicyConstraints = "2.5.29.36", kExtInhibitAny = "2.5.29.54",
    kExtNameConstraints = "2.5.29.30", kExtPkup = "2.5.29.16", kExtTlsFeature = "1.3.6.1.5.5.7.1.24",
    kExtSubjectDirAttrs = "2.5.29.9", kExtQc = "1.3.6.1.5.5.7.1.3", kExtMsTemplateV1 = "1.3.6.1.4.1.311.20.2",
    kExtMsTemplateV2 = "1.3.6.1.4.1.311.21.7", kExtMsAppPolicies = "1.3.6.1.4.1.311.21.10",
    kExtMsCaVersion = "1.3.6.1.4.1.311.21.1", kExtMsSid = "1.3.6.1.4.1.311.25.2",
    kExtNsType = "2.16.840.1.113730.1.1", kExtNsComment = "2.16.840.1.113730.1.13",
    kExtCtPoison = "1.3.6.1.4.1.11129.2.4.3", kExtSctList = "1.3.6.1.4.1.11129.2.4.2";

inline constexpr std::array<std::string_view, 9> kKeyUsageNames = {
    "digital_signature", "non_repudiation", "key_encipherment", "data_encipherment", "key_agreement",
    "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"};

inline constexpr std::array<std::string_view, 8> kNetscapeTypeNames = {
    "ssl_client", "ssl_server", "smime", "object_signing", "reserved", "ssl_ca", "smime_ca", "object_signing_ca"};

[[nodiscard]] inline std::optional<d::Tlv> expect_seq(std::span<const unsigned char> b, std::size_t off, std::size_t end) {
    auto t = whole_tlv(b, off, end);
    if (!t || !t->is_universal(d::kSequence) || !t->constructed)
        return std::nullopt;
    return t;
}

[[nodiscard]] inline bool dec_basic_constraints(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    bool ca = false;
    std::optional<Span> ca_sp;
    if (const auto t = r.next_if(d::kUniversal, d::kBoolean)) {
        if (t->content_len != 1)
            return false;
        ca = bd.b[t->content_off] != 0;
        ca_sp = t->content();
    }
    bd.add("x509.ext.basic_constraints.ca", FieldType::boolean, ca ? "true" : "false", ca_sp);
    if (const auto t = r.next_if(d::kUniversal, d::kInteger)) {
        const auto v = d::small_int(d::content_of(bd.b, *t));
        if (!v || *v < 0)
            return false;
        bd.add_content("x509.ext.basic_constraints.path_len", FieldType::integer, std::to_string(*v), *t);
    }
    return r.empty() && !r.failed();
}

[[nodiscard]] inline bool dec_bit_names(Builder& bd, std::size_t off, std::size_t end, std::string_view key,
                                        std::span<const std::string_view> names) {
    const auto t = whole_tlv(bd.b, off, end);
    if (!t || !bit_string_bits(bd.b, *t))
        return false;
    const auto c = d::content_of(bd.b, *t);
    for (std::size_t i = 0; i < names.size(); ++i)
        if (bit_set(c, i))
            bd.add_content(std::string(key), FieldType::text, std::string(names[i]), *t);
    return true;
}

[[nodiscard]] inline bool dec_oid_sequence(Builder& bd, std::size_t off, std::size_t end, std::string_view key) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto t = r.next();
        if (!t || !t->is_universal(d::kOid) || !d::oid_to_string(d::content_of(bd.b, *t)))
            return false;
        bd.add_oid(std::string(key), *t);
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_octets(Builder& bd, std::size_t off, std::size_t end, std::string_view key) {
    const auto t = whole_tlv(bd.b, off, end);
    if (!t || !t->is_universal(d::kOctetString) || t->constructed)
        return false;
    bd.add_content(std::string(key), FieldType::bytes, d::hex(d::content_of(bd.b, *t)), *t);
    return true;
}

[[nodiscard]] inline bool dec_aki(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto t = r.next();
        if (!t || t->cls != d::kContext)
            return false;
        if (t->tag == 0 && !t->constructed)
            bd.add_content("x509.ext.aki.key_id", FieldType::bytes, d::hex(d::content_of(bd.b, *t)), *t);
        else if (t->tag == 1 && t->constructed) {
            if (!general_names(bd, *t, "", "x509.ext.aki.issuer"))
                return false;
        } else if (t->tag == 2 && !t->constructed)
            bd.add_content("x509.ext.aki.serial", FieldType::text, d::canonical_hex(d::content_of(bd.b, *t)), *t);
        else
            return false;
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_cdp(Builder& bd, std::size_t off, std::size_t end, const std::string& prefix) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader dps = d::Reader::children(bd.b, *seq);
    while (!dps.empty()) {
        const auto dp = dps.next();
        if (!dp || !dp->is_universal(d::kSequence) || !dp->constructed)
            return false;
        d::Reader r = d::Reader::children(bd.b, *dp);
        while (!r.empty()) {
            const auto t = r.next();
            if (!t || t->cls != d::kContext)
                return false;
            if (t->tag == 0 && t->constructed) { // distributionPoint: [0] fullName | [1] nameRelativeToCRLIssuer
                d::Reader ir = d::Reader::children(bd.b, *t);
                const auto name = ir.next();
                if (!name || name->cls != d::kContext || !name->constructed)
                    return false;
                if (name->tag == 0) {
                    if (!general_names(bd, *name, "", prefix + ".name"))
                        return false;
                } else if (name->tag == 1) {
                    std::string rendered;
                    d::Reader ar = d::Reader::children(bd.b, *name);
                    while (!ar.empty()) {
                        const auto atv = ar.next();
                        if (!atv || !atv->is_universal(d::kSequence) || !atv->constructed)
                            return false;
                        d::Reader pr = d::Reader::children(bd.b, *atv);
                        const auto type = pr.next();
                        const auto value = pr.next();
                        const auto oid = type ? d::oid_to_string(d::content_of(bd.b, *type)) : std::nullopt;
                        if (!oid || !value)
                            return false;
                        if (!rendered.empty())
                            rendered += '+';
                        rendered += *oid + "=" + d::text_or_hex(bd.b, *value);
                    }
                    bd.add_content(prefix + ".relative_name", FieldType::text, rendered, *name);
                } else {
                    return false;
                }
            } else if (t->tag == 1 && !t->constructed) {
                bd.add_content(prefix + ".reasons", FieldType::bytes, d::hex(d::content_of(bd.b, *t)), *t);
            } else if (t->tag == 2 && t->constructed) {
                if (!general_names(bd, *t, "", prefix + ".crl_issuer"))
                    return false;
            } else {
                return false;
            }
        }
        if (r.failed())
            return false;
    }
    return !dps.failed();
}

[[nodiscard]] inline bool dec_access(Builder& bd, std::size_t off, std::size_t end, bool subject) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    const std::string base = subject ? "x509.ext.sia." : "x509.ext.aia.";
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto ad = r.next();
        if (!ad || !ad->is_universal(d::kSequence) || !ad->constructed)
            return false;
        d::Reader ir = d::Reader::children(bd.b, *ad);
        const auto method = ir.next();
        const auto loc = ir.next();
        if (!method || !loc || !ir.empty() || !method->is_universal(d::kOid))
            return false;
        const auto oid = d::oid_to_string(d::content_of(bd.b, *method));
        const auto g = general_name(bd.b, *loc);
        if (!oid || !g)
            return false;
        std::string name = *oid;
        if (*oid == "1.3.6.1.5.5.7.48.1") name = "ocsp";
        else if (*oid == "1.3.6.1.5.5.7.48.2") name = "ca_issuers";
        else if (*oid == "1.3.6.1.5.5.7.48.3") name = "time_stamping";
        else if (*oid == "1.3.6.1.5.5.7.48.5") name = "ca_repository";
        bd.add(base + name, FieldType::text, g->value, g->span);
    }
    return !r.failed();
}

[[nodiscard]] inline bool display_text(Builder& bd, const d::Tlv& t, std::string_view key) {
    if (t.cls != d::kUniversal || !d::is_string_tag(t.tag))
        return false;
    const auto s = d::to_utf8(t.tag, d::content_of(bd.b, t));
    if (!s)
        return false;
    bd.add_content(std::string(key), FieldType::text, *s, t);
    return true;
}

[[nodiscard]] inline bool dec_policies(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader pis = d::Reader::children(bd.b, *seq);
    while (!pis.empty()) {
        const auto pi = pis.next();
        if (!pi || !pi->is_universal(d::kSequence) || !pi->constructed)
            return false;
        d::Reader r = d::Reader::children(bd.b, *pi);
        const auto id = r.next();
        if (!id || !id->is_universal(d::kOid) || !d::oid_to_string(d::content_of(bd.b, *id)))
            return false;
        bd.add_oid("x509.ext.policy", *id);
        const auto quals = r.next();
        if (!quals)
            continue;
        if (!quals->is_universal(d::kSequence) || !quals->constructed)
            return false;
        d::Reader qr = d::Reader::children(bd.b, *quals);
        while (!qr.empty()) {
            const auto q = qr.next();
            if (!q || !q->is_universal(d::kSequence) || !q->constructed)
                return false;
            d::Reader qi = d::Reader::children(bd.b, *q);
            const auto qid = qi.next();
            const auto info = qi.next();
            const auto qoid = qid ? d::oid_to_string(d::content_of(bd.b, *qid)) : std::nullopt;
            if (!qoid)
                return false;
            if (*qoid == "1.3.6.1.5.5.7.2.1" && info && info->is_universal(d::kIa5)) {
                (void)display_text(bd, *info, "x509.ext.policy.cps");
            } else if (*qoid == "1.3.6.1.5.5.7.2.2" && info && info->is_universal(d::kSequence)) {
                d::Reader un = d::Reader::children(bd.b, *info);
                while (!un.empty()) {
                    const auto part = un.next();
                    if (!part)
                        return false;
                    if (part->is_universal(d::kSequence)) { // NoticeReference { organization, noticeNumbers }
                        d::Reader nr = d::Reader::children(bd.b, *part);
                        if (const auto org = nr.next())
                            (void)display_text(bd, *org, "x509.ext.policy.notice_org");
                    } else {
                        (void)display_text(bd, *part, "x509.ext.policy.notice_text");
                    }
                }
            } else {
                bd.add_oid("x509.ext.policy.qualifier", *qid);
            }
        }
    }
    return !pis.failed();
}

[[nodiscard]] inline bool dec_policy_mappings(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto m = r.next();
        if (!m || !m->is_universal(d::kSequence) || !m->constructed)
            return false;
        d::Reader ir = d::Reader::children(bd.b, *m);
        const auto a = ir.next();
        const auto s = ir.next();
        if (!a || !s || !ir.empty() || !a->is_universal(d::kOid) || !s->is_universal(d::kOid) ||
            !d::oid_to_string(d::content_of(bd.b, *a)) || !d::oid_to_string(d::content_of(bd.b, *s)))
            return false;
        bd.add_oid("x509.ext.policy_mapping.issuer_domain", *a);
        bd.add_oid("x509.ext.policy_mapping.subject_domain", *s);
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_policy_constraints(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto t = r.next();
        if (!t || t->cls != d::kContext || t->constructed || t->tag > 1)
            return false;
        const auto v = d::small_int(d::content_of(bd.b, *t));
        if (!v)
            return false;
        bd.add_content(t->tag == 0 ? "x509.ext.policy_constraints.require_explicit"
                                   : "x509.ext.policy_constraints.inhibit_mapping",
                       FieldType::integer, std::to_string(*v), *t);
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_integer(Builder& bd, std::size_t off, std::size_t end, std::string_view key) {
    const auto t = whole_tlv(bd.b, off, end);
    if (!t || !t->is_universal(d::kInteger))
        return false;
    const auto v = d::small_int(d::content_of(bd.b, *t));
    if (!v)
        return false;
    bd.add_content(std::string(key), FieldType::integer, std::to_string(*v), *t);
    return true;
}

[[nodiscard]] inline bool dec_name_constraints(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto set = r.next();
        if (!set || set->cls != d::kContext || !set->constructed || set->tag > 1)
            return false;
        const std::string key = set->tag == 0 ? "x509.ext.name_constraints.permitted" : "x509.ext.name_constraints.excluded";
        d::Reader sr = d::Reader::children(bd.b, *set);
        while (!sr.empty()) {
            const auto subtree = sr.next();
            if (!subtree || !subtree->is_universal(d::kSequence) || !subtree->constructed)
                return false;
            d::Reader ir = d::Reader::children(bd.b, *subtree);
            const auto base = ir.next();
            const auto g = base ? general_name(bd.b, *base) : std::nullopt;
            if (!g)
                return false;
            bd.add(key, FieldType::text, g->value, g->span);
        }
        if (sr.failed())
            return false;
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_pkup(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto t = r.next();
        if (!t || t->cls != d::kContext || t->constructed || t->tag > 1)
            return false;
        const auto tm = d::parse_time(d::kGenTime, d::content_of(bd.b, *t));
        bd.add_content(t->tag == 0 ? "x509.ext.pkup.not_before" : "x509.ext.pkup.not_after",
                       tm ? FieldType::time : FieldType::text, tm ? tm->rfc3339 : "unknown", *t);
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_tls_feature(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto t = r.next();
        const auto v = t && t->is_universal(d::kInteger) ? d::small_int(d::content_of(bd.b, *t)) : std::nullopt;
        if (!v)
            return false;
        bd.add_content("x509.ext.tls_feature", FieldType::integer, std::to_string(*v), *t);
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_subject_dir_attrs(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto attr = r.next();
        if (!attr || !attr->is_universal(d::kSequence) || !attr->constructed)
            return false;
        d::Reader ir = d::Reader::children(bd.b, *attr);
        const auto type = ir.next();
        const auto set = ir.next();
        const auto oid = type ? d::oid_to_string(d::content_of(bd.b, *type)) : std::nullopt;
        if (!oid || !set || !set->is_universal(d::kSet) || !set->constructed)
            return false;
        d::Reader vr = d::Reader::children(bd.b, *set);
        while (!vr.empty()) {
            const auto v = vr.next();
            if (!v)
                return false;
            bd.add_content("x509.ext.subject_dir_attr", FieldType::text,
                           *oid + "=" + (v->cls == d::kUniversal && d::is_string_tag(v->tag)
                                             ? d::text_or_hex(bd.b, *v)
                                             : "#" + d::hex(bd.b.subspan(v->off, v->end() - v->off))),
                           *v);
        }
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_qc(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    while (!r.empty()) {
        const auto st = r.next();
        if (!st || !st->is_universal(d::kSequence) || !st->constructed)
            return false;
        d::Reader ir = d::Reader::children(bd.b, *st);
        const auto id = ir.next();
        const auto oid = id && id->is_universal(d::kOid) ? d::oid_to_string(d::content_of(bd.b, *id)) : std::nullopt;
        if (!oid)
            return false;
        bd.add_oid("x509.ext.qc.statement", *id);
        const auto info = ir.next();
        if (!info)
            continue;
        if (*oid == "0.4.0.1862.1.6" && info->is_universal(d::kSequence)) { // QcType
            d::Reader tr = d::Reader::children(bd.b, *info);
            while (!tr.empty()) {
                const auto t = tr.next();
                if (!t || !t->is_universal(d::kOid))
                    return false;
                bd.add_oid("x509.ext.qc.type", *t);
            }
        } else if (*oid == "0.4.0.1862.1.5" && info->is_universal(d::kSequence)) { // QcPDS
            d::Reader pr = d::Reader::children(bd.b, *info);
            while (!pr.empty()) {
                const auto loc = pr.next();
                if (!loc || !loc->is_universal(d::kSequence))
                    return false;
                d::Reader lr = d::Reader::children(bd.b, *loc);
                if (const auto url = lr.next())
                    (void)display_text(bd, *url, "x509.ext.qc.pds_url");
                if (const auto lang = lr.next())
                    (void)display_text(bd, *lang, "x509.ext.qc.pds_language");
            }
        } else if (*oid == "0.4.0.1862.1.3" && info->is_universal(d::kInteger)) { // retention period
            if (const auto v = d::small_int(d::content_of(bd.b, *info)))
                bd.add_content("x509.ext.qc.retention_years", FieldType::integer, std::to_string(*v), *info);
        }
    }
    return !r.failed();
}

[[nodiscard]] inline bool dec_ms_template_v2(Builder& bd, std::size_t off, std::size_t end) {
    const auto seq = expect_seq(bd.b, off, end);
    if (!seq)
        return false;
    d::Reader r = d::Reader::children(bd.b, *seq);
    const auto id = r.next();
    if (!id || !id->is_universal(d::kOid) || !d::oid_to_string(d::content_of(bd.b, *id)))
        return false;
    bd.add_oid("x509.ext.ms_template.oid", *id);
    if (const auto major = r.next_if(d::kUniversal, d::kInteger))
        if (const auto v = d::small_int(d::content_of(bd.b, *major)))
            bd.add_content("x509.ext.ms_template.major_version", FieldType::integer, std::to_string(*v), *major);
    if (const auto minor = r.next_if(d::kUniversal, d::kInteger))
        if (const auto v = d::small_int(d::content_of(bd.b, *minor)))
            bd.add_content("x509.ext.ms_template.minor_version", FieldType::integer, std::to_string(*v), *minor);
    return !r.failed();
}

[[nodiscard]] inline bool dec_ms_ca_version(Builder& bd, std::size_t off, std::size_t end) {
    const auto t = whole_tlv(bd.b, off, end);
    if (!t || !t->is_universal(d::kInteger))
        return false;
    const auto v = d::small_int(d::content_of(bd.b, *t));
    if (!v || *v < 0)
        return false;
    bd.add_content("x509.ext.ms_ca_version.cert_index", FieldType::integer, std::to_string(*v & 0xFFFF), *t);
    bd.add_content("x509.ext.ms_ca_version.key_index", FieldType::integer, std::to_string((*v >> 16) & 0xFFFF), *t);
    return true;
}

/// The SID text inside szOID_NTDS_CA_SECURITY_EXT: the first OCTET STRING in the value, a few levels down.
[[nodiscard]] inline bool find_octets(Builder& bd, std::size_t off, std::size_t end, std::size_t depth) {
    if (depth > 6)
        return false;
    d::Reader r(bd.b, off, end);
    while (!r.empty()) {
        const auto t = r.next();
        if (!t)
            return false;
        if (t->is_universal(d::kOctetString) && !t->constructed) {
            const auto c = d::content_of(bd.b, *t);
            if (!d::valid_utf8(c))
                return false;
            bd.add_content("x509.ext.ms_sid", FieldType::text, std::string(c.begin(), c.end()), *t);
            return true;
        }
        if (t->constructed && find_octets(bd, t->content_off, t->end(), depth + 1))
            return true;
    }
    return false;
}

[[nodiscard]] inline bool dec_sct_list(Builder& bd, std::size_t off, std::size_t end) {
    const auto os = whole_tlv(bd.b, off, end);
    if (!os || !os->is_universal(d::kOctetString) || os->constructed)
        return false;
    // TLS presentation language: opaque SerializedSCT<1..2^16-1> list, itself length-prefixed.
    std::size_t p = os->content_off;
    const std::size_t e = os->end();
    const auto u8 = [&](std::size_t at) { return static_cast<std::size_t>(bd.b[at]); };
    const auto u16 = [&](std::size_t at) { return (u8(at) << 8) | u8(at + 1); };
    if (e - p < 2)
        return false;
    const std::size_t total = u16(p);
    p += 2;
    if (total != e - p)
        return false;
    while (p < e) {
        if (e - p < 2)
            return false;
        const std::size_t len = u16(p);
        p += 2;
        if (len > e - p || len < 1 + 32 + 8 + 2 + 2 + 2)
            return false;
        const std::size_t sct = p, send = p + len;
        std::size_t q = sct;
        const std::size_t version = u8(q++);
        bd.add("x509.ext.sct.version", FieldType::integer, std::to_string(version), Span{sct, 1});
        bd.add("x509.ext.sct.log_id", FieldType::bytes, d::hex(bd.b.subspan(q, 32)), Span{q, 32});
        q += 32;
        std::uint64_t ts = 0;
        for (int i = 0; i < 8; ++i)
            ts = (ts << 8) | bd.b[q + i];
        bd.add("x509.ext.sct.timestamp", FieldType::time, d::rfc3339_from_epoch(static_cast<std::int64_t>(ts / 1000)),
               Span{q, 8});
        q += 8;
        const std::size_t ext_len = u16(q);
        q += 2;
        if (ext_len > send - q || send - q - ext_len < 4)
            return false;
        q += ext_len;
        const std::size_t hash = u8(q), sig = u8(q + 1);
        q += 2;
        const std::size_t sig_len = u16(q);
        q += 2;
        if (sig_len != send - q)
            return false;
        const std::string hname = hash == 4 ? "sha256" : (hash == 5 ? "sha384" : (hash == 6 ? "sha512" : "hash" + std::to_string(hash)));
        const std::string sname = sig == 3 ? "ecdsa" : (sig == 1 ? "rsa" : "sig" + std::to_string(sig));
        bd.add("x509.ext.sct.signature_algorithm", FieldType::text, hname + "/" + sname, Span{send - sig_len - 4, 2});
        p = send;
    }
    return true;
}

/// Decodes one extension's value; `off`..`end` is the content of its extnValue. true when the typed
/// decode succeeded, false when it failed, nullopt when this walk has no decoder for the OID.
[[nodiscard]] inline std::optional<bool> decode_extension(Builder& bd, const std::string& oid, std::size_t off,
                                                          std::size_t end) {
    if (oid == kExtBasicConstraints) return dec_basic_constraints(bd, off, end);
    if (oid == kExtKeyUsage) return dec_bit_names(bd, off, end, "x509.ext.key_usage", kKeyUsageNames);
    if (oid == kExtEku) return dec_oid_sequence(bd, off, end, "x509.ext.eku");
    if (oid == kExtSan || oid == kExtIan) {
        const auto seq = expect_seq(bd.b, off, end);
        return seq && general_names(bd, *seq, oid == kExtSan ? "subject" : "issuer",
                                    oid == kExtSan ? "x509.san" : "x509.ian");
    }
    if (oid == kExtSki) return dec_octets(bd, off, end, "x509.ext.ski");
    if (oid == kExtAki) return dec_aki(bd, off, end);
    if (oid == kExtCdp) return dec_cdp(bd, off, end, "x509.ext.cdp");
    if (oid == kExtFreshest) return dec_cdp(bd, off, end, "x509.ext.freshest_crl");
    if (oid == kExtAia) return dec_access(bd, off, end, false);
    if (oid == kExtSia) return dec_access(bd, off, end, true);
    if (oid == kExtPolicies) return dec_policies(bd, off, end);
    if (oid == kExtPolicyMappings) return dec_policy_mappings(bd, off, end);
    if (oid == kExtPolicyConstraints) return dec_policy_constraints(bd, off, end);
    if (oid == kExtInhibitAny) return dec_integer(bd, off, end, "x509.ext.inhibit_any_policy");
    if (oid == kExtNameConstraints) return dec_name_constraints(bd, off, end);
    if (oid == kExtPkup) return dec_pkup(bd, off, end);
    if (oid == kExtTlsFeature) return dec_tls_feature(bd, off, end);
    if (oid == kExtSubjectDirAttrs) return dec_subject_dir_attrs(bd, off, end);
    if (oid == kExtQc) return dec_qc(bd, off, end);
    if (oid == kExtMsTemplateV1) {
        const auto t = whole_tlv(bd.b, off, end);
        return t && t->is_universal(d::kBmp) && display_text(bd, *t, "x509.ext.ms_template.name");
    }
    if (oid == kExtMsTemplateV2) return dec_ms_template_v2(bd, off, end);
    if (oid == kExtMsAppPolicies) {
        const auto seq = expect_seq(bd.b, off, end);
        if (!seq)
            return false;
        d::Reader r = d::Reader::children(bd.b, *seq);
        while (!r.empty()) {
            const auto pi = r.next();
            if (!pi || !pi->is_universal(d::kSequence) || !pi->constructed)
                return false;
            d::Reader ir = d::Reader::children(bd.b, *pi);
            const auto id = ir.next();
            if (!id || !id->is_universal(d::kOid) || !d::oid_to_string(d::content_of(bd.b, *id)))
                return false;
            bd.add_oid("x509.ext.ms_app_policy", *id);
        }
        return !r.failed();
    }
    if (oid == kExtMsCaVersion) return dec_ms_ca_version(bd, off, end);
    if (oid == kExtMsSid) return find_octets(bd, off, end, 0);
    if (oid == kExtNsType) return dec_bit_names(bd, off, end, "x509.ext.netscape.cert_type", kNetscapeTypeNames);
    if (oid == kExtNsComment) {
        const auto t = whole_tlv(bd.b, off, end);
        return t && t->is_universal(d::kIa5) && display_text(bd, *t, "x509.ext.netscape.comment");
    }
    if (oid == kExtCtPoison) {
        const auto t = whole_tlv(bd.b, off, end);
        if (!t || !t->is_universal(d::kNull) || t->content_len != 0)
            return false;
        bd.add("x509.ext.ct_poison", FieldType::boolean, "true", std::nullopt);
        return true;
    }
    if (oid == kExtSctList) return dec_sct_list(bd, off, end);
    return std::nullopt;
}

} // namespace detail

// ---- the certificate walk ----

struct CertWalk {
    bool framed{false};   // the bytes start with one SEQUENCE
    bool complete{false}; // the walk reached the end of the signature value
    std::string error;    // where it stopped, when it did
    std::size_t object_len{0};
    Span tbs{};
    Span spki{};
    std::vector<std::string> notes;
    std::vector<Field> fields;
    std::vector<ExtRecord> exts;
    std::vector<NameAttr> names;
    std::vector<San> sans;
    // the common columns
    std::string subject, issuer;                    // RFC 4514
    std::string not_before, not_after;              // RFC 3339, "unknown" when the time does not parse
    std::optional<std::int64_t> not_before_epoch, not_after_epoch;
    std::string key_alg_oid, sig_alg_oid;
    std::string key_alg_name, sig_alg_name; // oid_name of the two, the dotted OID when unknown
    std::optional<std::size_t> key_bits;
    bool self_issued{false};                        // the issuer Name and the subject Name are the same bytes

    bool through_validity{false}; // the walk read the version, serial, algorithm, issuer and validity period

    /// The bytes read as a certificate, however the walk then ended: one SEQUENCE whose opening the walk read
    /// through the validity period, or one it stopped on only for the record cap (which can fall inside the
    /// issuer name). A certificate that breaks later is still one, and is delivered as a failed decode with its
    /// bytes. No key encoding gets that far: PKCS#8, PKCS#1, SEC1 and PKCS#12 stop at `tbs`, an encrypted
    /// PKCS#8 at `serial`, a request at its algorithm and a CRL at `validity`.
    [[nodiscard]] bool certificate_shaped() const noexcept {
        return framed && (through_validity || error == "record_cap");
    }
};

namespace detail {

inline void note_once(CertWalk& w, std::string_view note) {
    if (std::ranges::find(w.notes, note) == w.notes.end())
        w.notes.emplace_back(note);
}

inline void walk_time(Builder& bd, const d::Tlv& t, std::string_view key, std::string& text,
                      std::optional<std::int64_t>& epoch) {
    const auto content = d::content_of(bd.b, t);
    const auto parsed = t.cls == d::kUniversal ? d::parse_time(t.tag, content) : std::nullopt;
    const std::string k(key);
    text = parsed ? parsed->rfc3339 : "unknown";
    if (parsed)
        epoch = parsed->epoch;
    bd.add_content(k, parsed ? FieldType::time : FieldType::text, text, t);
    bd.add_content(k + ".encoding", FieldType::text,
                   t.is_universal(d::kUtcTime) ? "utctime" : (t.is_universal(d::kGenTime) ? "generalizedtime" : "invalid"), t);
    const bool printable = std::ranges::all_of(content, [](unsigned char c) { return c >= 0x20 && c < 0x7f; });
    bd.add_content(k + ".raw", FieldType::text, printable ? std::string(content.begin(), content.end()) : "#" + d::hex(content), t);
}

inline void walk_spki(Builder& bd, CertWalk& w, const d::Tlv& spki) {
    if (!spki.is_universal(d::kSequence) || !spki.constructed)
        return;
    d::Reader r = d::Reader::children(bd.b, spki);
    const auto alg = r.next();
    const auto bits = r.next();
    if (!alg || !bits)
        return;
    const auto a = read_algid(bd.b, *alg);
    const auto pub = bit_string_bits(bd.b, *bits);
    if (!a)
        return;
    w.key_alg_oid = a->oid;
    w.key_alg_name = d::oid_name(a->oid);
    algid_fields(bd, *a, "x509.key.alg_oid", "x509.key.params", "x509.key");
    bd.add("x509.key.alg", FieldType::text, w.key_alg_name, std::nullopt);
    if (!pub)
        return;
    const auto pubspan = bd.b.subspan(pub->off, pub->len);
    bd.add("x509.key.public", FieldType::bytes, d::hex(pubspan), *pub);
    std::size_t key_bits = d::fixed_key_bits(a->oid);
    if (a->oid == d::kOidRsa || a->oid == d::kOidRsaPss) {
        if (const auto seq = whole_tlv(bd.b, pub->off, pub->off + pub->len); seq && seq->is_universal(d::kSequence) && seq->constructed) {
            d::Reader kr = d::Reader::children(bd.b, *seq);
            const auto n = kr.next();
            const auto e = kr.next();
            if (n && e && n->is_universal(d::kInteger) && e->is_universal(d::kInteger) && kr.empty()) {
                const auto nc = d::content_of(bd.b, *n);
                key_bits = d::bit_length(d::magnitude(nc));
                bd.add_content("x509.key.rsa.modulus", FieldType::bytes, d::hex(nc), *n);
                const auto ec = d::content_of(bd.b, *e);
                if (const auto small = d::small_int(ec); small && *small >= 0)
                    bd.add_content("x509.key.rsa.exponent", FieldType::integer, std::to_string(*small), *e);
                else
                    bd.add_content("x509.key.rsa.exponent", FieldType::bytes, d::hex(ec), *e);
            }
        }
    } else if (a->oid == d::kOidEc && a->params) {
        const bool named = a->params->is_universal(d::kOid);
        bd.add("x509.key.ec.explicit", FieldType::boolean, named ? "false" : "true", a->params->whole());
        bd.add("x509.key.ec.point", FieldType::bytes, d::hex(pubspan), *pub);
        if (named) {
            if (const auto curve = d::oid_to_string(d::content_of(bd.b, *a->params))) {
                bd.add_content("x509.key.ec.curve_oid", FieldType::oid, *curve, *a->params);
                bd.add("x509.key.ec.curve", FieldType::text, d::oid_name(*curve), std::nullopt);
                key_bits = d::curve_order_bits(*curve);
            }
        } else if (a->params->is_universal(d::kSequence) && a->params->constructed) {
            // ECParameters { version, fieldID, curve, base, order, cofactor }: the size is the order's bit length
            d::Reader pr = d::Reader::children(bd.b, *a->params);
            std::optional<d::Tlv> order;
            for (int i = 0; i < 5; ++i)
                order = pr.next();
            if (order && order->is_universal(d::kInteger))
                key_bits = d::bit_length(d::magnitude(d::content_of(bd.b, *order)));
        }
    } else if (a->oid == d::kOidDsa && a->params && a->params->is_universal(d::kSequence)) {
        d::Reader pr = d::Reader::children(bd.b, *a->params);
        if (const auto p = pr.next(); p && p->is_universal(d::kInteger))
            key_bits = d::bit_length(d::magnitude(d::content_of(bd.b, *p)));
    }
    if (key_bits != 0) {
        w.key_bits = key_bits;
        bd.add("x509.key.bits", FieldType::integer, std::to_string(key_bits), std::nullopt);
    }
}

/// The tbsCertificate from its version through its validity period, read from `tr` (the reader over the
/// tbsCertificate's children): the part of the walk that tells a certificate from every other SEQUENCE, and the
/// part the opening check of an object over 4 MiB (`x509_head_admits`) runs on the opening alone. Returns ""
/// once the validity period is read (`w.through_validity`), otherwise the name of the element it stopped at.
/// `issuer` is the issuer Name's TLV on return.
inline std::string_view walk_to_validity(CertWalk& w, Builder& bd, std::span<const unsigned char> obj, d::Reader& tr,
                                         std::optional<d::Tlv>& issuer) {
    std::int64_t version = 0;
    std::optional<Span> version_span;
    if (const auto v = tr.next_if(d::kContext, 0)) {
        const auto inner = detail::whole_tlv(obj, v->content_off, v->end());
        const auto n = inner && inner->is_universal(d::kInteger) ? d::small_int(d::content_of(obj, *inner)) : std::nullopt;
        if (!n || *n < 0)
            return "version";
        version = *n;
        version_span = inner->content();
    }
    if (version == 0)
        detail::note_once(w, "v1");
    bd.add("x509.version", FieldType::integer, std::to_string(version + 1), version_span);

    const auto serial = tr.next();
    if (!serial || !serial->is_universal(d::kInteger))
        return "serial";
    const auto serial_bytes = d::content_of(obj, *serial);
    if (serial_bytes.empty())
        detail::note_once(w, "empty_serial");
    else if ((serial_bytes[0] & 0x80u) != 0)
        detail::note_once(w, "negative_serial");
    bd.add_content("x509.serial", FieldType::text, d::canonical_hex(serial_bytes), *serial);
    bd.add_content("x509.serial.raw", FieldType::bytes, d::hex(serial_bytes), *serial);

    const auto tbs_alg = tr.next();
    const auto tbs_algid = tbs_alg ? detail::read_algid(obj, *tbs_alg) : std::nullopt;
    if (!tbs_algid)
        return "tbs_signature_algorithm";
    detail::algid_fields(bd, *tbs_algid, "x509.tbs_sig_alg", "x509.tbs_sig_alg.params", "x509.tbs_sig_alg");

    issuer = tr.next();
    if (!issuer || !d::walk_name(obj, *issuer, "issuer", &w.names, w.issuer, &bd.budget))
        return "issuer";
    bd.add_content("x509.issuer_name", FieldType::text, w.issuer, *issuer);

    const auto validity = tr.next();
    if (!validity || !validity->is_universal(d::kSequence) || !validity->constructed)
        return "validity";
    d::Reader vr = d::Reader::children(obj, *validity);
    const auto nb = vr.next();
    const auto na = vr.next();
    if (!nb || !na || !vr.empty())
        return "validity";
    detail::walk_time(bd, *nb, "x509.not_before", w.not_before, w.not_before_epoch);
    detail::walk_time(bd, *na, "x509.not_after", w.not_after, w.not_after_epoch);
    w.through_validity = true;
    return "";
}

} // namespace detail

/// Walks one certificate. `bytes` are the object's bytes, trailing bytes after the framed object allowed
/// (note `trailing_bytes`). Never reads outside `bytes`.
[[nodiscard]] inline CertWalk walk_certificate(std::span<const unsigned char> bytes) {
    namespace d = der;
    CertWalk w;
    detail::Builder bd{bytes, &w.fields, &w.sans};
    const auto fail = [&](std::string where) {
        if (bd.budget.capped) { // a spent record budget is the reason, whatever structure it then broke
            where = "record_cap";
            detail::note_once(w, "walk_stopped:record_cap");
        }
        w.error = std::move(where);
        return w;
    };

    const auto frame = d::read(bytes, 0, bytes.size());
    if (!frame || !frame->constructed || !frame->is_universal(d::kSequence))
        return fail("not_a_sequence");
    w.framed = true;
    w.object_len = frame->end();
    if (w.object_len < bytes.size())
        detail::note_once(w, "trailing_bytes");
    const auto obj = bytes.first(w.object_len);
    bd.b = obj;
    const d::Structure st = d::check_structure(obj, 0, obj.size());
    if (!st.ok)
        detail::note_once(w, "malformed_structure");
    if (!st.minimal)
        detail::note_once(w, "ber");

    d::Reader top = d::Reader::children(obj, *frame);
    const auto tbs = top.next();
    const auto sigalg = top.next();
    const auto sigval = top.next();
    if (!tbs || !tbs->is_universal(d::kSequence) || !tbs->constructed)
        return fail("tbs");
    w.tbs = tbs->whole();

    // tbsCertificate
    d::Reader tr = d::Reader::children(obj, *tbs);
    std::optional<d::Tlv> issuer;
    if (const auto stopped = detail::walk_to_validity(w, bd, obj, tr, issuer); !stopped.empty())
        return fail(std::string(stopped));

    const auto subject = tr.next();
    if (!subject || !d::walk_name(obj, *subject, "subject", &w.names, w.subject, &bd.budget))
        return fail("subject");
    bd.add_content("x509.subject_name", FieldType::text, w.subject, *subject);
    w.self_issued = std::ranges::equal(d::content_of(obj, *issuer), d::content_of(obj, *subject));

    const auto spki = tr.next();
    if (!spki || !spki->is_universal(d::kSequence))
        return fail("spki");
    w.spki = spki->whole();
    detail::walk_spki(bd, w, *spki);

    // issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    std::optional<d::Tlv> exts_wrap;
    while (!tr.empty()) {
        const auto t = tr.next();
        if (!t)
            return fail("tbs_tail");
        if (t->is(d::kContext, 1) || t->is(d::kContext, 2)) {
            const auto bits = detail::bit_string_content(obj, *t);
            if (!bits)
                return fail("unique_id");
            bd.add(t->tag == 1 ? "x509.issuer_uid" : "x509.subject_uid", FieldType::bytes,
                   d::hex(obj.subspan(bits->off, bits->len)), *bits);
        } else if (t->is(d::kContext, 3) && t->constructed) {
            exts_wrap = *t;
        } else {
            return fail("tbs_tail");
        }
    }

    if (exts_wrap) {
        const auto seq = detail::whole_tlv(obj, exts_wrap->content_off, exts_wrap->end());
        if (!seq || !seq->is_universal(d::kSequence) || !seq->constructed)
            return fail("extensions");
        d::Reader er = d::Reader::children(obj, *seq);
        std::size_t order = 0;
        std::unordered_set<std::string> seen_oids; // O(1) per extension: a scan of the earlier ones is quadratic
        while (!er.empty()) {
            const auto ext = er.next();
            if (!ext || !ext->is_universal(d::kSequence) || !ext->constructed)
                return fail("extension");
            d::Reader ir = d::Reader::children(obj, *ext);
            const auto id = ir.next();
            const auto oid = id && id->is_universal(d::kOid) ? d::oid_to_string(d::content_of(obj, *id)) : std::nullopt;
            if (!oid)
                return fail("extension_oid");
            bool critical = false;
            if (const auto c = ir.next_if(d::kUniversal, d::kBoolean)) {
                if (c->content_len != 1)
                    return fail("extension_critical");
                critical = obj[c->content_off] != 0;
            }
            const auto value = ir.next();
            if (!value || !value->is_universal(d::kOctetString) || value->constructed || !ir.empty())
                return fail("extension_value");
            if (!bd.budget.take())
                return fail("extension");
            ExtRecord rec;
            rec.order = order++;
            rec.oid = *oid;
            rec.critical = critical;
            rec.value = value->content();
            if (!seen_oids.insert(rec.oid).second)
                detail::note_once(w, "duplicate_extension");
            const auto decoded = detail::decode_extension(bd, rec.oid, value->content_off, value->end());
            rec.decode = !decoded ? DecodeStatus::raw : (*decoded ? DecodeStatus::ok : DecodeStatus::failed);
            w.exts.push_back(std::move(rec));
            if (bd.budget.capped) // the typed decode of this extension ran out of record room: stop here
                return fail("extension");
        }
        if (er.failed())
            return fail("extensions");
    }

    // signatureAlgorithm and signatureValue
    const auto algid = sigalg ? detail::read_algid(obj, *sigalg) : std::nullopt;
    if (!algid)
        return fail("signature_algorithm");
    w.sig_alg_oid = algid->oid;
    w.sig_alg_name = d::oid_name(algid->oid);
    detail::algid_fields(bd, *algid, "x509.sig_alg", "x509.sig_alg.params", "x509.sig_alg");
    bd.add("x509.sig_alg.name", FieldType::text, w.sig_alg_name, std::nullopt);
    const auto sig = sigval ? detail::bit_string_bits(obj, *sigval) : std::nullopt;
    if (!sig)
        return fail("signature_value");
    bd.add("x509.signature", FieldType::bytes, d::hex(obj.subspan(sig->off, sig->len)), *sig);

    // The two fingerprints this layer can compute with no library.
    {
        Sha256 h;
        h.update(obj.data() + tbs->off, tbs->end() - tbs->off);
        bd.add("x509.tbs_sha256", FieldType::text, h.hex_digest(), std::nullopt);
        Sha256 k;
        k.update(obj.data() + spki->off, spki->end() - spki->off);
        bd.add("x509.spki_sha256", FieldType::text, k.hex_digest(), std::nullopt);
    }
    if (bd.budget.capped) // a decoder ran out of record room on the last extension or a field
        return fail("record_cap");
    w.complete = st.ok;
    if (!st.ok)
        w.error = "malformed_structure";
    return w;
}

namespace detail {

/// The outer SEQUENCE of an object whose first bytes are `head` and whose whole length is `total`: one
/// definite-length constructed SEQUENCE whose end is exactly `total`. `head` is a prefix of the object, so a
/// byte of it after that end is a refusal. The second member is the tbs-level SEQUENCE header that follows it
/// (its content may run past `head`), also bounded by the outer end.
struct Opening {
    d::Tlv frame;
    d::Tlv tbs;
};

[[nodiscard]] inline std::optional<Opening> read_opening(std::span<const unsigned char> head, std::size_t total) {
    if (head.size() > total)
        return std::nullopt;
    const auto frame = d::read_header(head, 0, head.size());
    if (!frame || !frame->constructed || !frame->is_universal(d::kSequence) || frame->end() != total)
        return std::nullopt;
    const auto tbs = d::read_header(head, frame->content_off, head.size());
    if (!tbs || !tbs->constructed || !tbs->is_universal(d::kSequence) || tbs->end() > frame->end())
        return std::nullopt;
    return Opening{*frame, *tbs};
}

} // namespace detail

/// Whether `head`, the first bytes of an object `total` bytes long, open as a certificate: the walk's own code
/// (`CertWalk::certificate_shaped`'s test) run on the part the head holds, the version through the validity
/// period, which must be read: the test is stricter than `certificate_shaped` on one point, a record budget spent
/// inside the issuer name, which `certificate_shaped` admits and this refuses, because the validity period was
/// never reached. An indefinite length, an element cut by the end of `head`, a byte after the outer SEQUENCE and
/// a head that is not a prefix of the object are refusals. Reads nothing outside `head`; `head` must hold at
/// least the opening, which is a few hundred bytes for a certificate.
[[nodiscard]] inline bool x509_head_admits(std::span<const unsigned char> head, std::size_t total) {
    namespace d = der;
    const auto open = detail::read_opening(head, total);
    if (!open)
        return false;
    CertWalk scratch;
    std::vector<Field> fields;
    std::vector<San> sans;
    detail::Builder bd{head, &fields, &sans};
    d::Reader tr = d::Reader::children(head, open->tbs);
    std::optional<d::Tlv> issuer;
    return detail::walk_to_validity(scratch, bd, head, tr, issuer).empty();
}

/// Whether `head`, the first bytes of an object `total` bytes long, open as a certificate revocation list
/// (RFC 5280, 5.1): the tbsCertList, an optional version that is 1, an AlgorithmIdentifier, an issuer Name and a
/// thisUpdate time. Only the opening is read: the rest of a list this large is never held whole, so this is a
/// lighter test than the full structure `decode_crl` checks for a list within the bound. The same refusals as
/// `x509_head_admits`.
[[nodiscard]] inline bool crl_head_admits(std::span<const unsigned char> head, std::size_t total) {
    namespace d = der;
    const auto open = detail::read_opening(head, total);
    if (!open)
        return false;
    d::Reader tr = d::Reader::children(head, open->tbs);
    auto t = tr.next();
    if (t && t->is_universal(d::kInteger) && !t->constructed) { // the optional version, which is v2 (value 1)
        const auto v = d::small_int(d::content_of(head, *t));
        if (!v || *v != 1)
            return false;
        t = tr.next();
    }
    if (!t || !detail::read_algid(head, *t))
        return false;
    const auto issuer = tr.next();
    std::string dn;
    d::RecordBudget budget;
    if (!issuer || !d::walk_name(head, *issuer, "issuer", nullptr, dn, &budget))
        return false;
    const auto this_update = tr.next();
    return this_update && this_update->cls == d::kUniversal && !this_update->constructed &&
           d::parse_time(this_update->tag, d::content_of(head, *this_update)).has_value();
}

} // namespace yuzu::shared::cert
