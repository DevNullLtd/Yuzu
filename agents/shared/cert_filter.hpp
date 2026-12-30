/**
 * cert_filter.hpp -- the device-side filter of a certificate discovery: a bounded list of predicates, each
 * `{key, op, value}`, all of which must hold for one object and one of its occurrences.
 *
 *   Operators: exists, absent, eq, contains, lt, gt, in. A key that repeats on an object (every SAN, every
 *   extended key usage) matches if ANY of its values matches; `absent` holds only when no value of the key
 *   exists. lt and gt compare integers and times only (a time is RFC 3339 UTC, so text order is time order);
 *   a text, OID, bytes or boolean value never matches them, and a key the table types as one of those is
 *   refused when the predicate is parsed. A bytes field (lowercase hex) matches `exists`, `eq` and a
 *   byte-substring `contains` (an even-length hex value found at a byte boundary).
 *
 *   Keys are the key table of cert_rows.hpp (a `field` or `prop` row's key, a column of the occurrence, or
 *   `kind`) and two families over rows that are not field rows: `ext.<oid>` (the extension is present; its
 *   value is its raw bytes as hex) with `ext.<oid>.critical` (boolean), and `name.<subject|issuer>.<oid>` (a
 *   name attribute's text).
 *
 * `parse_where` reads `key op value` items separated by `;`. The value is the rest of the item after the
 * operator and one space; `%XX` escapes a byte (so a value can hold `;` as %3B or a space as %20), and `in`
 * takes a comma-separated list, split before the escapes are decoded (a comma in an element is %2C). At most
 * kMaxPredicates (16) predicates in all. Every convenience parameter is rewritten into predicates by ONE
 * table (`kConvenience`), so nothing is filterable only by a convenience parameter.
 *
 * A key must be one the plugin can produce: a key of the table, or a member of a dynamic family
 * (`ext.<oid>`, `ext.<oid>.critical`, `name.<subject|issuer>.<oid>`, `x509.ext.aia.<oid>`,
 * `x509.ext.sia.<oid>`, `win.prop.<id>`). Any other key is refused, because a mistyped key would otherwise
 * match nothing, and an empty answer that read complete looks like a clean sweep. The families are typed:
 * `ext.<oid>` is bytes, `ext.<oid>.critical` boolean, a name attribute and an access-method key text, and
 * `win.prop.<id>` bytes (a decimal property id). The part inside a family is checked for FORM (a canonical OID, a
 * canonical uint32 id), not for existence: a well-formed OID or id that names nothing is accepted and matches
 * nothing. A form no decode writes (a leading zero, one arc, a second arc over 39 under 0 or 1) is refused.
 *
 * Every refusal is a closed token: too_many_predicates, unknown_operator, unknown_key, bad_predicate,
 * bad_escape, bad_value, operator_not_for_type, where_too_long.
 */
#pragma once

#include <cert_object.hpp>
#include <cert_rows.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::cert {

enum class Op : std::uint8_t { exists, absent, eq, contains, lt, gt, in };

inline constexpr std::size_t kMaxPredicates = 16;
inline constexpr std::size_t kMaxWhereBytes = 4096;
inline constexpr std::size_t kMaxPredicateValueBytes = 1024;
inline constexpr std::size_t kMaxInListItems = 64;

[[nodiscard]] constexpr std::string_view op_name(Op op) noexcept {
    switch (op) {
    case Op::exists: return "exists";
    case Op::absent: return "absent";
    case Op::eq: return "eq";
    case Op::contains: return "contains";
    case Op::lt: return "lt";
    case Op::gt: return "gt";
    case Op::in: return "in";
    }
    return "eq";
}

struct Predicate {
    std::string key;
    Op op{Op::eq};
    std::string value;              // eq, contains, lt, gt
    std::vector<std::string> list;  // in
};

struct FilterParse {
    std::vector<Predicate> predicates;
    std::string_view error; // a closed token; empty when the parse succeeded
};

namespace detail {

[[nodiscard]] inline std::optional<std::string> percent_decode(std::string_view s) {
    const auto hexv = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '%') {
            out += s[i];
            continue;
        }
        if (s.size() - i < 3)
            return std::nullopt;
        const int hi = hexv(s[i + 1]), lo = hexv(s[i + 2]);
        if (hi < 0 || lo < 0)
            return std::nullopt;
        out += static_cast<char>(hi * 16 + lo);
        i += 2;
    }
    return out;
}

[[nodiscard]] inline bool all_digits(std::string_view s) noexcept {
    return !s.empty() && std::ranges::all_of(s, [](char c) { return c >= '0' && c <= '9'; });
}

[[nodiscard]] inline std::optional<std::int64_t> parse_i64(std::string_view s) noexcept {
    if (s.empty())
        return std::nullopt;
    std::int64_t v = 0;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || p != s.data() + s.size())
        return std::nullopt;
    return v;
}

/// Unsigned decimal only: a sign, a space or a value above UINT64_MAX is refused.
[[nodiscard]] inline std::optional<std::uint64_t> parse_u64(std::string_view s) noexcept {
    if (s.empty())
        return std::nullopt;
    std::uint64_t v = 0;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || p != s.data() + s.size())
        return std::nullopt;
    return v;
}

[[nodiscard]] inline bool is_rfc3339_utc(std::string_view s) noexcept {
    if (s.size() != 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z')
        return false;
    for (std::size_t i = 0; i < s.size(); ++i)
        if (i != 4 && i != 7 && i != 10 && i != 13 && i != 16 && i != 19 && (s[i] < '0' || s[i] > '9'))
            return false;
    return true;
}

[[nodiscard]] inline bool is_hex_even(std::string_view s) noexcept {
    return !s.empty() && s.size() % 2 == 0 &&
           std::ranges::all_of(s, [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; });
}

/// Whether `value` is a value this key's type can be compared with (a known key only).
[[nodiscard]] inline bool value_fits(FieldType type, std::string_view value) noexcept {
    switch (type) {
    case FieldType::integer: return parse_i64(value).has_value();
    case FieldType::time: return is_rfc3339_utc(value);
    case FieldType::bytes: return is_hex_even(value);
    case FieldType::boolean: return value == "true" || value == "false";
    case FieldType::text:
    case FieldType::oid: return true;
    }
    return true;
}

[[nodiscard]] inline std::optional<Op> op_from(std::string_view s) noexcept {
    for (const Op op : {Op::exists, Op::absent, Op::eq, Op::contains, Op::lt, Op::gt, Op::in})
        if (op_name(op) == s)
            return op;
    return std::nullopt;
}

/// True for an OID as the decoder writes one (der::oid_to_string): two arcs or more, no leading zero, a first
/// arc of 0 to 2 and a second arc of at most 39 under 0 or 1. An arc has no width bound (2.25.<uuid>).
[[nodiscard]] inline bool is_canonical_oid(std::string_view s) noexcept {
    std::size_t arcs = 0;
    char first = '0';
    for (std::size_t at = 0; at <= s.size(); ++arcs) {
        const std::size_t dot = std::min(s.find('.', at), s.size());
        const std::string_view arc = s.substr(at, dot - at);
        if (!all_digits(arc) || (arc.size() > 1 && arc.front() == '0'))
            return false;
        if (arcs == 0) {
            if (arc.size() != 1 || arc.front() > '2')
                return false;
            first = arc.front();
        } else if (arcs == 1 && first != '2' && (arc.size() > 2 || (arc.size() == 2 && arc > "39"))) {
            return false;
        }
        at = dot + 1;
    }
    return arcs >= 2;
}

/// True for a Windows property id as a property is named: a decimal uint32 with no leading zero.
[[nodiscard]] inline bool is_canonical_prop_id(std::string_view s) noexcept {
    const auto id = parse_u64(s);
    return id && *id <= std::numeric_limits<std::uint32_t>::max() && (s.size() == 1 || s.front() != '0');
}

/// What a filter key resolves to: not a key the plugin can produce (`known` false), or a key and its type.
struct KeyType {
    bool known{false};
    bool typed{false};
    FieldType type{FieldType::text};
};

[[nodiscard]] inline KeyType key_type(std::string_view key) noexcept {
    if (const KeyInfo* k = find_key(key))
        return {true, true, k->type};
    constexpr std::string_view kExt = "ext.", kName = "name.", kAia = "x509.ext.aia.", kSia = "x509.ext.sia.",
                               kWin = "win.prop.";
    if (key.starts_with(kExt)) {
        std::string_view oid = key.substr(kExt.size());
        constexpr std::string_view kCritical = ".critical";
        const bool critical = oid.ends_with(kCritical);
        if (critical)
            oid.remove_suffix(kCritical.size());
        if (!is_canonical_oid(oid))
            return {};
        return {true, true, critical ? FieldType::boolean : FieldType::bytes};
    }
    if (key.starts_with(kName)) {
        const std::string_view rest = key.substr(kName.size());
        const std::size_t dot = rest.find('.');
        if (dot == std::string_view::npos)
            return {};
        const std::string_view which = rest.substr(0, dot);
        if ((which != "subject" && which != "issuer") || !is_canonical_oid(rest.substr(dot + 1)))
            return {};
        return {true, true, FieldType::text};
    }
    // The four names of the table are table keys (found above); any other access method is a dotted OID.
    if ((key.starts_with(kAia) && is_canonical_oid(key.substr(kAia.size()))) ||
        (key.starts_with(kSia) && is_canonical_oid(key.substr(kSia.size()))))
        return {true, true, FieldType::text};
    if (key.starts_with(kWin) && is_canonical_prop_id(key.substr(kWin.size())))
        return {true, true, FieldType::bytes};
    return {};
}

/// The refusal for a predicate over a key that is unknown, or whose type does not fit it, or empty.
[[nodiscard]] inline std::string_view check_against_table(const Predicate& p) noexcept {
    const KeyType k = key_type(p.key);
    if (!k.known)
        return "unknown_key";
    if (!k.typed || p.op == Op::exists || p.op == Op::absent)
        return {};
    const bool orderable = k.type == FieldType::integer || k.type == FieldType::time;
    if ((p.op == Op::lt || p.op == Op::gt) && !orderable)
        return "operator_not_for_type";
    if (p.op == Op::contains && (k.type == FieldType::integer || k.type == FieldType::time || k.type == FieldType::boolean))
        return "operator_not_for_type";
    if (p.op == Op::in) {
        for (const auto& e : p.list)
            if (!value_fits(k.type, e))
                return "bad_value";
        return {};
    }
    if (p.op == Op::contains && k.type != FieldType::bytes)
        return {};
    return value_fits(k.type, p.value) ? std::string_view{} : std::string_view{"bad_value"};
}

[[nodiscard]] inline bool key_chars_ok(std::string_view key) noexcept {
    return !key.empty() && key.size() <= kMaxKeyBytes &&
           std::ranges::all_of(key, [](char c) {
               return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                      c == '-';
           });
}

} // namespace detail

/// Parses a `where` text. Empty text is no predicates.
[[nodiscard]] inline FilterParse parse_where(std::string_view text) {
    FilterParse out;
    if (text.size() > kMaxWhereBytes) {
        out.error = "where_too_long";
        return out;
    }
    std::size_t at = 0;
    while (at <= text.size()) {
        const std::size_t semi = text.find(';', at);
        const std::string_view item = text.substr(at, (semi == std::string_view::npos ? text.size() : semi) - at);
        at = semi == std::string_view::npos ? text.size() + 1 : semi + 1;
        if (item.empty())
            continue;
        const std::size_t s1 = item.find(' ');
        const std::string_view key = item.substr(0, s1);
        if (s1 == std::string_view::npos || !detail::key_chars_ok(key)) {
            out.error = "bad_predicate";
            return out;
        }
        const std::string_view rest = item.substr(s1 + 1);
        const std::size_t s2 = rest.find(' ');
        const std::string_view op_text = rest.substr(0, s2);
        const auto op = detail::op_from(op_text);
        if (!op) {
            out.error = "unknown_operator";
            return out;
        }
        Predicate p;
        p.key = std::string(key);
        p.op = *op;
        const bool takes_value = *op != Op::exists && *op != Op::absent;
        const std::string_view value_text = s2 == std::string_view::npos ? std::string_view{} : rest.substr(s2 + 1);
        if (!takes_value) {
            if (s2 != std::string_view::npos) {
                out.error = "bad_predicate";
                return out;
            }
        } else if (value_text.empty()) {
            out.error = "bad_predicate";
            return out;
        } else if (*op == Op::in) {
            std::size_t pos = 0;
            while (pos <= value_text.size()) {
                const std::size_t comma = value_text.find(',', pos);
                const std::string_view element = value_text.substr(pos, (comma == std::string_view::npos ? value_text.size() : comma) - pos);
                pos = comma == std::string_view::npos ? value_text.size() + 1 : comma + 1;
                const auto decoded = detail::percent_decode(element);
                if (!decoded) {
                    out.error = "bad_escape";
                    return out;
                }
                if (decoded->empty() || decoded->size() > kMaxPredicateValueBytes || p.list.size() >= kMaxInListItems) {
                    out.error = "bad_value";
                    return out;
                }
                p.list.push_back(*decoded);
            }
        } else {
            const auto decoded = detail::percent_decode(value_text);
            if (!decoded) {
                out.error = "bad_escape";
                return out;
            }
            if (decoded->empty() || decoded->size() > kMaxPredicateValueBytes) {
                out.error = "bad_value";
                return out;
            }
            p.value = *decoded;
        }
        if (const auto refused = detail::check_against_table(p); !refused.empty()) {
            out.error = refused;
            return out;
        }
        if (out.predicates.size() >= kMaxPredicates) {
            out.error = "too_many_predicates";
            return out;
        }
        out.predicates.push_back(std::move(p));
    }
    return out;
}

// ---- the convenience table ----

enum class Rewrite : std::uint8_t { plain, count, count_plus_one, boolean, eku, fingerprint, serial, kind, key_present };

struct Convenience {
    std::string_view name; // the request parameter
    std::string_view key;  // the predicate's key (fingerprint chooses by length)
    Op op;
    Rewrite rewrite;
};

/// Every convenience parameter and the predicate it stands for; the ONLY place one is defined.
inline constexpr Convenience kConvenience[] = {
    {"issuer", "x509.issuer_name", Op::contains, Rewrite::plain},
    {"subject", "x509.subject_name", Op::contains, Rewrite::plain},
    {"san", "x509.san", Op::contains, Rewrite::plain},
    {"sig_alg", "x509.sig_alg.name", Op::contains, Rewrite::plain},
    {"key_alg", "x509.key.alg", Op::contains, Rewrite::plain},
    {"key_bits_below", "x509.key.bits", Op::lt, Rewrite::count},
    {"expires_within_days", "x509.expires_in_days", Op::lt, Rewrite::count_plus_one},
    {"age_over_days", "x509.age_days", Op::gt, Rewrite::count},
    {"validity_over_days", "x509.validity_days", Op::gt, Rewrite::count},
    {"ca", "x509.ext.basic_constraints.ca", Op::eq, Rewrite::boolean},
    {"self_signed", "x509.self_signed", Op::eq, Rewrite::boolean},
    {"eku", "x509.ext.eku", Op::eq, Rewrite::eku},
    {"fingerprint", "x509.sha256", Op::eq, Rewrite::fingerprint},
    {"serial", "x509.serial", Op::eq, Rewrite::serial},
    {"kind", "kind", Op::eq, Rewrite::kind},
    {"key_present", "key.association", Op::eq, Rewrite::key_present},
};

/// The extended key usage names a request may use in place of an OID.
inline constexpr std::pair<std::string_view, std::string_view> kEkuNames[] = {
    {"serverauth", "1.3.6.1.5.5.7.3.1"},    {"clientauth", "1.3.6.1.5.5.7.3.2"},
    {"codesigning", "1.3.6.1.5.5.7.3.3"},   {"emailprotection", "1.3.6.1.5.5.7.3.4"},
    {"timestamping", "1.3.6.1.5.5.7.3.8"},  {"ocspsigning", "1.3.6.1.5.5.7.3.9"},
    {"anyextendedkeyusage", "2.5.29.37.0"},
};

/// The predicates the given (parameter, value) pairs stand for, in table order whatever the order given.
/// A parameter this table does not know is ignored (the caller parses the others).
[[nodiscard]] inline FilterParse expand_convenience(std::span<const std::pair<std::string, std::string>> given) {
    FilterParse out;
    for (const Convenience& c : kConvenience) {
        const auto it = std::ranges::find(given, c.name, &std::pair<std::string, std::string>::first);
        if (it == given.end())
            continue;
        const std::string_view v = it->second;
        Predicate p;
        p.key = std::string(c.key);
        p.op = c.op;
        if (v.empty() || v.size() > kMaxPredicateValueBytes) {
            out.error = "bad_value";
            return out;
        }
        switch (c.rewrite) {
        case Rewrite::plain: p.value = std::string(v); break;
        case Rewrite::count:
        case Rewrite::count_plus_one: {
            const auto n = detail::all_digits(v) && v.size() <= 9 ? detail::parse_i64(v) : std::nullopt;
            if (!n) {
                out.error = "bad_value";
                return out;
            }
            p.value = std::to_string(*n + (c.rewrite == Rewrite::count_plus_one ? 1 : 0));
            break;
        }
        case Rewrite::boolean: {
            const std::string l = ascii_lower(v);
            if (l != "true" && l != "false") {
                out.error = "bad_value";
                return out;
            }
            p.value = l;
            break;
        }
        case Rewrite::eku: {
            const std::string l = ascii_lower(v);
            const auto named = std::ranges::find(kEkuNames, l, &std::pair<std::string_view, std::string_view>::first);
            if (named != std::end(kEkuNames)) {
                p.value = std::string(named->second);
            } else if (detail::is_canonical_oid(v)) {
                p.value = std::string(v);
            } else {
                out.error = "bad_value";
                return out;
            }
            break;
        }
        case Rewrite::fingerprint: {
            std::string h;
            for (const char ch : v)
                if (ch != ':' && ch != ' ')
                    h += static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            if (!detail::is_hex_even(h) || (h.size() != 64 && h.size() != 40 && h.size() != 32)) {
                out.error = "bad_value";
                return out;
            }
            p.key = h.size() == 64 ? "x509.sha256" : (h.size() == 40 ? "x509.sha1" : "x509.md5");
            p.value = h;
            break;
        }
        case Rewrite::serial: {
            std::string h;
            for (const char ch : v)
                if (ch != ':' && ch != ' ')
                    h += static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
            if (h.empty() || !std::ranges::all_of(h, [](char ch) { return std::isxdigit(static_cast<unsigned char>(ch)) != 0; })) {
                out.error = "bad_value";
                return out;
            }
            const auto nz = h.find_first_not_of('0');
            h = nz == std::string::npos ? "0" : h.substr(nz);
            p.value = h;
            break;
        }
        case Rewrite::kind: {
            const auto k = kind_from_name(ascii_lower(v));
            if (!k) {
                out.error = "bad_value";
                return out;
            }
            p.value = std::string(kind_name(*k));
            break;
        }
        case Rewrite::key_present: {
            const std::string l = ascii_lower(v);
            if (l == "true" || l == "present") p.value = "present";
            else if (l == "false" || l == "none") p.value = "none";
            else if (l == "unknown") p.value = "unknown";
            else {
                out.error = "bad_value";
                return out;
            }
            break;
        }
        }
        if (out.predicates.size() >= kMaxPredicates) {
            out.error = "too_many_predicates";
            return out;
        }
        out.predicates.push_back(std::move(p));
    }
    return out;
}

/// One text a request's predicates can be hashed over: stable for equal predicates, and different for any two
/// different ones. Every key, value and list element is length-prefixed, so no value can end another's field or
/// forge a predicate boundary (a decoded `%2C` in an `in` element, a decoded `%0A` in a value).
[[nodiscard]] inline std::string canonical_form(std::span<const Predicate> preds) {
    std::string out;
    const auto put = [&out](std::string_view s) {
        out += std::to_string(s.size());
        out += ':';
        out += s;
    };
    for (const Predicate& p : preds) {
        put(p.key);
        out += ' ';
        out += op_name(p.op);
        out += ' ';
        if (p.op == Op::in) {
            out += std::to_string(p.list.size());
            out += '[';
            for (const std::string& e : p.list)
                put(e);
            out += ']';
        } else {
            put(p.value);
        }
        out += '\n';
    }
    return out;
}

// ---- matching ----

namespace detail {

[[nodiscard]] inline bool hex_contains(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty() || needle.size() % 2 != 0 || hay.size() < needle.size())
        return false;
    for (std::size_t i = 0; i + needle.size() <= hay.size(); i += 2)
        if (hay.compare(i, needle.size(), needle) == 0)
            return true;
    return false;
}

/// `contains` on a text or OID value folds ASCII case: the same algorithm is spelled sha1WithRSAEncryption,
/// ecdsa-with-SHA1 and dsa-with-SHA1, and a sweep for `sha1` must find all three.
[[nodiscard]] inline bool contains_ascii_ci(std::string_view hay, std::string_view needle) noexcept {
    const auto fold = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
    return needle.empty() || !std::ranges::search(hay, needle, {}, fold, fold).empty();
}

[[nodiscard]] inline bool value_matches(const Predicate& p, FieldType type, std::string_view v) {
    const auto eq = [&](std::string_view want) {
        switch (type) {
        case FieldType::integer: {
            const auto a = parse_i64(v), b = parse_i64(want);
            return a && b && *a == *b;
        }
        case FieldType::bytes: return v == ascii_lower(want);
        default: return v == want;
        }
    };
    switch (p.op) {
    case Op::eq: return eq(p.value);
    case Op::in: return std::ranges::any_of(p.list, [&](const std::string& e) { return eq(e); });
    case Op::contains:
        if (type == FieldType::bytes)
            return hex_contains(v, ascii_lower(p.value));
        if (type == FieldType::text || type == FieldType::oid)
            return contains_ascii_ci(v, p.value);
        return false;
    case Op::lt:
    case Op::gt: {
        if (type == FieldType::integer) {
            const auto a = parse_i64(v), b = parse_i64(p.value);
            return a && b && (p.op == Op::lt ? *a < *b : *a > *b);
        }
        if (type == FieldType::time)
            return is_rfc3339_utc(v) && is_rfc3339_utc(p.value) && (p.op == Op::lt ? v < p.value : v > p.value);
        return false;
    }
    case Op::exists:
    case Op::absent: return true;
    }
    return false;
}

/// Calls `fn(type, value)` for every value `key` has on this object and occurrence; stops and returns true
/// as soon as `fn` returns true.
template <class Fn>
[[nodiscard]] bool any_value(std::string_view key, const ObjectRecord& rec, std::span<const unsigned char> bytes,
                             const Occurrence& occ, Fn&& fn) {
    if (key == "kind")
        return fn(FieldType::text, kind_name(rec.kind));
    if (key.starts_with("occ.")) {
        const std::string* col = nullptr;
        if (key == "occ.source_kind") col = &occ.source_kind;
        else if (key == "occ.source_id") col = &occ.source_id;
        else if (key == "occ.store_id") col = &occ.store_id;
        else if (key == "occ.store_or_path") col = &occ.store_or_path;
        else if (key == "occ.user") col = &occ.user;
        else if (key == "occ.container") col = &occ.container;
        else if (key == "occ.alias") col = &occ.alias;
        if (col != nullptr)
            return !col->empty() && fn(FieldType::text, *col);
    }
    if (key.starts_with("ext.")) {
        std::string_view oid = key.substr(4);
        const bool critical = oid.ends_with(".critical");
        if (critical)
            oid.remove_suffix(9);
        for (const ExtRecord& e : rec.exts) {
            if (e.oid != oid)
                continue;
            if (critical) {
                if (fn(FieldType::boolean, e.critical ? "true" : "false"))
                    return true;
            } else if (e.value.off + e.value.len <= bytes.size()) {
                if (fn(FieldType::bytes, der::hex(bytes.subspan(e.value.off, e.value.len))))
                    return true;
            }
        }
        return false;
    }
    if (key.starts_with("name.")) {
        const std::string_view rest = key.substr(5);
        const std::size_t dot = rest.find('.');
        if (dot == std::string_view::npos)
            return false;
        const std::string_view which = rest.substr(0, dot), oid = rest.substr(dot + 1);
        for (const NameAttr& n : rec.names)
            if (n.which == which && n.oid == oid && fn(FieldType::text, n.value))
                return true;
        return false;
    }
    for (const Field& f : rec.fields)
        if (f.key == key && fn(f.type, f.value))
            return true;
    for (const Prop& p : occ.props)
        if (p.key == key && !p.over_bound && fn(p.type, p.value))
            return true;
    return false;
}

} // namespace detail

namespace detail {

/// A key read from the decoded object (a `field`, `ext.<oid>` or `name.<which>.<oid>` key), as opposed to the
/// occurrence (an occ column, a property), `kind` or a digest of the whole object, which are known without a
/// decode. The tbsCertificate and SubjectPublicKeyInfo digests need the walk, so they are decoded keys.
[[nodiscard]] inline bool is_decoded_key(std::string_view key) noexcept {
    if (key == "x509.sha256" || key == "x509.sha1" || key == "x509.md5")
        return false;
    if (const KeyInfo* k = find_key(key))
        return k->where == KeyWhere::field;
    return key.starts_with("ext.") || key.starts_with("name.") || key.starts_with("x509.");
}

/// The extension each typed extension key is read from: the key, or the key and a dot-led suffix.
inline constexpr std::pair<std::string_view, std::string_view> kExtensionKeys[] = {
    {"x509.ext.basic_constraints", kExtBasicConstraints},
    {"x509.ext.key_usage", kExtKeyUsage},
    {"x509.ext.eku", kExtEku},
    {"x509.san", kExtSan},
    {"x509.ian", kExtIan},
    {"x509.ext.ski", kExtSki},
    {"x509.ext.aki", kExtAki},
    {"x509.ext.cdp", kExtCdp},
    {"x509.ext.freshest_crl", kExtFreshest},
    {"x509.ext.aia", kExtAia},
    {"x509.ext.sia", kExtSia},
    {"x509.ext.policy", kExtPolicies},
    {"x509.ext.policy_mapping", kExtPolicyMappings},
    {"x509.ext.policy_constraints", kExtPolicyConstraints},
    {"x509.ext.inhibit_any_policy", kExtInhibitAny},
    {"x509.ext.name_constraints", kExtNameConstraints},
    {"x509.ext.pkup", kExtPkup},
    {"x509.ext.tls_feature", kExtTlsFeature},
    {"x509.ext.subject_dir_attr", kExtSubjectDirAttrs},
    {"x509.ext.qc", kExtQc},
    {"x509.ext.ms_template", kExtMsTemplateV1},
    {"x509.ext.ms_template", kExtMsTemplateV2},
    {"x509.ext.ms_app_policy", kExtMsAppPolicies},
    {"x509.ext.ms_ca_version", kExtMsCaVersion},
    {"x509.ext.ms_sid", kExtMsSid},
    {"x509.ext.netscape.cert_type", kExtNsType},
    {"x509.ext.netscape.comment", kExtNsComment},
    {"x509.ext.ct_poison", kExtCtPoison},
    {"x509.ext.sct", kExtSctList},
};

/// True when `key` is read from the extension `oid`: its typed keys, or the raw `ext.<oid>` pair.
[[nodiscard]] inline bool key_reads_extension(std::string_view key, std::string_view oid) noexcept {
    if (key.starts_with("ext.")) {
        std::string_view named = key.substr(4);
        if (named.ends_with(".critical"))
            named.remove_suffix(9);
        return named == oid;
    }
    return std::ranges::any_of(kExtensionKeys, [&](const auto& k) {
        return k.second == oid && key.starts_with(k.first) &&
               (key.size() == k.first.size() || key[k.first.size()] == '.');
    });
}

/// True when the decode cannot answer `key` on this object. A typed key of an extension whose record is `failed`
/// cannot be answered; the raw `ext.<oid>` value can, it was read before the typed decode. On an object that did
/// not decode, a decoded key is answered only where the record of its extension says that part was read.
[[nodiscard]] inline bool cannot_judge(std::string_view key, const ObjectRecord& rec) noexcept {
    if (!is_decoded_key(key))
        return false;
    const bool raw = key.starts_with("ext.");
    bool read = false;
    for (const ExtRecord& e : rec.exts) {
        if (!key_reads_extension(key, e.oid))
            continue;
        if (!raw && e.decode == DecodeStatus::failed)
            return true;
        read = read || raw || e.decode == DecodeStatus::ok;
    }
    return rec.decode != DecodeStatus::ok && !read;
}

} // namespace detail

/// True when every predicate holds for this object at this occurrence. What a decode cannot answer (an absent
/// field there is a failure, not a fact) is treated as met, so the object is delivered with its decode status
/// and a sweep never reads as complete over something it could not read: a typed key of an extension that
/// failed to decode, and on an object that did not decode every decoded key its extension records do not answer
/// (detail::cannot_judge). Predicates on the occurrence and on the whole-object digests always apply.
[[nodiscard]] inline bool matches_all(std::span<const Predicate> preds, const ObjectRecord& rec,
                                      std::span<const unsigned char> bytes, const Occurrence& occ) {
    for (const Predicate& p : preds) {
        if (detail::cannot_judge(p.key, rec))
            continue;
        const bool any = detail::any_value(p.key, rec, bytes, occ, [&](FieldType t, std::string_view v) {
            return p.op == Op::exists || p.op == Op::absent || detail::value_matches(p, t, v);
        });
        if (p.op == Op::absent ? any : !any)
            return false;
    }
    return true;
}

} // namespace yuzu::shared::cert
