// file_search_query.hpp -- the query model of the on-demand file search: a leaf-name Pattern, the
// name semantics that canonicalise it and the candidate names, and the query hash that binds a
// result cursor to the query that produced it.
//
// Pattern language (deliberately tiny, so the matcher is provably bounded): '*' matches any run of
// bytes including none; '?' matches one UTF-8 scalar (or one byte where the bytes at that position
// are not a well-formed scalar); every other byte, '[' and ']' included, is a literal. No classes,
// no escapes, no regex. Leaf names only: '/' and NUL are refused.
//
// The matcher is COMPLETE under exactly those semantics: it accepts a name if and only if SOME
// way of spending each '*' makes the pattern consume the name. It does not backtrack: it tracks,
// pattern byte by pattern byte, the set of name offsets the pattern so far can end at, so the work
// is at most (canonical pattern bytes) * (canonical name bytes + 1) and no recursion or heap use
// beyond the canonical name. A '?' width depends on the name position, so a single backtrack
// point (the last star) is NOT enough once a pattern has two stars and a '?'.
//
// This hashes the query text, never file content. Platform-agnostic pure C++ with no OS call and
// no I/O: the zero-dependency leaf-helper convention of this directory.
#pragma once

#include "file_search_position.hpp"
#include "sha256.hpp"
#include "wire_utf8.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::file_search {

// Limits on the RAW pattern, before a run of '*' collapses to one and before canonicalisation:
// every '*' counts, a run included.
inline constexpr std::size_t kMaxPatternBytes = 128;
inline constexpr std::size_t kMaxStars = 4;
inline constexpr std::size_t kMinLiteralBytes = 3;
// A canonical pattern or name longer than this cannot be matched (bounds the matcher's work).
inline constexpr std::size_t kMaxCanonicalPatternBytes = 4 * kMaxPatternBytes;
// The assert below proves one thing only: a RAW name at the position bound (kMaxNameBytes, 765)
// fits the matcher before it is canonicalised. It does not prove the canonical form fits, on any
// OS: the macOS canonicaliser (normalisation and case folding) can expand a name, and the Windows
// upper-casing sizes its result separately, with nothing checking that it keeps the length. A name
// either one pushes past this cap is not_evaluated, which the walk records as a `name_too_long` gap
// (agents/plugins/file_search/src/file_search_driver.hpp), never as a non-match. That gap is the
// intended honest answer, pinned in test_file_search_query.cpp ("A canonicaliser that expands a
// short name past the cap"); raising the cap only moves where the gap starts.
inline constexpr std::size_t kMaxCanonicalNameBytes = 4 * 255;
static_assert(kMaxCanonicalNameBytes >= kMaxNameBytes, "a raw name a Position can hold must fit the matcher");

enum class PatternError { empty, too_long, too_many_stars, too_few_literals, forbidden_byte };

/// The answer for one name: not_evaluated is neither a match nor a non-match (see Pattern::evaluate).
enum class Match { no, yes, not_evaluated };

using Canonicaliser = std::function<std::string(std::string_view)>;

/// How names are compared: the id is bound into the query hash; canon maps both the pattern and
/// every candidate name to the form that is compared byte for byte.
/// CONTRACT: canon is pure, its id names exactly one behaviour, and it never writes a '*' or '?'
/// its input did not hold; compile() checks the star and literal limits again on its output.
struct NameSemantics {
    std::string id;
    Canonicaliser canon;
};

[[nodiscard]] inline NameSemantics byte_exact() {
    return {"bytes", [](std::string_view s) { return std::string(s); }};
}

/// Folds A-Z to a-z and leaves every other byte alone. Full Unicode case folding and
/// normalisation need OS services (ICU / CharLowerW / CFString), so an OS leg injects those as its
/// own NameSemantics; this one is the portable floor.
[[nodiscard]] inline NameSemantics ascii_case_fold() {
    return {"ascii_fold", [](std::string_view s) {
                std::string out(s);
                for (auto& c : out)
                    if (c >= 'A' && c <= 'Z')
                        c = static_cast<char>(c - 'A' + 'a');
                return out;
            }};
}

/// The matcher of the pattern language above, over a canonical pattern and a canonical name. `steps` grows by one per
/// (pattern byte, name offset) cell visited, at most (pattern bytes) * (name bytes + 1). not_evaluated for a name
/// over kMaxCanonicalNameBytes (it costs no steps): the caller says so, it is not a non-match. The pattern is the
/// caller's to bound (Pattern::compile bounds a name pattern, valid_product_filter a product pattern).
[[nodiscard]] inline Match glob_match_counted(std::string_view pattern, std::string_view name, std::size_t& steps) {
    if (name.size() > kMaxCanonicalNameBytes)
        return Match::not_evaluated;
    // rows[r][n]: the pattern bytes consumed so far can end exactly at name offset n.
    std::array<std::array<bool, kMaxCanonicalNameBytes + 1>, 2> rows{};
    auto* cur = &rows[0];
    auto* nxt = &rows[1];
    (*cur)[0] = true;
    const std::size_t cells = name.size() + 1;
    for (const char pc : pattern) {
        steps += cells;
        if (pc == '*') {
            // Any run of bytes, including none: every offset at or after a reachable one.
            for (std::size_t n = 1; n < cells; ++n)
                (*cur)[n] = (*cur)[n] || (*cur)[n - 1];
            continue;
        }
        std::fill_n(nxt->begin(), cells, false);
        bool any = false;
        for (std::size_t n = 0; n < name.size(); ++n) {
            if (!(*cur)[n])
                continue;
            if (pc == '?') {
                const std::size_t len = utf8_scalar_len(name, n);
                (*nxt)[n + (len == 0 ? 1 : len)] = true;
                any = true;
            } else if (pc == name[n]) {
                (*nxt)[n + 1] = true;
                any = true;
            }
        }
        if (!any)
            return Match::no;
        std::swap(cur, nxt);
    }
    return (*cur)[name.size()] ? Match::yes : Match::no;
}

class Pattern {
public:
    [[nodiscard]] static std::expected<Pattern, PatternError> compile(std::string_view raw,
                                                                      const NameSemantics& sem) {
        if (raw.empty())
            return std::unexpected(PatternError::empty);
        if (raw.size() > kMaxPatternBytes)
            return std::unexpected(PatternError::too_long);
        std::string collapsed;
        collapsed.reserve(raw.size());
        for (const char c : raw) {
            if (c == '/' || c == '\0')
                return std::unexpected(PatternError::forbidden_byte);
            if (c != '*' || collapsed.empty() || collapsed.back() != '*')
                collapsed.push_back(c);
        }
        if (const auto e = over_limits(raw))
            return std::unexpected(*e);
        Pattern p;
        p.canon_fn_ = sem.canon;
        p.sem_id_ = sem.id;
        p.canonical_ = p.canon_fn_ ? p.canon_fn_(collapsed) : collapsed;
        if (p.canonical_.size() > kMaxCanonicalPatternBytes)
            return std::unexpected(PatternError::too_long);
        if (const auto e = over_limits(p.canonical_)) // a canonicaliser must not add a wildcard
            return std::unexpected(*e);
        return p;
    }

    /// A plain yes or no; false ALSO when the name could not be evaluated (see evaluate). A caller
    /// that reports what it did not search uses evaluate().
    [[nodiscard]] bool matches(std::string_view raw_name) const {
        return evaluate(raw_name) == Match::yes;
    }

    /// not_evaluated: the canonical name is over kMaxCanonicalNameBytes (an expanding canonicaliser,
    /// or a name bound raised past the matcher's), so a real match must not read as "no match": the
    /// caller records a gap for it.
    [[nodiscard]] Match evaluate(std::string_view raw_name) const {
        std::size_t steps = 0;
        return evaluate_counted(raw_name, steps);
    }

    /// matches(), also reporting the matcher's work: one step per (pattern byte, name offset) cell
    /// it visits, so steps grow by at most (canonical pattern bytes) * (canonical name bytes + 1);
    /// lets a test assert the worst-case bound. A name over the canonical cap costs no steps.
    [[nodiscard]] bool matches_counted(std::string_view raw_name, std::size_t& steps) const {
        return evaluate_counted(raw_name, steps) == Match::yes;
    }

    /// evaluate(), also reporting the matcher's work (see matches_counted).
    [[nodiscard]] Match evaluate_counted(std::string_view raw_name, std::size_t& steps) const {
        const std::string name = canon_fn_ ? canon_fn_(raw_name) : std::string(raw_name);
        return glob_match_counted(canonical_, name, steps);
    }

    [[nodiscard]] const std::string& canonical() const noexcept { return canonical_; }
    [[nodiscard]] const std::string& semantics_id() const noexcept { return sem_id_; }

private:
    Pattern() = default;
    // The star and literal limits, checked on the raw pattern and again on the canonical one.
    [[nodiscard]] static std::optional<PatternError> over_limits(std::string_view s) {
        const auto stars = static_cast<std::size_t>(std::ranges::count(s, '*'));
        const auto marks = static_cast<std::size_t>(std::ranges::count(s, '?'));
        if (stars > kMaxStars)
            return PatternError::too_many_stars;
        if (s.size() - stars - marks < kMinLiteralBytes)
            return PatternError::too_few_literals;
        return std::nullopt;
    }
    Canonicaliser canon_fn_;
    std::string canonical_;
    std::string sem_id_;
};

enum class Kinds { files, directories, both };

// ---- the version and product filters ----
//
// What the filters compare is what an executable's own header DECLARES, read by the agent-core header read
// (binary_version_read.hpp); this file holds only the request's grammar and the comparison, both pure.
//
// version: an optional operator (=, >=, <=, >, <; default =) and then 1 to kMaxVersionFilterComponents
// dot-separated decimal components, each at most 4294967295, and at most kMaxVersionFilterBytes in all. '='
// compares the components GIVEN (`10.0` matches 10.0.19041.1 and not 10.1); the ordered operators compare after
// zero-padding both sides to the longer. product: 1 to kMaxProductFilterBytes of well-formed text with no
// control byte and at most kMaxStars stars, matched as the name pattern language (`*`, `?`, every other byte
// a literal) against the product name a file declares, ASCII-case-insensitively. A pattern with no wildcard
// matches only a name equal to it.
inline constexpr std::size_t kMaxVersionFilterBytes = 64;
inline constexpr std::size_t kMaxVersionFilterComponents = 5;
inline constexpr std::size_t kMaxProductFilterBytes = 128;

enum class VersionOp { eq, ge, le, gt, lt };

/// The one spelling of each operator, two-character ones first so a prefix scan reads ">=" before ">".
inline constexpr std::array<std::pair<std::string_view, VersionOp>, 5> kVersionOps{
    {{">=", VersionOp::ge}, {"<=", VersionOp::le}, {"=", VersionOp::eq}, {">", VersionOp::gt}, {"<", VersionOp::lt}}};

struct VersionFilter {
    VersionOp op{VersionOp::eq};
    std::vector<std::uint32_t> components; // 1 to kMaxVersionFilterComponents

    /// nullopt for text outside the grammar above: empty, an unknown operator, an empty component, a leading,
    /// trailing or doubled dot, a non-digit (a space included), too many components or a component over 2^32-1.
    [[nodiscard]] static std::optional<VersionFilter> parse(std::string_view text) {
        if (text.empty() || text.size() > kMaxVersionFilterBytes)
            return std::nullopt;
        VersionFilter f;
        for (const auto& [spelling, op] : kVersionOps)
            if (text.starts_with(spelling)) {
                f.op = op;
                text.remove_prefix(spelling.size());
                break;
            }
        for (std::size_t at = 0; at <= text.size();) {
            const std::size_t dot = (std::min)(text.find('.', at), text.size());
            const std::string_view group = text.substr(at, dot - at);
            if (group.empty() || f.components.size() == kMaxVersionFilterComponents)
                return std::nullopt;
            std::uint64_t n = 0;
            for (const char c : group) {
                if (c < '0' || c > '9')
                    return std::nullopt;
                n = n * 10 + static_cast<std::uint64_t>(c - '0');
                if (n > 0xFFFFFFFFull)
                    return std::nullopt;
            }
            f.components.push_back(static_cast<std::uint32_t>(n));
            at = dot + 1;
        }
        return f;
    }

    /// Whether the version a file declares satisfies the filter.
    [[nodiscard]] bool matches(std::span<const std::uint32_t> declared) const {
        const auto at = [](std::span<const std::uint32_t> v, std::size_t i) { return i < v.size() ? v[i] : 0u; };
        const std::span<const std::uint32_t> want{components};
        if (op == VersionOp::eq) {
            for (std::size_t i = 0; i < want.size(); ++i)
                if (at(declared, i) != want[i])
                    return false;
            return true;
        }
        int order = 0; // declared against the filter, both padded with zeros
        for (std::size_t i = 0, n = (std::max)(want.size(), declared.size()); i < n && order == 0; ++i)
            if (const std::uint32_t d = at(declared, i), w = at(want, i); d != w)
                order = d < w ? -1 : 1;
        switch (op) {
        case VersionOp::ge:
            return order >= 0;
        case VersionOp::le:
            return order <= 0;
        case VersionOp::gt:
            return order > 0;
        case VersionOp::lt:
            return order < 0;
        case VersionOp::eq:
            break;
        }
        return false;
    }

    /// The one spelling of the filter (the operator always explicit): what the query hash binds.
    [[nodiscard]] std::string canonical() const {
        std::string out;
        for (const auto& [spelling, o] : kVersionOps)
            if (o == op)
                out = spelling;
        for (std::size_t i = 0; i < components.size(); ++i) {
            if (i != 0)
                out += '.';
            out += std::to_string(components[i]);
        }
        return out;
    }
};

/// A product filter the grammar admits: 1 to kMaxProductFilterBytes, every byte part of a well-formed UTF-8
/// scalar, none a control byte, and no more than kMaxStars stars (what bounds the matcher's work).
[[nodiscard]] inline bool valid_product_filter(std::string_view text) {
    if (text.empty() || text.size() > kMaxProductFilterBytes)
        return false;
    if (static_cast<std::size_t>(std::ranges::count(text, '*')) > kMaxStars)
        return false;
    for (std::size_t i = 0; i < text.size();) {
        const std::size_t n = utf8_scalar_len(text, i);
        const auto c = static_cast<unsigned char>(text[i]);
        if (n == 0 || (n == 1 && (c < 0x20 || c == 0x7F)))
            return false;
        i += n;
    }
    return true;
}

/// ASCII A-Z folded to a-z, every other byte as it is.
[[nodiscard]] inline std::string fold_ascii(std::string_view text) {
    std::string out(text);
    for (auto& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

/// Whether a declared product name matches a product filter already folded by fold_ascii: the matcher of the
/// name pattern language over the ASCII-folded name. A declared name is at most kMaxProductNameBytes, under the
/// matcher's name cap, so the answer is always a yes or a no.
[[nodiscard]] inline bool product_matches(std::string_view folded_pattern, std::string_view name) {
    std::size_t steps = 0;
    return glob_match_counted(folded_pattern, fold_ascii(name), steps) == Match::yes;
}

struct Query {
    Pattern pattern;
    Kinds kinds{Kinds::files};
    std::string root;
    std::optional<VersionFilter> version{}; // present: only files whose header declares a matching version
    std::string product{};                // lower-cased (fold_ascii); non-empty: only files declaring a match

    [[nodiscard]] bool has_filter() const noexcept { return version.has_value() || !product.empty(); }
};

/// First 16 bytes of SHA-256 over a domain-separated, length-prefixed serialisation of the query.
/// It binds a cursor to its query; it is not a secret.
///
/// A query with NO filter hashes exactly as it always has (tag v1, the four fields), so every cursor and pinned
/// vector of an unfiltered search stands. A query WITH a filter hashes under tag v2: the same four fields, then
/// the canonical version text and the lower-cased product, each length-prefixed (an absent one is empty). A
/// cursor replayed under another filter, or with a filter added or removed, is therefore not this query's.
[[nodiscard]] inline std::array<std::uint8_t, 16> query_hash(const Query& q) {
    std::string buf = q.has_filter() ? "yuzu.file_search.query.v2" : "yuzu.file_search.query.v1";
    const auto put_str = [&buf](const std::string& s) {
        const auto n = static_cast<std::uint32_t>(s.size());
        for (int i = 0; i < 4; ++i)
            buf.push_back(static_cast<char>((n >> (8 * i)) & 0xFFu));
        buf += s;
    };
    put_str(q.pattern.canonical());
    put_str(q.pattern.semantics_id());
    buf.push_back(static_cast<char>(q.kinds));
    put_str(q.root);
    if (q.has_filter()) {
        put_str(q.version ? q.version->canonical() : std::string{});
        put_str(q.product);
    }
    Sha256 sha;
    sha.update(buf.data(), buf.size());
    const auto digest = sha.raw_digest();
    std::array<std::uint8_t, 16> out{};
    std::copy_n(digest.begin(), out.size(), out.begin());
    return out;
}

} // namespace yuzu::shared::file_search
