/**
 * test_file_search_query.cpp -- unit tests for agents/shared/file_search_query.hpp: the leaf-name
 * pattern compiler/matcher and the query hash of the on-demand file search. Pure and portable:
 * no filesystem, process or clock, so it runs unguarded on every OS.
 */
#include <catch2/catch_test_macros.hpp>

#include <file_search_cursor.hpp>
#include <file_search_query.hpp>
#include <wire_utf8.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <vector>

namespace fs = yuzu::shared::file_search;

namespace {
bool accepts(std::string_view p, const fs::NameSemantics& s = fs::byte_exact()) {
    return fs::Pattern::compile(p, s).has_value();
}
fs::PatternError err(std::string_view p) {
    auto r = fs::Pattern::compile(p, fs::byte_exact());
    REQUIRE(!r.has_value());
    return r.error();
}
bool m(std::string_view p, std::string_view name, const fs::NameSemantics& s = fs::byte_exact()) {
    auto r = fs::Pattern::compile(p, s);
    REQUIRE(r.has_value());
    return r->matches(name);
}
fs::Query q(std::string_view p, fs::Kinds k, std::string root,
            const fs::NameSemantics& s = fs::byte_exact()) {
    return fs::Query{*fs::Pattern::compile(p, s), k, std::move(root)};
}

// The oracle for the differential test: the stated semantics, written the obvious way. Pattern
// bytes other than '*' and '?' are literals compared byte for byte; '*' matches any run of bytes
// including none; '?' matches exactly one UTF-8 scalar when utf8_scalar_len reports one at that
// name offset and exactly one byte otherwise. It recurses and is exponential in the number of
// stars on purpose (it tries every way of spending every star); the production matcher must not.
bool ref_match(std::string_view pat, std::size_t pi, std::string_view name, std::size_t ni) {
    if (pi == pat.size())
        return ni == name.size();
    if (pat[pi] == '*') {
        for (std::size_t k = ni; k <= name.size(); ++k)
            if (ref_match(pat, pi + 1, name, k))
                return true;
        return false;
    }
    if (ni == name.size())
        return false;
    if (pat[pi] == '?') {
        const std::size_t len = yuzu::shared::utf8_scalar_len(name, ni);
        return ref_match(pat, pi + 1, name, ni + (len == 0 ? 1 : len));
    }
    return pat[pi] == name[ni] && ref_match(pat, pi + 1, name, ni + 1);
}

std::string hex_bytes(std::string_view s) {
    static constexpr char d[] = "0123456789abcdef";
    std::string o;
    for (const char c : s) {
        o += "\\x";
        o.push_back(d[(static_cast<unsigned char>(c) >> 4) & 0xF]);
        o.push_back(d[static_cast<unsigned char>(c) & 0xF]);
    }
    return o;
}
} // namespace

TEST_CASE("file_search pattern: accepted shapes", "[file_search][query]") {
    CHECK(accepts("*.log"));
    CHECK(accepts("conf?g*"));
    CHECK(accepts(std::string(128, 'a')));
    CHECK(accepts("a*b*c*d*efg")); // exactly 4 stars
    CHECK(accepts("abc"));         // exactly 3 literals
    CHECK(accepts("[a]b"));        // '[' and ']' are literals
}

TEST_CASE("file_search pattern: named refusals", "[file_search][query]") {
    CHECK(err("") == fs::PatternError::empty);
    CHECK(err(std::string(129, 'a')) == fs::PatternError::too_long);
    CHECK(err("a*b*c*d*e*fgh") == fs::PatternError::too_many_stars);
    CHECK(err("abc*****") == fs::PatternError::too_many_stars);         // a run counts every star
    CHECK(err("a**b**c**d**efgh") == fs::PatternError::too_many_stars); // 8 raw, 4 once collapsed
    CHECK(err("*a?b*") == fs::PatternError::too_few_literals);
    CHECK(err("abc/def") == fs::PatternError::forbidden_byte);
    CHECK(err(std::string_view("ab\0cd", 5)) == fs::PatternError::forbidden_byte);
    CHECK(err("a**b") == fs::PatternError::too_few_literals);
}

TEST_CASE("file_search pattern: star runs collapse; brackets are literal", "[file_search][query]") {
    const auto a = fs::Pattern::compile("ab**c", fs::byte_exact());
    const auto b = fs::Pattern::compile("ab*c", fs::byte_exact());
    REQUIRE(a);
    REQUIRE(b);
    CHECK(a->canonical() == b->canonical());
    CHECK(a->canonical() == "ab*c");
    CHECK(m("[ab]c", "[ab]c"));
    CHECK_FALSE(m("[ab]c", "ac"));
}

TEST_CASE("file_search matcher: stars, '?' and length", "[file_search][query]") {
    CHECK(m("*.log", "x.log"));
    CHECK(m("*.log", ".log"));
    CHECK_FALSE(m("*.log", "x.logs"));
    CHECK(m("a*bcd", "aXXbcd"));
    CHECK(m("a*bcd", "abcd"));
    CHECK(m("abc*", "abc"));
    CHECK(m("abc*", "abcdef"));
    CHECK_FALSE(m("abc*", "ab"));
    CHECK(m("a*b*cde", "aXbYbcde")); // backtracks past the first 'b'
    CHECK(m("ab?d", "abcd"));
    CHECK_FALSE(m("ab?d", "abd"));
    CHECK_FALSE(m("ab?d", "abccd"));
}

TEST_CASE("file_search matcher: '?' is one scalar, or one byte of a bad sequence",
          "[file_search][query]") {
    CHECK(m("abc?", "abc\xc3\xa9"));         // U+00E9
    CHECK(m("abc?", "abc\xf0\x9f\x98\x80")); // U+1F600
    CHECK(m("abc?", "abc\xc3"));             // truncated lead byte is one byte
    CHECK(m("abc??", "abc\xc3\xff"));        // two invalid bytes, one '?' each
    CHECK_FALSE(m("abc?", "abc\xc3\xff"));   // two bytes cannot fit one '?'
    CHECK_FALSE(m("abc??", "abc\xc3\xa9"));  // a valid scalar is one '?', not two
}

TEST_CASE("file_search matcher: a star may split a scalar so later '?' fit", "[file_search][query]") {
    // '*' empty makes the first '?' swallow the whole scalar and strand the second; the star must
    // take the lead bytes so each '?' consumes one stray byte.
    CHECK(m("abc*??", "abc\xf0\x9f\x98\x80"));
    CHECK(m("abc*??", "abc\xf0\x9f\x98\x80", fs::ascii_case_fold()));
    CHECK(m("abc*?", "abc\xc3\xa9"));
    CHECK_FALSE(m("abc*???", "abc\xc3\xa9")); // only two bytes after abc
}

TEST_CASE("file_search matcher: complete with several stars and '?'", "[file_search][query]") {
    // A '?' is one scalar or one byte depending on where it lands, so an earlier star's shortest
    // choice can overshoot. Here the first '*' must take U+1F600's lead byte so '?' takes a stray
    // byte, leaving \x98 \x80 \x98 Z for the rest; a matcher that keeps one backtrack point
    // (the last star) answers false.
    CHECK(m("*?\x98*\x80\x98Z", "\xf0\x9f\x98\x80\x98Z"));
    CHECK(m("*?\x98*\x80\x98Z", "\xf0\x9f\x98\x80\x98Z", fs::ascii_case_fold()));
    CHECK_FALSE(m("*?\x98*\x80\x98Z", "\xf0\x9f\x98\x80\x98")); // no Z
    CHECK(m("abc*??", "abc\xf0\x9f\x98\x80"));                    // the single-star case
    CHECK(m("a*?*bcd", "a\xc3\xa9" "bcd"));
    CHECK_FALSE(m("a*??*bcd", "a\xc3\xa9" "bcd")); // two '?' leave only "cd" for "bcd"
}

TEST_CASE("file_search pattern: limits apply to the raw pattern, then the canonical one",
          "[file_search][query]") {
    // An injected canonicaliser that doubles every byte: 128 raw bytes -> 256 canonical (fine);
    // the 512-byte canonical ceiling is 4 * kMaxPatternBytes.
    const auto dbl = [](std::size_t factor) {
        return fs::NameSemantics{"x", [factor](std::string_view s) {
                                     std::string o;
                                     for (const char c : s)
                                         o.append(factor, c);
                                     return o;
                                 }};
    };
    const std::string raw128(128, 'a');
    CHECK(fs::Pattern::compile(raw128, dbl(4)).has_value()); // exactly 512
    const auto over = fs::Pattern::compile(raw128, dbl(5));  // 640 > 512
    REQUIRE(!over.has_value());
    CHECK(over.error() == fs::PatternError::too_long);
    // Validation is on the RAW pattern: 2 raw literals stay refused even if canon expands them,
    // and a raw '/' is refused before canonicalisation can rewrite it away.
    CHECK(fs::Pattern::compile("ab", dbl(4)).error() == fs::PatternError::too_few_literals);
    const fs::NameSemantics slash_eater{"y", [](std::string_view s) {
                                            std::string o(s);
                                            for (auto& c : o)
                                                if (c == '/')
                                                    c = 'x';
                                            return o;
                                        }};
    CHECK(fs::Pattern::compile("abc/def", slash_eater).error() == fs::PatternError::forbidden_byte);
    CHECK(fs::Pattern::compile(std::string(129, 'a'), dbl(1)).error() ==
          fs::PatternError::too_long);
    // A canonicaliser that writes wildcards stays bounded: both numeric limits hold on its output.
    const auto to = [](std::string out) {
        return fs::NameSemantics{"z", [out](std::string_view) { return out; }};
    };
    CHECK_FALSE(accepts("abc", to("abc*****"))); // five stars
    CHECK_FALSE(accepts("abc", to("***")));      // no literal left
    CHECK_FALSE(accepts("abc", to("ab?")));      // a '?' is not a literal
    CHECK(accepts("abc", to("a*b*c*d*e?")));     // four stars and five literals: within both
}

TEST_CASE("file_search semantics: ascii fold vs byte exact", "[file_search][query]") {
    CHECK(m("*.txt", "README.TXT", fs::ascii_case_fold()));
    CHECK_FALSE(m("*.txt", "README.TXT"));
    // Non-ASCII bytes are untouched: U+00C9 does not fold to U+00E9.
    CHECK_FALSE(m("caf\xc3\xa9*", "CAF\xc3\x89", fs::ascii_case_fold()));
    CHECK(m("caf\xc3\xa9*", "CAF\xc3\xa9", fs::ascii_case_fold()));
}

TEST_CASE("file_search matcher: worst-case work is bounded", "[file_search][query]") {
    // 4 stars, 128 bytes, adversarial name of one repeated byte (no match at the end).
    std::string pat = "*a*a*a*a" + std::string(119, 'a') + "b";
    REQUIRE(pat.size() == 128);
    const auto p = fs::Pattern::compile(pat, fs::byte_exact());
    REQUIRE(p);
    const std::string name(255, 'a');
    std::size_t steps = 0;
    CHECK_FALSE(p->matches_counted(name, steps));
    CHECK(steps <= (name.size() + 1) * (p->canonical().size() + 1));
    // Fixed constants, independent of the header: 128 pattern bytes x (255 + 1) name offsets.
    CHECK(steps <= 128u * 256u);
    // The same bound for a pattern full of '?' and 4 stars against 63 four-byte scalars plus
    // three 'a', the shape where a '?' width varies with position.
    const auto hostile =
        fs::Pattern::compile("*?a*?a*?a*?a" + std::string(116, 'a'), fs::byte_exact());
    REQUIRE(hostile);
    REQUIRE(hostile->canonical().size() == 128);
    std::string wide;
    for (int i = 0; i < 63; ++i)
        wide += "\xf0\x9f\x98\x80";
    wide += "aaa";
    REQUIRE(wide.size() == 255);
    steps = 0;
    CHECK_FALSE(hostile->matches_counted(wide, steps));
    CHECK(steps <= 128u * 256u);
    // A name over the canonical cap never matches and costs nothing, and it is NOT EVALUATED: neither
    // a match nor a non-match, so a caller can record a gap instead of reading it as "no match".
    steps = 0;
    const std::string over(fs::kMaxCanonicalNameBytes + 1, 'a');
    CHECK_FALSE(p->matches_counted(over, steps));
    CHECK(steps == 0);
    CHECK(p->evaluate(over) == fs::Match::not_evaluated);
    CHECK(p->evaluate(std::string(255, 'a')) == fs::Match::no); // an ordinary miss is a plain no
    // A canonicaliser that expands a short name past the cap (only a name with a 'b', so the pattern
    // itself still compiles): a real match reads as not evaluated.
    fs::NameSemantics grow = fs::byte_exact();
    grow.canon = [](std::string_view s) {
        return s.find('b') == std::string_view::npos ? std::string(s)
                                                     : std::string(s) + std::string(fs::kMaxCanonicalNameBytes, 'x');
    };
    const auto grown = fs::Pattern::compile("aaa*", grow);
    REQUIRE(grown);
    CHECK(grown->evaluate("aaac") == fs::Match::yes);
    CHECK(grown->evaluate("aaab") == fs::Match::not_evaluated);
    CHECK_FALSE(grown->matches("aaab")); // the bool form cannot say why
    // At the cap itself the matcher still answers, through its last cells (offsets 1019, 1020).
    const std::string head(fs::kMaxCanonicalNameBytes - 4, 'a');
    CHECK(m("aaa*?", head + "\xf0\x9f\x98\x80")); // one scalar ends at the last offset
    CHECK(m("aaa*?", head + "aaa\xf0"));          // a stray lead byte is the last byte
}

TEST_CASE("file_search matcher: the free function and the pattern agree on result and work",
          "[file_search][query]") {
    // glob_match_counted is the matcher the pattern's evaluate_counted runs: same answer, same step count.
    const std::array<std::string_view, 5> pats = {"*.txt", "ab?cd", "*abc*d*", "caf\xc3\xa9*", "abc?"};
    const std::array<std::string_view, 5> names = {"notes.txt", "abXcd", "xabcxd", "caf\xc3\xa9", "abc\xf0\x9f\x98\x80"};
    for (const auto pat : pats) {
        const auto p = fs::Pattern::compile(pat, fs::byte_exact());
        REQUIRE(p);
        for (const auto name : names) {
            std::size_t member_steps = 0;
            std::size_t free_steps = 0;
            CHECK(p->evaluate_counted(name, member_steps) ==
                  fs::glob_match_counted(p->canonical(), name, free_steps));
            CHECK(member_steps == free_steps);
        }
    }
    // A name over the cap is not evaluated and costs nothing, through either entry point.
    const std::string over(fs::kMaxCanonicalNameBytes + 1, 'a');
    std::size_t steps = 0;
    CHECK(fs::glob_match_counted("a*", over, steps) == fs::Match::not_evaluated);
    CHECK(steps == 0);
}

TEST_CASE("file_search query_hash: stable, field-sensitive, length-prefixed", "[file_search][query]") {
    const auto base = fs::query_hash(q("*.log", fs::Kinds::files, "/var"));
    CHECK(base == fs::query_hash(q("*.log", fs::Kinds::files, "/var")));
    CHECK(base != fs::query_hash(q("*.txt", fs::Kinds::files, "/var")));
    CHECK(base != fs::query_hash(q("*.log", fs::Kinds::files, "/var", fs::ascii_case_fold())));
    CHECK(base != fs::query_hash(q("*.log", fs::Kinds::directories, "/var")));
    CHECK(base != fs::query_hash(q("*.log", fs::Kinds::both, "/var")));
    CHECK(base != fs::query_hash(q("*.log", fs::Kinds::files, "/vat")));
    // Moving a byte across the pattern/root boundary must not collide.
    CHECK(fs::query_hash(q("abc*", fs::Kinds::files, "d")) !=
          fs::query_hash(q("abc*d", fs::Kinds::files, "")));
    CHECK(fs::query_hash(q("abcd", fs::Kinds::files, "ef")) !=
          fs::query_hash(q("abcde", fs::Kinds::files, "f")));
}

TEST_CASE("file_search query_hash: a regex, a depth, a base directory and a digest bind the cursor",
          "[file_search][query]") {
    const fs::Query plain = q("abcd", fs::Kinds::files, "/var");
    fs::Query regex = plain; // the same pattern text, matched as a regex
    regex.pattern = *fs::Regex::compile("abcd", fs::byte_exact());
    fs::Query deep = plain;
    deep.max_depth = 2;
    fs::Query based = plain;
    based.base_dir = "/var";
    fs::Query digest = plain;
    digest.sha256 = std::string(64, 'a');

    const auto base = fs::query_hash(plain);
    std::vector<fs::QueryHash> seen{base};
    for (const fs::Query* other : {&regex, &deep, &based, &digest}) {
        const auto h = fs::query_hash(*other);
        CHECK(std::ranges::find(seen, h) == seen.end());
        seen.push_back(h);
        // A cursor issued for the plain query is refused by the other one.
        fs::Cursor c;
        c.query_hash = base;
        const auto decoded = fs::decode_cursor(fs::encode_cursor(c), h);
        REQUIRE_FALSE(decoded.has_value());
        CHECK(decoded.error() == fs::CursorError::query_mismatch);
    }
    fs::Query deeper = deep;
    deeper.max_depth = 3;
    CHECK(fs::query_hash(deep) != fs::query_hash(deeper));

    fs::Query upper = digest;
    upper.sha256 = std::string(64, 'A');
    CHECK(fs::query_hash(upper) == fs::query_hash(digest));
}

TEST_CASE("file_search query_hash: pinned serialisation vectors", "[file_search][query]") {
    // Digests computed independently (Python hashlib) over
    // "yuzu.file_search.query.v1" | u32le len + pattern | u32le len + semantics id | kinds byte |
    // u32le len + root, truncated to the first 16 bytes. Pins domain, field order, little-endian
    // length prefixes, kinds encoding (files=0, directories=1, both=2) and truncation.
    const auto hex = [](const std::array<std::uint8_t, 16>& h) {
        static constexpr char d[] = "0123456789abcdef";
        std::string s;
        for (const auto b : h) {
            s.push_back(d[b >> 4]);
            s.push_back(d[b & 0xF]);
        }
        return s;
    };
    CHECK(hex(fs::query_hash(q("*.log", fs::Kinds::files, "/var"))) ==
          "3004794b182618fbb2b77104aaa0f15d");
    CHECK(hex(fs::query_hash(q("abc*", fs::Kinds::both, "", fs::ascii_case_fold()))) ==
          "8d705f7e091a232521fbb710036e127d");
}

namespace {
using Version = std::vector<std::uint32_t>;
std::optional<fs::VersionFilter> vf(std::string_view text) {
    return fs::VersionFilter::parse(text);
}
bool vmatch(std::string_view filter, const Version& declared) {
    const auto f = vf(filter);
    REQUIRE(f.has_value());
    return f->matches(declared);
}
fs::Query filtered(std::optional<fs::VersionFilter> version, std::string product = "", std::string root = "/var") {
    fs::Query out = q("*.dll", fs::Kinds::files, std::move(root));
    out.version = std::move(version);
    out.product = std::move(product);
    return out;
}
} // namespace

TEST_CASE("file_search version filter: each operator parses and an unknown one is refused", "[file_search][query]") {
    CHECK(vf("10.0")->op == fs::VersionOp::eq);
    CHECK(vf("=10.0")->op == fs::VersionOp::eq);
    CHECK(vf(">=10.0")->op == fs::VersionOp::ge);
    CHECK(vf("<=10.0")->op == fs::VersionOp::le);
    CHECK(vf(">10.0")->op == fs::VersionOp::gt);
    CHECK(vf("<10.0")->op == fs::VersionOp::lt);
    CHECK(vf(">=10.0.19041.1")->components == Version{10, 0, 19041, 1});
    for (const std::string_view bad : {"==1", "=>1", "=<1", "!=1", "~1", "^1", "> =1", "<>1", ">=>1", "%1"})
        CHECK_FALSE(vf(bad).has_value());
}

TEST_CASE("file_search version filter: the grammar refuses everything else", "[file_search][query]") {
    CHECK(vf("0").has_value());
    CHECK(vf("1.2.3.4.5").has_value()); // five components
    CHECK(vf("4294967295").has_value());
    CHECK(vf("007.01").has_value());
    CHECK(vf("007.01")->canonical() == "=7.1");
    for (const std::string_view bad : {"", "=", ">=", ".", "1.", ".1", "1..2", "1.2.3.4.5.6", "4294967296",
                                       "99999999999999999999999", "1.x", "x", "1 .2", " 1", "1 ", "1,2", "-1", "+1",
                                       "1e3", "0x10"})
        CHECK_FALSE(vf(bad).has_value());
    CHECK_FALSE(vf(std::string_view("1.2\0", 4)).has_value()); // an embedded NUL is a non-digit
    CHECK_FALSE(vf(std::string(fs::kMaxVersionFilterBytes + 1, '0')).has_value()); // one byte too long
    CHECK(vf(std::string(fs::kMaxVersionFilterBytes, '0')).has_value());           // 64 zeros are the number 0
    CHECK_FALSE(vf(std::string(fs::kMaxVersionFilterBytes - 1, '1')).has_value()); // a number over 2^32 - 1
}

TEST_CASE("file_search version filter: = compares the components given", "[file_search][query]") {
    CHECK(vmatch("=10.0", {10, 0, 19041, 1}));
    CHECK(vmatch("10.0", {10, 0}));
    CHECK(vmatch("10", {10, 7, 7}));
    CHECK_FALSE(vmatch("=10.0", {10, 1}));
    CHECK_FALSE(vmatch("=10.0.19041", {10, 0, 19042, 0}));
    CHECK(vmatch("=3.0", {3}));          // the declared version is zero-padded
    CHECK_FALSE(vmatch("=3.1", {3}));
    CHECK(vmatch("=1.2.3.4.5", {1, 2, 3, 4, 5}));
}

TEST_CASE("file_search version filter: the ordered operators compare after zero-padding", "[file_search][query]") {
    CHECK(vmatch(">=10.0", {10, 0, 19041, 1}));
    CHECK(vmatch(">=10.0", {10, 0}));
    CHECK(vmatch(">=10.0", {11}));
    CHECK_FALSE(vmatch(">=10.0", {9, 99}));
    CHECK(vmatch(">10.0", {10, 0, 0, 1}));
    CHECK_FALSE(vmatch(">10.0", {10, 0}));
    CHECK_FALSE(vmatch(">10.0", {10, 0, 0, 0, 0}));
    CHECK(vmatch("<=10.0.19041", {10, 0, 19041}));
    CHECK(vmatch("<=10.0.19041", {10, 0, 19040, 99}));
    CHECK_FALSE(vmatch("<=10.0.19041", {10, 0, 19041, 1}));
    CHECK(vmatch("<10.0.19041", {10, 0, 19040, 99}));
    CHECK_FALSE(vmatch("<10.0.19041", {10, 0, 19041}));
    CHECK_FALSE(vmatch("<10.0.19041", {10, 0, 19041, 1}));
    CHECK(vmatch("<=0", {}));            // nothing declared pads to zeros (the driver never asks it of an absent version)
    CHECK(vmatch(">=4294967295", {4294967295u}));
    CHECK_FALSE(vmatch(">4294967295", {4294967295u}));
}

TEST_CASE("file_search product filter: grammar and comparison", "[file_search][query]") {
    CHECK(fs::valid_product_filter("Microsoft Windows"));
    CHECK(fs::valid_product_filter("caf\xC3\xA9 \xE2\x98\x83"));
    CHECK(fs::valid_product_filter(std::string(fs::kMaxProductFilterBytes, 'p')));
    CHECK_FALSE(fs::valid_product_filter(""));
    CHECK_FALSE(fs::valid_product_filter(std::string(fs::kMaxProductFilterBytes + 1, 'p')));
    CHECK_FALSE(fs::valid_product_filter(std::string("a\tb")));
    CHECK_FALSE(fs::valid_product_filter(std::string("a\0b", 3)));
    CHECK_FALSE(fs::valid_product_filter("a\x7f"));
    CHECK_FALSE(fs::valid_product_filter("\xff\xfe"));
    CHECK_FALSE(fs::valid_product_filter("a\xc3"));
    // ASCII-case-insensitive equality: the filter is held folded, the declared name is folded to compare
    CHECK(fs::fold_ascii("Microsoft(R) Windows") == "microsoft(r) windows");
    CHECK(fs::fold_ascii("A\xC3\x89Z") == "a\xC3\x89z"); // only A-Z fold; every other byte is untouched
    CHECK(fs::fold_ascii("Yuzu Fixture") == fs::fold_ascii("YUZU fixture"));
    CHECK(fs::fold_ascii("Yuzu Fixture") != fs::fold_ascii("Yuzu Fixture 2"));
}

TEST_CASE("file_search product filter: a glob over the ASCII-folded name", "[file_search][query]") {
    const auto pm = [](std::string_view filter, std::string_view name) {
        REQUIRE(fs::valid_product_filter(filter));
        return fs::product_matches(fs::fold_ascii(filter), name);
    };
    // A value with no wildcard matches only the name equal to it, case aside.
    CHECK(pm("Microsoft Office", "Microsoft Office"));
    CHECK(pm("Microsoft Office", "MICROSOFT office"));
    CHECK_FALSE(pm("Office", "Microsoft Office"));         // a fragment is not a match
    CHECK_FALSE(pm("Microsoft", "Microsoft Office"));
    CHECK_FALSE(pm("Microsoft Office", "Microsoft Office 2")); // nor is a longer name
    CHECK(pm("*office*", "Microsoft Office Professional"));
    CHECK(pm("*OFFICE*", "microsoft office"));
    CHECK(pm("microsoft*", "Microsoft Office"));
    CHECK_FALSE(pm("*office*", "Microsoft Word"));
    CHECK(pm("micro?oft office", "Microsoft Office"));
    CHECK_FALSE(pm("micro?oft office", "Microoft Office")); // '?' is one scalar, not none
    CHECK(pm("caf?", "CAF\xc3\xa9"));                       // '?' is one UTF-8 scalar
    CHECK_FALSE(pm("caf\xc3\xa9", "CAF\xc3\x89"));          // only A-Z fold
    CHECK(pm("*", "Anything"));
    CHECK(pm("*", "")); // the matcher answers an empty name; the driver skips a file that declares none first
    // Four stars are admitted, five are not; a star count is of the raw text.
    CHECK(fs::valid_product_filter("a*b*c*d*e"));
    CHECK_FALSE(fs::valid_product_filter("a*b*c*d*e*f"));
    CHECK_FALSE(fs::valid_product_filter("*****"));
    CHECK(fs::valid_product_filter("????"));
}

TEST_CASE("file_search product filter: the matcher's work is bounded by 128 x 257", "[file_search][query]") {
    // The longest filter and the longest declared name (256 bytes, binary_version's kMaxProductNameBytes), the
    // hostile shape: four stars and a final byte the name never has.
    const std::string filter = "*a*a*a*a" + std::string(119, 'a') + "b";
    REQUIRE(filter.size() == fs::kMaxProductFilterBytes);
    REQUIRE(fs::valid_product_filter(filter));
    std::size_t steps = 0;
    CHECK(fs::glob_match_counted(filter, std::string(256, 'a'), steps) == fs::Match::no);
    CHECK(steps <= 128u * 257u);
    CHECK(steps > 0);
}

TEST_CASE("file_search query_hash: a query with no filter keeps the v1 bytes, a filter binds the cursor",
          "[file_search][query]") {
    // The pinned v1 vectors above stand untouched: an unfiltered query is hashed exactly as before.
    const auto plain = fs::query_hash(q("*.dll", fs::Kinds::files, "/var"));
    CHECK(plain == fs::query_hash(filtered(std::nullopt)));
    CHECK_FALSE(filtered(std::nullopt).has_filter());

    const auto with_version = fs::query_hash(filtered(vf(">=10.0")));
    const auto with_product = fs::query_hash(filtered(std::nullopt, "10.0"));
    CHECK(with_version != plain); // a filter added
    CHECK(with_product != plain);
    CHECK(with_version != fs::query_hash(filtered(vf(">=10.1")))); // another filter
    CHECK(with_version != fs::query_hash(filtered(vf(">10.0"))));  // another operator
    CHECK(with_version != fs::query_hash(filtered(vf(">=10.0"), "windows"))); // a filter more
    CHECK(fs::query_hash(filtered(vf("=10.0"))) != with_product); // a version filter against a product of the same text
    CHECK(fs::query_hash(filtered(std::nullopt, "=10.0")) != fs::query_hash(filtered(vf("=10.0")))); // fields are positional
    CHECK(fs::query_hash(filtered(vf("10.0"))) == fs::query_hash(filtered(vf("=10.0")))); // one spelling per filter
    CHECK(fs::query_hash(filtered(vf("010.00"))) == fs::query_hash(filtered(vf("=10.0"))));
    CHECK(with_version == fs::query_hash(filtered(vf(">=10.0")))); // stable
    // the product is length-prefixed: it cannot be moved into the version slot or the root
    CHECK(fs::query_hash(filtered(std::nullopt, "windows", "/var")) !=
          fs::query_hash(filtered(std::nullopt, "indows", "/varw")));
}

TEST_CASE("file_search matcher: differential against an exhaustive reference",
          "[file_search][query]") {
    // Two hostile alphabets, alternated. `wide`: ASCII, both metacharacters, continuation bytes,
    // lead bytes, 2-, 3- and 4-byte scalars (incl. U+1F600) and 0xFF. `split`: the four bytes of
    // U+1F600 as separate tokens plus 'a', 'Z' and the metacharacters, with the whole scalar added
    // for names only, so a pattern byte lands inside a name's scalar and a '?' may take a stray
    // byte or the whole scalar. '*' and '?' appear twice in each pool to stay frequent.
    using Pool = std::vector<std::string_view>;
    static const Pool wide = {"a",    "b",    "c",    "A",    "B",    "Z",    "*",
                              "*",    "?",    "?",    "\x98", "\x80", "\xbf", "\x9f",
                              "\xf0", "\xc3", "\xa9", "\xe2", "\xff", "\xc3\xa9",
                              "\xe2\x82\xac", "\xf0\x9f\x98\x80"};
    static const Pool split_pat = {"\xf0", "\x9f", "\x98", "\x80", "a", "Z", "*", "*", "?", "?"};
    static const Pool split_name = {"\xf0", "\x9f", "\x98", "\x80", "a",
                                    "Z",    "\xf0\x9f\x98\x80", "\xf0\x9f\x98\x80"};
    std::mt19937 rng(0xC0FFEEu);
    const auto token = [&](const Pool& pool) -> std::string_view {
        return pool[rng() % pool.size()];
    };
    const auto random_text = [&](const Pool& pool, std::size_t max_tokens) {
        std::string s;
        for (std::size_t i = rng() % (max_tokens + 1); i > 0; --i)
            s += token(pool);
        return s;
    };
    // A name the pattern is likely to match: each '*' spent on a few tokens, each '?' on one token,
    // each literal kept; one in four then loses or gains a byte so near-misses are covered too.
    const auto derived_name = [&](std::string_view pat, const Pool& pool) {
        std::string n;
        for (const char c : pat) {
            if (c == '*') {
                for (std::size_t i = rng() % 4; i > 0; --i)
                    n += token(pool);
            } else if (c == '?') {
                n += token(pool);
            } else {
                n.push_back(c);
            }
        }
        if (rng() % 4 == 0 && !n.empty())
            n.erase(rng() % n.size(), 1);
        else if (rng() % 4 == 0)
            n.insert(rng() % (n.size() + 1), token(pool));
        return n;
    };

    const fs::NameSemantics sems[] = {fs::byte_exact(), fs::ascii_case_fold()};
    std::size_t compared[2] = {0, 0}, matched[2] = {0, 0}, multi_star_q_matched = 0;
    std::size_t disagreements = 0;
    std::string first_bad;
    const auto pair = [&](const std::string& pat, const std::string& name) {
        for (int k = 0; k < 2; ++k) {
            const auto p = fs::Pattern::compile(pat, sems[k]);
            if (!p)
                continue; // refused patterns have no matcher semantics to compare
            const bool got = p->matches(name);
            const std::string cpat = sems[k].canon(pat), cname = sems[k].canon(name);
            const bool want = ref_match(cpat, 0, cname, 0);
            ++compared[k];
            matched[k] += want ? 1 : 0;
            if (k == 0 && want && pat.find('?') != std::string::npos &&
                pat.find('*') != pat.rfind('*'))
                ++multi_star_q_matched;
            if (got != want && ++disagreements == 1)
                first_bad = "pattern " + hex_bytes(pat) + " name " + hex_bytes(name) + " sem " +
                            sems[k].id + " got " + (got ? "match" : "no match");
        }
    };

    // Pinned pairs first: the review's counterexample and the earlier single-star regression.
    pair("*?\x98*\x80\x98Z", "\xf0\x9f\x98\x80\x98Z");
    pair("abc*??", "abc\xf0\x9f\x98\x80");
    for (int i = 0; i < 400000; ++i) {
        const bool split = i % 2 == 1;
        const Pool& pat_pool = split ? split_pat : wide;
        const Pool& name_pool = split ? split_name : wide;
        const std::string pat = random_text(pat_pool, 10);
        pair(pat, i % 4 < 2 ? random_text(name_pool, 8) : derived_name(pat, name_pool));
    }
    INFO(first_bad);
    CHECK(disagreements == 0);
    CHECK(compared[0] >= 200000);
    CHECK(compared[1] >= 200000);
    // The sweep must exercise both answers and the multi-star + '?' shape, not just no-match.
    CHECK(matched[0] >= 20000);
    CHECK(compared[0] - matched[0] >= 20000);
    CHECK(multi_star_q_matched >= 1000);
}
