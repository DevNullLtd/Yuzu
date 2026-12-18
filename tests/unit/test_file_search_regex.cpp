/**
 * test_file_search_regex.cpp -- unit tests for agents/shared/file_search_regex.hpp: the bounded
 * name regex of the file search. Pure and portable: no filesystem, process or clock.
 */
#include <catch2/catch_test_macros.hpp>

#include <file_search_regex.hpp>

#include <string>
#include <string_view>

namespace fs = yuzu::shared::file_search;

namespace {
fs::RegexError refusal(std::string_view pattern, const fs::NameSemantics& s = fs::byte_exact()) {
    INFO(pattern);
    const auto r = fs::Regex::compile(pattern, s);
    REQUIRE_FALSE(r.has_value());
    return r.error();
}
std::size_t size_of(std::string_view pattern, const fs::NameSemantics& s = fs::byte_exact()) {
    INFO(pattern);
    const auto r = fs::Regex::compile(pattern, s);
    REQUIRE(r.has_value());
    return r->program_size();
}
} // namespace

TEST_CASE("file search regex: every form outside the grammar is bad_regex",
          "[file_search][regex]") {
    for (const char* pattern :
         {"",        "(?=a)",     "(?!a)",     "(?<n>a)",    "(?i)a",   R"(\1)",    R"(\b)",
          R"(\x41)", "\\u0041",   R"(\p{L})",  R"(a\)",      "*a",      "+",        "?",
          "{2}",     "a**",       "a+*",       "a???",       "(*a)",    "a|*b",     "a{",
          "a{x}",    "a{,3}",     "a{1,x}",    "a{2,1}",     "a{256}",  "a{1,256}", "a^b",
          "a$b",     "(^a)",      "(a$)b",     "[",          "[a",      "[]",       "[^]",
          "[z-a]",   R"([\d-z])", R"([a-\d])", "[\xc3\xa9]", R"([\b])", "(a",       "a)",
          "^*"})
        CHECK(refusal(pattern) == fs::RegexError::bad_regex);
}

TEST_CASE("file search regex: the accepted forms compile", "[file_search][regex]") {
    for (const char* pattern :
         {"^foo$",   "^",           "$",           R"(a\$)",      "a|b|",    "()",
          "(?:ab)+", "a*?",         "a+?",         "a??",         "a{2,3}?", "a{0}",
          "a{2,}",   "[^a-z_]",     R"([\d\w\s])", R"([\]\-\\])", "[a^$]",   "[-a]",
          "[a-]",    R"(\.\*\[\()", "]}",          "\xc3\xa9+",   "\xff"})
        CHECK(size_of(pattern) >= 1);
    CHECK(size_of("abc") == 4); // three literals and the accepting instruction
}

TEST_CASE("file search regex: the pattern and program bounds", "[file_search][regex]") {
    const std::string edge = "a{255}a{255}a{255}a{255}aaa";
    CHECK(size_of(edge) == fs::kMaxRegexProgram);
    CHECK(refusal(edge + "a") == fs::RegexError::regex_too_large);
    CHECK(refusal("(a{200}){200}") == fs::RegexError::regex_too_large);
    CHECK(refusal("(a{255}){255}") == fs::RegexError::regex_too_large);
    CHECK(size_of(std::string(fs::kMaxPatternBytes, 'a')) == fs::kMaxPatternBytes + 1);
    CHECK(refusal(std::string(fs::kMaxPatternBytes + 1, 'a')) == fs::RegexError::regex_too_large);
    CHECK(fs::to_token(fs::RegexError::bad_regex) == "bad_regex");
    CHECK(fs::to_token(fs::RegexError::regex_too_large) == "regex_too_large");
}

namespace {
bool matches(std::string_view pattern, std::string_view name,
             const fs::NameSemantics& s = fs::byte_exact()) {
    INFO(pattern << " on " << name);
    const auto r = fs::Regex::compile(pattern, s);
    REQUIRE(r.has_value());
    const fs::Match m = r->evaluate(name);
    REQUIRE(m != fs::Match::not_evaluated);
    return m == fs::Match::yes;
}
} // namespace

TEST_CASE("file search regex: the whole name, unit by unit", "[file_search][regex]") {
    CHECK(matches("foo", "foo"));
    CHECK(matches("^foo$", "foo"));
    CHECK_FALSE(matches("foo", "xfoo"));
    CHECK_FALSE(matches("foo", "foobar"));
    CHECK(matches(".*foo.*", "xfoobar"));
    CHECK(matches("(foo|bar)-[0-9]{2,3}", "bar-042"));
    CHECK_FALSE(matches("(foo|bar)-[0-9]{2,3}", "bar-4"));

    for (const char* name :
         {"\xc3\xa9", "\x80", "a"}) { // one scalar, one ill-formed byte, one byte
        CHECK(matches("^.$", name));
        CHECK_FALSE(matches("^..$", name));
    }
    CHECK(matches("[^a]", "\xc3\xa9"));
    CHECK(matches("\xc3\xa9+", "\xc3\xa9\xc3\xa9"));
    CHECK(matches(R"(\d+)", "123"));
    CHECK_FALSE(matches(R"(\d+)", "\xd9\xa1")); // Arabic-Indic one is not a \d
    CHECK(matches(R"(\D)", "\xc3\xa9"));
    CHECK(matches(R"(\w+\.\s)", "a_1. "));

    CHECK(matches("a{2,3}", "aa"));
    CHECK(matches("a{2,3}", "aaa"));
    CHECK_FALSE(matches("a{2,3}", "a"));
    CHECK_FALSE(matches("a{2,3}", "aaaa"));
    for (const char* name : {"", "a", "aaa"}) { // a lazy repeat answers as the greedy one
        CHECK(matches("a*", name));
        CHECK(matches("a*?", name));
    }
    CHECK_FALSE(matches("a+", ""));
}

TEST_CASE("file search regex: case and normalisation follow the name semantics",
          "[file_search][regex]") {
    CHECK_FALSE(matches("[A-Z]+", "abc"));
    CHECK_FALSE(matches("ABC", "abc"));
    CHECK(matches("[A-Z]+", "abc", fs::ascii_case_fold()));
    CHECK(matches("ABC", "abc", fs::ascii_case_fold()));
    CHECK(matches("abc", "ABC", fs::ascii_case_fold()));
    CHECK(matches("[^A]", "b", fs::ascii_case_fold()));
    CHECK_FALSE(matches("[^A]", "a", fs::ascii_case_fold()));

    // A canon that composes `e` + U+0301, as a normalising OS leg's does.
    const fs::NameSemantics composing{"composing", [](std::string_view in) {
                                          std::string out(in);
                                          for (std::size_t at = out.find("e\xcc\x81");
                                               at != std::string::npos; at = out.find("e\xcc\x81"))
                                              out.replace(at, 3, "\xc3\xa9");
                                          return out;
                                      }};
    CHECK(matches("caf\xc3\xa9", "cafe\xcc\x81", composing));
    CHECK(matches("cafe\xcc\x81", "caf\xc3\xa9", composing));
    CHECK(matches("caf.", "cafe\xcc\x81", composing)); // one unit once composed
    CHECK_FALSE(matches("caf\xc3\xa9", "cafe\xcc\x81"));
}

TEST_CASE("file search regex: the work is bounded by the program and the name",
          "[file_search][regex]") {
    const std::string longest(fs::kMaxCanonicalNameBytes, 'a');
    for (const char* pattern : {"(a*)*b", "(a|aa)+$", "(a?){20}a{20}b", "(.*)*x"}) {
        INFO(pattern);
        const auto r = fs::Regex::compile(pattern, fs::byte_exact());
        REQUIRE(r.has_value());
        std::size_t steps = 0;
        const fs::Match m = r->evaluate_counted(longest, steps);
        CHECK(m == (std::string_view(pattern) == "(a|aa)+$" ? fs::Match::yes : fs::Match::no));
        CHECK(steps <= r->program_size() * (longest.size() + 1));
    }
    CHECK(fs::Regex::compile(".*", fs::byte_exact())->evaluate(longest + "a") ==
          fs::Match::not_evaluated);
}
