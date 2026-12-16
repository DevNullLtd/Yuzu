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
