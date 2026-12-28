/**
 * test_utf8_path.cpp -- the path <-> UTF-8 text conversion plugins use for `agent.data_dir` and the walk's paths.
 */
#include <catch2/catch_test_macros.hpp>

#include <utf8_path.hpp>

#include <string>

using yuzu::shared::path_from_utf8;
using yuzu::shared::path_to_utf8;

TEST_CASE("utf8 path: an ASCII path and an empty one round trip", "[utf8_path]") {
    CHECK(path_to_utf8(path_from_utf8("data/dir")) == "data/dir");
    CHECK(path_from_utf8("").empty());
    CHECK(path_to_utf8({}).empty());
}

TEST_CASE("utf8 path: a name outside ASCII keeps its UTF-8 spelling", "[utf8_path]") {
    const std::string text = "d\xc3\xa9-\xe4\xb8\xad/imprint"; // e-acute, then a CJK character
    const auto path = path_from_utf8(text);
    CHECK(path_to_utf8(path) == text);
    CHECK(path.filename().u8string() == std::u8string{u8"imprint"});
    CHECK(path.parent_path().filename().u8string() == std::u8string{u8"dé-中"});
}

TEST_CASE("utf8 path: the UTF-8 spelling of a built path is the one that was built", "[utf8_path]") {
    const std::filesystem::path built = std::filesystem::path{u8"dé-中"} / "imprint.db";
    CHECK(path_from_utf8(path_to_utf8(built)) == built);
}

#ifdef _WIN32
TEST_CASE("utf8 path: an unpaired surrogate becomes U+FFFD and never throws", "[utf8_path]") {
    const std::filesystem::path lone{std::wstring{L"a\xD800" L"b"}};
    std::string text;
    REQUIRE_NOTHROW(text = path_to_utf8(lone));
    CHECK(text == "a\xef\xbf\xbd" "b");
}
#endif
