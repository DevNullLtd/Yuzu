/**
 * test_dpkg_list_parsers.cpp -- the dpkg package file-list parser and the name rules that pick a
 * package's list leaf (agents/shared/dpkg_list_parsers.hpp).
 *
 * Pure: text in, paths out, so every case runs on every host. The inputs are built in memory in
 * the shape dpkg writes (one absolute path per line, a leading `/.` line); the real
 * /var/lib/dpkg/info/*.list files are read through the filesystem shell in test_pkgdb_file_list.cpp.
 */

#include <catch2/catch_test_macros.hpp>

#include <dpkg_list_parsers.hpp>

#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::shared;

namespace {

PkgDbBudget budget_with(std::uint64_t kept = 1ull << 20) {
    PkgDbBudget b;
    b.kept_left = kept;
    return b;
}

constexpr std::string_view kList =
    "/.\n"
    "/lib\n"
    "/lib/aarch64-linux-gnu\n"
    "/lib/aarch64-linux-gnu/libacl.so.1.1.2301\n"
    "/usr/share/doc/libacl1\n"
    "/usr/share/doc/libacl1/copyright\n";

} // namespace

TEST_CASE("dpkg list: a list parses to its paths with the '/.' line dropped", "[dpkg][pkgdb]") {
    auto b = budget_with();
    const auto got = parse_dpkg_list(kList, b, 100);
    REQUIRE(got.has_value());
    CHECK(*got == std::vector<std::string>{"/lib", "/lib/aarch64-linux-gnu",
                                           "/lib/aarch64-linux-gnu/libacl.so.1.1.2301",
                                           "/usr/share/doc/libacl1",
                                           "/usr/share/doc/libacl1/copyright"});
}

TEST_CASE("dpkg list: empty lines, a missing final newline and an empty text are accepted", "[dpkg][pkgdb]") {
    auto b = budget_with();
    CHECK(parse_dpkg_list("", b, 10).value().empty());
    CHECK(parse_dpkg_list("/.\n", b, 10).value().empty());
    CHECK(parse_dpkg_list("/a\n\n/b", b, 10).value() == std::vector<std::string>{"/a", "/b"});
}

TEST_CASE("dpkg list: a relative line is corrupt", "[dpkg][pkgdb]") {
    auto b = budget_with();
    CHECK(parse_dpkg_list("/a\nusr/bin/x\n", b, 10).error() == PkgDbCause::corrupt);
    CHECK(parse_dpkg_list("./a\n", b, 10).error() == PkgDbCause::corrupt);
}

TEST_CASE("dpkg list: a NUL byte is corrupt", "[dpkg][pkgdb]") {
    auto b = budget_with();
    const std::string text{"/a\n/b\0c\n", 8};
    CHECK(parse_dpkg_list(text, b, 10).error() == PkgDbCause::corrupt);
}

TEST_CASE("dpkg list: max_files is accepted and one more is row_cap", "[dpkg][pkgdb]") {
    auto b = budget_with();
    CHECK(parse_dpkg_list("/a\n/b\n/c\n", b, 3).has_value());
    auto b2 = budget_with();
    CHECK(parse_dpkg_list("/a\n/b\n/c\n", b2, 2).error() == PkgDbCause::row_cap);
    auto b3 = budget_with();
    CHECK(parse_dpkg_list("/.\n/a\n", b3, 1).has_value()); // the '/.' line is not a file
}

TEST_CASE("dpkg list: a refused kept-bytes charge is byte_cap and an expired clock is timeout",
          "[dpkg][pkgdb]") {
    auto tight = budget_with(5);
    CHECK(parse_dpkg_list("/abc\n/def\n", tight, 10).error() == PkgDbCause::byte_cap); // 4 + 4 > 5
    auto exact = budget_with(8);
    CHECK(parse_dpkg_list("/abc\n/def\n", exact, 10).has_value());
    auto expired = budget_with();
    expired.expired = [] { return true; };
    CHECK(parse_dpkg_list("/a\n", expired, 10).error() == PkgDbCause::timeout);
}

TEST_CASE("dpkg names: package and architecture rules accept and refuse the documented shapes",
          "[dpkg][pkgdb]") {
    for (const char* ok : {"libacl1", "g++", "lib2c.so", "a0", "x-y+z.1"})
        CHECK(valid_dpkg_package_name(ok));
    for (const char* bad : {"", "a", "A1", "-ab", "+ab", ".ab", "ab c", "ab/c", "ab:c", "ab_c", "ab\n"})
        CHECK_FALSE(valid_dpkg_package_name(bad));
    CHECK_FALSE(valid_dpkg_package_name(std::string_view{"a\0b", 3}));

    for (const char* ok : {"arm64", "all", "linux-amd64", "i386"})
        CHECK(valid_dpkg_architecture(ok));
    for (const char* bad : {"", "ARM64", "arm 64", "a/b", "a:b", "a_b"})
        CHECK_FALSE(valid_dpkg_architecture(bad));
}

TEST_CASE("dpkg names: the leaf order is arch-qualified first", "[dpkg][pkgdb]") {
    CHECK(dpkg_list_leaves("libacl1", "arm64") ==
          std::vector<std::string>{"libacl1:arm64.list", "libacl1.list"});
}
