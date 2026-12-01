/**
 * test_dpkg_list_parsers.cpp -- the dpkg package file-list parser, the info `format` parser and the
 * rule that names a package's list file (agents/shared/dpkg_list_parsers.hpp).
 *
 * Pure: text in, paths out, so every case runs on every host. The inputs are built in memory in
 * the shape dpkg writes (one absolute path per line, a leading `/.` line); the real
 * list files and the format file of /var/lib/dpkg/info are read through the filesystem shell in
 * test_pkgdb_file_list.cpp.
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

TEST_CASE("dpkg list: an empty text and a '/.'-only list are accepted, a zero-byte list has no files",
          "[dpkg][pkgdb]") {
    // dpkg itself reads a zero-byte list as a package with no files, so this reader answers the same.
    auto b = budget_with();
    CHECK(parse_dpkg_list("", b, 10).value().empty());
    CHECK(parse_dpkg_list("/.\n", b, 10).value().empty());
    CHECK(parse_dpkg_list("/a\n/b\n", b, 10).value() == std::vector<std::string>{"/a", "/b"});
}

TEST_CASE("dpkg list: a list cut inside a line and an empty line are corrupt", "[dpkg][pkgdb]") {
    auto b = budget_with();
    CHECK(parse_dpkg_list("/a\n/b", b, 10).error() == PkgDbCause::corrupt); // no final newline
    CHECK(parse_dpkg_list("/a\n/b/partial-na", b, 10).error() == PkgDbCause::corrupt);
    CHECK(parse_dpkg_list("/a", b, 10).error() == PkgDbCause::corrupt);
    CHECK(parse_dpkg_list("\n", b, 10).error() == PkgDbCause::corrupt);        // an empty filename
    CHECK(parse_dpkg_list("/a\n\n/b\n", b, 10).error() == PkgDbCause::corrupt);
    CHECK(parse_dpkg_list("/.\n\n", b, 10).error() == PkgDbCause::corrupt);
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

TEST_CASE("dpkg list: each kept path is charged its length plus the string object, and an expired clock is "
          "timeout",
          "[dpkg][pkgdb]") {
    constexpr std::uint64_t kPer = sizeof(std::string) + 2; // "/a": two bytes and the string object
    auto tight = budget_with(3 * kPer - 1);
    CHECK(parse_dpkg_list("/a\n/b\n/c\n", tight, 10).error() == PkgDbCause::byte_cap); // the third is refused
    auto exact = budget_with(3 * kPer);
    CHECK(parse_dpkg_list("/a\n/b\n/c\n", exact, 10).value().size() == 3);
    auto four = budget_with(3 * kPer);
    CHECK(parse_dpkg_list("/a\n/b\n/c\n/d\n", four, 10).error() == PkgDbCause::byte_cap); // reached at the fourth
    CHECK(four.kept_left == 0);

    auto expired = budget_with();
    expired.expired = [] { return true; };
    CHECK(parse_dpkg_list("/a\n", expired, 10).error() == PkgDbCause::timeout);
}

TEST_CASE("dpkg names: the architecture rule accepts and refuses the documented shapes", "[dpkg][pkgdb]") {
    for (const char* ok : {"arm64", "all", "linux-amd64", "i386"})
        CHECK(valid_dpkg_architecture(ok));
    for (const char* bad : {"", "ARM64", "arm 64", "a/b", "a:b", "a_b"})
        CHECK_FALSE(valid_dpkg_architecture(bad));
}

TEST_CASE("dpkg names: the list leaf is the one name dpkg opens, with no fallback", "[dpkg][pkgdb]") {
    CHECK(dpkg_list_leaf("libacl1", "arm64", true) == "libacl1:arm64.list");
    CHECK(dpkg_list_leaf("libacl1", "arm64", false) == "libacl1.list");
    // dpkg stores names lowercase, accepts '_' and a one-character name, and the leaf is whatever the
    // matched stanza spells.
    CHECK(dpkg_list_leaf("my_tool", "amd64", false) == "my_tool.list");
    CHECK(dpkg_list_leaf("r", "all", true) == "r:all.list");
    // The leaf always ends in ".list", so '.' and '..' are ordinary names.
    CHECK(dpkg_list_leaf("..", "all", false) == "...list");
    CHECK(dpkg_list_leaf(".", "all", false) == "..list");
}

TEST_CASE("dpkg names: a name that could leave the info directory forms no leaf", "[dpkg][pkgdb]") {
    for (const bool qualified : {false, true}) {
        CHECK_FALSE(dpkg_list_leaf("a/b", "all", qualified).has_value());
        CHECK_FALSE(dpkg_list_leaf("../etc/passwd", "all", qualified).has_value());
        CHECK_FALSE(dpkg_list_leaf(std::string_view{"a\0b", 3}, "all", qualified).has_value());
    }
    // The architecture is looked at only when it is part of the leaf.
    CHECK_FALSE(dpkg_list_leaf("p", "../x", true).has_value());
    CHECK_FALSE(dpkg_list_leaf("p", "", true).has_value());
    CHECK_FALSE(dpkg_list_leaf("p", "ARM", true).has_value());
    CHECK(dpkg_list_leaf("p", "../x", false) == "p.list");
    CHECK(dpkg_list_leaf("p", "", false) == "p.list");
}

TEST_CASE("dpkg info format: 0 is legacy, 1 is multiarch, any other number is unsupported, text that is "
          "not a number is corrupt",
          "[dpkg][pkgdb]") {
    CHECK(parse_dpkg_infodb_format("0\n").value() == DpkgInfodbFormat::legacy);
    CHECK(parse_dpkg_infodb_format("0").value() == DpkgInfodbFormat::legacy);
    CHECK(parse_dpkg_infodb_format("1\n").value() == DpkgInfodbFormat::multiarch);
    CHECK(parse_dpkg_infodb_format("2\n").error() == PkgDbCause::unsupported_format);
    CHECK(parse_dpkg_infodb_format("17\n").error() == PkgDbCause::unsupported_format);
    CHECK(parse_dpkg_infodb_format("99999999999999999999\n").error() == PkgDbCause::unsupported_format);
    for (const char* bad : {"", "\n", "x\n", "1x\n", "-1\n", " 1\n", "1 \n", "1\n\n", "1.0\n", "0x1\n"})
        CHECK(parse_dpkg_infodb_format(bad).error() == PkgDbCause::corrupt);
}
