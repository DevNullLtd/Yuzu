/**
 * test_mapped_files_linux.cpp -- the Linux side of the mapped-file read: one /proc/<pid>/maps line. Fixture strings only, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <mapped_files_linux.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::shared;

TEST_CASE("maps line: an executable line with an inode and a path is a mapped file",
          "[mapped_files][agent]") {
    const auto parsed = parse_maps_line(
        "7f00-7f10 r-xp 00001000 08:02 1234      /opt/a dir/lib x.so");
    REQUIRE(parsed);
    REQUIRE(*parsed);
    CHECK(*(*parsed)->path == "/opt/a dir/lib x.so");
    CHECK((*parsed)->ino == 1234);
    CHECK((*parsed)->dev == 0x802);
    CHECK((*parsed)->link == LinkState::linked);
    // Not executable, inode 0, no path, and the kernel's own names give no row.
    for (const char* none : {"7f00-7f10 r--p 00000000 08:02 1234 /lib/x.so",
                             "7f00-7f10 r-xp 00000000 08:02 0 /lib/x.so",
                             "7f00-7f10 r-xp 00000000 00:00 0 ",
                             "7f00-7f10 rwxp 00000000 00:00 0",
                             "7f00-7f10 r-xp 00000000 00:00 0                  [vdso]",
                             "7f00-7f10 r-xp 00000000 00:00 5                  [heap]"}) {
        INFO(none);
        const auto skipped = parse_maps_line(none);
        REQUIRE(skipped);
        CHECK_FALSE(*skipped);
    }
}

TEST_CASE("maps line: the device is the st_dev encoding of major:minor", "[mapped_files][agent]") {
    static_assert(linux_st_dev(0xfd, 1) == 0xfd01);
    static_assert(linux_st_dev(0x103, 5) == 0x10305);
    static_assert(linux_st_dev(8, 0x100) == 0x100800);
    static_assert(linux_st_dev(0x1000, 0) == 0x0000100000000000ULL);
}

TEST_CASE("maps line: an escaped newline is a newline, and a deleted file stays in the text",
          "[mapped_files][agent]") {
    const auto parsed =
        parse_maps_line("7f00-7f10 r-xp 00000000 08:02 9 /tmp/a\\012b.so (deleted)");
    REQUIRE(parsed);
    REQUIRE(*parsed);
    CHECK(*(*parsed)->path == "/tmp/a\nb.so (deleted)");
    CHECK((*parsed)->link == LinkState::unlinked);
}

TEST_CASE("maps line: anything that is not a maps line is an error", "[mapped_files][agent]") {
    for (const char* bad : {"", "garbage", "7f00-7f10 r-xp 00000000 08:02",
                            "7f00 r-xp 00000000 08:02 9 /a", "7f00-7f10 r-x 00000000 08:02 9 /a",
                            "7f00-7f10 r-xp zz 08:02 9 /a", "7f00-7f10 r-xp 00000000 0802 9 /a",
                            "7f00-7f10 r-xp 00000000 08:02 x /a"}) {
        INFO(bad);
        CHECK_FALSE(parse_maps_line(bad));
    }
}
