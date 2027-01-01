// Pure tests for mount_entries() and is_searchable_local_fstype() in
// agents/shared/network_fstype.hpp: fixture text in, entries out, no I/O.
#include <catch2/catch_test_macros.hpp>

#include <macos_name_fold.hpp>
#include "mount_table_fixtures.hpp"

#include <network_fstype.hpp>

#include <algorithm>
#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::shared;

namespace {

constexpr std::string_view kRealShape =
    "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro\n"
    "30 22 8:1 / /boot/efi rw,relatime shared:7 master:2 - vfat /dev/sda1 rw,fmask=0077\n"
    "31 22 0:25 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw\n"
    "40 22 0:40 / /mnt/my\\040share rw,relatime shared:20 - nfs4 srv:/export/my\\040share rw,vers=4.2\n"
    "41 22 0:41 / /var/lib/docker/overlay2/x/merged rw,relatime - overlay overlay rw,lowerdir=/a\n"
    "42 22 8:2 /sub /bind rw,relatime shared:1 - ext4 /dev/sda2 rw\n"
    "43 22 0:44 /@home /home rw,relatime shared:30 - btrfs /dev/nvme0n1p3 rw,subvol=/@home\n";

} // namespace

TEST_CASE("mount_entries: real-shape table parses exactly, in order", "[network_fstype]") {
    const auto t = mount_entries(kRealShape);
    CHECK(t.malformed == 0);
    REQUIRE(t.entries.size() == 7);
    CHECK(t.entries[0].mount_point == "/");
    CHECK(t.entries[0].root == "/");
    CHECK(t.entries[0].fstype == "ext4");
    CHECK(t.entries[0].source == "/dev/sda2");
    CHECK(t.entries[0].dev_major == 8);
    CHECK(t.entries[0].dev_minor == 2);
    CHECK(t.entries[1].mount_point == "/boot/efi");
    CHECK(t.entries[1].fstype == "vfat");
    CHECK(t.entries[1].dev_minor == 1);
    CHECK(t.entries[2].fstype == "proc");
    CHECK(t.entries[2].source == "proc");
    CHECK(t.entries[3].mount_point == "/mnt/my share");
    CHECK(t.entries[3].fstype == "nfs4");
    CHECK(t.entries[3].source == "srv:/export/my share");
    CHECK(t.entries[3].dev_major == 0);
    CHECK(t.entries[3].dev_minor == 40);
    CHECK(t.entries[4].fstype == "overlay");
    CHECK(t.entries[4].mount_point == "/var/lib/docker/overlay2/x/merged");
    CHECK(t.entries[5].mount_point == "/bind");
    CHECK(t.entries[5].root == "/sub");
    CHECK(t.entries[6].fstype == "btrfs");
    CHECK(t.entries[6].root == "/@home");
    CHECK(t.entries[6].source == "/dev/nvme0n1p3");
}

TEST_CASE("mount_entries: the super-options start with ro or rw, alone or before a comma", "[network_fstype]") {
    const auto t = mount_entries("1 0 8:1 / /a rw - ext4 /dev/a rw\n"
                                 "2 0 8:2 / /b rw - ext4 /dev/b ro\n"
                                 "3 0 8:3 / /c rw - ext4 /dev/c ro,sync,errors=remount-ro\n"
                                 "4 0 8:4 / /d rw - tmpfs tmpfs rw,size=1k\n");
    CHECK(t.malformed == 0);
    CHECK(t.entries.size() == 4);
}

TEST_CASE("mount_entries: an unterminated last line is a table cut short, counted once and adding no entry",
          "[network_fstype]") {
    const std::string whole = "1 0 8:1 / /a rw - ext4 /dev/a rw\n2 0 8:2 / /b rw - xfs /dev/b rw\n";
    // the same two lines with the last newline lost
    const auto cut = mount_entries(whole.substr(0, whole.size() - 1));
    CHECK(cut.malformed == 1);
    REQUIRE(cut.entries.size() == 1);
    CHECK(cut.entries[0].mount_point == "/a");
    // a lone unterminated line, and an unterminated line with no separator at all
    const auto lone = mount_entries("1 0 8:1 / /a rw - ext4 /dev/a rw");
    CHECK(lone.malformed == 1);
    CHECK(lone.entries.empty());
    CHECK(mount_entries("not a mount").malformed == 1);
    // a table that ends in a newline, and a blank line at its end, are whole
    CHECK(mount_entries(whole + "\n").malformed == 0);
    CHECK(mount_entries(whole).malformed == 0);
}

TEST_CASE("mount_entries: root is octal-decoded like the mount point and source",
          "[network_fstype]") {
    // The root is the path inside the filesystem that a bind mount exposes; an escaped one must
    // reach the entry decoded, whether the escape is mid-field, a backslash, or the last bytes.
    const auto t = mount_entries(
        "44 22 8:3 /my\\040dir /mnt/a\\040b rw,relatime shared:2 - ext4 /dev/sda3 rw\n"
        "45 22 8:3 /a\\134b /bind rw,relatime - ext4 /dev/sda3 rw\n"
        "46 22 8:3 /trail\\040 /bind2 rw,relatime - ext4 /dev/sda3 rw\n");
    CHECK(t.malformed == 0);
    REQUIRE(t.entries.size() == 3);
    CHECK(t.entries[0].root == "/my dir");
    CHECK(t.entries[0].mount_point == "/mnt/a b");
    CHECK(t.entries[1].root == "/a\\b");
    CHECK(t.entries[2].root == "/trail ");
    CHECK(t.entries[2].mount_point == "/bind2");
}

TEST_CASE("mount_entries: each malformed shape counts once and adds no entry", "[network_fstype]") {
    for (const char* line : {
             "22 1 8:2 / / rw,relatime ext4 /dev/sda2 rw",         // no separator
             "22 1 8:2 / - ext4 /dev/sda2 rw",                     // short head
             "22 1 8:x / / rw - nfs4 srv:/e rw",                   // 8:x
             "22 1 8 / / rw - ext4 /dev/sda2 rw",                  // no colon
             "22 1 :2 / / rw - ext4 /dev/sda2 rw",                 // empty major
             "22 1 8: / / rw - ext4 /dev/sda2 rw",                 // empty minor
             "22 1 -8:2 / / rw - ext4 /dev/sda2 rw",               // sign
             "22 1 8x:2 / / rw - ext4 /dev/sda2 rw",               // digits then junk, major
             "22 1 8:2x / / rw - ext4 /dev/sda2 rw",               // digits then junk, minor
             "22 1 8:2 / / rw - ",                                 // missing fstype
             "22 1 8:2 / /mnt  - ext4 /dev/sda2 rw",               // doubled space, no options
             "22 1 8:2  / /mnt rw - ext4 /dev/sda2 rw",            // empty root mid-head
             "22  8:2 / /mnt rw - ext4 /dev/sda2 rw",              // empty parent id mid-head
             "22 1 8:2 / / rw - ext4",                             // cut after the fstype
             "22 1 8:2 / / rw - ext4 ",                            // cut before the source
             "22 1 8:2 / / rw - ext4 /dev/sd",                     // cut inside the source
             "22 1 8:2 / / rw - ext4 /dev/sda2 ",                  // cut before the super-options
             "22 1 8:2 / / rw - ext4 /dev/sda2 relatime",          // super-options without the read-only flag
             "22 1 8:2 / / rw - ext4 /dev/sda2 noatime,rw",        // the flag is not first
             "22 1 8:2 / / rw - ext4 /dev/sda2 rwx",               // a word that only starts like the flag
             "22 1 8:2 / / rw - ext4 /dev/sda2 r",                 // a cut flag
             "22 1 8:2 / / rw - ext4 /dev/sda2 RW",                // the case is the kernel's
         }) {
        INFO("line: " << line);
        const auto t = mount_entries(std::string(line) + "\n");
        CHECK(t.malformed == 1);
        CHECK(t.entries.empty());
    }
    // Blank lines neither count nor add.
    const auto blank = mount_entries("\n\n");
    CHECK(blank.malformed == 0);
    CHECK(blank.entries.empty());
    // A bad line between good ones leaves both good ones.
    const auto mixed = mount_entries(
        "1 0 8:1 / /a rw - ext4 /dev/a rw\nbad line\n2 0 8:2 / /b rw - xfs /dev/b rw\n");
    CHECK(mixed.malformed == 1);
    REQUIRE(mixed.entries.size() == 2);
    CHECK(mixed.entries[1].mount_point == "/b");
    // An empty source is a field, not a cut: the kernel prints one for a mount made with an empty
    // device string.
    const auto unnamed = mount_entries("50 22 0:50 / /mnt/t rw - tmpfs  rw,size=1k\n");
    CHECK(unnamed.malformed == 0);
    REQUIRE(unnamed.entries.size() == 1);
    CHECK(unnamed.entries[0].source.empty());
}

TEST_CASE("mount_entries: a raw NUL in any field counts once and adds no entry", "[network_fstype]") {
    using namespace std::string_literals;
    for (const std::string& line : {
             "22 1 8:2 / /m\0x rw - ext4 /dev/sda rw\n"s,                          // mount point
             "22 1 8:2 / /m rw - ext\0 /dev/sda rw\n"s,                            // fstype
             "22 1 8:2 / /m rw - ext4 /dev/s\0da rw\n"s,                           // source
             "22 1 8:2 / /m rw - overlay ov rw,lowerdir=/a\0b:/c\n"s,              // an overlay layer
             "22 1 8:2 / /m rw - ext4 /dev/sda rw,x\0\n"s,                         // super-options
         }) {
        const auto t = mount_entries(line);
        CHECK(t.malformed == 1);
        CHECK(t.entries.empty());
    }
}

TEST_CASE("mount_entries: a carriage return, a CRLF line end or a CR in a layer is malformed", "[network_fstype]") {
    for (const char* line : {
             "22 1 8:2 / /m rw - ext4 /dev/sda rw\r\n",
             "22 1 8:2 / /m rw - overlay ov rw,lowerdir=/a\r/b:/c\n",
             "22 1 8:2 / /m\r rw - ext4 /dev/sda rw\n",
         }) {
        const auto t = mount_entries(line);
        CHECK(t.malformed == 1);
        CHECK(t.entries.empty());
    }
}

TEST_CASE("mount_entries: the escapes of a NUL and a CR are malformed, other escapes still parse", "[network_fstype]") {
    for (const char* line : {
             "22 1 8:2 / /m\\000x rw - ext4 /dev/sda rw\n",
             "22 1 8:2 / /m\\015 rw - ext4 /dev/sda rw\n",
             "22 1 8:2 / /m rw - overlay ov rw,lowerdir=/a\\000b:/c\n",
             "22 1 8:2 / /m rw - overlay ov rw,lowerdir=/a:/c\\015\n",
         }) {
        INFO("line: " << line);
        const auto t = mount_entries(line);
        CHECK(t.malformed == 1);
        CHECK(t.entries.empty());
    }
    // \011 (tab), \012 (newline) and \134 (backslash) still decode; \134000 is a backslash then 000, not a NUL.
    const auto ok = mount_entries("22 1 8:2 / /a\\011b rw - ext4 /dev/sda rw\n"
                                  "23 1 8:2 / /a\\012b rw - ext4 /dev/sda rw\n"
                                  "24 1 8:2 / /a\\134000 rw - ext4 /dev/sda rw\n");
    CHECK(ok.malformed == 0);
    REQUIRE(ok.entries.size() == 3);
    CHECK(ok.entries[0].mount_point == "/a\tb");
    CHECK(ok.entries[1].mount_point == "/a\nb");
    CHECK(ok.entries[2].mount_point == "/a\\000");
}

TEST_CASE("listed_network_mounts: the network mount points of well-formed input, in table order", "[network_fstype]") {
    const auto real = yuzu::test::listed_network_mounts(kRealShape);
    CHECK(real.malformed == 0);
    CHECK(real.points == std::vector<std::string>{"/mnt/my share"});
    const auto none = yuzu::test::listed_network_mounts("");
    CHECK(none.malformed == 0);
    CHECK(none.points.empty());
    const auto mixed = yuzu::test::listed_network_mounts("1 0 0:5 / /n rw - nfs4 s:/e rw\n2 0 0:6 / /a rw - autofs x rw\n"
                                                         "3 0 0:7 / /f rw - fuse.sshfs u@h:/ rw\n4 0 8:1 / /l rw - ext4 /d rw\n");
    CHECK(mixed.malformed == 0);
    CHECK(mixed.points == std::vector<std::string>{"/n", "/a", "/f"});
}

TEST_CASE("mount_entries: a malformed device is a refused line, so no mount point is listed from it", "[network_fstype]") {
    const auto listed = yuzu::test::listed_network_mounts("40 22 8:x / /mnt/nfs rw - nfs4 srv:/e rw\n");
    CHECK(listed.points.empty());
    CHECK(listed.malformed == 1);
}

TEST_CASE("is_searchable_local_fstype: exact allow-list", "[network_fstype]") {
    for (const char* t : {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "apfs", "hfs", "NTFS",
                          "ReFS", "FAT", "FAT32", "exFAT"}) {
        INFO("fstype: " << t);
        CHECK(is_searchable_local_fstype(t));
        CHECK_FALSE(is_network_fstype(t));
        CHECK_FALSE(is_network_mount_fstype(t));
    }
    for (const char* t : {"vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "fuse", "fuse.sshfs", "nfs",
                          "nfs4", "cifs", "overlay", "squashfs", "tmpfs", "proc", "autofs", "EXT4",
                          "ext4 ", ""}) {
        INFO("fstype: '" << t << "'");
        CHECK_FALSE(is_searchable_local_fstype(t));
    }
}

TEST_CASE("mount_entries: hostile input neither overflows, throws nor loops", "[network_fstype]") {
    const auto big = mount_entries(std::string(4u * 1024 * 1024, 'a'));
    CHECK(big.malformed == 1);
    CHECK(big.entries.empty());
    const auto huge = mount_entries("1 0 18446744073709551616:0 / /x rw - ext4 /d rw\n");
    CHECK(huge.malformed == 1);
    CHECK(huge.entries.empty());
    const auto minor = mount_entries("1 0 0:4294967296 / /x rw - ext4 /d rw\n");
    CHECK(minor.malformed == 1);
}

TEST_CASE("under_network_mount: segment-boundary match, a root mount covers everything",
          "[network_fstype]") {
    const std::vector<std::string> mounts{"/Users/test", "/mnt/nfs"};
    CHECK(under_network_mount("/Users/test", mounts));           // exact
    CHECK(under_network_mount("/Users/test/homebrew", mounts));  // a child
    CHECK_FALSE(under_network_mount("/Users/tester", mounts));   // shared name prefix, other segment
    CHECK_FALSE(under_network_mount("/Users", mounts));          // an ancestor is not under
    CHECK_FALSE(under_network_mount("/Users/test", {}));         // empty mount list
    const std::vector<std::string> root{"/"};
    CHECK(under_network_mount("/Users/user", root));
}

TEST_CASE("under_network_mount: a trailing separator on an entry is not part of the mount's name",
          "[network_fstype]") {
    const std::vector<std::string> slash{"/mnt/nfs/"};
    CHECK(under_network_mount("/mnt/nfs", slash));
    CHECK(under_network_mount("/mnt/nfs/x", slash));
    CHECK_FALSE(under_network_mount("/mnt/nfs2", slash));
    CHECK_FALSE(under_network_mount("/mnt", slash));
    const std::vector<std::string> doubled{"/mnt/nfs//"};
    CHECK(under_network_mount("/mnt/nfs/x", doubled));
    // The root spelled with extra separators is still the root, and every path is under it.
    CHECK(under_network_mount("/anything", std::vector<std::string>{"//"}));
#if defined(_WIN32)
    // The Windows walk compares `path.string()`, which spells a separator with a backslash.
    const std::vector<std::string> win{"C:\\mnt\\nfs\\"};
    CHECK(under_network_mount("C:\\mnt\\nfs", win));
    CHECK(under_network_mount("C:\\mnt\\nfs\\x", win));
    CHECK_FALSE(under_network_mount("C:\\mnt\\nfs2", win));
#else
    // On POSIX a backslash is a name byte, never a separator: `/mnt/nfs\` is another directory.
    const std::vector<std::string> odd{"/mnt/nfs\\"};
    CHECK_FALSE(under_network_mount("/mnt/nfs", odd));
    CHECK_FALSE(under_network_mount("/mnt/nfs/x", odd));
    CHECK(under_network_mount("/mnt/nfs\\/x", odd));
#endif
}

TEST_CASE("under_network_mount: an empty entry covers every absolute path", "[network_fstype]") {
    // No reader emits one; a list that holds one fails closed.
    const std::vector<std::string> empty_entry{""};
    CHECK(under_network_mount("/Users/test", empty_entry));
    CHECK_FALSE(under_network_mount("/Users/test", std::vector<std::string>{}));
}

TEST_CASE("touches_network_mount: a trailing separator on an entry reads as the mount", "[network_fstype]") {
    const std::vector<std::string> slash{"/mnt/nfs/"};
    CHECK(touches_network_mount("/mnt/nfs/x", slash)); // under
    CHECK(touches_network_mount("/mnt", slash));       // contains
    CHECK_FALSE(touches_network_mount("/mnt/nf", slash));
    CHECK_FALSE(touches_network_mount("/mnt/nfs2", slash));
}

TEST_CASE("add_macos_data_volume_aliases: each mount is listed in both spellings", "[network_fstype]") {
    std::vector<std::string> mounts{"/Volumes/nas", "/System/Volumes/Data/home", "/Users/test/mnt/"};
    add_macos_data_volume_aliases(mounts);
    CHECK(mounts == std::vector<std::string>{"/Volumes/nas", "/System/Volumes/Data/home", "/Users/test/mnt/",
                                             "/System/Volumes/Data/Volumes/nas", "/home",
                                             "/System/Volumes/Data/Users/test/mnt/"});
}

TEST_CASE("add_macos_data_volume_aliases: `/`, the volume's own mount point and a relative entry get none",
          "[network_fstype]") {
    std::vector<std::string> none{"/", "/System/Volumes/Data", "/System/Volumes/Data/", "rel/mount", ""};
    const auto before = none;
    add_macos_data_volume_aliases(none);
    CHECK(none == before);
    // A sibling that only shares the volume's name is another path: it is respelled onto the volume, never stripped.
    std::vector<std::string> sibling{"/System/Volumes/DataX/vol"};
    add_macos_data_volume_aliases(sibling);
    CHECK(sibling == std::vector<std::string>{"/System/Volumes/DataX/vol",
                                              "/System/Volumes/Data/System/Volumes/DataX/vol"});
    std::vector<std::string> empty;
    add_macos_data_volume_aliases(empty);
    CHECK(empty.empty());
}

TEST_CASE("add_macos_data_volume_aliases: a path in either spelling is under the mount in either spelling",
          "[network_fstype]") {
    std::vector<std::string> system_made{"/System/Volumes/Data/home"};
    add_macos_data_volume_aliases(system_made);
    CHECK(under_network_mount("/home/dave", system_made));
    CHECK(under_network_mount("/System/Volumes/Data/home/dave", system_made));
    CHECK_FALSE(under_network_mount("/homework", system_made));
    CHECK_FALSE(under_network_mount("/System/Volumes/Data/homework", system_made));
    std::vector<std::string> user_made{"/Volumes/nas"};
    add_macos_data_volume_aliases(user_made);
    CHECK(under_network_mount("/Volumes/nas/x", user_made));
    CHECK(under_network_mount("/System/Volumes/Data/Volumes/nas/x", user_made));
    CHECK_FALSE(under_network_mount("/System/Volumes/Data/Volumes/nas2", user_made));
    CHECK(macos_data_volume_alias("/System/Volumes/Data/home") == "/home");
    CHECK_FALSE(macos_data_volume_alias("/System/Volumes/Data/").has_value());
    CHECK_FALSE(macos_data_volume_alias("/System/Volumes/DataX/vol").has_value());
}

TEST_CASE("touches_network_mount: under a mount or containing one", "[network_fstype]") {
    const std::vector<std::string> mounts{"/Users/test/homebrew"};
    CHECK(touches_network_mount("/Users/test/homebrew/Cellar", mounts)); // under
    CHECK(touches_network_mount("/Users/test", mounts));                 // contains
    CHECK(touches_network_mount("/Users", mounts));                      // contains
    CHECK(touches_network_mount("/", mounts));                           // contains
    CHECK_FALSE(touches_network_mount("/Users/tester", mounts));         // unrelated sibling
    CHECK_FALSE(touches_network_mount("/Users/test/homebrew2", mounts)); // segment boundary
    CHECK_FALSE(touches_network_mount("/Users/test", {}));
}

TEST_CASE("touches_network_mount: a name prefix is not a path prefix, and no mounts touch nothing",
          "[network_fstype]") {
    // The path ends mid-name before a deeper mount (`user` / `users/homebrew`): not a parent.
    const std::vector<std::string> deeper{"/Users/users/homebrew"};
    CHECK_FALSE(touches_network_mount("/Users/user", deeper));
    // The path's last segment is a name prefix of the mount's (`test` / `tester`): not a parent.
    const std::vector<std::string> sibling{"/Users/tester"};
    CHECK_FALSE(touches_network_mount("/Users/test", sibling));
    CHECK_FALSE(touches_network_mount("/", {}));
}

// ---- the strict reading as a rule over parsed mounts (StrictNetworkMounts) ----

namespace {

/// The strict reading of `text` the way a stream reader makes it: every parsed entry handed to the rule in table
/// order, and the answer asked for once the whole table has been seen.
std::vector<std::string> strict_of(std::string_view text) {
    const auto t = mount_entries(text);
    StrictNetworkMounts rule;
    for (const auto& e : t.entries)
        rule.add(e);
    return rule.finish();
}

} // namespace

TEST_CASE("mount_entries: the super-options are the text after the source, as written", "[network_fstype]") {
    const auto t = mount_entries("22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro\n"
                                 "50 22 0:50 / /mnt/t rw - tmpfs  rw,size=1k\n");
    REQUIRE(t.entries.size() == 2);
    CHECK(t.entries[0].super_options == "rw,errors=remount-ro");
    CHECK(t.entries[1].super_options == "rw,size=1k"); // an empty source is a field
}

TEST_CASE("StrictNetworkMounts: an overlay is decided after the whole table, whichever mount is listed first",
          "[network_fstype][strict]") {
    const std::string overlay =
        "35 22 0:30 / /var/lib/ctr rw - overlay overlay rw,lowerdir=/mnt/nfs/lower:/ro,upperdir=/var/up,workdir=/var/w\n";
    const std::string nfs = "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n";
    // the overlay listed before its backing mount, and after it: the same answer, the overlay last
    const std::vector<std::string> want{"/mnt/nfs", "/var/lib/ctr"};
    CHECK(strict_of(overlay + nfs) == want);
    CHECK(strict_of(nfs + overlay) == want);
    CHECK(strict_of(overlay).empty()); // with no backing mount in the table it is a local overlay
}

TEST_CASE("StrictNetworkMounts: the upperdir and the workdir count, and so does a directory of a list",
          "[network_fstype][strict]") {
    const std::string nfs = "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n";
    const auto overlay = [](const std::string& point, const std::string& options) {
        return "40 22 0:31 / " + point + " rw - overlay overlay " + options + "\n";
    };
    const auto reported = [&](const std::string& options) {
        const auto r = strict_of(nfs + overlay("/o", options));
        return std::ranges::find(r, "/o") != r.end();
    };
    CHECK(reported("rw,lowerdir=/ro,upperdir=/mnt/nfs/up,workdir=/var/w"));
    CHECK(reported("rw,lowerdir=/ro,upperdir=/var/up,workdir=/mnt/nfs/w"));
    CHECK(reported("rw,lowerdir=/a:/b:/mnt/nfs/c,upperdir=/var/up,workdir=/var/w")); // the last of a list
    CHECK(reported("rw,lowerdir=/mnt/nfs,upperdir=/var/up,workdir=/var/w"));           // the mount point itself
    CHECK_FALSE(reported("rw,lowerdir=/mnt/nfsx,upperdir=/var/up,workdir=/var/w"));    // a name prefix is not a path
    CHECK_FALSE(reported("rw,lowerdir=/usr/share/lower,upperdir=/var/up2,workdir=/var/w2"));
    CHECK_FALSE(reported("rw"));                                                       // no directories at all
}

TEST_CASE("StrictNetworkMounts: an escaped directory is decoded before it is compared", "[network_fstype][strict]") {
    const std::string nfs = "30 22 0:25 / /mnt/my\\040share rw - nfs4 srv:/e rw\n";
    const std::string overlay =
        "40 22 0:31 / /o rw - overlay overlay rw,lowerdir=/mnt/my\\040share/lower,upperdir=/var/up,workdir=/var/w\n";
    const auto r = strict_of(nfs + overlay);
    REQUIRE(r.size() == 2);
    CHECK(r[0] == "/mnt/my share");
    CHECK(r[1] == "/o");
}

TEST_CASE("StrictNetworkMounts: a lowerdir of two empty entries rests on a network mount at / and on no other",
          "[network_fstype][strict]") {
    const std::string overlay = "40 22 0:31 / /o rw - overlay overlay rw,lowerdir=:\n";
    const std::vector<std::string> root_and_overlay{"/", "/o"};
    CHECK(strict_of("30 22 0:25 / / rw - nfs4 srv:/e rw\n" + overlay) == root_and_overlay);
    CHECK(strict_of("30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n" + overlay) ==
          std::vector<std::string>{"/mnt/nfs"});
}

TEST_CASE("StrictNetworkMounts: an overlay on an overlay on a network mount is reported in every listing order",
          "[network_fstype][strict]") {
    const std::string nfs = "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n";
    const std::string inner = "31 22 0:26 / /inner rw - overlay overlay rw,lowerdir=/mnt/nfs/l,upperdir=/u1,workdir=/w1\n";
    const std::string outer = "32 22 0:27 / /outer rw - overlay overlay rw,lowerdir=/inner/l,upperdir=/u2,workdir=/w2\n";
    const std::vector<std::string> want{"/mnt/nfs", "/inner", "/outer"};
    std::vector<const std::string*> lines{&nfs, &inner, &outer};
    std::ranges::sort(lines);
    do {
        const auto got = strict_of(*lines[0] + *lines[1] + *lines[2]);
        INFO("order: " << *lines[0] << *lines[1] << *lines[2]);
        CHECK(std::vector<std::string>(got) == want);
    } while (std::ranges::next_permutation(lines).found);
}

TEST_CASE("StrictNetworkMounts: a chain listed outermost first is reported whole, and overlays that rest on each other, or on their own mount point, report nothing",
          "[network_fstype][strict]") {
    const auto overlay = [](int id, const std::string& point, const std::string& lower) {
        return std::to_string(id) + " 22 0:" + std::to_string(id) + " / " + point + " rw - overlay overlay rw,lowerdir=" +
               lower + "\n";
    };
    const std::string chain = overlay(33, "/c", "/b/l") + overlay(32, "/b", "/a/l") + overlay(31, "/a", "/mnt/nfs/l") +
                              "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n";
    CHECK(strict_of(chain) == std::vector<std::string>{"/mnt/nfs", "/a", "/b", "/c"});
    // two overlays resting on each other, and one under its own mount point: no network mount, nothing reported
    CHECK(strict_of(overlay(31, "/x", "/y/l") + overlay(32, "/y", "/x/l")).empty());
    CHECK(strict_of(overlay(31, "/x", "/x/l")).empty());
}

TEST_CASE("StrictNetworkMounts: a chain of 500 overlays listed outermost first reaches the fixed point",
          "[network_fstype][strict]") {
    constexpr int kDepth = 500;
    std::string text;
    for (int i = kDepth; i >= 1; --i)
        text += std::to_string(100 + i) + " 22 0:5 / /o" + std::to_string(i) + " rw - overlay overlay rw,lowerdir=/o" +
                std::to_string(i - 1) + "/l\n";
    text += "30 22 0:25 / /o0 rw - nfs4 srv:/e rw\n";
    const auto got = strict_of(text);
    REQUIRE(got.size() == kDepth + 1);
    CHECK(got.front() == "/o0");
    CHECK(got.back() == "/o" + std::to_string(kDepth));
}

TEST_CASE("StrictNetworkMounts: a bare fuse and an unlisted fuse client are reported, a known-local one is not",
          "[network_fstype][strict]") {
    const std::string text = "30 22 0:26 / /mnt/plain rw - fuse plain rw\n"
                             "31 22 0:27 / /mnt/ssh rw - fuse.sshfs u@h:/ rw\n"
                             "32 22 0:28 / /mnt/chaos rw - fuse.chaosfs chaos rw\n"
                             "33 22 0:29 / /run/portal rw - fuse.portal portal rw\n"
                             "34 22 8:1 / /boot rw - ext4 /dev/sda1 rw\n";
    CHECK(strict_of(text) == std::vector<std::string>{"/mnt/plain", "/mnt/ssh", "/mnt/chaos"});
}

TEST_CASE("StrictNetworkMounts: network, unlisted FUSE and overlay-over-network mounts in one table",
          "[network_fstype][strict]") {
    const std::string text =
        "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n"
        "31 22 0:26 / /mnt/gcs rw - fuse.gcsfuse bucket rw\n"
        "32 22 0:27 / /mnt/unknown rw - fuse.chaosfs chaos rw\n"
        "33 22 0:28 / /mnt/plain rw - fuse plain rw\n"
        "34 22 0:29 / /run/portal rw - fuse.portal portal rw\n"
        "35 22 0:30 / /var/lib/ctr rw - overlay overlay rw,lowerdir=/mnt/nfs/lower:/ro,upperdir=/var/up,workdir=/var/w\n"
        "36 22 0:31 / /var/lib/ok rw - overlay overlay rw,lowerdir=/usr/share/lower,upperdir=/var/up2,workdir=/var/w2\n"
        "37 22 0:32 / /srv/uponfs rw - overlay overlay rw,lowerdir=/ro,upperdir=/mnt/nfs/up,workdir=/mnt/nfs/w\n";
    CHECK(strict_of(text) == std::vector<std::string>{"/mnt/nfs", "/mnt/gcs", "/mnt/unknown", "/mnt/plain",
                                                      "/var/lib/ctr", "/srv/uponfs"});
}

// ---- the source of an APFS mount ----

TEST_CASE("parse_apfs_source: the device spellings of a local Mac host name container, volume and snapshot",
          "[network_fstype][apfs]") {
    const auto snap = parse_apfs_source("/dev/disk3s1s1"); // the sealed system snapshot mounted at /
    REQUIRE(snap.has_value());
    CHECK(snap->bound);
    CHECK(snap->container == 3);
    CHECK(snap->volume == 1);
    CHECK(snap->snapshot);

    const auto data = parse_apfs_source("/dev/disk3s5"); // the data volume
    REQUIRE(data.has_value());
    CHECK(data->bound);
    CHECK(data->container == 3);
    CHECK(data->volume == 5);
    CHECK_FALSE(data->snapshot);

    const auto other = parse_apfs_source("/dev/disk1s2"); // a volume of the other container
    REQUIRE(other.has_value());
    CHECK(other->container == 1);
    CHECK(other->volume == 2);

    const auto external = parse_apfs_source("/dev/disk4s2"); // an external disk's container
    REQUIRE(external.has_value());
    CHECK(external->container == 4);
    CHECK(external->volume == 2);
    CHECK_FALSE(external->snapshot);

    // container 0 is a value: bound says so, not the number
    const auto zero = parse_apfs_source("/dev/disk0s1");
    REQUIRE(zero.has_value());
    CHECK(zero->bound);
    CHECK(zero->container == 0);
    CHECK(zero->volume == 1);
}

TEST_CASE("parse_apfs_source: a named snapshot is a snapshot of the volume its device part names",
          "[network_fstype][apfs]") {
    const auto named = parse_apfs_source("com.apple.TimeMachine.2026-12-01-120000.local@/dev/disk3s5");
    REQUIRE(named.has_value());
    CHECK(named->bound);
    CHECK(named->container == 3);
    CHECK(named->volume == 5);
    CHECK(named->snapshot);

    // an `@` whose device part cannot be read is a snapshot with no identity: declined, never searched beside its base
    for (const std::string_view odd : {"name@", "name@/dev/disk", "name@/dev/disk3", "name@/dev/sda1", "name@garbage"}) {
        const auto s = parse_apfs_source(odd);
        REQUIRE(s.has_value());
        CHECK_FALSE(s->bound);
        CHECK(s->snapshot);
    }
}

TEST_CASE("parse_apfs_source: anything else is not an APFS source", "[network_fstype][apfs]") {
    for (const std::string_view bad :
         {"", "disk3s1", "/dev/disk0", "/dev/disk", "/dev/disk3", "/dev/disk3s", "/dev/disk3s1s", "/dev/disk3s1s1s1",
          "/dev/disk3s1x", "/dev/disk-3s1", "/dev/disk3s-1", "/dev/disk3s+1", "/dev/rdisk3s1", "/dev/sda2", "garbage",
          "/dev/disk99999999999s1"})
        CHECK_FALSE(parse_apfs_source(bad).has_value());
}

// ---- the firmlinks of macOS ----

namespace {

// /usr/share/firmlinks of a local Mac host (macOS 27.2): 19 lines, a tab between the two sides.
constexpr std::string_view kMeasuredFirmlinks =
    "/AppleInternal\tAppleInternal\n"
    "/Applications\tApplications\n"
    "/Library\tLibrary\n"
    "/System/Library/Caches\tSystem/Library/Caches\n"
    "/System/Library/Assets\tSystem/Library/Assets\n"
    "/System/Library/PreinstalledAssets\tSystem/Library/PreinstalledAssets\n"
    "/System/Library/AssetsV2\tSystem/Library/AssetsV2\n"
    "/System/Library/PreinstalledAssetsV2\tSystem/Library/PreinstalledAssetsV2\n"
    "/System/Library/CoreServices/CoreTypes.bundle/Contents/Library\t"
    "System/Library/CoreServices/CoreTypes.bundle/Contents/Library\n"
    "/System/Library/Speech\tSystem/Library/Speech\n"
    "/Users\tUsers\n"
    "/Volumes\tVolumes\n"
    "/cores\tcores\n"
    "/opt\topt\n"
    "/pkg\tpkg\n"
    "/private\tprivate\n"
    "/usr/local\tusr/local\n"
    "/usr/libexec/cups\tusr/libexec/cups\n"
    "/usr/share/snmp\tusr/share/snmp\n";

bool has_system_side(const std::vector<Firmlink>& v, std::string_view system) {
    return std::ranges::any_of(v, [&](const Firmlink& l) { return l.system == system; });
}

} // namespace

TEST_CASE("parse_firmlinks: the measured list parses to its 19 pairs, system side absolute and data side relative",
          "[network_fstype][firmlinks]") {
    const auto list = parse_firmlinks(kMeasuredFirmlinks);
    REQUIRE(list.has_value());
    REQUIRE(list->size() == 19);
    CHECK((*list)[0] == Firmlink{"/AppleInternal", "AppleInternal"});
    CHECK((*list)[10] == Firmlink{"/Users", "Users"});
    CHECK((*list)[8].data == "System/Library/CoreServices/CoreTypes.bundle/Contents/Library");
    CHECK((*list)[18] == Firmlink{"/usr/share/snmp", "usr/share/snmp"});
    // no trailing newline is the same list
    CHECK(parse_firmlinks("/Users\tUsers")->size() == 1);
}

TEST_CASE("parse_firmlinks: one bad line drops the whole list", "[network_fstype][firmlinks]") {
    const std::string good = "/Users\tUsers\n";
    for (const std::string_view bad :
         {"", "\n", "/Users Users\n", "/Users\n", "/Users\tUsers\tmore\n", "Users\tUsers\n", "/Users\t/Users\n",
          "/\tUsers\n", "/Users/\tUsers\n", "/Users\tUsers/\n", "/a//b\tc\n", "/a\tb//c\n", "/a/./b\tc\n", "/a\tb/../c\n",
          "/a/..\tc\n", "/a\t.\n", "/a\tb\x01\n", "/a\tb\r\n", "\t\n", "/a\t\n"}) {
        INFO(bad);
        CHECK_FALSE(parse_firmlinks(bad).has_value());
        if (bad.empty())
            continue; // an empty text is no list; nothing to put beside a good line
        CHECK_FALSE(parse_firmlinks(good + std::string(bad)).has_value()); // a good line before it does not rescue it
        CHECK_FALSE(parse_firmlinks(std::string(bad) + good).has_value());
    }
    // the bounds: one line too long, one line too many
    CHECK_FALSE(parse_firmlinks("/" + std::string(kMaxFirmlinkLineBytes, 'a') + "\tb\n").has_value());
    std::string many;
    for (std::size_t i = 0; i < kMaxFirmlinkLines; ++i)
        many += "/d" + std::to_string(i) + "\td" + std::to_string(i) + "\n";
    CHECK(parse_firmlinks(many).has_value());
    CHECK_FALSE(parse_firmlinks(many + "/x\tx\n").has_value());
}

TEST_CASE("probeable_firmlinks: a pair on or under any mount but / and the data volume is never looked up",
          "[network_fstype][firmlinks]") {
    const auto list = *parse_firmlinks(kMeasuredFirmlinks);
    const std::vector<std::string> plain = {"/", "/System/Volumes/Data", "/System/Volumes/VM", "/dev"};
    CHECK(probeable_firmlinks(list, plain).size() == 19);

    // a network mount on the system side, at it or above it: dropped
    const std::vector<std::string> nfs_users = {"/", "/System/Volumes/Data", "/Users"};
    const auto kept = probeable_firmlinks(list, nfs_users);
    CHECK(kept.size() == 18);
    CHECK_FALSE(has_system_side(kept, "/Users"));
    // a mount above the system side (the pair lies under it)
    const std::vector<std::string> under_mount = {"/", "/System/Volumes/Data", "/usr/share"};
    CHECK_FALSE(has_system_side(probeable_firmlinks(list, under_mount), "/usr/share/snmp"));
    // a mount at the data side: dropped, and so is a pair whose data side lies under a mount of the volume
    const std::vector<std::string> data_side = {"/", "/System/Volumes/Data", "/System/Volumes/Data/opt",
                                                "/System/Volumes/Data/Library"};
    const auto on_data = probeable_firmlinks(list, data_side);
    CHECK(on_data.size() == 17);
    CHECK_FALSE(has_system_side(on_data, "/opt"));
    CHECK_FALSE(has_system_side(on_data, "/Library"));
    // component boundaries, never a byte prefix: /optional is not /opt
    const std::vector<std::string> prefix_only = {"/", "/System/Volumes/Data", "/optional", "/Userspace"};
    CHECK(probeable_firmlinks(list, prefix_only).size() == 19);
    // no data volume mounted, or no root: nothing is looked up
    CHECK(probeable_firmlinks(list, std::vector<std::string>{"/"}).empty());
    CHECK(probeable_firmlinks(list, std::vector<std::string>{"/System/Volumes/Data"}).empty());
}

TEST_CASE("probeable_firmlinks: a mount listed with a trailing slash or in another case is the same mount",
          "[network_fstype][firmlinks]") {
    const auto list = *parse_firmlinks(kMeasuredFirmlinks);
    // the root and the Data volume listed in other spellings are still the two mounts the pairs lie on
    CHECK(probeable_firmlinks(list, std::vector<std::string>{"/", "/System/Volumes/Data/"}).size() == 19);
    CHECK(probeable_firmlinks(list, std::vector<std::string>{"/", "/system/volumes/DATA"}).size() == 19);
    // a share listed as `/USERS/` still holds the pair at /Users
    const auto kept = probeable_firmlinks(list, std::vector<std::string>{"/", "/System/Volumes/Data", "/USERS/"});
    CHECK(kept.size() == 18);
    CHECK_FALSE(has_system_side(kept, "/Users"));
    CHECK(macos_mount_spelling("/Volumes/NAS//") == "/volumes/nas");
    CHECK(macos_mount_spelling("/") == "/");
}

TEST_CASE("firmlink_list_on_root: a list under any other mount is not read, however the mount is spelled",
          "[network_fstype][firmlinks]") {
    const auto on_root = [](std::vector<std::string> mounts) {
        return yuzu::shared::firmlink_list_on_root(mounts, &macos_mount_spelling);
    };
    CHECK(on_root({"/", "/System/Volumes/Data", "/usr/local"}));
    CHECK_FALSE(on_root({"/", "/usr/share"}));
    CHECK_FALSE(on_root({"/", "/USR/Share/"}));
    CHECK_FALSE(on_root({"/usr"})); // no root mount listed
}

#if defined(__APPLE__)
TEST_CASE("firmlinks: the list guard and the pair filter fold a mount's name as the plan does",
          "[network_fstype][firmlinks]") {
    // a system path written precomposed, the mount over it listed decomposed and in another case
    const auto list = *parse_firmlinks("/Caf\xC3\xA9\tcafe\n");
    const std::vector<std::string> mounts{"/", "/System/Volumes/Data", "/cafe\xCC\x81"};
    CHECK(probeable_firmlinks(list, mounts).size() == 1); // the ASCII-only spelling does not equate them
    CHECK(probeable_firmlinks(list, mounts, &yuzu::shared::macos_mount_fold).empty());
}
#endif

TEST_CASE("verified_firmlinks: only a pair whose two sides are one directory is kept, and each side is asked about once",
          "[network_fstype][firmlinks]") {
    const auto list = *parse_firmlinks("/Users\tUsers\n/opt\topt\n/Library\tLibrary\n");
    std::vector<std::pair<std::string, std::string>> asked;
    const auto kept = verified_firmlinks(list, [&](const std::string& system, const std::string& data) {
        asked.emplace_back(system, data);
        return system != "/opt"; // /opt does not verify
    });
    REQUIRE(kept.size() == 2);
    CHECK(kept[0].system == "/Users");
    CHECK(kept[1].system == "/Library");
    REQUIRE(asked.size() == 3);
    CHECK(asked[0] == std::pair<std::string, std::string>{"/Users", "/System/Volumes/Data/Users"});

    // the test is not called for a pair the probeable rule dropped (the caller applies it first)
    int calls = 0;
    const auto probed = probeable_firmlinks(list, std::vector<std::string>{"/", "/System/Volumes/Data", "/Users"});
    CHECK(probed.size() == 2);
    static_cast<void>(verified_firmlinks(probed, [&](const std::string&, const std::string&) {
        ++calls;
        return true;
    }));
    CHECK(calls == 2);
    CHECK_FALSE(MountTable{}.firmlinks.has_value()); // a table that was never given a list does not claim to have one
}

namespace {

/// The overlay at `/o` with these super-options, and the table of it beside `rest` (mountinfo lines).
struct OverlayCase {
    MountTable table;
    const MountEntry* overlay{nullptr};
};

OverlayCase overlay_case(const std::string& options, const std::string& rest = "") {
    OverlayCase c;
    c.table = mount_entries(rest + "40 22 0:31 / /o rw - overlay overlay " + options + "\n");
    for (const MountEntry& e : c.table.entries)
        if (e.mount_point == "/o")
            c.overlay = &e;
    REQUIRE(c.overlay != nullptr);
    return c;
}

OverlayBacking backing(const std::string& options, const std::string& rest = "") {
    const OverlayCase c = overlay_case(options, rest);
    return overlay_backing(*c.overlay, c.table);
}

const std::string kNfs = "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n";

} // namespace

TEST_CASE("overlay_backing: layers on no network mount are local, on one are network, wherever the mount is listed",
          "[network_fstype][overlay]") {
    CHECK(backing("rw,lowerdir=/a:/b,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::local);
    CHECK(backing("rw,lowerdir=/a") == OverlayBacking::local); // a lowerdir alone is a stock read-only overlay
    CHECK(backing("rw,lowerdir=/mnt/nfs/lower:/ro,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::network);
    // the backing mount listed AFTER the overlay: the same answer
    const std::string overlay_first = "40 22 0:31 / /o rw - overlay overlay rw,lowerdir=/mnt/nfs/lower,upperdir=/u,workdir=/w\n";
    const MountTable late = mount_entries(overlay_first + kNfs);
    REQUIRE(late.entries.size() == 2);
    CHECK(overlay_backing(late.entries[0], late) == OverlayBacking::network);
}

TEST_CASE("overlay_backing: a layer on a bare or unlisted fuse mount is network, one on a known-local fuse mount is local",
          "[network_fstype][overlay]") {
    const std::string opts = "rw,lowerdir=/mnt/f/lower,upperdir=/u,workdir=/w";
    CHECK(backing(opts, "30 22 0:25 / /mnt/f rw - fuse userfs rw\n") == OverlayBacking::network);
    CHECK(backing(opts, "30 22 0:25 / /mnt/f rw - fuse.unlisted userfs rw\n") == OverlayBacking::network);
    CHECK(backing(opts, "30 22 0:25 / /mnt/f rw - fuse.lxcfs lxcfs rw\n") == OverlayBacking::local);
}

TEST_CASE("overlay_backing: the upperdir, the workdir and any entry of the lowerdir list count",
          "[network_fstype][overlay]") {
    CHECK(backing("rw,lowerdir=/ro,upperdir=/mnt/nfs/up,workdir=/w", kNfs) == OverlayBacking::network);
    CHECK(backing("rw,lowerdir=/ro,upperdir=/u,workdir=/mnt/nfs/w", kNfs) == OverlayBacking::network);
    CHECK(backing("rw,lowerdir=/a:/b:/mnt/nfs/c,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::network);
    CHECK(backing("rw,lowerdir=/mnt/nfs,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::network); // the mount point itself
    CHECK(backing("rw,lowerdir=/mnt/nfsx,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::local);  // a name prefix is not a path
}

TEST_CASE("overlay_backing: a layer on a network mount wins over a layer its spelling cannot place",
          "[network_fstype][overlay]") {
    CHECK(backing("rw,lowerdir=/a::/mnt/nfs/b,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::network);
    CHECK(backing("rw,lowerdir=rel:/mnt/nfs/b,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::network);
    CHECK(backing("rw,lowerdir=/a::/b,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::unjudged); // no network layer
}

TEST_CASE("overlay_backing: a layer on another overlay takes that overlay's answer", "[network_fstype][overlay]") {
    const std::string over_nfs = "50 22 0:40 / /s rw - overlay overlay rw,lowerdir=/mnt/nfs/x,upperdir=/u2,workdir=/w2\n";
    const std::string over_local = "50 22 0:40 / /s rw - overlay overlay rw,lowerdir=/x,upperdir=/u2,workdir=/w2\n";
    const std::string over_bare = "50 22 0:40 / /s rw - overlay overlay rw\n"; // options a reader dropped
    const std::string opts = "rw,lowerdir=/s/lower,upperdir=/u,workdir=/w";
    CHECK(backing(opts, over_nfs + kNfs) == OverlayBacking::network);
    CHECK(backing(opts, over_local) == OverlayBacking::local);
    CHECK(backing(opts, over_bare) == OverlayBacking::unjudged);
}

TEST_CASE("overlay_backing: a layer on a network mount wins over an earlier one that cannot be judged",
          "[network_fstype][overlay]") {
    // the first layer sits on an overlay that cannot be judged, the second on one over NFS
    const std::string stacked = "50 22 0:40 / /s rw - overlay overlay rw,lowerdir=rel\n"
                                "51 22 0:41 / /t rw - overlay overlay rw,lowerdir=/mnt/nfs/x\n" + kNfs;
    CHECK(backing("rw,lowerdir=/s/a:/t/b", stacked) == OverlayBacking::network);
    CHECK(backing("rw,lowerdir=rel:/t/b", stacked) == OverlayBacking::network);
    CHECK(backing("rw,lowerdir=/s/a:/plain", stacked) == OverlayBacking::unjudged);
}

TEST_CASE("overlay_backing: a layer under a covered network mount point is network", "[network_fstype][overlay]") {
    OverlayCase c = overlay_case("rw,lowerdir=/mnt/n/lower,upperdir=/u,workdir=/w",
                                 "30 22 8:1 / /mnt/n rw - ext4 /dev/sda1 rw\n");
    CHECK(overlay_backing(*c.overlay, c.table) == OverlayBacking::local); // nothing covered: the entry decides
    c.table.covered_network = {"/mnt/n"};
    CHECK(overlay_backing(*c.overlay, c.table) == OverlayBacking::network);

    // the same point reached through the overlay that backs this one
    OverlayCase through = overlay_case("rw,lowerdir=/s/lower,upperdir=/u,workdir=/w",
                                       "50 22 0:40 / /s rw - overlay overlay rw,lowerdir=/mnt/n/x\n");
    CHECK(overlay_backing(*through.overlay, through.table) == OverlayBacking::local);
    through.table.covered_network = {"/mnt/n"};
    CHECK(overlay_backing(*through.overlay, through.table) == OverlayBacking::network);
}

TEST_CASE("overlay_backing: an escaped layer is decoded before it is compared", "[network_fstype][overlay]") {
    const std::string nfs = "30 22 0:25 / /mnt/my\\040share rw - nfs4 srv:/e rw\n";
    CHECK(backing("rw,lowerdir=/mnt/my\\040share/lower,upperdir=/u,workdir=/w", nfs) == OverlayBacking::network);
    CHECK(backing("rw,lowerdir=/mnt/my\\040sharex/lower,upperdir=/u,workdir=/w", nfs) == OverlayBacking::local);
}

TEST_CASE("overlay_backing: a layer that its spelling cannot place is unjudged, never local", "[network_fstype][overlay]") {
    CHECK(backing("rw") == OverlayBacking::unjudged);                                    // no lowerdir
    CHECK(backing("rw,upperdir=/u,workdir=/w") == OverlayBacking::unjudged);             // no lowerdir
    CHECK(backing("rw,lowerdir=lower,upperdir=/u,workdir=/w") == OverlayBacking::unjudged); // relative
    CHECK(backing("rw,lowerdir=/a:rel,upperdir=/u,workdir=/w") == OverlayBacking::unjudged);
    CHECK(backing("rw,lowerdir=/a,upperdir=up,workdir=/w") == OverlayBacking::unjudged);
    CHECK(backing("rw,lowerdir=/mnt/nfs/../x,upperdir=/u,workdir=/w", kNfs) == OverlayBacking::unjudged); // `..`
    CHECK(backing("rw,lowerdir=/a/./b,upperdir=/u,workdir=/w") == OverlayBacking::unjudged);              // `.`
    CHECK(backing("rw,lowerdir=/a//b,upperdir=/u,workdir=/w") == OverlayBacking::unjudged);               // empty component
    CHECK(backing("rw,lowerdir=/a::/b,upperdir=/u,workdir=/w") == OverlayBacking::unjudged);              // data-only layers
    CHECK(backing("rw,lowerdir=/,upperdir=/u,workdir=/w") == OverlayBacking::unjudged);                   // the root itself
}

namespace {

/// The answer for /c1 in a table of `n` overlays /c1..cn, each resting on the next and the last on the NFS mount.
OverlayBacking chain_backing(int n) {
    std::string text = kNfs;
    for (int i = 1; i <= n; ++i) {
        const std::string below = i == n ? std::string{"/mnt/nfs"} : "/c" + std::to_string(i + 1);
        text += std::to_string(40 + i) + " 22 0:31 / /c" + std::to_string(i) + " rw - overlay overlay rw,lowerdir=" + below +
                "/l\n";
    }
    const MountTable table = mount_entries(text);
    for (const MountEntry& e : table.entries)
        if (e.mount_point == "/c1")
            return overlay_backing(e, table);
    FAIL("no /c1 in the table");
    return OverlayBacking::unjudged;
}

} // namespace

TEST_CASE("overlay_backing: the queried overlay and four below it are judged, a sixth is unjudged",
          "[network_fstype][overlay]") {
    CHECK(chain_backing(1) == OverlayBacking::network);
    CHECK(chain_backing(5) == OverlayBacking::network);
    CHECK(chain_backing(6) == OverlayBacking::unjudged);
}

namespace {

/// The entry mounted at `point` in `table`.
const MountEntry& entry_at(const MountTable& table, std::string_view point) {
    const auto it = std::find_if(table.entries.begin(), table.entries.end(),
                                 [point](const MountEntry& e) { return e.mount_point == point; });
    REQUIRE(it != table.entries.end());
    return *it;
}

/// The verdict of `overlay` on a budget of `steps`, and whether that budget was cut.
struct Judged {
    OverlayBacking backing;
    bool cut;
    std::uint64_t left;
};
Judged judged(const MountEntry& overlay, const MountTable& table, std::uint64_t steps) {
    OverlayJudgeBudget budget{.steps_left = steps};
    const OverlayBacking backing = overlay_backing(overlay, table, budget);
    return {backing, budget.cut, budget.steps_left};
}

} // namespace

TEST_CASE("overlay_backing: the judgement costs one step per mount point a scan looks at, per layer and per option read",
          "[network_fstype][overlay]") {
    static_assert(kMaxOverlayJudgeSteps == 4'294'967'296ULL);
    CHECK(OverlayJudgeBudget{}.steps_left == kMaxOverlayJudgeSteps);

    // E = 3 entries (the overlay, a share, a disk), C = 1 covered point, so N = 2 network points; one overlay of
    // P = 4 layers (lowerdir two and an empty one, upperdir one) of which L = 3 are plain, all local.
    MountTable table = mount_entries(
        "40 22 0:31 / /o rw - overlay overlay rw,lowerdir=/a::/b,upperdir=/u\n"
        "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n"
        "22 1 8:1 / /disk rw - ext4 /dev/sda1 rw\n");
    table.covered_network = {"/mnt/gone"};
    REQUIRE(table.entries.size() == 3);
    MountEntry& o = table.entries[0];
    REQUIRE(o.mount_point == "/o");
    constexpr std::uint64_t kScans = 4; // the lowerdir check and one read per key, each of under 1,024 bytes
    constexpr std::uint64_t kCost = kScans + (3 + 1) + 4 + 3 * 2 + 3 * 3; // S + (E + C) + P + L*N + L*E
    const Judged exact = judged(o, table, kCost);
    CHECK(exact.backing == OverlayBacking::unjudged); // the empty layer cannot be placed
    CHECK_FALSE(exact.cut);
    CHECK(exact.left == 0);
    const Judged less = judged(o, table, kCost - 1);
    CHECK(less.backing == OverlayBacking::unjudged);
    CHECK(less.cut);

    // plain layers only: local at the exact figure, unjudged and cut one step short
    o.super_options = "rw,lowerdir=/a:/c:/b,upperdir=/u";
    constexpr std::uint64_t kPlain = kScans + (3 + 1) + 4 + 4 * 2 + 4 * 3;
    const Judged local = judged(o, table, kPlain);
    CHECK(local.backing == OverlayBacking::local);
    CHECK_FALSE(local.cut);
    CHECK(local.left == 0);
    const Judged short_by_one = judged(o, table, kPlain - 1);
    CHECK(short_by_one.backing == OverlayBacking::unjudged);
    CHECK(short_by_one.cut);

    // a layer on a share found inside the budget still answers network
    o.super_options = "rw,lowerdir=/mnt/nfs/l,upperdir=/u";
    const Judged network = judged(o, table, kScans + (3 + 1) + 2 + 2);
    CHECK(network.backing == OverlayBacking::network);
    CHECK_FALSE(network.cut);

    // a long option text is charged by its length: what judges the short one local is cut, and never answers local
    o.super_options = "rw,lowerdir=/a:/c:/b,upperdir=/u,x=" + std::string(4096, 'x');
    const Judged long_text = judged(o, table, kPlain);
    CHECK(long_text.backing == OverlayBacking::unjudged);
    CHECK(long_text.cut);
    constexpr std::uint64_t kLong = kPlain - kScans + kScans * 5; // five started 1,024-byte units a read
    CHECK(judged(o, table, kLong).backing == OverlayBacking::local);
    CHECK(judged(o, table, kLong - 1).cut);
}

TEST_CASE("overlay_backing: an overlay under a layer is charged to the same budget, and a budget is shared",
          "[network_fstype][overlay]") {
    // /o rests on the overlay /s: E = 2, no network point, each overlay one plain layer
    const MountTable table = mount_entries("40 22 0:31 / /o rw - overlay overlay rw,lowerdir=/s/l\n"
                                           "50 22 0:40 / /s rw - overlay overlay rw,lowerdir=/x\n");
    const MountEntry& o = entry_at(table, "/o");
    constexpr std::uint64_t kOne = 4 + 2 + 1 + 0 + 2; // S + (E + C) + P + L*N + L*E
    const Judged both = judged(o, table, 2 * kOne);
    CHECK(both.backing == OverlayBacking::local);
    CHECK_FALSE(both.cut);
    CHECK(both.left == 0);
    const Judged less = judged(o, table, 2 * kOne - 1);
    CHECK(less.backing == OverlayBacking::unjudged);
    CHECK(less.cut);

    OverlayJudgeBudget shared{.steps_left = 2 * kOne};
    CHECK(overlay_backing(o, table, shared) == OverlayBacking::local); // the first judgement uses it all
    CHECK_FALSE(shared.cut);
    CHECK(overlay_backing(entry_at(table, "/s"), table, shared) == OverlayBacking::unjudged);
    CHECK(shared.cut);
}

TEST_CASE("overlay_backing: stop is asked inside both scans, and a cut budget does not ask it again",
          "[network_fstype][overlay]") {
    // P = 3 layers, all plain and local
    const MountTable table = mount_entries("40 22 0:31 / /o rw - overlay overlay rw,lowerdir=/a:/b,upperdir=/u\n" + kNfs);
    const MountEntry& o = entry_at(table, "/o");
    constexpr int kLayers = 3;
    constexpr int kScans = 4;                                   // one charge per option read
    for (const int at : {kScans + 1 + kLayers + 1,              // the first scan of the network points
                         kScans + 1 + kLayers + kLayers + 1}) { // the first scan for a layer's holder
        int polls = 0;
        OverlayJudgeBudget budget{.stop = [&polls, at] { return ++polls >= at; }};
        CHECK(overlay_backing(o, table, budget) == OverlayBacking::unjudged);
        CHECK(budget.cut);
        CHECK(polls == at);
        CHECK(overlay_backing(o, table, budget) == OverlayBacking::unjudged);
        CHECK(polls == at);
    }
    int polls = 0; // never set: one poll per charge
    OverlayJudgeBudget running{.stop = [&polls] {
        ++polls;
        return false;
    }};
    CHECK(overlay_backing(o, table, running) == OverlayBacking::local);
    CHECK(polls == kScans + 1 + kLayers + kLayers + kLayers);
}

TEST_CASE("overlay_backing: a layer under the overlay's own mount point is local, two overlays on each other are never local",
          "[network_fstype][overlay]") {
    CHECK(backing("rw,lowerdir=/o/l,upperdir=/u,workdir=/w") == OverlayBacking::local);
    const std::string other = "50 22 0:40 / /p rw - overlay overlay rw,lowerdir=/o/l,upperdir=/u2,workdir=/w2\n";
    CHECK(backing("rw,lowerdir=/p/l,upperdir=/u,workdir=/w", other) == OverlayBacking::unjudged);
}

TEST_CASE("overlay_backing: a layer holding a control byte is unjudged, however it got there", "[network_fstype][overlay]") {
    CHECK(backing("rw,lowerdir=/a\\011b,upperdir=/u,workdir=/w") == OverlayBacking::unjudged); // a decoded TAB
    using namespace std::string_literals;
    for (const std::string& options : {"rw,lowerdir=/a\0b,upperdir=/u,workdir=/w"s, "rw,lowerdir=/a\rb,upperdir=/u,workdir=/w"s}) {
        MountEntry e;
        e.mount_point = "/o";
        e.fstype = "overlay";
        e.super_options = options;
        MountTable table;
        table.entries.push_back(e);
        CHECK(overlay_backing(table.entries[0], table) == OverlayBacking::unjudged);
    }
}
