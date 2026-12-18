/**
 * test_open_descriptors_hash.cpp -- the decisions of hashing the file behind an open descriptor
 * (agents/shared/open_descriptors_hash.hpp) over fixtures: cause tokens, trusted filesystems, the
 * errno and open-status maps and the names of other streams. No OS call, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <open_descriptors_hash.hpp>

#include <cerrno>
#include <initializer_list>
#include <set>
#include <string>
#include <string_view>

using namespace yuzu::shared;
using enum DescriptorHashOutcome;

TEST_CASE("descriptor hash: every outcome has its own cause token",
          "[open_descriptors][open_descriptors_hash][agent]") {
    std::set<std::string_view> seen;
    for (int i = 0; i <= static_cast<int>(failed); ++i) {
        const auto token = descriptor_hash_cause(static_cast<DescriptorHashOutcome>(i));
        CHECK_FALSE(token.empty());
        CHECK(seen.insert(token).second);
    }
    CHECK(seen.size() == static_cast<std::size_t>(failed) + 1);
    CHECK(descriptor_hash_cause(ok) == "ok");
    CHECK(descriptor_hash_cause(unverifiable_filesystem) == "unverifiable_filesystem");
}

TEST_CASE("descriptor hash: only the local filesystems that move the change time are trusted",
          "[open_descriptors][open_descriptors_hash][agent]") {
    for (const std::uint64_t magic : {0xEF53ull, 0x58465342ull, 0x9123683Eull, 0xF2F52010ull,
                                      0x2FC12FC1ull})
        CHECK(stamp_trusted_fs_magic(magic));
    // overlayfs, tmpfs, NFS, FUSE, msdos, and a magic of zero.
    for (const std::uint64_t magic : {0x794C7630ull, 0x01021994ull, 0x6969ull, 0x65735546ull,
                                      0x4D44ull, 0ull})
        CHECK_FALSE(stamp_trusted_fs_magic(magic));
    // A signed f_type that was widened still names its filesystem.
    CHECK(stamp_trusted_fs_magic(0xFFFFFFFF'9123683Eull));

    CHECK(stamp_trusted_fstypename("apfs"));
    for (const auto name : {"hfs", "exfat", "smbfs", "msdos", "nfs", "", "APFS"})
        CHECK_FALSE(stamp_trusted_fstypename(name));

    CHECK(stamp_trusted_windows_volume("NTFS"));
    for (const auto name : {"ReFS", "FAT32", "exFAT", "ntfs", ""})
        CHECK_FALSE(stamp_trusted_windows_volume(name));
}

TEST_CASE("descriptor hash: an errno is named by the stage it came from",
          "[open_descriptors][open_descriptors_hash][agent]") {
    using enum HashStage;
    for (const auto stage : {process, pin, open, read}) {
        CHECK(posix_hash_outcome(stage, ESRCH) == exited);
        CHECK(posix_hash_outcome(stage, EPERM) == permission_denied);
        CHECK(posix_hash_outcome(stage, EACCES) == permission_denied);
        CHECK(posix_hash_outcome(stage, EBADF) == descriptor_closed);
        CHECK(posix_hash_outcome(stage, ELOOP) == not_regular);
        CHECK(posix_hash_outcome(stage, ENXIO) == not_regular);
    }
    CHECK(posix_hash_outcome(process, ENOENT) == exited);
    CHECK(posix_hash_outcome(pin, ENOENT) == descriptor_closed);
    CHECK(posix_hash_outcome(open, ENOENT) == path_unavailable);
    // Anything else keeps its errno beside a general cause: a failed read is a read failure.
    CHECK(posix_hash_outcome(process, EIO) == failed);
    CHECK(posix_hash_outcome(pin, EMFILE) == failed);
    CHECK(posix_hash_outcome(open, EIO) == failed);
    CHECK(posix_hash_outcome(read, EIO) == read_failed);
    CHECK(posix_hash_outcome(read, ENOENT) == read_failed);
}

TEST_CASE("descriptor hash: every status of the checked opener maps to one outcome",
          "[open_descriptors][open_descriptors_hash][agent]") {
    using fs_read::ReadStatus;
    CHECK(checked_open_outcome(ReadStatus::mount_refused) == unverifiable_filesystem);
    CHECK(checked_open_outcome(ReadStatus::permission_denied) == permission_denied);
    CHECK(checked_open_outcome(ReadStatus::placeholder) == placeholder);
    CHECK(checked_open_outcome(ReadStatus::not_regular) == not_regular);
    for (const auto s : {ReadStatus::link, ReadStatus::not_found, ReadStatus::invalid})
        CHECK(checked_open_outcome(s) == path_unavailable);
    for (const auto s : {ReadStatus::ok, ReadStatus::refused, ReadStatus::io, ReadStatus::busy,
                         ReadStatus::partial, ReadStatus::unanswered, ReadStatus::changed})
        CHECK(checked_open_outcome(s) == failed); // never `ok`: a digest is not a status
}

TEST_CASE("descriptor hash: only a file's default stream is its one byte stream",
          "[open_descriptors][open_descriptors_hash][agent]") {
    CHECK(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\file.txt"));
    CHECK(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\file.txt::$DATA"));
    CHECK(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\file.txt::$data"));
    CHECK(names_default_stream(u"file.txt"));
    CHECK_FALSE(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\file.txt:s"));
    CHECK_FALSE(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\file.txt:s:$DATA"));
    CHECK_FALSE(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\file.txt:$DATA"));
    CHECK_FALSE(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\file.txt::$INDEX_ALLOCATION"));
    CHECK_FALSE(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\file.txt::$DATAX"));
    CHECK_FALSE(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\::$DATA")); // no file
    // A colon in a directory component is the directory's name.
    CHECK(names_default_stream(u"\\Device\\HarddiskVolume3\\a:b\\file.txt"));
    CHECK_FALSE(names_default_stream(u"\\Device\\HarddiskVolume3\\a:b\\file.txt:s"));
    // Nothing after the last backslash, and nothing at all, name no file.
    CHECK_FALSE(names_default_stream(u"\\Device\\HarddiskVolume3\\dir\\"));
    CHECK_FALSE(names_default_stream(u""));
}

TEST_CASE("descriptor hash: a macOS path with a named fork is not the file's stream",
          "[open_descriptors][open_descriptors_hash][agent]") {
    CHECK(names_named_fork("/a/f/..namedfork/rsrc"));
    CHECK(names_named_fork("/a/f/..namedfork"));
    CHECK(names_named_fork("/a/f/..NamedFork/rsrc"));
    CHECK(names_named_fork("..namedfork/rsrc"));
    CHECK_FALSE(names_named_fork("/a/..namedforks/f"));
    CHECK_FALSE(names_named_fork("/a/x..namedfork/f"));
    CHECK_FALSE(names_named_fork("/a/b/f"));
    CHECK_FALSE(names_named_fork(""));
}
