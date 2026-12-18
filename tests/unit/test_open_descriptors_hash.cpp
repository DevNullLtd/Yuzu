/**
 * test_open_descriptors_hash.cpp -- the decisions of hashing the file behind an open descriptor
 * (agents/shared/open_descriptors_hash.hpp) over fixtures: cause tokens, trusted filesystems, the
 * errno and open-status maps and the names of other streams. No OS call, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <open_descriptors_hash.hpp>

#include <sha256.hpp>

#include <cerrno>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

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

// ── a stable read ───────────────────────────────────────────────────────────

namespace {

constexpr std::int64_t kNow = 1'000'000;
constexpr std::int64_t kOld = kNow - 100;
constexpr std::uint32_t kRegular = 0100644;
constexpr auto kFar = std::chrono::seconds{3600};

PosixFileFacts file(std::uint64_t size, std::int64_t ctime_s = kOld, std::int64_t ctime_ns = 5,
                    std::int64_t mtime_ns = 7) {
    return {.mode = kRegular, .dev = 3, .ino = 9, .size = size, .mtime_s = kOld, .mtime_ns = mtime_ns,
            .ctime_s = ctime_s, .ctime_ns = ctime_ns};
}

/// A file made of `bytes` zero bytes, read in the chunks hash_stream_bounded asks for. `touch`
/// runs once after `after_chunk` chunks and may change what the next stat says.
struct Fixture {
    PosixFileFacts now;
    bool trusted{true};
    std::int64_t wall{kNow};
    std::uint64_t left;
    int chunks{0};
    int after_chunk{-1};
    std::function<void(Fixture&)> touch;
    int reads{0};
    int stats{0};

    explicit Fixture(std::uint64_t bytes) : now(file(bytes)), left(bytes) {}

    StableHash run(std::uint64_t max_bytes = 1 << 20,
                   std::chrono::seconds budget = kFar) {
        return hash_fd_stable_with(
            [this] {
                ++stats;
                return now;
            },
            [this] { return trusted; }, [this] { return wall; },
            [this](unsigned char* buf, std::size_t len) -> long long {
                ++reads;
                if (chunks++ == after_chunk && touch)
                    touch(*this);
                const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, len));
                std::memset(buf, 0, n);
                left -= n;
                return static_cast<long long>(n);
            },
            max_bytes, HashClock::now() + budget);
    }
};

std::string zeros_digest(std::size_t bytes) {
    Sha256 h;
    const std::vector<unsigned char> block(bytes, 0);
    h.update(block.data(), block.size());
    return h.hex_digest();
}

} // namespace

TEST_CASE("stable read: the one rule after a read is the same state and the whole size",
          "[open_descriptors][open_descriptors_hash][agent]") {
    CHECK(read_was_stable(true, 10, 10));
    CHECK_FALSE(read_was_stable(true, 9, 10));  // a short count
    CHECK_FALSE(read_was_stable(true, 11, 10)); // a long one
    CHECK_FALSE(read_was_stable(false, 10, 10)); // a moved state
    auto moved = file(10);
    for (auto change : std::vector<std::function<void(PosixFileFacts&)>>{
             [](auto& f) { f.dev = 4; }, [](auto& f) { f.ino = 10; }, [](auto& f) { f.size = 11; },
             [](auto& f) { f.mtime_s += 1; }, [](auto& f) { f.mtime_ns += 1; },
             [](auto& f) { f.ctime_s += 1; }, [](auto& f) { f.ctime_ns += 1; },
             [](auto& f) { f.mode = 0100600; }}) {
        auto other = moved;
        change(other);
        CHECK_FALSE(same_file_state(moved, other));
    }
    CHECK(same_file_state(moved, moved));
}

TEST_CASE("stable read: a file of exactly the cap hashes, one byte more is too large unread",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Fixture exact{100};
    const auto hashed = exact.run(100);
    CHECK(hashed.outcome == ok);
    CHECK(hashed.hex == zeros_digest(100));
    CHECK(hashed.bytes == 100);

    Fixture over{101};
    const auto refused = over.run(100);
    CHECK(refused.outcome == too_large);
    CHECK(refused.hex.empty());
    CHECK(over.reads == 0);
}

TEST_CASE("stable read: a write during the read is changed and gives no digest",
          "[open_descriptors][open_descriptors_hash][agent]") {
    // 200000 bytes: four chunks of 64 KiB, the last one short.
    Fixture written{200'000};
    written.after_chunk = 0;
    written.touch = [](Fixture& f) { f.now.ctime_ns += 1; }; // a write after the first chunk
    auto hashed = written.run();
    CHECK(hashed.outcome == changed);
    CHECK(hashed.hex.empty());

    Fixture truncated{200'000};
    truncated.after_chunk = 1;
    truncated.touch = [](Fixture& f) {
        f.left = 0; // the file ends early, and its size and times say so
        f.now.size = 70'000;
        f.now.mtime_ns += 1;
    };
    hashed = truncated.run();
    CHECK(hashed.outcome == changed);
    CHECK(hashed.hex.empty());

    // The same bytes and the same stat before and after: a digest.
    Fixture quiet{200'000};
    CHECK(quiet.run().outcome == ok);
    CHECK(quiet.stats == 2);
}

TEST_CASE("stable read: nothing is read from a file that is refused first",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Fixture untrusted{10};
    untrusted.trusted = false;
    CHECK(untrusted.run().outcome == unverifiable_filesystem);
    CHECK(untrusted.reads == 0);

    for (const std::uint32_t mode : {0040755u, 0010644u, 0140755u, 0020666u, 0120777u}) { // dir, FIFO, socket, char, link
        Fixture odd{10};
        odd.now.mode = mode;
        CHECK(odd.run().outcome == not_regular);
        CHECK(odd.reads == 0);
    }
    // Not regular comes before an untrusted filesystem, and that before a size.
    Fixture both{10};
    both.now.mode = 0010644;
    both.trusted = false;
    CHECK(both.run().outcome == not_regular);
    Fixture big_and_untrusted{1000};
    big_and_untrusted.trusted = false;
    CHECK(big_and_untrusted.run(10).outcome == unverifiable_filesystem);

    Fixture failed_stat{10};
    failed_stat.now = {.err = EBADF};
    const auto bad = failed_stat.run();
    CHECK(bad.outcome == descriptor_closed);
    CHECK(bad.err == EBADF);
    CHECK(failed_stat.reads == 0);
}

TEST_CASE("stable read: a stream that is not done by the deadline is a timeout",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Fixture slow{200'000};
    const auto hashed = slow.run(1 << 20, std::chrono::seconds{-1});
    CHECK(hashed.outcome == timeout);
    CHECK(hashed.hex.empty());
    CHECK(slow.reads == 0); // the deadline is read before the first chunk
}

TEST_CASE("stable read: a stamp in whole seconds is believed only once it is old enough",
          "[open_descriptors][open_descriptors_hash][agent]") {
    const auto whole = [](std::int64_t change_age) {
        Fixture f{10};
        f.now = file(10, kNow - change_age, 0, 0);
        return f;
    };
    auto young = whole(1); // one second old: a second write in this second would leave it equal
    CHECK(young.run().outcome == changed);
    CHECK(young.reads == 0);
    auto edge = whole(0);
    CHECK(edge.run().outcome == changed);
    auto settled = whole(kWholeSecondSettle);
    CHECK(settled.run().outcome == ok);
    auto old = whole(3);
    CHECK(old.run().outcome == ok);
    auto future = whole(-5); // dated after the clock
    CHECK(future.run().outcome == changed);
    CHECK(future.reads == 0);

    // A sub-second part either way means the filesystem keeps one, so a fresh stamp is believed.
    Fixture fresh{10};
    fresh.now = file(10, kNow, 5, 0);
    CHECK(fresh.run().outcome == ok);
    Fixture fresh_mtime{10};
    fresh_mtime.now = file(10, kNow, 0, 5);
    CHECK(fresh_mtime.run().outcome == ok);
}

TEST_CASE("stable read: a failed read is its own cause, with the errno",
          "[open_descriptors][open_descriptors_hash][agent]") {
    PosixFileFacts facts = file(10);
    const auto hashed = hash_fd_stable_with(
        [&] { return facts; }, [] { return true; }, [] { return kNow; },
        [](unsigned char*, std::size_t) -> long long {
            errno = EIO;
            return -1;
        },
        100, HashClock::now() + kFar);
    CHECK(hashed.outcome == read_failed);
    CHECK(hashed.err == EIO);
    CHECK(hashed.hex.empty());
}

#ifndef _WIN32
TEST_CASE("stable read: the POSIX binding never gives a digest with another outcome",
          "[open_descriptors][open_descriptors_hash][agent]") {
    int ends[2];
    REQUIRE(::pipe(ends) == 0);
    const auto pipe_hash = hash_fd_stable(ends[0], 100, HashClock::now() + kFar);
    CHECK(pipe_hash.outcome == not_regular);
    CHECK(pipe_hash.hex.empty());
    ::close(ends[0]);
    ::close(ends[1]);
}
#endif
