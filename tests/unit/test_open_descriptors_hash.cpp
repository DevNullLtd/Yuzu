/**
 * test_open_descriptors_hash.cpp -- the decisions of hashing the file behind an open descriptor
 * (agents/shared/open_descriptors_hash.hpp) over fixtures: cause tokens, trusted filesystems, the
 * errno and open-status maps and the names of other streams. No OS call, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <open_descriptors_hash.hpp>

#include <sha256.hpp>

#include "test_helpers.hpp"
#include "trusted_scratch_dir.hpp"

#include <cerrno>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <functional>
#include <initializer_list>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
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

// The number ADR-3008 states for the whole-second rule. A change to it is a change to that document, and it
// fails here until the code and the document agree.
static_assert(kWholeSecondSettle == 2);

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
namespace {

/// The chosen directory as text (a path is not printed by Catch2), or "<none>".
std::string chosen(const std::vector<std::string>& candidates, const std::vector<std::string>& trusted,
                   std::vector<std::string>* asked = nullptr) {
    std::vector<std::filesystem::path> dirs(candidates.begin(), candidates.end());
    const auto pick = yuzu::test::choose_trusted_dir(dirs, [&](const std::filesystem::path& dir) {
        if (asked != nullptr)
            asked->push_back(dir.string());
        return std::find(trusted.begin(), trusted.end(), dir.string()) != trusted.end();
    });
    return pick ? pick->string() : "<none>";
}

} // namespace

TEST_CASE("scratch directory: the first trusted candidate is chosen, in the order given",
          "[open_descriptors][open_descriptors_hash][agent]") {
    const std::vector<std::string> candidates{"/a", "/b", "/c"};
    std::vector<std::string> asked;
    CHECK(chosen(candidates, {"/a", "/b", "/c"}, &asked) == "/a");
    CHECK(asked == std::vector<std::string>{"/a"}); // nothing after the first trusted one is asked
    asked.clear();
    CHECK(chosen(candidates, {"/b", "/c"}, &asked) == "/b"); // past an untrusted one
    CHECK(asked == std::vector<std::string>{"/a", "/b"});
    CHECK(chosen(candidates, {"/c"}) == "/c");
}

TEST_CASE("scratch directory: no trusted candidate is no choice, so the fixture keeps the temp directory",
          "[open_descriptors][open_descriptors_hash][agent]") {
    CHECK(chosen({"/a", "/b"}, {}) == "<none>");
    CHECK(chosen({}, {"/a"}) == "<none>");
}

TEST_CASE("scratch directory: the candidates start with the temp directory, then /var/tmp",
          "[open_descriptors][open_descriptors_hash][agent]") {
    const auto candidates = yuzu::test::scratch_candidates();
    REQUIRE(candidates.size() >= 2);
    CHECK(candidates[0].string() == std::filesystem::temp_directory_path().string());
    CHECK(candidates[1].string() == "/var/tmp");
}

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

// A real file one byte over the cap, made sparse (ftruncate writes nothing), so the answer is the
// refusal made before the first read, on the host's own OS and, when the temp directory's filesystem is not
// trusted, on a trusted one (TrustedScratchDir). A host that cannot make it SKIPs, and FAILs where CI sets
// YUZU_REQUIRE_OVERSIZE_IMAGE_TESTS.
TEST_CASE("stable read: a real sparse file one byte over the cap is too_large and gives no digest",
          "[open_descriptors][open_descriptors_hash][agent]") {
    constexpr std::uint64_t kCap = 512ull * 1024 * 1024;
    const yuzu::test::TrustedScratchDir scratch;
    const yuzu::test::TempDir temp_dir{"yuzu_test_sparse_image_"}; // used when the scratch directory made none
    const auto& dir = scratch.path.empty() ? temp_dir.path : scratch.path;
    std::error_code ec;
    if (!std::filesystem::create_directories(dir, ec) && !std::filesystem::is_directory(dir))
        YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE("cannot create a scratch directory (" + ec.message() + ")");
    const auto path = dir / "image";
    const ScopedFile file{::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600)};
    if (!file.valid() || ::ftruncate(file.fd(), static_cast<off_t>(kCap + 1)) != 0)
        YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE("cannot create a sparse file one byte over the cap (errno " +
                                         std::to_string(errno) + ")");
    const auto r = hash_fd_stable(file.fd(), kCap, HashClock::now() + kFar);
    if (r.outcome == unverifiable_filesystem)
        YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE(scratch.untrusted_reason());
    CHECK(r.outcome == too_large);
    CHECK(r.hex.empty());
    CHECK(r.bytes == 0); // refused before the first read
    CHECK(r.facts.size == kCap + 1);
}
#endif

// ── the flow over a pinned descriptor ───────────────────────────────────────

namespace {

constexpr std::uint64_t kStart = 777;
constexpr std::uint64_t kDescriptor = 5;
constexpr std::uint64_t kInode = 9; // the inode file() gives

/// One process, one pinned descriptor and the calls made on them, each counted.
struct Process {
    DescriptorHashSource::Token token{.token = kStart};
    DescriptorHashSource::Pin pin{.facts = file(100), .name = "/data/file", .fs_trusted = true};
    DescriptorHashSource::Data data{.facts = file(100)};
    PosixFileFacts after = file(100);
    bool identity_only{false};
    bool data_trusted{true};
    std::int64_t wall{kNow};
    std::uint64_t left{100};
    int pins{0}, opens{0}, reads{0}, stats{0}, clocks{0};

    DescriptorHashSource source() {
        return {.start_token = [this] { return token; },
                .pin =
                    [this](std::uint64_t) {
                        ++pins;
                        return pin;
                    },
                .wall_seconds =
                    [this] {
                        ++clocks;
                        return wall;
                    },
                .open_data =
                    [this] {
                        ++opens;
                        return data;
                    },
                .read =
                    [this](std::span<unsigned char> buf) -> std::ptrdiff_t {
                    ++reads;
                    const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, buf.size()));
                    std::memset(buf.data(), 0, n);
                    left -= n;
                    return static_cast<std::ptrdiff_t>(n);
                },
                .restat =
                    [this] {
                        ++stats;
                        return after;
                    },
                .pin_is_identity_only = identity_only,
                .data_fs_trusted = [this] { return data_trusted; }};
    }
    StableHash hash(std::uint64_t start = kStart, std::uint64_t inode = kInode,
                    std::uint64_t max_bytes = 1 << 20, std::uint64_t dev = 0) {
        const auto result = hash_pinned_descriptor(source(), start, kDescriptor, inode, max_bytes,
                                                   HashClock::now() + kFar, nullptr, dev);
        // The rule of the whole flow: a digest is given with `ok` and with nothing else.
        CHECK((result.outcome == ok) == !result.hex.empty());
        return result;
    }
};

} // namespace

TEST_CASE("pinned descriptor: the listing's device is part of the identity",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process same_device; // file(100) is on device 3
    CHECK(same_device.hash(kStart, kInode, 1 << 20, 3).outcome == ok);
    Process other_device;
    const auto refused = other_device.hash(kStart, kInode, 1 << 20, 4);
    CHECK(refused.outcome == descriptor_reused);
    CHECK(other_device.opens == 0);
    Process unchecked; // 0 is not checked
    CHECK(unchecked.hash().outcome == ok);
    CHECK(same_listed_object(9, 3, 9, 3));
    CHECK_FALSE(same_listed_object(9, 4, 9, 3));
    CHECK_FALSE(same_listed_object(10, 3, 9, 3));
    CHECK(same_listed_object(10, 3, 0, 3));
}

TEST_CASE("pinned descriptor: a file replaced by another type is another object, not a miss",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process pipe_now;
    pipe_now.pin.facts.mode = 0010644; // S_IFIFO
    pipe_now.pin.facts.ino = kInode + 7;
    CHECK(pipe_now.hash().outcome == descriptor_reused);
    Process memfd_now;
    memfd_now.pin.name = "/memfd:x";
    memfd_now.pin.facts.ino = kInode + 7;
    CHECK(memfd_now.hash().outcome == descriptor_reused); // the identity is asked before the memfd name
    CHECK(memfd_now.opens == 0);
    Process dir_same_id;
    dir_same_id.pin.facts.mode = 0040755;
    CHECK(dir_same_id.hash().outcome == not_regular); // the listed object itself, not a regular file
    CHECK(identity_change_first(DescriptorHashOutcome::not_regular, 9) == descriptor_reused);
    CHECK(identity_change_first(DescriptorHashOutcome::not_regular, 0) == DescriptorHashOutcome::not_regular);
    CHECK(identity_change_first(DescriptorHashOutcome::changed, 9) == DescriptorHashOutcome::changed);
}

TEST_CASE("pinned descriptor: a regular file on a trusted filesystem is hashed after one open",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process p;
    const auto hashed = p.hash();
    CHECK(hashed.outcome == ok);
    CHECK(hashed.hex == zeros_digest(100));
    CHECK(hashed.bytes == 100);
    CHECK(p.opens == 1);
    CHECK(p.stats == 1);
    // The expected inode is optional: zero asks for no such check.
    Process unchecked;
    unchecked.pin.facts.ino = 12345;
    unchecked.data.facts.ino = 12345;
    unchecked.after.ino = 12345;
    CHECK(unchecked.hash(kStart, 0).outcome == ok);
}

TEST_CASE("pinned descriptor: an errno at the process, the pin and the open has its own cause",
          "[open_descriptors][open_descriptors_hash][agent]") {
    struct Row {
        int err;
        DescriptorHashOutcome process, pin, open;
    };
    for (const Row row : {Row{EPERM, permission_denied, permission_denied, permission_denied},
                          Row{ESRCH, exited, exited, exited},
                          Row{ENOENT, exited, descriptor_closed, path_unavailable}}) {
        Process at_process;
        at_process.token.err = row.err;
        const auto first = at_process.hash();
        CHECK(first.outcome == row.process);
        CHECK(first.err == row.err);
        CHECK(at_process.pins == 0);

        Process at_pin;
        at_pin.pin.err = row.err;
        CHECK(at_pin.hash().outcome == row.pin);
        CHECK(at_pin.opens == 0);

        Process at_open;
        at_open.data.err = row.err;
        const auto last = at_open.hash();
        CHECK(last.outcome == row.open);
        CHECK(last.err == row.err);
        CHECK(at_open.reads == 0);
    }
}

TEST_CASE("pinned descriptor: a descriptor that is not the file the listing named opens nothing",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process memfd;
    memfd.pin.name = "/memfd:shm (deleted)";
    CHECK(memfd.hash().outcome == DescriptorHashOutcome::memfd);
    CHECK(memfd.opens == 0);

    Process fork;
    fork.pin.named_fork = true;
    CHECK(fork.hash().outcome == named_stream);
    CHECK(fork.opens == 0);

    Process directory;
    directory.pin.facts.mode = 0040755;
    CHECK(directory.hash().outcome == not_regular);
    CHECK(directory.opens == 0);

    Process reused;
    CHECK(reused.hash(kStart, kInode + 1).outcome == descriptor_reused);
    CHECK(reused.opens == 0);

    Process untrusted;
    untrusted.pin.fs_trusted = false;
    CHECK(untrusted.hash().outcome == unverifiable_filesystem);
    CHECK(untrusted.opens == 0);

    Process big;
    CHECK(big.hash(kStart, kInode, 99).outcome == too_large);
    CHECK(big.opens == 0);

    Process fresh;
    fresh.pin.facts = file(100, kNow, 0, 0); // whole seconds, changed this second
    CHECK(fresh.hash().outcome == changed);
    CHECK(fresh.opens == 0);
}

TEST_CASE("pinned descriptor: another process asks nothing but its start stamp",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process p;
    const auto reused = p.hash(kStart + 1);
    CHECK(reused.outcome == pid_reused);
    CHECK(p.pins == 0);
    CHECK(p.opens == 0);
    CHECK(p.clocks == 0);
    CHECK(p.reads == 0);
}

TEST_CASE("pinned descriptor: a file swapped or written between the pin and the end is changed",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process swapped; // the data open found another file than the pin held
    swapped.data.facts.ino = kInode + 1;
    CHECK(swapped.hash().outcome == changed);
    CHECK(swapped.reads == 0);

    Process resized; // the same file, longer, by the time it was opened
    resized.data.facts.size = 101;
    CHECK(resized.hash().outcome == changed);
    CHECK(resized.reads == 0);

    Process written; // written during the read
    written.after.ctime_ns += 1;
    CHECK(written.hash().outcome == changed);
    CHECK(written.reads > 0);

    Process short_read; // the file ended before its size
    short_read.left = 60;
    CHECK(short_read.hash().outcome == changed);
}

TEST_CASE("pinned descriptor: a pin that is only an identity takes the file's state from the data open",
          "[open_descriptors][open_descriptors_hash][agent]") {
    const auto identity_pin = [](Process& p) {
        p.identity_only = true;
        p.pin.fs_trusted = false; // not consulted: the data open's filesystem is
        p.pin.facts = PosixFileFacts{.mode = kRegular, .dev = 3, .ino = 9}; // no size, no times
    };
    Process p;
    identity_pin(p);
    const auto hashed = p.hash();
    CHECK(hashed.outcome == ok);
    CHECK(hashed.hex == zeros_digest(100));
    CHECK(hashed.facts.size == 100); // the data open's facts, not the pin's
    CHECK(hashed.facts.ctime_ns == 5);

    Process other_inode; // the data open found another file than the pin held
    identity_pin(other_inode);
    other_inode.data.facts.ino = kInode + 1;
    CHECK(other_inode.hash().outcome == changed);
    CHECK(other_inode.reads == 0);
    Process other_device;
    identity_pin(other_device);
    other_device.data.facts.dev += 1;
    CHECK(other_device.hash().outcome == changed);

    // The size, stamp and trust refusals come after the open and still before the first read.
    Process big;
    identity_pin(big);
    CHECK(big.hash(kStart, kInode, 99).outcome == too_large);
    CHECK(big.opens == 1);
    CHECK(big.reads == 0);
    Process untrusted;
    identity_pin(untrusted);
    untrusted.data_trusted = false;
    CHECK(untrusted.hash().outcome == unverifiable_filesystem);
    CHECK(untrusted.reads == 0);
    Process fresh;
    identity_pin(fresh);
    fresh.data.facts = file(100, kNow, 0, 0); // whole seconds, changed this second
    CHECK(fresh.hash().outcome == changed);
    CHECK(fresh.reads == 0);
    Process swapped_for_a_directory;
    identity_pin(swapped_for_a_directory);
    swapped_for_a_directory.data.facts.mode = 0040755;
    CHECK(swapped_for_a_directory.hash().outcome == not_regular);

    // A source with no trust hook never trusts the data open.
    Process no_hook;
    identity_pin(no_hook);
    auto source = no_hook.source();
    source.data_fs_trusted = nullptr;
    CHECK(hash_pinned_descriptor(source, kStart, kDescriptor, kInode, 1 << 20, HashClock::now() + kFar).outcome ==
          unverifiable_filesystem);

    // The identity checks that come before the open still come before it.
    Process memfd;
    identity_pin(memfd);
    memfd.pin.name = "/memfd:x";
    CHECK(memfd.hash().outcome == DescriptorHashOutcome::memfd);
    CHECK(memfd.opens == 0);
    Process reused;
    identity_pin(reused);
    CHECK(reused.hash(kStart, kInode + 1).outcome == descriptor_reused);
    CHECK(reused.opens == 0);
}

TEST_CASE("pinned descriptor: a refusal the open decided wins over its errno and is kept beside it",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process p;
    p.data.refused = placeholder;
    p.data.err = EDEADLK;
    const auto refused = p.hash();
    CHECK(refused.outcome == placeholder);
    CHECK(refused.err == EDEADLK);
    CHECK(refused.hex.empty());
    CHECK(p.reads == 0);

    Process no_errno; // a refusal that has no errno (the checked opener's mount refusal)
    no_errno.data.refused = unverifiable_filesystem;
    CHECK(no_errno.hash().outcome == unverifiable_filesystem);
    CHECK(no_errno.opens == 1);

    Process errno_only; // no decision: the stage's errno map answers
    errno_only.data.err = EACCES;
    CHECK(errno_only.hash().outcome == permission_denied);
}

// ── the cache the flow asks ─────────────────────────────────────────────────

namespace {

/// A cache that records what the flow asked and stored, and answers `hit` for a lookup.
struct Recorder {
    std::optional<std::string> hit;
    int lookups{0};
    std::vector<std::string> keys;
    std::vector<std::string> stored;
    DescriptorHashCache cache() {
        return {.lookup =
                    [this](const PosixFileFacts& data) {
                        ++lookups;
                        keys.push_back(descriptor_identity_key(data));
                        return hit;
                    },
                .remember = [this](const PosixFileFacts&, const std::string& hex) { stored.push_back(hex); }};
    }
};

StableHash hash_with(Process& p, const DescriptorHashCache& cache, std::uint64_t max_bytes = 1 << 20) {
    return hash_pinned_descriptor(p.source(), kStart, kDescriptor, kInode, max_bytes, HashClock::now() + kFar,
                                  &cache);
}

} // namespace

TEST_CASE("pinned descriptor: a cache hit is asked after the data open and reads nothing",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process p;
    Recorder recorder;
    recorder.hit = std::string(64, 'c');
    const auto cache = recorder.cache();
    const auto hashed = hash_with(p, cache);
    CHECK(hashed.outcome == ok);
    CHECK(hashed.hex == std::string(64, 'c'));
    CHECK(hashed.from_cache);
    CHECK(hashed.bytes == 0);
    CHECK(p.opens == 1); // the data open and its checks come first
    CHECK(p.reads == 0);
    CHECK(p.stats == 0);
    REQUIRE(recorder.keys.size() == 1);
    CHECK(recorder.keys[0] == descriptor_identity_key(p.data.facts)); // the data stat is the identity
    CHECK(recorder.stored.empty()); // a hit stores nothing

    // No cache, and a cache with no hooks, hash with no lookup and no store.
    Process none;
    CHECK(hash_pinned_descriptor(none.source(), kStart, kDescriptor, kInode, 1 << 20, HashClock::now() + kFar)
              .from_cache == false);
    Process empty_hooks;
    const DescriptorHashCache inert;
    CHECK(hash_with(empty_hooks, inert).hex == zeros_digest(100));
}

TEST_CASE("pinned descriptor: a hit never skips a refusal or a failed open",
          "[open_descriptors][open_descriptors_hash][agent]") {
    const auto asked = [](auto&& arrange, std::uint64_t max_bytes = 1 << 20) {
        Process p;
        arrange(p);
        Recorder recorder;
        recorder.hit = std::string(64, 'd');
        const auto cache = recorder.cache();
        const auto hashed = hash_with(p, cache, max_bytes);
        CHECK_FALSE(hashed.from_cache);
        CHECK(hashed.hex.empty());
        CHECK(recorder.lookups == 0);
        return hashed.outcome;
    };
    CHECK(asked([](Process&) {}, 99) == too_large); // a smaller limit than the file
    CHECK(asked([](Process& p) { p.pin.fs_trusted = false; }) == unverifiable_filesystem);
    CHECK(asked([](Process& p) { p.pin.named_fork = true; }) == named_stream);
    CHECK(asked([](Process& p) { p.data.err = EACCES; }) == permission_denied);
    CHECK(asked([](Process& p) { p.data.err = ENOENT; }) == path_unavailable);
    CHECK(asked([](Process& p) { p.data.facts.ino = kInode + 1; }) == changed);
}

TEST_CASE("pinned descriptor: only an ok digest is remembered",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Process good;
    Recorder first;
    const auto good_cache = first.cache();
    CHECK(hash_with(good, good_cache).outcome == ok);
    CHECK(first.lookups == 1);
    REQUIRE(first.stored.size() == 1);
    CHECK(first.stored[0] == zeros_digest(100));

    Process written; // written during the read
    written.after.ctime_ns += 1;
    Recorder second;
    const auto written_cache = second.cache();
    CHECK(hash_with(written, written_cache).outcome == changed);
    CHECK(second.stored.empty());

    Process timed;
    Recorder third;
    const auto timed_cache = third.cache();
    CHECK(hash_pinned_descriptor(timed.source(), kStart, kDescriptor, kInode, 1 << 20,
                                 HashClock::now() - std::chrono::seconds{1}, &timed_cache)
              .outcome == timeout);
    CHECK(third.stored.empty());
}

// ── the key of the cache ────────────────────────────────────────────────────

TEST_CASE("descriptor identity key: any one value that a write or a swap moves is a new key",
          "[open_descriptors][open_descriptors_hash][agent]") {
    fs_read::FileStamp base{.dev = 3, .id = 9, .size = 100, .mtime_s = 50, .mtime_ns = 7,
                            .ctime_s = 60, .ctime_ns = 8};
    const auto key = descriptor_identity_key(base);
    CHECK(descriptor_identity_key(base) == key);
    for (const auto change : std::vector<std::function<void(fs_read::FileStamp&)>>{
             [](auto& s) { s.dev = 4; }, [](auto& s) { s.id = 10; }, [](auto& s) { s.size = 101; },
             [](auto& s) { s.mtime_s = 51; }, [](auto& s) { s.mtime_ns = 6; },
             [](auto& s) { s.ctime_s = 61; }, [](auto& s) { s.ctime_ns = 9; }}) {
        auto other = base;
        change(other);
        CHECK(descriptor_identity_key(other) != key);
    }
    // The three values that are only information are not part of it.
    auto informed = base;
    informed.birth_s = 5;
    informed.owner = 501;
    informed.links = 2;
    CHECK(descriptor_identity_key(informed) == key);
#ifndef _WIN32
    // The same text as the key of the same file's stat, so one cache serves both.
    struct stat st{};
    st.st_dev = 3;
    st.st_ino = 9;
    st.st_size = 100;
#if defined(__APPLE__)
    st.st_mtimespec = {50, 7};
    st.st_ctimespec = {60, 8};
#else
    st.st_mtim = {50, 7};
    st.st_ctim = {60, 8};
#endif
    CHECK(image_identity_key(st) == key);
#endif
}

// ── the Windows reopen: the decisions of its probe job ─────────────────────

namespace {
/// The facts of a file on a local disk device, the one answer that is not refused.
WinFileFacts local_disk_file() {
    WinFileFacts facts;
    facts.device_status = 0;
    facts.device_type = kWinDevDisk;
    facts.standard_status = 0;
    return facts;
}
} // namespace

TEST_CASE("windows reopen: a refused right and a closed handle keep their own cause",
          "[open_descriptors][open_descriptors_hash][agent]") {
    CHECK(windows_call_outcome(5) == permission_denied);
    CHECK(windows_call_outcome(6) == descriptor_closed);
    for (const std::uint32_t other : {0u, 1u, 32u, 87u, 1450u})
        CHECK(windows_call_outcome(other) == failed);
}

TEST_CASE("windows reopen: a file on a local disk device is not refused",
          "[open_descriptors][open_descriptors_hash][agent]") {
    for (const std::uint32_t device : {kWinDevDisk, kWinDevDiskFs, kWinDevVirtualDisk, kWinDevCdRomFs}) {
        WinFileFacts facts = local_disk_file();
        facts.device_type = device;
        CHECK_FALSE(windows_reopen_refusal(facts));
    }
    WinFileFacts local = local_disk_file();
    local.device_characteristics = 0x20; // some other characteristic, not FILE_REMOTE_DEVICE
    CHECK_FALSE(windows_reopen_refusal(local));
}

TEST_CASE("windows reopen: a query that failed or a value that names another object is its own cause",
          "[open_descriptors][open_descriptors_hash][agent]") {
    WinFileFacts unanswered; // no query was made
    CHECK(windows_reopen_refusal(unanswered) == failed);
    WinFileFacts mismatch = local_disk_file();
    mismatch.device_status = kNtObjectTypeMismatch; // the value names an object of another type than a file
    CHECK(windows_reopen_refusal(mismatch) == descriptor_reused);
    WinFileFacts refused_standard = local_disk_file();
    refused_standard.standard_status = 0xC0000022; // STATUS_ACCESS_DENIED: neither a file nor a device is known
    CHECK(windows_reopen_refusal(refused_standard) == failed);
}

TEST_CASE("windows reopen: a directory, a pipe, a socket and a device are not regular files",
          "[open_descriptors][open_descriptors_hash][agent]") {
    WinFileFacts directory = local_disk_file();
    directory.directory = true;
    CHECK(windows_reopen_refusal(directory) == not_regular);

    WinFileFacts pipe = local_disk_file();
    pipe.device_type = kWinDevNamedPipe;
    CHECK(windows_reopen_refusal(pipe) == not_regular);
    WinFileFacts socket = pipe;
    socket.standard_status = kNtNotImplemented;
    CHECK(windows_reopen_refusal(socket) == not_regular);
    for (const std::uint32_t device : {kWinDevMailslot, kWinDevUnknown}) {
        WinFileFacts other = local_disk_file();
        other.device_type = device;
        CHECK(windows_reopen_refusal(other) == not_regular);
    }
    WinFileFacts volume = local_disk_file(); // a volume or raw disk refuses the standard query
    volume.standard_status = kNtInvalidDeviceRequest;
    CHECK(windows_reopen_refusal(volume) == not_regular);
}

TEST_CASE("windows reopen: a remote device is unverifiable whatever its volume is called",
          "[open_descriptors][open_descriptors_hash][agent]") {
    WinFileFacts share = local_disk_file();
    share.device_characteristics = kWinFileRemoteDevice | 0x20;
    CHECK(windows_reopen_refusal(share) == unverifiable_filesystem);
    WinFileFacts redirector = local_disk_file();
    redirector.device_type = kWinDevNetworkFs;
    CHECK(windows_reopen_refusal(redirector) == unverifiable_filesystem);
    // A directory on a remote device is still not a regular file.
    share.directory = true;
    CHECK(windows_reopen_refusal(share) == not_regular);
}

// ── the file a listing named by path and identity ───────────────────────────

namespace {

/// One listed file over fixtures: a regular file of 5 bytes on device 3, inode 100.
struct Listed {
    PosixFileFacts facts{.mode = 0100644, .dev = 3, .ino = 100, .size = 5, .mtime_s = 1,
                         .mtime_ns = 2, .ctime_s = 1, .ctime_ns = 2};
    std::optional<DescriptorHashOutcome> refused;
    int open_err{0};
    bool trusted{true};
    int opens{0}, reads{0};
    std::size_t left{5};

    ListedFileSource source() {
        return {.open =
                    [this] {
                        ++opens;
                        left = 5;
                        return DescriptorHashSource::Data{open_err, facts, refused};
                    },
                .fs_trusted = [this] { return trusted; },
                .wall_seconds = [] { return std::int64_t{1000}; },
                .read =
                    [this](std::span<unsigned char> buf) {
                        ++reads;
                        const std::size_t n = std::min(left, buf.size());
                        std::memset(buf.data(), 'a', n);
                        left -= n;
                        return static_cast<std::ptrdiff_t>(n);
                    },
                .restat = [this] { return facts; }};
    }
    StableHash hash(std::uint64_t id = 100, std::uint64_t dev = 3, bool fork = false,
                    const DescriptorHashCache* cache = nullptr, std::uint64_t max_bytes = 1 << 20) {
        const auto out = hash_listed_file(source(), id, dev, fork, max_bytes,
                                          HashClock::now() + std::chrono::hours{1}, cache);
        CHECK((out.outcome == ok) == !out.hex.empty());
        return out;
    }
};

} // namespace

TEST_CASE("listed file: every refusal, in order", "[open_descriptors][open_descriptors_hash][agent]") {
    Listed good;
    CHECK(good.hash().outcome == ok);
    Listed zero;
    CHECK(zero.hash(0, 3).outcome == path_unavailable);
    CHECK(zero.hash(100, 0).outcome == path_unavailable);
    CHECK(zero.opens == 0); // nothing is opened for a file the listing could not name
    CHECK(zero.hash(100, 3, true).outcome == named_stream);
    CHECK(zero.opens == 0);

    for (const auto& [refused, answer] :
         {std::pair{permission_denied, permission_denied}, std::pair{placeholder, placeholder},
          std::pair{unverifiable_filesystem, unverifiable_filesystem},
          std::pair{not_regular, path_unavailable}, std::pair{path_unavailable, path_unavailable}}) {
        Listed file;
        file.refused = refused;
        CHECK(file.hash().outcome == answer);
    }
    Listed gone;
    gone.open_err = ENOENT;
    CHECK(gone.hash().outcome == path_unavailable);
    Listed denied;
    denied.open_err = EACCES;
    CHECK(denied.hash().outcome == permission_denied);

    Listed untrusted;
    untrusted.trusted = false;
    CHECK(untrusted.hash().outcome == unverifiable_filesystem);
    Listed large;
    CHECK(large.hash(100, 3, false, nullptr, 4).outcome == too_large);
    CHECK(large.reads == 0);
}

TEST_CASE("listed file: the identity is judged before the type",
          "[open_descriptors][open_descriptors_hash][agent]") {
    Listed directory;
    directory.facts.mode = 040755;
    directory.facts.ino = 101; // another object, whatever its type
    CHECK(directory.hash().outcome == path_unavailable);
    Listed other_device;
    other_device.facts.dev = 4;
    CHECK(other_device.hash().outcome == path_unavailable);
    Listed same_but_pipe;
    same_but_pipe.facts.mode = 0010644;
    CHECK(same_but_pipe.hash().outcome == not_regular);
}

TEST_CASE("listed file: the same file hashes once, a moved stamp again, and only ok is kept",
          "[open_descriptors][open_descriptors_hash][agent]") {
    std::map<std::string, std::string> kept;
    const DescriptorHashCache cache{
        .lookup = [&](const PosixFileFacts& f) -> std::optional<std::string> {
            const auto it = kept.find(descriptor_identity_key(f));
            return it == kept.end() ? std::nullopt : std::optional{it->second};
        },
        .remember = [&](const PosixFileFacts& f, const std::string& hex) {
            kept[descriptor_identity_key(f)] = hex;
        }};
    Listed failing;
    failing.left = 0;
    auto source = failing.source();
    source.read = [](std::span<unsigned char>) { return std::ptrdiff_t{-1}; };
    errno = EIO;
    CHECK(hash_listed_file(source, 100, 3, false, 1 << 20, HashClock::now() + std::chrono::hours{1},
                           &cache)
              .outcome != ok);
    CHECK(kept.empty());

    Listed file;
    const auto first = file.hash(100, 3, false, &cache);
    const int reads = file.reads;
    const auto second = file.hash(100, 3, false, &cache);
    CHECK(second.from_cache);
    CHECK(second.hex == first.hex);
    CHECK(file.reads == reads); // a hit reads nothing
    file.facts.mtime_ns = 3;
    CHECK_FALSE(file.hash(100, 3, false, &cache).from_cache);
    CHECK(file.reads > reads);
}
