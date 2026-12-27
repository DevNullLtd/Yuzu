/**
 * test_fs_walk_posix.cpp -- tests for the shared POSIX leg of the walker seam (agents/shared/fs_walk_posix.hpp:
 * PosixFs, the mount-table streams, classify_dirent, make_search_leg). Real syscalls against a real
 * temporary tree only: no process spawn, no sleeps, no live mount table. The races a link-planting
 * account could win are staged in two explicit steps (list, replace, then the second call), never by
 * timing.
 *
 * The temporary tree is resolved with realpath-equivalent canonicalisation first: the system temp
 * directory is itself reached through a link on macOS (/var -> /private/var), and a leg that follows
 * no link would otherwise refuse the test's own root.
 *
 * The mount table is driven through read_mount_entries_stream with scripted reads, so a read that fails
 * part-way (EIO after a chunk of local mounts) is exercised through the same code the live /proc reader runs
 * (the strict stream form is tested in test_mount_table_read.cpp).
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - returning what read_mount_entries_stream has accumulated when a read fails (instead of nullopt) fails
 *    the part-way-failure case: a caller would plan against a table missing the network mounts.
 *  - dropping the total-size guard in read_mount_entries_stream (or checking it with >= instead of >) fails the
 *    boundary case: a table of exactly max_total passes, one byte more is nullopt, never the part read.
 *  - length-checking only the unfinished tail of the stream (not each completed line) fails the
 *    over-limit-line case whose newline arrives in the same read as its last bytes.
 *  - opening a directory by its joined path instead of hop by hop fails the intermediate-link cases
 *    (the link is followed and the secret under its target is listed / opened).
 *  - dropping the network-mount check from classify_dirent() or from the hop loop fails the `log` assertions
 *    (the mount point is stat'ed or opened) and the typed-network_mount assertions.
 *  - replacing the descriptor compare in unchanged() with nothing fails the append and time cases.
 *  - the spare slot: a deep hop that hands back the wrong handle fails the names of the deep-path case; a
 *    stack that grows past kMaxPositionDepth + 1 descriptors, or a leg that leaks one, fails its counts.
 */
#if !defined(_WIN32)

#include <catch2/catch_test_macros.hpp>

#include "secret_wipe_probe.hpp"
#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <file_search_position.hpp>
#include <fs_walk.hpp>
#include <fs_walk_posix.hpp>
#include <network_fstype.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#include <unistd.h>

namespace fs = std::filesystem;
using yuzu::test::WipeProbe;
using namespace yuzu::shared::fs_walk;
namespace fs_read = yuzu::shared::fs_read;
namespace fsr = yuzu::shared::file_search;
using namespace std::chrono_literals;
using Type = DirEntry::Type;

namespace {

void write_file(const fs::path& p, const std::string& body) {
    std::ofstream f(p, std::ios::binary);
    f << body;
}

struct Tree {
    yuzu::test::TempDir tmp{"yuzu_test_cfp_"};
    fs::path root; // canonical: no component of it is a link

    Tree() {
        REQUIRE(fs::create_directory(tmp.path));
        root = fs::canonical(tmp.path);
    }
};

[[nodiscard]] std::map<std::string, Type> by_name(const ListResult& r) {
    std::map<std::string, Type> m;
    for (const auto& e : r.entries)
        m[e.name] = e.type;
    return m;
}

[[nodiscard]] FsOps plain_ops() {
    return make_fs_ops(std::vector<std::string>{});
}

constexpr std::size_t kMiB = 1024 * 1024;

// A mount table served in reads of at most `slice` bytes, then end of table (err == 0) or a failed
// read with errno = err.
[[nodiscard]] ReadChunk serve(std::string table, std::size_t slice, int err = 0) {
    return [table = std::move(table), pos = std::size_t{0}, slice, err](char* buf, std::size_t len) mutable -> ssize_t {
        if (pos >= table.size()) {
            if (err == 0)
                return 0;
            errno = err;
            return -1;
        }
        const std::size_t n = std::min({slice, len, table.size() - pos});
        std::memcpy(buf, table.data() + pos, n);
        pos += n;
        return static_cast<ssize_t>(n);
    };
}

struct Fd {
    int fd;
    explicit Fd(const fs::path& dir) : fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY)) {}
    ~Fd() {
        if (fd >= 0)
            ::close(fd);
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};

[[nodiscard]] struct dirent entry(const char* name, unsigned char d_type) {
    struct dirent e {};
    std::strncpy(e.d_name, name, sizeof e.d_name - 1);
    e.d_type = d_type;
    return e;
}

} // namespace

TEST_CASE("fs_walk_posix leg: list types every entry from d_type", "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d" / "sub"));
    write_file(t.root / "d" / "a.jar", "a");
    fs::create_directory_symlink(t.root / "d" / "sub", t.root / "d" / "dir_link");
    fs::create_symlink(t.root / "d" / "a.jar", t.root / "d" / "file_link");
    REQUIRE(::mkfifo((t.root / "d" / "pipe").c_str(), 0600) == 0);

    const auto ops = plain_ops();
    const auto r = ops.list((t.root / "d").string(), 100);
    CHECK_FALSE(r.error);
    CHECK_FALSE(r.truncated);
    CHECK(by_name(r) == std::map<std::string, Type>{{"a.jar", Type::file},
                                                    {"sub", Type::dir},
                                                    {"dir_link", Type::link},
                                                    {"file_link", Type::link},
                                                    {"pipe", Type::other}});

    // The cap cuts the listing and says so.
    const auto cut = ops.list((t.root / "d").string(), 2);
    CHECK_FALSE(cut.error);
    CHECK(cut.entries.size() == 2);
    CHECK(cut.truncated);
}

TEST_CASE("fs_walk_posix leg: list returns entries sorted by name", "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d"));
    for (const char* n :
         {"m.jar", "c.jar", "x.jar", "a.jar", "t.jar", "f.jar", "z.jar", "b.jar", "q.jar", "h.jar", "k.jar"})
        write_file(t.root / "d" / n, "x");

    const auto r = plain_ops().list((t.root / "d").string(), 100);
    CHECK_FALSE(r.error);
    CHECK(r.entries.size() == 11);
    // MUTATION: without the sort in the listing this fails wherever readdir is not name-ordered (APFS),
    // and the scan-wide caps would cut different rows on the same tree.
    CHECK(std::ranges::is_sorted(r.entries, {}, &DirEntry::name));
}

TEST_CASE("fs_walk_posix leg: list refuses a path that is missing, relative or holds a NUL",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    const auto ops = plain_ops();
    CHECK(ops.list((t.root / "nope").string(), 100).error);
    CHECK(ops.list("relative/path", 100).error);
    CHECK(ops.list(std::string("/tmp\0junk", 9), 100).error);
    CHECK(ops.list("", 100).error);
    CHECK_FALSE(ops.open_file("relative.jar").has_value());
    CHECK_FALSE(ops.open_file(std::string("/tmp/a\0b.jar", 12)).has_value());
    CHECK_FALSE(ops.open_file((t.root / "nope.jar").string()).has_value());
}

TEST_CASE("fs_walk_posix leg: a directory swapped for a link after its listing is refused",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "app" / "sub"));
    REQUIRE(fs::create_directories(t.root / "app" / "inner"));
    REQUIRE(fs::create_directories(t.root / "elsewhere"));
    write_file(t.root / "elsewhere" / "secret.jar", "S");
    write_file(t.root / "app" / "inner" / "kept.jar", "K");

    const auto ops = plain_ops();
    const auto app = (t.root / "app").string();

    // Step 1: the listing says `sub` is a directory.
    CHECK(by_name(ops.list(app, 100)).at("sub") == Type::dir);

    // Step 2: the directory is replaced by a link to somewhere else, then listed itself.
    fs::remove_all(t.root / "app" / "sub");
    fs::create_directory_symlink(t.root / "elsewhere", t.root / "app" / "sub");
    const auto swapped = ops.list((t.root / "app" / "sub").string(), 100);
    CHECK(swapped.error);
    CHECK(swapped.entries.empty()); // nothing under the link's target

    // A link ABOVE the directory is refused too, at an intermediate component.
    fs::create_directory_symlink(t.root / "app", t.root / "app_link");
    const auto via_link = ops.list((t.root / "app_link" / "inner").string(), 100);
    CHECK(via_link.error);
    CHECK(via_link.entries.empty());
    CHECK(ops.list((t.root / "app_link").string(), 100).error); // and at the leaf
    // Control: the real path still lists.
    CHECK(by_name(ops.list((t.root / "app" / "inner").string(), 100)).at("kept.jar") == Type::file);
}

TEST_CASE("fs_walk_posix leg: a file swapped for a link after its listing is not opened",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "app"));
    write_file(t.root / "app" / "a.jar", "AAAA");
    write_file(t.root / "other.jar", "BBBB");
    fs::create_directory(t.root / "app" / "dir.jar");
    REQUIRE(::mkfifo((t.root / "app" / "pipe.jar").c_str(), 0600) == 0);

    const auto ops = plain_ops();
    const auto path = (t.root / "app" / "a.jar").string();

    // Step 1: the listing says `a.jar` is a file, and it opens.
    CHECK(by_name(ops.list((t.root / "app").string(), 100)).at("a.jar") == Type::file);
    CHECK(ops.open_file(path).has_value());

    // Step 2: the file is replaced by a link to another file, then opened.
    fs::remove(t.root / "app" / "a.jar");
    fs::create_symlink(t.root / "other.jar", t.root / "app" / "a.jar");
    CHECK_FALSE(ops.open_file(path).has_value());

    // A link above the file is refused, and so are a directory and a FIFO (which must not hang).
    fs::create_directory_symlink(t.root / "app", t.root / "app_link");
    CHECK_FALSE(ops.open_file((t.root / "app_link" / "dir.jar").string()).has_value());
    CHECK_FALSE(ops.open_file((t.root / "app" / "dir.jar").string()).has_value());
    CHECK_FALSE(ops.open_file((t.root / "app" / "pipe.jar").string()).has_value());
    // Control: a plain file opens.
    CHECK(ops.open_file((t.root / "other.jar").string()).has_value());
}

TEST_CASE("fs_walk_posix leg: read_at serves ranges from one descriptor", "[runtime][fs_walk][fs_posix]") {
    Tree t;
    std::string body(40000, '\0');
    for (std::size_t i = 0; i < body.size(); ++i)
        body[i] = static_cast<char>('a' + (i * 7) % 26);
    const auto path = (t.root / "big.bin").string();
    write_file(path, body);

    const auto ops = plain_ops();
    auto v = ops.open_file(path);
    REQUIRE(v.has_value());
    CHECK(v->size == 40000);
    CHECK(v->mtime > 0);

    const auto read = [&](std::uint64_t off, std::size_t len) { return v->read_at(off, len); };
    // A file larger than 16 KiB can have its first 16 KiB read.
    REQUIRE(read(0, 16384).has_value());
    CHECK(*read(0, 16384) == body.substr(0, 16384));
    // A middle range, the tail, and a short read at end of file.
    CHECK(*read(12345, 678) == body.substr(12345, 678));
    CHECK(*read(39000, 1000) == body.substr(39000));
    CHECK(*read(39990, 100) == body.substr(39990)); // 10 bytes, not 100
    CHECK(read(39990, 100)->size() == 10);
    // At and past the end: empty, not an error.
    REQUIRE(read(40000, 10).has_value());
    CHECK(read(40000, 10)->empty());
    CHECK(read(50000, 10)->empty());
    CHECK(read(0, 0)->empty());
    // An oversized request or an offset no file offset can hold is refused, never cut short: a short
    // answer means end of file to the caller.
    CHECK_FALSE(read(0, 16u * 1024 * 1024 + 1).has_value());
    CHECK_FALSE(read(UINT64_MAX, 1).has_value());
    CHECK(read(0, 16u * 1024 * 1024)->size() == 40000);

    // The view reads the descriptor it opened: replacing the name afterwards changes nothing.
    write_file(t.root / "decoy.bin", std::string(40000, 'D'));
    fs::remove(path);
    fs::create_symlink(t.root / "decoy.bin", path);
    CHECK(*read(0, 4) == body.substr(0, 4));
}

TEST_CASE("fs_walk_posix leg: pread_range through an injected read keeps the bytes it got and loses none to a retry",
          "[runtime][fs_walk][fs_posix]") {
    const std::string body = "0123456789abcdefghij";
    // A fake read that hands out at most `chunk` bytes at a time and fails with EINTR once at call `eintr_at`.
    const auto fake = [&](std::size_t chunk, int eintr_at, int& calls) {
        return [&body, chunk, eintr_at, &calls](off_t at, char* buf, std::size_t n) -> ssize_t {
            if (++calls == eintr_at) {
                errno = EINTR;
                return -1;
            }
            if (static_cast<std::size_t>(at) >= body.size())
                return 0;
            const std::size_t take = (std::min)({chunk, n, body.size() - static_cast<std::size_t>(at)});
            std::memcpy(buf, body.data() + at, take);
            return static_cast<ssize_t>(take);
        };
    };
    SECTION("a short read is followed up to the end of the range") {
        int calls = 0;
        const auto got = pread_range_with(fake(3, 0, calls), 2, 10);
        REQUIRE(got.has_value());
        CHECK(*got == body.substr(2, 10));
        CHECK(calls == 4); // 3 + 3 + 3 + 1
    }
    SECTION("end of file ends the range with the bytes got") {
        int calls = 0;
        const auto got = pread_range_with(fake(8, 0, calls), 15, 100);
        REQUIRE(got.has_value());
        CHECK(*got == body.substr(15));
    }
    SECTION("EINTR before the first byte is retried") {
        int calls = 0;
        const auto got = pread_range_with(fake(20, 1, calls), 0, 20);
        REQUIRE(got.has_value());
        CHECK(*got == body);
        CHECK(calls == 2);
    }
    SECTION("EINTR after a partial read is retried and no byte is lost or repeated") {
        int calls = 0;
        const auto got = pread_range_with(fake(5, 3, calls), 0, 20);
        REQUIRE(got.has_value());
        CHECK(*got == body);
    }
    SECTION("any other read error answers nullopt") {
        const auto got = pread_range_with(
            [](off_t, char*, std::size_t) -> ssize_t {
                errno = EIO;
                return -1;
            },
            0, 10);
        CHECK_FALSE(got.has_value());
    }
}

TEST_CASE("fs_walk_posix leg: every exit of pread_range_with<SecretBytes> wipes the buffer it filled",
          "[runtime][fs_walk][fs_posix][wipe]") {
    using yuzu::shared::SecretBytes;
    const std::string body = "0123456789abcdefghij";
    WipeProbe probe;
    const void* block = nullptr;
    // Four bytes a call. `fail_at` > 0 fails the read at that offset with EIO, `throw_at` > 0 throws there.
    const auto read = [&](off_t fail_at, off_t throw_at) {
        return [&body, &block, fail_at, throw_at](off_t at, char* buf, std::size_t n) -> ssize_t {
            if (block == nullptr)
                block = buf; // the first call writes at the start of the block
            if (throw_at > 0 && at >= throw_at)
                throw std::runtime_error("read");
            if (fail_at > 0 && at >= fail_at) {
                errno = EIO;
                return -1;
            }
            if (static_cast<std::size_t>(at) >= body.size())
                return 0;
            const std::size_t take = (std::min)({std::size_t{4}, n, body.size() - static_cast<std::size_t>(at)});
            std::memcpy(buf, body.data() + at, take);
            return static_cast<ssize_t>(take);
        };
    };
    SECTION("a full read is wiped when its owner ends") {
        {
            const auto got = pread_range_with<SecretBytes>(read(0, 0), 0, 20);
            REQUIRE(got.has_value());
            CHECK(*got == body);
            CHECK(WipeProbe::count() == 0);
        }
        CHECK(WipeProbe::wiped_once(block, 20));
    }
    SECTION("a short read at end of file keeps the capacity it asked for and wipes all of it") {
        {
            const auto got = pread_range_with<SecretBytes>(read(0, 0), 15, 100);
            REQUIRE(got.has_value());
            CHECK(*got == body.substr(15));
        }
        CHECK(WipeProbe::wiped_once(block, 100));
    }
    SECTION("an error after partial bytes answers nothing and wipes what it held") {
        const auto got = pread_range_with<SecretBytes>(read(8, 0), 0, 20);
        CHECK_FALSE(got.has_value());
        CHECK(WipeProbe::wiped_once(block, 20));
    }
    SECTION("a read that throws wipes what it held") {
        CHECK_THROWS(pread_range_with<SecretBytes>(read(0, 8), 0, 20));
        CHECK(WipeProbe::wiped_once(block, 20));
    }
}

TEST_CASE("fs_walk_posix leg: content_stamp through an injected stat answers nullopt when the stat fails",
          "[runtime][fs_walk][fs_posix]") {
    CHECK_FALSE(content_stamp_with(-1, [](struct stat&) { return -1; }).has_value());
    const auto ok = content_stamp_with(-1, [](struct stat& st) {
        st.st_size = 42;
        st.st_ino = 7;
        return 0;
    });
    REQUIRE(ok.has_value());
    CHECK(ok->size == 42);
    CHECK(ok->id == 7);
}

TEST_CASE("fs_walk_posix leg: unchanged() detects an in-place change of size or time",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    const auto grown = (t.root / "grown.bin").string();
    const auto touched = (t.root / "touched.bin").string();
    write_file(grown, std::string(100, 'x'));
    write_file(touched, std::string(100, 'x'));

    const auto ops = plain_ops();
    auto g = ops.open_file(grown);
    auto m = ops.open_file(touched);
    REQUIRE(g.has_value());
    REQUIRE(m.has_value());
    CHECK(g->unchanged());
    CHECK(m->unchanged());

    {
        std::ofstream f(grown, std::ios::binary | std::ios::app);
        f << "tail";
    }
    CHECK_FALSE(g->unchanged()); // size changed

    fs::last_write_time(touched, fs::last_write_time(touched) + 10s);
    CHECK(fs::file_size(touched) == 100);
    CHECK_FALSE(m->unchanged()); // same size, new time
}

TEST_CASE("fs_walk_posix leg: a network mount point is typed from its path and never stat'ed or opened",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "mnt"));
    REQUIRE(fs::create_directories(t.root / "plain"));
    write_file(t.root / "mnt" / "z.jar", "Z");
    write_file(t.root / "x.jar", "X");
    const auto mnt = (t.root / "mnt").string();

    const std::vector<std::string> mounts{mnt};
    std::vector<std::string> log;
    const auto ops = make_fs_ops(mounts, [&log](const std::string& p) { log.push_back(p); });

    const auto touched_mount = [&] {
        return std::ranges::any_of(log, [&](const std::string& p) { return p == mnt || p.starts_with(mnt + "/"); });
    };

    const auto listing = ops.list(t.root.string(), 100);
    CHECK_FALSE(listing.error);
    CHECK(by_name(listing) ==
          std::map<std::string, Type>{{"mnt", Type::network_mount}, {"plain", Type::dir}, {"x.jar", Type::file}});
    CHECK_FALSE(touched_mount());
    // The seam is live: the listed directory's own hops were recorded.
    CHECK(std::ranges::find(log, t.root.string()) != log.end());

    // Asking to enter it directly is refused without a syscall for any path through it.
    CHECK(ops.list(mnt, 100).error);
    CHECK_FALSE(ops.open_file(mnt).has_value());
    CHECK_FALSE(ops.open_file(mnt + "/z.jar").has_value());
    CHECK_FALSE(touched_mount());

    // Control: a file beside it opens and is recorded.
    CHECK(ops.open_file((t.root / "x.jar").string()).has_value());
    CHECK(std::ranges::find(log, (t.root / "x.jar").string()) != log.end());
    CHECK_FALSE(touched_mount());
}

TEST_CASE("fs_walk_posix leg: classify_dirent never stats a network mount, whatever d_type says",
          "[runtime][fs_walk][fs_posix]") {
    // MUTATION: moving the mount check below the DT_UNKNOWN fstatat fails the first two checks (the
    // mount point is stat'ed, which can block on a dead server or trigger an automount).
    Tree t;
    REQUIRE(fs::create_directories(t.root / "mnt"));
    const Fd dir{t.root};
    REQUIRE(dir.fd >= 0);
    const std::unordered_set<std::string> mounts{(t.root / "mnt").string()};
    std::vector<std::string> log;
    const AccessLog on_access = [&log](const std::string& p) { log.push_back(p); };
    const auto root = t.root.string();

    CHECK(classify_dirent(dir.fd, root, entry("mnt", DT_UNKNOWN), mounts, on_access) == Type::network_mount);
    CHECK(classify_dirent(dir.fd, root, entry("mnt", DT_DIR), mounts, on_access) == Type::network_mount);
    CHECK(classify_dirent(dir.fd, root, entry("mnt", DT_LNK), mounts, on_access) == Type::network_mount);
    CHECK(log.empty()); // nothing stat'ed or recorded
}

TEST_CASE("fs_walk_posix leg: classify_dirent resolves DT_UNKNOWN with a no-follow stat",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d"));
    write_file(t.root / "f.jar", "x");
    fs::create_directory_symlink(t.root / "d", t.root / "lnk");
    REQUIRE(::mkfifo((t.root / "pipe").c_str(), 0600) == 0);
    const Fd dir{t.root};
    REQUIRE(dir.fd >= 0);
    const std::unordered_set<std::string> none;
    std::vector<std::string> log;
    const AccessLog on_access = [&log](const std::string& p) { log.push_back(p); };
    const auto root = t.root.string();
    const auto type_of = [&](const char* name) {
        return classify_dirent(dir.fd, root, entry(name, DT_UNKNOWN), none, on_access);
    };

    CHECK(type_of("d") == Type::dir);
    CHECK(type_of("f.jar") == Type::file);
    CHECK(type_of("lnk") == Type::link); // not followed: a link to a directory is still a link
    CHECK(type_of("pipe") == Type::other);
    CHECK(std::ranges::find(log, (t.root / "d").string()) != log.end()); // the seam saw the stat

    // An entry that vanished between readdir and the stat is `other`, not a failed listing.
    CHECK(type_of("gone") == Type::other);

    // Any other failure to learn the type fails the listing: here a descriptor that is not open.
    CHECK_FALSE(classify_dirent(-1, root, entry("d", DT_UNKNOWN), none, on_access).has_value());
}

// ---- the on-demand file search leg ----

namespace {

using shared_mount = yuzu::shared::MountEntry;

[[nodiscard]] std::uint64_t device_of(const struct stat& st) {
    return static_cast<std::uint64_t>(static_cast<std::make_unsigned_t<decltype(st.st_dev)>>(st.st_dev));
}

[[nodiscard]] SearchLeg search_leg(std::vector<std::string> prune = {}, AccessLog log = {}, SearchHooks hooks = {},
                                   ReadDirFn read_dir = {}) {
    return make_search_leg(std::move(prune), std::move(log), std::move(hooks), std::move(read_dir));
}

// Restores a directory's permissions so the temporary tree can be removed.
struct ModeGuard {
    fs::path p;
    ~ModeGuard() { ::chmod(p.c_str(), 0700); }
};

/// The account a refusal is staged against. A suite that runs as root reads a mode 000 entry anyway, so for the
/// guard's life the effective uid is an unprivileged one (seteuid; no child process) and the destructor restores
/// root. A suite that runs as any other user is that user already and changes nothing. `ok()` is false when the
/// drop was refused. Declare it AFTER the ModeGuard and the Tree of the case: they are undone as root.
class UnprivilegedAccount {
public:
    UnprivilegedAccount() {
        if (::geteuid() != 0) {
            ok_ = true;
            return;
        }
        dropped_ = ok_ = ::seteuid(kUnprivilegedUid) == 0;
    }
    ~UnprivilegedAccount() {
        if (dropped_)
            (void)::seteuid(0);
    }
    UnprivilegedAccount(const UnprivilegedAccount&) = delete;
    UnprivilegedAccount& operator=(const UnprivilegedAccount&) = delete;
    [[nodiscard]] bool ok() const noexcept { return ok_; }

private:
    static constexpr uid_t kUnprivilegedUid = 65534; // needs no passwd entry: root may take any uid
    bool ok_{false};
    bool dropped_{false};
};

[[nodiscard]] bool equal_entry(const shared_mount& a, const shared_mount& b) {
    return a.mount_point == b.mount_point && a.root == b.root && a.fstype == b.fstype && a.source == b.source &&
           a.dev_major == b.dev_major && a.dev_minor == b.dev_minor;
}

} // namespace

TEST_CASE("fs_walk_posix leg: list fills the device and inode of the directory and the inode of every entry",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d" / "sub"));
    write_file(t.root / "d" / "a.jar", "a");
    fs::create_symlink(t.root / "d" / "a.jar", t.root / "d" / "lnk");

    const std::string dir = (t.root / "d").string();
    const auto r = plain_ops().list(dir, 100);
    REQUIRE_FALSE(r.error);
    struct stat st {};
    REQUIRE(::stat(dir.c_str(), &st) == 0);
    CHECK(r.dev != 0);
    CHECK(r.dev == device_of(st));
    CHECK(r.file_id == static_cast<std::uint64_t>(st.st_ino));
    REQUIRE(r.entries.size() == 3);
    for (const auto& e : r.entries) {
        struct stat es {};
        REQUIRE(::lstat((t.root / "d" / e.name).c_str(), &es) == 0);
        CHECK(e.file_id != 0);
        CHECK(e.file_id == static_cast<std::uint64_t>(es.st_ino));
    }
    // a directory that cannot be reached has no identity and no pretence of one
    const auto missing = plain_ops().list((t.root / "nope").string(), 100);
    CHECK(missing.error);
    CHECK(missing.dev == 0);
    CHECK(missing.file_id == 0);
}

TEST_CASE("fs_walk_posix: a listing reports the owner of the listed directory, whole or paged, and none for a failed one",
          "[fs_walk][fs_posix]") {
    // a real directory: the only proof that the uid of the opened directory's own fstat reaches the listing
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d"));
    write_file(t.root / "d" / "a.txt", "a");
    write_file(t.root / "d" / "b.txt", "b");
    const std::string dir = (t.root / "d").string();
    struct stat st {};
    REQUIRE(::stat(dir.c_str(), &st) == 0);
    const auto whole = plain_ops().list(dir, 100);
    REQUIRE_FALSE(whole.error);
    CHECK(whole.owner == static_cast<std::uint64_t>(st.st_uid));
    CHECK(whole.owner == static_cast<std::uint64_t>(::geteuid())); // the test made the directory
    const auto page = plain_ops().list_page(dir, {}, 100, {});
    REQUIRE_FALSE(page.error);
    CHECK(page.owner == whole.owner);
    // a directory that cannot be listed has no owner, and a cut listing still has one
    CHECK_FALSE(plain_ops().list((t.root / "nope").string(), 100).owner.has_value());
    const auto cut = plain_ops().list(dir, 1);
    CHECK(cut.truncated);
    CHECK(cut.owner == whole.owner);
}

TEST_CASE("fs_walk_posix leg: a directory the account may not open is a permission_denied listing",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "locked"));
    REQUIRE(fs::create_directories(t.root / "open"));
    const ModeGuard guard{t.root / "locked"};
    REQUIRE(::chmod((t.root / "locked").c_str(), 0000) == 0);
    const UnprivilegedAccount account;
    if (!account.ok())
        SKIP("the effective uid could not be dropped to an unprivileged account");
    // The control: the account must still reach the tree, or the refusal below proves nothing about the mode.
    if (plain_ops().list((t.root / "open").string(), 100).error)
        SKIP("the temp tree cannot be reached by an unprivileged account");

    const auto denied = plain_ops().list((t.root / "locked").string(), 100);
    CHECK(denied.error);
    CHECK(denied.cause == ListError::permission_denied);
    const auto gone = plain_ops().list((t.root / "nope").string(), 100);
    CHECK(gone.error);
    CHECK(gone.cause == ListError::unreadable); // missing is not a refusal
    CHECK_FALSE(plain_ops().list((t.root / "open").string(), 100).error);
    CHECK(plain_ops().list((t.root / "open").string(), 100).cause == ListError::none);
}

TEST_CASE("fs_walk_posix leg: with the descriptor stack on, sibling and child listings open only the missing components",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "a" / "b" / "c"));
    REQUIRE(fs::create_directories(t.root / "a" / "b" / "d"));
    REQUIRE(fs::create_directories(t.root / "a" / "e"));
    write_file(t.root / "a" / "b" / "x.jar", "x");
    write_file(t.root / "a" / "b" / "c" / "y.jar", "y");
    const auto p = [&](const char* rel) { return (t.root / rel).string(); };

    std::vector<std::string> log;
    const auto leg = search_leg({}, [&log](const std::string& s) { log.push_back(s); });
    const auto plain = plain_ops();

    const auto same_as_plain = [&](const std::string& dir) {
        const auto a = leg.ops.list(dir, 100);
        const auto b = plain.list(dir, 100);
        CHECK_FALSE(a.error);
        CHECK(by_name(a) == by_name(b));
        CHECK(a.dev == b.dev);
        CHECK(a.file_id == b.file_id);
        return a;
    };

    same_as_plain(p("a/b"));
    CHECK(std::ranges::find(log, "/") != log.end()); // the first listing opened every hop
    CHECK(std::ranges::find(log, p("a/b")) != log.end());
    log.clear();

    same_as_plain(p("a/b/c")); // a child: one hop
    CHECK(log == std::vector<std::string>{p("a/b/c")});
    log.clear();
    same_as_plain(p("a/b/d")); // a sibling: the old leaf is dropped, one hop opened
    CHECK(log == std::vector<std::string>{p("a/b/d")});
    log.clear();
    const auto again = same_as_plain(p("a/b")); // an ancestor: nothing is opened, the stream is read from its start
    CHECK(log.empty());
    CHECK(by_name(again).count("x.jar") == 1);
    same_as_plain(p("a/e")); // an uncle: one hop
    CHECK(log == std::vector<std::string>{p("a/e")});
    log.clear();
    same_as_plain(p("a/b/c")); // back down: a/b is gone from the stack, so a/b and a/b/c are opened again
    CHECK(log == (std::vector<std::string>{p("a/b"), p("a/b/c")}));
}

TEST_CASE("fs_walk_posix leg: with the stack on, a directory swapped for a link after its parent was cached is refused",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "app" / "sub"));
    REQUIRE(fs::create_directories(t.root / "app" / "inner"));
    REQUIRE(fs::create_directories(t.root / "elsewhere"));
    write_file(t.root / "elsewhere" / "secret.jar", "S");
    write_file(t.root / "app" / "inner" / "kept.jar", "K");
    const auto leg = search_leg();
    const auto app = (t.root / "app").string();

    CHECK(by_name(leg.ops.list(app, 100)).at("sub") == Type::dir); // `app` is now held

    fs::remove_all(t.root / "app" / "sub");
    fs::create_directory_symlink(t.root / "elsewhere", t.root / "app" / "sub");
    const auto swapped = leg.ops.list((t.root / "app" / "sub").string(), 100);
    CHECK(swapped.error);
    CHECK(swapped.entries.empty()); // nothing under the link's target
    CHECK(leg.root_state((t.root / "app" / "sub").string()) == RootState::is_link);

    // the failure left the stack sound: the real sibling still lists, a link above is refused
    CHECK(by_name(leg.ops.list((t.root / "app" / "inner").string(), 100)).at("kept.jar") == Type::file);
    fs::create_directory_symlink(t.root / "app", t.root / "app_link");
    CHECK(leg.ops.list((t.root / "app_link" / "inner").string(), 100).error);
}

namespace {

// The descriptors this process holds, counted through /dev/fd (the iterator's own descriptor is in every count, so
// a difference of two counts is exact).
[[nodiscard]] std::size_t open_fd_count() {
    std::error_code ec;
    std::size_t n = 0;
    for (const auto& e : fs::directory_iterator("/dev/fd", ec)) {
        (void)e;
        ++n;
    }
    return n;
}

[[nodiscard]] std::vector<std::string> listed_names(const SearchLeg& leg, const fs::path& dir) {
    const auto r = leg.ops.list(dir.string(), 1000);
    CHECK_FALSE(r.error);
    std::vector<std::string> names;
    for (const auto& e : r.entries)
        names.push_back(e.name);
    std::ranges::sort(names);
    return names;
}

} // namespace

TEST_CASE("fs_walk_posix leg: with the stack on, a path deeper than the held stack still lists the right directories "
          "and holds a bounded number of descriptors",
          "[runtime][fs_walk][fs_posix]") {
    // The stack holds kMaxPositionDepth directories (the root and the first components of the path); every
    // deeper hop rolls through ONE spare slot, so the leg holds at most kMaxPositionDepth + 1 descriptors.
    // The spare branch hands back a different handle than the stack top: a regression there is a wrong
    // listing presented as the right one, which only the names can show.
    constexpr std::size_t kStack = yuzu::shared::file_search::kMaxPositionDepth;
    Tree t;
    const std::size_t root_depth = static_cast<std::size_t>(std::ranges::count(t.root.string(), '/'));
    REQUIRE(root_depth + 2 < kStack);
    const std::size_t leaf_depth = kStack + 6 - root_depth;     // total depth kStack + 6: the last 7 hops use the spare
    const std::size_t capped_depth = kStack - 1 - root_depth;   // total depth kStack - 1: the deepest directory held
    const auto dir_at = [&](std::size_t depth) {
        fs::path p = t.root;
        for (std::size_t i = 1; i <= depth; ++i)
            p /= "d" + std::to_string(i);
        return p;
    };
    REQUIRE(fs::create_directories(dir_at(leaf_depth)));
    write_file(dir_at(leaf_depth) / "leaf.txt", "L");
    write_file(dir_at(leaf_depth - 1) / "mid.txt", "M");
    write_file(dir_at(capped_depth) / "cap.txt", "C");
    const auto child_of = [](std::size_t depth) { return "d" + std::to_string(depth + 1); };
    using Names = std::vector<std::string>;

    const std::size_t before = open_fd_count();
    {
        const auto leg = search_leg();
        CHECK(listed_names(leg, dir_at(leaf_depth)) == Names{"leaf.txt"});
        const std::size_t held = open_fd_count() - before;
        CHECK(held > 0);
        CHECK(held <= kStack + 1);
        CHECK(listed_names(leg, dir_at(leaf_depth - 1)) == Names{child_of(leaf_depth - 1), "mid.txt"});
        CHECK(listed_names(leg, dir_at(capped_depth)) == Names{"cap.txt", child_of(capped_depth)});
        CHECK(listed_names(leg, dir_at(leaf_depth)) == Names{"leaf.txt"}); // back down through the spare
        CHECK(open_fd_count() - before <= kStack + 1);
    }
    CHECK(open_fd_count() == before); // destroying the leg closes everything it held
}

TEST_CASE("fs_walk_posix leg: a pruned mount point is never passed to stat or open, never listed, and costs no gap",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "mnt"));
    REQUIRE(fs::create_directories(t.root / "plain"));
    write_file(t.root / "mnt" / "z.jar", "Z");
    write_file(t.root / "x.jar", "X");
    write_file(t.root / "plain" / "p.jar", "P");
    const std::string mnt = (t.root / "mnt").string();

    std::vector<std::string> log;
    const auto leg = search_leg({mnt}, [&log](const std::string& s) { log.push_back(s); });
    const auto touched = [&] {
        return std::ranges::any_of(log, [&](const std::string& p) { return p == mnt || p.starts_with(mnt + "/"); });
    };

    // the listing does not name it
    CHECK(by_name(leg.ops.list(t.root.string(), 100)) ==
          std::map<std::string, Type>{{"plain", Type::dir}, {"x.jar", Type::file}});
    CHECK_FALSE(touched());

    // and a walk over the leg sees neither the mount point nor anything below it, counts it nowhere
    std::vector<std::string> visits;
    const auto res = walk_ordered(t.root.string(), {}, WalkLimits{}, leg.ops, std::chrono::steady_clock::now() + 1h,
                                  [&visits](const std::string& d, const DirEntry& e, std::uint64_t) {
                                      visits.push_back(walk_detail::join(d, e.name));
                                      return true;
                                  });
    CHECK(res.stop == Stop::complete);
    CHECK(res.stats.mounts_skipped == 0);
    CHECK(res.gaps.empty());
    CHECK(visits == (std::vector<std::string>{(t.root / "plain").string(), (t.root / "plain" / "p.jar").string(),
                                              (t.root / "x.jar").string()}));
    CHECK_FALSE(touched());

    // asking for it directly is refused without a syscall for any path through it
    CHECK(leg.ops.list(mnt, 100).error);
    CHECK_FALSE(leg.facts(mnt, "z.jar").opened);
    CHECK_FALSE(leg.facts(t.root.string(), "mnt").opened);
    CHECK(leg.root_state(mnt + "/anything") == RootState::network_mount);
    CHECK_FALSE(touched());

    // the leg never opens a file through FsOps
    CHECK_FALSE(leg.ops.open_file((t.root / "x.jar").string()).has_value());
}

TEST_CASE("fs_walk_posix leg: a root whose ancestor is a mount point is acquired when the prune set holds only descendants",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "mnt" / "inner" / "deep"));
    write_file(t.root / "mnt" / "inner" / "f.jar", "F");
    const std::string mnt = (t.root / "mnt").string();
    const std::string inner = (t.root / "mnt" / "inner").string();
    const std::string deep = (t.root / "mnt" / "inner" / "deep").string();

    // the mount point `mnt` is an ancestor of the root: not in the prune set, so the walk reaches the root
    const auto ok = search_leg({deep});
    const auto r = ok.ops.list(inner, 100);
    CHECK_FALSE(r.error);
    CHECK(by_name(r) == std::map<std::string, Type>{{"f.jar", Type::file}}); // `deep` is erased
    CHECK(ok.root_state(inner) == RootState::ok);

    // the rule is real: put the ancestor in the prune set and the root cannot be reached at all
    const auto refused = search_leg({mnt});
    CHECK(refused.ops.list(inner, 100).error);
    CHECK(refused.root_state(inner) == RootState::network_mount);
}

TEST_CASE("fs_walk_posix leg: every lookup runs inside around_lookup and nothing else does",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d" / "sub"));
    write_file(t.root / "d" / "f.bin", "abc");
    fs::create_directory_symlink(t.root / "d", t.root / "lnk");
    const std::string d = (t.root / "d").string();

    int depth = 0;
    int enters = 0;
    bool extents_inside = false;
    int extents_calls = 0;
    std::vector<std::string> outside; // every access-logged lookup made while the hook was not held
    std::vector<std::string> logged;
    SearchHooks hooks;
    hooks.around_lookup = [&](const std::function<void()>& lookup) {
        ++depth;
        ++enters;
        lookup();
        --depth;
    };
    hooks.read_extents = [&](int, const struct stat&) {
        extents_inside = extents_inside || depth != 0;
        ++extents_calls;
    };
    // every entry is reported untyped, so classify_dirent stats it: that stat must be inside the hook too
    const ReadDirFn untyped = [](DIR* dir) {
        struct dirent* e = ::readdir(dir);
        if (e != nullptr)
            e->d_type = DT_UNKNOWN;
        return e;
    };
    const auto leg = search_leg(
        {},
        [&](const std::string& p) {
            logged.push_back(p);
            if (depth == 0)
                outside.push_back(p);
        },
        hooks, untyped);

    int before = enters;
    const auto listing = leg.ops.list(d, 100);
    CHECK(enters - before == 2); // the acquisition and the enumeration
    CHECK(by_name(listing) == std::map<std::string, Type>{{"f.bin", Type::file}, {"sub", Type::dir}});
    CHECK(std::ranges::find(logged, (t.root / "d" / "f.bin").string()) != logged.end()); // the untyped stat ran

    before = enters;
    const auto facts = leg.facts(d, "f.bin");
    CHECK(enters - before == 2); // the acquisition (cached) and the leaf open
    CHECK(facts.opened);
    CHECK(extents_calls == 1);
    CHECK_FALSE(extents_inside); // the extent read is not a lookup

    before = enters;
    CHECK(leg.root_state(d) == RootState::ok);
    CHECK(enters - before == 1);
    CHECK(leg.root_state((t.root / "lnk").string()) == RootState::is_link); // the link probe is a lookup too

    CHECK(outside.empty());
    CHECK(depth == 0);
}

TEST_CASE("fs_walk_posix leg: root_state tells a link at any component, a missing path and a non-directory apart",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d" / "sub"));
    write_file(t.root / "d" / "f.txt", "f");
    fs::create_directory_symlink(t.root / "d", t.root / "lnk");
    fs::create_symlink(t.root / "d" / "f.txt", t.root / "flnk");
    const auto leg = search_leg();
    const auto st = [&](const std::string& p) { return leg.root_state(p); };

    CHECK(st((t.root / "d").string()) == RootState::ok);
    CHECK(st((t.root / "d" / "sub").string()) == RootState::ok);
    CHECK(st("/") == RootState::ok);
    CHECK(st((t.root / "lnk").string()) == RootState::is_link);                // at the leaf
    CHECK(st((t.root / "lnk" / "sub").string()) == RootState::is_link);        // at an intermediate component
    CHECK(st((t.root / "flnk").string()) == RootState::is_link);               // a link to a file
    CHECK(st((t.root / "d" / "missing").string()) == RootState::not_found);
    CHECK(st((t.root / "nope" / "deeper").string()) == RootState::not_found);
    CHECK(st((t.root / "d" / "f.txt").string()) == RootState::not_a_directory);
    CHECK(st((t.root / "d" / "f.txt" / "x").string()) == RootState::not_a_directory);
    CHECK(st("relative") == RootState::other);
}

TEST_CASE("fs_walk_posix leg: read_link returns the text of a link on the held directory and follows nothing",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d" / "sub"));
    write_file(t.root / "d" / "f.txt", "f");
    fs::create_symlink("../elsewhere/file", t.root / "d" / "rel");
    fs::create_symlink("/abs/target", t.root / "d" / "abs");
    fs::create_directory_symlink(t.root / "d", t.root / "lnk");
    const std::string d = (t.root / "d").string();
    const PosixFs fs_{{}};

    CHECK(fs_.read_link(d, "rel") == std::optional<std::string>{"../elsewhere/file"});
    CHECK(fs_.read_link(d, "abs") == std::optional<std::string>{"/abs/target"});
    CHECK_FALSE(fs_.read_link(d, "f.txt").has_value());   // a regular file has no link text
    CHECK_FALSE(fs_.read_link(d, "sub").has_value());     // nor a directory
    CHECK_FALSE(fs_.read_link(d, "missing").has_value()); // nor a name that is not there
    CHECK_FALSE(fs_.read_link((t.root / "nope").string(), "rel").has_value());
    // the directory is reached with no link followed: a directory named through a link is not opened
    CHECK_FALSE(fs_.read_link((t.root / "lnk").string(), "rel").has_value());
}

TEST_CASE("fs_walk_posix leg: a root the account may not open is permission_denied, not other",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "locked" / "sub"));
    REQUIRE(fs::create_directories(t.root / "open"));
    const ModeGuard guard{t.root / "locked"};
    REQUIRE(::chmod((t.root / "locked").c_str(), 0000) == 0);
    const UnprivilegedAccount account;
    if (!account.ok())
        SKIP("the effective uid could not be dropped to an unprivileged account");
    const auto leg = search_leg();
    // The control: the account still reaches the tree, so the refusal below is the mode and nothing else.
    if (leg.root_state((t.root / "open").string()) != RootState::ok)
        SKIP("the temp tree cannot be reached by an unprivileged account");
    CHECK(leg.root_state((t.root / "locked").string()) == RootState::permission_denied);
    CHECK(leg.root_state((t.root / "locked" / "sub").string()) == RootState::permission_denied); // below the refused hop
    CHECK(leg.root_state((t.root / "nope").string()) == RootState::not_found); // missing is not a refusal
}

TEST_CASE("fs_walk_posix leg: facts opens the leaf under the cached parent, follows no link, waits on no FIFO",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "d" / "sub"));
    write_file(t.root / "d" / "f.bin", "abc");
    fs::create_symlink(t.root / "d" / "f.bin", t.root / "d" / "lnk");
    REQUIRE(::mkfifo((t.root / "d" / "pipe").c_str(), 0600) == 0);
    const std::string d = (t.root / "d").string();

    std::vector<std::pair<std::uint64_t, bool>> seen; // size from the descriptor's own stat, descriptor valid
    SearchHooks hooks;
    hooks.read_extents = [&](int fd, const struct stat& st) {
        seen.emplace_back(static_cast<std::uint64_t>(st.st_size), ::fcntl(fd, F_GETFD) != -1);
    };
    std::vector<std::string> log;
    const auto leg = search_leg({}, [&log](const std::string& s) { log.push_back(s); }, hooks);

    const auto f = leg.facts(d, "f.bin");
    CHECK(f.opened);
    CHECK(f.size == 3);
    struct stat st {};
    REQUIRE(::stat((t.root / "d" / "f.bin").c_str(), &st) == 0);
    CHECK(f.mtime == static_cast<std::int64_t>(st.st_mtime));
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].first == 3);
    CHECK(seen[0].second);
    CHECK(std::ranges::find(log, (t.root / "d" / "f.bin").string()) != log.end());

    const auto link = leg.facts(d, "lnk");
    CHECK_FALSE(link.opened);
    const auto pipe = leg.facts(d, "pipe"); // opened without blocking, then refused as not regular
    CHECK_FALSE(pipe.opened);
    const auto dir = leg.facts(d, "sub");
    CHECK_FALSE(dir.opened);
    const auto gone = leg.facts(d, "missing");
    CHECK_FALSE(gone.opened);
    CHECK_FALSE(leg.facts(d, "a/b").opened); // not a single component
    CHECK_FALSE(leg.facts(d, "").opened);
    CHECK_FALSE(leg.facts((t.root / "nope").string(), "x").opened);
    CHECK(seen.size() == 1); // the extent reader saw the one regular file and nothing else
}

TEST_CASE("fs_walk_posix mounts: read_mount_entries_stream equals mount_entries on the whole text however it is read",
          "[runtime][fs_walk][fs_posix][legs]") {
    const std::string text = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                             "30 22 8:2 /@home /home rw,relatime shared:2 - btrfs /dev/sda2 rw\n"
                             "40 22 0:40 / /mnt/nfs rw shared:5 - nfs4 srv:/x rw\n"
                             "41 22 0:41 / /tmp rw - tmpfs  rw\n";
    const auto whole = yuzu::shared::mount_entries(text);
    REQUIRE(whole.malformed == 0);
    for (const std::size_t slice : {std::size_t{1}, std::size_t{7}, std::size_t{4096}}) {
        INFO("slice " << slice);
        const auto got = read_mount_entries_stream(serve(text, slice), {});
        REQUIRE(got.has_value());
        REQUIRE(got->entries.size() == whole.entries.size());
        for (std::size_t i = 0; i < whole.entries.size(); ++i)
            CHECK(equal_entry(got->entries[i], whole.entries[i]));
        CHECK(got->malformed == 0);
    }
    // no trailing newline on the last line: the table was cut short, so that line is malformed and not an entry
    const auto cut = read_mount_entries_stream(serve(text.substr(0, text.size() - 1), 5), {});
    REQUIRE(cut.has_value());
    CHECK(cut->entries.size() == whole.entries.size() - 1);
    CHECK(cut->malformed == 1);
}

TEST_CASE("fs_walk_posix mounts: read_mount_entries_stream keeps what the filter keeps, a later entry covers an earlier, malformed lines add up",
          "[runtime][fs_walk][fs_posix][legs]") {
    const std::string text = "1 0 8:1 / / rw - ext4 /dev/a rw\n"
                             "2 1 8:2 / /data rw - ext4 /dev/b rw\n"
                             "not a mount line\n"
                             "3 1 8:3 / /skip rw - ext4 /dev/c rw\n"
                             "4 2 0:7 / /data rw - tmpfs tmpfs rw\n"
                             "also not a mount line\n";
    const MountKeep keep = [](const shared_mount& e) { return e.mount_point != "/skip"; };
    for (const std::size_t slice : {std::size_t{1}, std::size_t{4096}}) {
        INFO("slice " << slice);
        const auto got = read_mount_entries_stream(serve(text, slice), keep);
        REQUIRE(got.has_value());
        REQUIRE(got->entries.size() == 2);
        CHECK(got->entries[0].mount_point == "/");
        CHECK(got->entries[1].mount_point == "/data");
        CHECK(got->entries[1].fstype == "tmpfs"); // the later mount of the point covers the earlier
        CHECK(got->malformed == 2);
    }
}

TEST_CASE("fs_walk_posix mounts: read_mount_entries_stream fails closed, never returning the part it had read",
          "[runtime][fs_walk][fs_posix][legs]") {
    const std::string line = "1 0 8:1 / / rw - ext4 /dev/a rw\n";
    const std::string table = line + "2 1 8:2 / /data rw - ext4 /dev/b rw\n" + "3 1 8:3 / /more rw - ext4 /dev/c rw\n";

    // a read that fails after some of the table was parsed
    CHECK_FALSE(read_mount_entries_stream(serve(table, line.size(), EIO), {}).has_value());
    // an interrupted read is retried, not a failure
    auto inner = serve(table, 4096);
    bool interrupted = false;
    const auto eintr_once = [&](char* buf, std::size_t len) -> ssize_t {
        if (!interrupted) {
            interrupted = true;
            errno = EINTR;
            return -1;
        }
        return inner(buf, len);
    };
    REQUIRE(read_mount_entries_stream(eintr_once, {}).has_value());

    // a table over the total ceiling: exactly the ceiling passes, one byte more does not
    CHECK(read_mount_entries_stream(serve(table, 16), {}, table.size()).has_value());
    CHECK_FALSE(read_mount_entries_stream(serve(table, 16), {}, table.size() - 1).has_value());

    // a line over 1 MiB, however it arrives
    const std::string huge = "1 0 8:1 / / rw - ext4 /dev/a " + std::string(kMiB + 16, 'x') + "\n";
    CHECK_FALSE(read_mount_entries_stream(serve(huge + line, 64 * 1024), {}).has_value());
    CHECK_FALSE(read_mount_entries_stream(serve(huge, 7 * 1024 + 1), {}).has_value());

    // more than max_kept distinct mount points; re-mounting a point does not count again
    CHECK(read_mount_entries_stream(serve(table, 4096), {}, kMaxMountTable, 3).has_value());
    CHECK_FALSE(read_mount_entries_stream(serve(table, 4096), {}, kMaxMountTable, 2).has_value());
    const std::string remount = line + "2 1 8:2 / / rw - tmpfs tmpfs rw\n" + "3 1 8:3 / / rw - xfs /dev/c rw\n";
    CHECK(read_mount_entries_stream(serve(remount, 4096), {}, kMaxMountTable, 1).has_value());
    // entries the filter drops do not count either
    const MountKeep only_root = [](const shared_mount& e) { return e.mount_point == "/"; };
    CHECK(read_mount_entries_stream(serve(table, 4096), only_root, kMaxMountTable, 1).has_value());
}
// ---- the content open: why a file did not open, and the stamp of an open descriptor ----

TEST_CASE("fs_walk_posix: open_checked says why a file did not open, and open_file answers as before",
          "[fs_walk][fs_posix]") {
    using fs_read::ReadStatus;
    Tree t;
    write_file(t.root / "plain.txt", "plain");
    REQUIRE(fs::create_directories(t.root / "dir" / "inner"));
    write_file(t.root / "dir" / "inner" / "deep.txt", "deep");
    fs::create_symlink(t.root / "plain.txt", t.root / "link_leaf");
    fs::create_directory_symlink(t.root / "dir", t.root / "link_dir");
    const auto fifo = (t.root / "pipe").string();
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    const auto refused_mount = (t.root / "dir" / "inner").string();

    const PosixFs fs_plain;
    const PosixFs fs_mounts{std::vector<std::string>{refused_mount}};
    const auto reason = [](const PosixFs& fs, const fs::path& p) -> ReadStatus {
        const auto opened = fs.open_checked(p.string());
        return opened ? ReadStatus::ok : opened.error();
    };

    CHECK(reason(fs_plain, t.root / "plain.txt") == ReadStatus::ok);
    CHECK(reason(fs_plain, t.root / "link_leaf") == ReadStatus::link);                  // a link leaf
    CHECK(reason(fs_plain, t.root / "link_dir" / "inner" / "deep.txt") == ReadStatus::link); // a link at an ancestor
    CHECK(reason(fs_plain, fifo) == ReadStatus::not_regular);                           // opened non-blocking, never waited on
    CHECK(reason(fs_plain, t.root / "dir") == ReadStatus::not_regular);                 // a directory
    CHECK(reason(fs_plain, "/dev/null") == ReadStatus::not_regular);                    // a device node, typed before it is opened
    CHECK(reason(fs_plain, t.root / "nope.txt") == ReadStatus::not_found);
    CHECK(reason(fs_plain, t.root / "plain.txt" / "below") == ReadStatus::not_found);    // a file used as a directory
    CHECK(reason(fs_mounts, t.root / "dir" / "inner" / "deep.txt") == ReadStatus::mount_refused); // under the mount
    CHECK(reason(fs_mounts, refused_mount) == ReadStatus::mount_refused);               // the mount point itself
    CHECK(reason(fs_plain, "relative/path") == ReadStatus::invalid);
    CHECK(reason(fs_plain, t.root / "dir" / "") == ReadStatus::invalid);                // no leaf
    CHECK(fs_plain.open_checked(std::string("/tmp/x\0y", 8)).error() == ReadStatus::invalid);

    // open_file refuses exactly what open_checked refuses, and opens what it opens.
    for (const char* name : {"plain.txt", "link_leaf", "pipe", "dir", "nope.txt"}) {
        INFO(name);
        CHECK(fs_plain.open_file((t.root / name).string()).has_value() ==
              fs_plain.open_checked((t.root / name).string()).has_value());
    }
    CHECK(fs_plain.open_file((t.root / "plain.txt").string()).has_value());
    CHECK_FALSE(fs_mounts.open_file(refused_mount + "/deep.txt").has_value());
}

TEST_CASE("fs_walk_posix: every errno row of read_status_of answers what the table says, and an unlisted one is io",
          "[fs_walk][fs_posix]") {
    using S = fs_read::ReadStatus;
    namespace pd = yuzu::shared::fs_walk::posix_detail;
    struct Row {
        int err;
        S want;
    };
    // Written out here, not read back from the table: dropping or changing a row of kReadStatusRows fails its case.
    std::vector<Row> rows = {
        {pd::kMountHopRefused, S::mount_refused},
        {ENOENT, S::not_found},        {ENOTDIR, S::not_found},
        {EACCES, S::permission_denied}, {EPERM, S::permission_denied},
        {EINVAL, S::invalid},          {ENAMETOOLONG, S::invalid},
        {EMFILE, S::busy},             {ENFILE, S::busy},
        {ENOMEM, S::busy},             {ESTALE, S::busy},
        {ETIMEDOUT, S::busy},          {EBUSY, S::busy},
        {EAGAIN, S::busy},             {EINTR, S::busy},
        {EIO, S::io},                  {EROFS, S::io}, // not in the table: the default
        {ELOOP, S::io},                {0, S::io},
    };
#if defined(__APPLE__)
    rows.push_back({EDEADLK, S::placeholder});
#else
    rows.push_back({EDEADLK, S::io}); // a dataless read is a macOS answer only
#endif
    for (const auto& row : rows) {
        INFO("errno " << row.err);
        CHECK(pd::read_status_of(row.err) == row.want);
    }
    static_assert(pd::read_status_of(EMFILE) == S::busy); // the lookup is a constant expression
}

TEST_CASE("fs_walk_posix: every errno row of list_cause_of answers what the table says, and an unlisted one is unreadable",
          "[fs_walk][fs_posix]") {
    namespace pd = yuzu::shared::fs_walk::posix_detail;
    struct Row {
        int err;
        ListError want;
    };
    std::vector<Row> rows = {
        {EACCES, ListError::permission_denied},
        {EPERM, ListError::permission_denied},
        {ENOENT, ListError::unreadable}, // not in the table: the default
        {EIO, ListError::unreadable},
        {EMFILE, ListError::unreadable}, // a transient errno has no retry class in a listing
        {ETIMEDOUT, ListError::unreadable},
        {0, ListError::unreadable},
    };
#if defined(__APPLE__)
    rows.push_back({EDEADLK, ListError::dataless});
#else
    rows.push_back({EDEADLK, ListError::unreadable});
#endif
    for (const auto& row : rows) {
        INFO("errno " << row.err);
        CHECK(pd::list_cause_of(row.err) == row.want);
    }
}

TEST_CASE("fs_walk_posix: open_checked_detail carries the errno and the descriptor refusal behind each reason",
          "[fs_walk][fs_posix]") {
    using fs_read::ReadStatus;
    namespace lp = yuzu::shared::local_path;
    Tree t;
    write_file(t.root / "plain.txt", "plain");
    fs::create_symlink(t.root / "plain.txt", t.root / "link_leaf");
    const PosixFs fs;
    const auto failure = [&](const std::string& path) { return fs.open_checked_detail(path).error(); };

    const auto missing = failure((t.root / "nope.txt").string());
    CHECK(missing.status == ReadStatus::not_found);
    CHECK(missing.err == ENOENT);
    CHECK(missing.refusal == lp::Refusal::none);
    CHECK(failure((t.root / "link_leaf").string()).status == ReadStatus::link);
    CHECK(failure("relative/path").status == ReadStatus::invalid);
    CHECK(fs.open_checked_detail((t.root / "plain.txt").string()).has_value());
#if defined(__linux__)
    // The OPEN file's filesystem is judged inside open_checked: a pseudo filesystem is mount_refused, once.
    const auto proc = failure("/proc/version");
    CHECK(proc.status == ReadStatus::mount_refused);
    CHECK(proc.refusal == lp::Refusal::pseudo_filesystem);
    CHECK(PosixFs{}.open_checked("/proc/version").error() == ReadStatus::mount_refused);
#endif
}

TEST_CASE("fs_walk_posix: open_checked path-only mode opens any leaf for its size and never reads or waits",
          "[fs_walk][fs_posix]") {
    using fs_read::ReadStatus;
    Tree t;
    write_file(t.root / "plain.txt", "12345");
    REQUIRE(fs::create_directories(t.root / "dir"));
    fs::create_symlink(t.root / "plain.txt", t.root / "link_leaf");
    fs::create_directory_symlink(t.root / "dir", t.root / "link_dir");
    write_file(t.root / "dir" / "inner.txt", "xyz");
    const auto fifo = (t.root / "pipe").string();
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    const PosixFs fs;
    const OpenMode path_only{.path_only = true};
    const auto open = [&](const std::string& path) { return fs.open_checked_detail(path, path_only); };

    const auto file = open((t.root / "plain.txt").string());
    REQUIRE(file.has_value());
    CHECK(file->size == 5);
    CHECK(open((t.root / "dir").string()).has_value());   // a directory leaf is a leaf here
    CHECK(open(fifo).has_value());                        // a FIFO with no writer does not block
    CHECK(open("/dev/null").has_value());                 // a device node is opened for its existence only
    CHECK(open((t.root / "link_leaf").string()).error().status == ReadStatus::link);
    CHECK(open((t.root / "link_dir" / "inner.txt").string()).error().status == ReadStatus::link); // a link hop
    CHECK(open((t.root / "gone").string()).error().status == ReadStatus::not_found);
    // The default mode is unchanged: the same leaves are not regular files.
    CHECK(fs.open_checked_detail((t.root / "dir").string()).error().status == ReadStatus::not_regular);
    CHECK(fs.open_checked_detail(fifo).error().status == ReadStatus::not_regular);
}

TEST_CASE("fs_walk_posix: the path-only leaf open refuses a link it landed on", "[fs_walk][fs_posix]") {
    namespace pd = yuzu::shared::fs_walk::posix_detail;
    Tree t;
    write_file(t.root / "plain.txt", "12345");
    REQUIRE(fs::create_directories(t.root / "dir"));
    fs::create_symlink(t.root / "plain.txt", t.root / "link_leaf");
    fs::create_symlink(t.root / "gone", t.root / "dangling");
    const yuzu::shared::ScopedFile parent{::open(t.root.c_str(), O_RDONLY | O_DIRECTORY)};
    REQUIRE(parent.valid());

    for (const char* leaf : {"link_leaf", "dangling"}) {
        INFO("leaf " << leaf);
        const auto opened = pd::open_leaf_path_only(parent.fd(), leaf);
        CHECK_FALSE(opened.opened());
        CHECK(opened.error == yuzu::shared::ReadError::symlink_refused);
    }
    // Control: a regular file and a directory open.
    const auto file = pd::open_leaf_path_only(parent.fd(), "plain.txt");
    REQUIRE(file.opened());
    CHECK(file.size == 5);
    CHECK(pd::open_leaf_path_only(parent.fd(), "dir").opened());
}

TEST_CASE("fs_walk_posix: open_checked refuses a dot segment, and a pseudo-filesystem spelling when asked, before any open",
          "[fs_walk][fs_posix]") {
    using fs_read::ReadStatus;
    namespace lp = yuzu::shared::local_path;
    Tree t;
    write_file(t.root / "plain.txt", "p");
    std::vector<std::string> accessed;
    const PosixFs fs{{}, [&accessed](const std::string& p) { accessed.push_back(p); }};
    const auto reason = [&](const std::string& path, OpenMode mode) {
        accessed.clear();
        return fs.open_checked_detail(path, mode).error();
    };
    for (const std::string& dotted : {(t.root / "." / "plain.txt").string(), (t.root / "dir" / ".." / "plain.txt").string(),
                                     t.root.string() + "/plain.txt/.", t.root.string() + "/plain.txt/.."}) {
        INFO(dotted);
        for (const bool path_only : {false, true}) {
            CHECK(reason(dotted, OpenMode{.path_only = path_only}).status == ReadStatus::invalid);
            CHECK(accessed.empty());
        }
    }
    for (const char* pseudo : {"/proc/version", "/sys/kernel", "/dev/null", "/dev"}) {
        INFO(pseudo);
        const auto refused = reason(pseudo, OpenMode{.path_only = true, .refuse_pseudo_paths = true});
        CHECK(refused.status == ReadStatus::mount_refused);
        CHECK(refused.refusal == lp::Refusal::pseudo_filesystem);
        CHECK(accessed.empty());
    }
    // Without the option the spelling is not judged: /dev/null is a device node, refused as not regular.
    CHECK(reason("/dev/null", OpenMode{}).status == ReadStatus::not_regular);
    // /devices is not under /dev: the boundary is a path segment.
    CHECK(reason("/devices/x", OpenMode{.refuse_pseudo_paths = true}).status != ReadStatus::mount_refused);
}

TEST_CASE("fs_walk_posix: open_checked refuses a component swapped for a link and a leaf link, never following either",
          "[fs_walk][fs_posix]") {
    using fs_read::ReadStatus;
    Tree t;
    write_file(t.root / "f.txt", "plain");
    // Absent is a definitive answer, distinct from every refusal.
    CHECK(PosixFs{}.open_checked_detail((t.root / "nope.txt").string()).error().status == ReadStatus::not_found);
    CHECK(PosixFs{}.open_checked_detail((t.root / "nodir" / "f").string()).error().status == ReadStatus::not_found);
    // A symlink in the path (a component swapped in after judging) is refused, never followed.
    fs::create_directory(t.root / "real");
    write_file(t.root / "real" / "f.txt", "real");
    fs::create_directory_symlink(t.root / "real", t.root / "swapped");
    CHECK(PosixFs{}.open_checked((t.root / "swapped" / "f.txt").string()).error() == ReadStatus::link);
    fs::create_symlink(t.root / "f.txt", t.root / "leaf_link");
    CHECK(PosixFs{}.open_checked((t.root / "leaf_link").string()).error() == ReadStatus::link);
    CHECK(PosixFs{}.open_checked((t.root / "f.txt").string()).has_value());
}

#if defined(__linux__)
TEST_CASE("fs_walk_posix: a rename-swap race never opens through the swapped-in link", "[fs_walk][fs_posix]") {
    // A component is exchanged (renameat2 RENAME_EXCHANGE) between a real directory and a symlink to ANOTHER
    // directory while the checked open runs. Every open must see the real file or be refused; none may land on the
    // other directory's file.
    Tree t;
    fs::create_directory(t.root / "p");
    fs::create_directory(t.root / "other");
    write_file(t.root / "p" / "f", "real");
    write_file(t.root / "other" / "f", "FORBIDDEN");
    fs::create_directory_symlink(t.root / "other", t.root / "q");
    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> exchanges{0};
    std::thread flipper([&] {
        const std::string a = (t.root / "p").string(), b = (t.root / "q").string();
        while (!stop.load()) {
            if (::syscall(SYS_renameat2, AT_FDCWD, a.c_str(), AT_FDCWD, b.c_str(), 2 /*RENAME_EXCHANGE*/) != 0)
                break;
            exchanges.fetch_add(1);
        }
    });
    int landed_forbidden = 0, opened_real = 0;
    const std::string target = (t.root / "p" / "f").string();
    for (int i = 0; i < 4000; ++i) {
        const auto o = PosixFs{}.open_checked(target);
        if (!o)
            continue;
        char buf[16]{};
        const auto n = ::read(o->file.fd(), buf, sizeof(buf));
        const std::string got(buf, n > 0 ? static_cast<std::size_t>(n) : 0);
        if (got == "FORBIDDEN")
            ++landed_forbidden;
        if (got == "real")
            ++opened_real;
    }
    stop = true;
    flipper.join();
    // A host whose filesystem refuses RENAME_EXCHANGE never raced the opens: that is a skip, not a pass.
    if (exchanges.load() == 0)
        SKIP("RENAME_EXCHANGE is not available on this filesystem");
    CHECK(landed_forbidden == 0);
    CHECK(opened_real > 0);
}
#endif

TEST_CASE("fs_walk_posix: a FIFO, a /dev/zero link and a device are refused without being opened for a read",
          "[fs_walk][fs_posix]") {
    using fs_read::ReadStatus;
    Tree t;
    const auto fifo = (t.root / "trap.fifo").string();
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    fs::create_symlink("/dev/zero", t.root / "zero_link");
    write_file(t.root / "ok.txt", "x");
    // The FIFO is typed before it is opened, so a leaf with no writer is never waited on: a hang here is the
    // failure, and the suite's own timeout reports it.
    CHECK(PosixFs{}.open_checked(fifo).error() == ReadStatus::not_regular);
    CHECK(PosixFs{}.open_checked((t.root / "zero_link").string()).error() == ReadStatus::link);
    CHECK(PosixFs{}.open_checked("/dev/zero").error() == ReadStatus::not_regular);
    CHECK(PosixFs{}.open_checked((t.root / "ok.txt").string()).has_value());
}

TEST_CASE("fs_walk_posix: a refused mount is judged on one spelling before anything is opened (GOV-B1)",
          "[fs_walk][fs_posix]") {
    using fs_read::ReadStatus;
    Tree t;
    REQUIRE(fs::create_directories(t.root / "dir" / "inner"));
    write_file(t.root / "dir" / "inner" / "deep.txt", "deep");
    write_file(t.root / "dir" / "outer.txt", "outer");
    const std::string mount = (t.root / "dir" / "inner").string();
    const std::string deep = (t.root / "dir" / "inner" / "deep.txt").string();
    const std::string outer = (t.root / "dir" / "outer.txt").string();
    REQUIRE(deep.find("/inner/") != std::string::npos);

    std::vector<std::string> accessed;
    const auto reason = [&](const std::vector<std::string>& mounts, const std::string& path) {
        accessed.clear();
        const PosixFs fs{mounts, [&accessed](const std::string& p) { accessed.push_back(p); }};
        const auto opened = fs.open_checked(path);
        return opened ? ReadStatus::ok : opened.error();
    };

    CHECK(reason({mount}, outer) == ReadStatus::ok); // control: a sibling of the mount is read
    CHECK(reason({mount + "x"}, deep) == ReadStatus::ok); // a name that merely starts like the mount is not it

    SECTION("the plain spelling") {
        CHECK(reason({mount}, deep) == ReadStatus::mount_refused);
        CHECK(reason({mount}, mount + "/deep.txt") == ReadStatus::mount_refused);
        CHECK(accessed.empty()); // judged before any directory was opened
    }
    SECTION("a doubled slash inside the path, or at its start") {
        std::string doubled = deep;
        doubled.insert(doubled.find("/inner/"), "/");
        CHECK(reason({mount}, doubled) == ReadStatus::mount_refused);
        CHECK(reason({mount}, "/" + deep) == ReadStatus::mount_refused);
        CHECK(accessed.empty());
    }
    SECTION("a refused entry with a trailing slash, a doubled slash or a dot in it") {
        std::string doubled = mount;
        doubled.insert(doubled.find("/inner"), "/");
        for (const std::string& entry : {mount + "/", mount + "//", doubled, mount + "/."}) {
            INFO(entry);
            CHECK(reason({entry}, deep) == ReadStatus::mount_refused);
            CHECK(reason({entry}, mount + "/deep.txt") == ReadStatus::mount_refused);
            CHECK(accessed.empty());
        }
    }
    SECTION("a \"/\" entry refuses every path before the root is opened") {
        for (const std::string& entry : {std::string{"/"}, std::string{"//"}}) {
            CHECK(reason({entry}, deep) == ReadStatus::mount_refused);
            CHECK(reason({entry}, outer) == ReadStatus::mount_refused);
            CHECK(accessed.empty());
        }
    }
    SECTION("case: folded on macOS, exact elsewhere") {
        std::string upper = mount;
        for (char& c : upper)
            if (c >= 'a' && c <= 'z')
                c = static_cast<char>(c - 'a' + 'A');
        REQUIRE(upper != mount);
#if defined(__APPLE__)
        CHECK(reason({upper}, deep) == ReadStatus::mount_refused);
        CHECK(accessed.empty());
#else
        CHECK(reason({upper}, deep) == ReadStatus::ok); // a case-sensitive filesystem: a different name
#endif
    }
    SECTION("normalisation, non-ASCII case and the Data volume's spelling of a refused mount") {
        const std::string nfc = "/mnt/caf\xC3\xA9";           // precomposed e-acute
        const std::string nfd = "/mnt/cafe\xCC\x81";          // e and a combining acute
        const std::string upper = "/mnt/CAF\xC3\x89";         // the same name in capitals
        const std::string via_data = "/System/Volumes/Data/home/jsmith";
#if defined(__APPLE__)
        CHECK(reason({nfc}, nfd + "/x") == ReadStatus::mount_refused);
        CHECK(reason({nfd}, nfc + "/x") == ReadStatus::mount_refused);
        CHECK(reason({nfc}, upper + "/x") == ReadStatus::mount_refused);
        CHECK(reason({"/home/jsmith"}, via_data + "/f") == ReadStatus::mount_refused);
        CHECK(reason({via_data}, "/home/jsmith/f") == ReadStatus::mount_refused);
        CHECK(reason({"/Volumes/NAS"}, "/volumes/nas/f") == ReadStatus::mount_refused);
        CHECK(accessed.empty()); // every refusal above came before an open
        CHECK(reason({"/mnt/nas"}, "/mnt/nas2/f") != ReadStatus::mount_refused); // a segment boundary still
#else
        // Elsewhere a name is its bytes: another spelling is another name, and /System/Volumes/Data is a path.
        CHECK(reason({nfc}, nfd + "/x") != ReadStatus::mount_refused);
        CHECK(reason({nfc}, upper + "/x") != ReadStatus::mount_refused);
        CHECK(reason({"/home/jsmith"}, via_data + "/f") != ReadStatus::mount_refused);
#endif
    }
    SECTION("a refused entry spelled with \"..\" is judged as written and as the dots resolve") {
        const std::string dotted = (t.root / "dir" / "outer.txt").string() + "/../inner"; // resolves to the mount
        for (const std::string& entry : {dotted, (t.root / "dir" / "x" / ".." / "inner").string()}) {
            INFO(entry);
            CHECK(reason({entry}, deep) == ReadStatus::mount_refused);
            CHECK(accessed.empty());
        }
        // A dot segment that resolves back into the same directory refuses what is below that directory.
        CHECK(reason({(t.root / "dir").string() + "/../dir"}, outer) == ReadStatus::mount_refused);
        // An entry whose dots climb above the root names no mount: it refuses every path.
        for (const std::string& entry : {std::string{"/.."}, std::string{"/a/../.."}, std::string{"/../../x"}}) {
            INFO(entry);
            CHECK(reason({entry}, outer) == ReadStatus::mount_refused);
            CHECK(accessed.empty());
        }
        CHECK(reason({(t.root / "dir").string() + "/inner/../nothing"}, deep) == ReadStatus::ok); // resolves above it
    }
    SECTION("a \"..\" in the middle is refused before anything is opened, whatever it reaches") {
        // /root/dir/outer.txt/../inner/deep.txt names the refused mount's file through a component that is not a
        // directory; /root/dir/../dir/inner/deep.txt names it through a real one. Neither may open a hop.
        const std::string through_file = (t.root / "dir" / "outer.txt").string() + "/../inner/deep.txt";
        const std::string through_dir = (t.root / "dir").string() + "/../dir/inner/deep.txt";
        CHECK(reason({mount}, through_file) == ReadStatus::invalid);
        CHECK(accessed.empty());
        CHECK(reason({mount}, through_dir) == ReadStatus::invalid);
        CHECK(accessed.empty());
        CHECK(reason({}, through_dir) == ReadStatus::invalid); // no refused mount: still refused, never walked
        CHECK(accessed.empty());
        CHECK(reason({mount}, (t.root / "dir").string() + "/inner/../outer.txt") == ReadStatus::invalid);
        CHECK(accessed.empty());
    }
    SECTION("a name that merely contains dots is not a \"..\"") {
        write_file(t.root / "dir" / "..hidden", "x");
        write_file(t.root / "dir" / "a..b", "y");
        CHECK(reason({mount}, (t.root / "dir" / "..hidden").string()) == ReadStatus::ok);
        CHECK(reason({mount}, (t.root / "dir" / "a..b").string()) == ReadStatus::ok);
    }
    SECTION("a dot as the leaf is invalid, never typed or opened") {
        CHECK(reason({}, (t.root / "dir" / "inner").string() + "/.") == ReadStatus::invalid);
        CHECK(reason({}, (t.root / "dir" / "inner").string() + "/..") == ReadStatus::invalid);
        CHECK(accessed.empty());
    }
#if defined(__linux__)
    SECTION("a pseudo-filesystem file is refused by its opened descriptor, whatever the refused list says") {
        CHECK(reason({}, "/proc/version") == ReadStatus::mount_refused);
    }
#endif
}

TEST_CASE("fs_walk_posix: open_checked says permission_denied for a file the account may not read",
          "[fs_walk][fs_posix]") {
    Tree t;
    write_file(t.root / "locked.txt", "secret");
    write_file(t.root / "open.txt", "plain");
    REQUIRE(::chmod((t.root / "locked.txt").c_str(), 0000) == 0);
    const ModeGuard guard{t.root / "locked.txt"};
    const UnprivilegedAccount account;
    if (!account.ok())
        SKIP("the effective uid could not be dropped to an unprivileged account");
    // The control: the account must still read a plain file of the tree, or the refusal proves nothing about the mode.
    if (!PosixFs{}.open_checked((t.root / "open.txt").string()).has_value())
        SKIP("the temp tree cannot be reached by an unprivileged account");
    const auto opened = PosixFs{}.open_checked((t.root / "locked.txt").string());
    REQUIRE_FALSE(opened.has_value());
    CHECK(opened.error() == fs_read::ReadStatus::permission_denied);
}

TEST_CASE("fs_walk_posix: content_stamp reports the owner and the link count of the open file", "[fs_walk][fs_posix]") {
    // a real file: this is the only proof that the uid and the link count of the descriptor's own fstat reach the stamp
    Tree t;
    const fs::path file = t.root / "linked.bin";
    write_file(file, "abc");
    const auto first = PosixFs{}.open_checked(file.string());
    REQUIRE(first.has_value());
    const auto one = content_stamp(first->file.fd());
    REQUIRE(one.has_value());
    CHECK(one->owner == static_cast<std::uint64_t>(::geteuid()));
    CHECK(one->links == 1);
    const fs::path second_name = t.root / "linked-again.bin";
    REQUIRE(::link(file.c_str(), second_name.c_str()) == 0);
    const auto after = content_stamp(first->file.fd());
    REQUIRE(after.has_value());
    CHECK(after->links == 2);
    CHECK(after->owner == one->owner);
    const auto again = PosixFs{}.open_checked(second_name.string());
    REQUIRE(again.has_value());
    CHECK(content_stamp(again->file.fd())->links == 2); // either name reads the same count
}

TEST_CASE("fs_walk_posix: content_stamp under stamped_chunk shows a file that moved during the read (P1)",
          "[fs_walk][fs_posix]") {
    using fs_read::ReadStatus;
    Tree t;
    const fs::path file = t.root / "growing.bin";
    write_file(file, std::string(100, 'x'));
    const auto opened = PosixFs{}.open_checked(file.string());
    REQUIRE(opened.has_value());
    const int fd = opened->file.fd();
    const auto stamp = [fd] { return content_stamp(fd); };
    const auto read = [fd](std::size_t asked) { return [fd, asked] { return pread_range<yuzu::shared::SecretBytes>(fd, 0, asked); }; };

    SECTION("an untouched file is ok, with eof on a short read") {
        const fs_read::Chunk short_read = fs_read::stamped_chunk(stamp, read(4096), 4096);
        CHECK(short_read.status == ReadStatus::ok);
        CHECK(short_read.bytes.size() == 100);
        CHECK(short_read.eof);
        CHECK(short_read.stamp == *content_stamp(fd));
        CHECK(short_read.stamp.size == 100);
        const fs_read::Chunk exact = fs_read::stamped_chunk(stamp, read(100), 100);
        CHECK(exact.status == ReadStatus::ok);
        CHECK_FALSE(exact.eof);
    }
    SECTION("the stamp carries the descriptor's status-change time, and two stamps of an untouched file agree") {
        struct stat st {};
        REQUIRE(::fstat(fd, &st) == 0);
        const struct timespec ct = yuzu::shared::ctime_of(st);
        const auto first = content_stamp(fd);
        REQUIRE(first.has_value());
        CHECK(first->ctime_s == static_cast<std::int64_t>(ct.tv_sec));
        CHECK(first->ctime_ns == static_cast<std::int64_t>(ct.tv_nsec));
        CHECK(first->ctime_s > 0);
        CHECK(content_stamp(fd) == first);
    }
    SECTION("a file appended to inside the read is changed with no bytes, also when the read reached the end") {
        for (const std::size_t asked : {std::size_t{100}, std::size_t{4096}}) {
            const auto append_during_read = [&]() -> std::optional<yuzu::shared::SecretBytes> {
                auto bytes = pread_range<yuzu::shared::SecretBytes>(fd, 0, asked);
                std::ofstream(file, std::ios::binary | std::ios::app) << "more";
                return bytes;
            };
            const fs_read::Chunk c = fs_read::stamped_chunk(stamp, append_during_read, asked);
            INFO("asked " << asked);
            CHECK(c.status == ReadStatus::changed);
            CHECK(c.bytes.empty());
        }
    }
}

// ---- the paged listing ----

namespace {

/// `n` empty files named n00, n01, ... (the width grows past 99) under `dir`.
void make_files(const fs::path& dir, std::size_t n, const char* prefix = "n") {
    REQUIRE(fs::create_directories(dir));
    for (std::size_t i = 0; i < n; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "%s%06zu", prefix, i);
        write_file(dir / name, "");
    }
}

[[nodiscard]] std::vector<std::string> names_of(const ListResult& r) {
    std::vector<std::string> out;
    for (const auto& e : r.entries)
        out.push_back(e.name);
    return out;
}

} // namespace

TEST_CASE("fs_walk_posix: list_page pages a real directory in sorted, disjoint pages that together equal list()",
          "[fs_walk][fs_posix]") {
    Tree t;
    make_files(t.root / "d", 30);
    const auto ops = make_fs_ops(std::vector<std::string>{});
    const std::string dir = (t.root / "d").string();
    const ListResult whole = ops.list(dir, 1000);
    REQUIRE_FALSE(whole.error);
    REQUIRE(whole.entries.size() == 30);
    REQUIRE(whole.file_id != 0);

    std::vector<std::string> joined;
    ListFloor floor;
    for (std::size_t pages = 0;; ++pages) {
        REQUIRE(pages < 10);
        const ListResult page = ops.list_page(dir, floor, 8, {});
        REQUIRE_FALSE(page.error);
        CHECK(page.dev == whole.dev);         // the identity of the opened directory, as list() reports it
        CHECK(page.file_id == whole.file_id);
        CHECK(page.entries.size() <= 8);
        const auto names = names_of(page);
        CHECK(std::ranges::is_sorted(names));
        for (const auto& n : names)
            CHECK((floor.name.empty() || n > floor.name)); // disjoint: everything is above the floor
        joined.insert(joined.end(), names.begin(), names.end());
        if (!page.truncated)
            break;
        REQUIRE_FALSE(names.empty());
        floor = {names.back(), false};
    }
    CHECK(joined == names_of(whole));
}

TEST_CASE("fs_walk_posix: list_page asks the stop hook on the first name and every kStopPollNames names, and a "
          "true answer is an interrupted page with nothing else",
          "[fs_walk][fs_posix][interrupted]") {
    Tree t;
    make_files(t.root / "small", 30);
    make_files(t.root / "big", 2 * kStopPollNames + 1); // names 0, 1024 and 2048 are asked
    const auto ops = make_fs_ops(std::vector<std::string>{});
    // A page served from the set the leg kept makes no pass and so asks nothing: a call that needs a pass of the
    // directory just read goes through a leg that has kept nothing.
    const auto fresh = [] { return make_fs_ops(std::vector<std::string>{}); };
    const std::string small = (t.root / "small").string();
    const std::string big = (t.root / "big").string();

    int asked = 0;
    const auto never = [&asked] {
        ++asked;
        return false;
    };
    // Positive control: a hook that never fires leaves the page whole, and a small directory is asked once.
    const ListResult whole = ops.list_page(small, {}, 100, never);
    CHECK(whole.cause == ListError::none);
    CHECK_FALSE(whole.error);
    CHECK(whole.entries.size() == 30);
    CHECK(asked == 1);
    asked = 0;
    CHECK(ops.list_page(big, {}, 10, never).entries.size() == 10);
    CHECK(asked == 3);
    CHECK(ops.list_page(small, {}, 100, {}).entries.size() == 30); // an empty hook is never asked
    CHECK(ops.list_page(small, {}, 100, {}).cause == ListError::none); // so a page it reads is never interrupted

    const ListResult cut = fresh().list_page(small, {}, 100, [] { return true; });
    CHECK(cut.cause == ListError::interrupted);
    CHECK(cut.error); // a caller that reads no cause sees a failed listing, never an empty finished one
    CHECK_FALSE(cut.truncated);
    CHECK(cut.entries.empty());

    // The poll counts every name, wanted or not: a floor above all of them still asks, and a hook that fires on its
    // second ask cuts the big directory part-way.
    asked = 0;
    const ListResult above = ops.list_page(big, {"zzz", false}, 10, never);
    CHECK(above.entries.empty());
    CHECK(asked == 3);
    asked = 0;
    CHECK(ops.list_page(big, {}, 10, [&asked] { return ++asked == 2; }).cause == ListError::interrupted);
    CHECK(asked == 2);
}

TEST_CASE("fs_walk_posix: a page whose floor refuses a name builds no entry for it and makes no lookup for it",
          "[fs_walk][fs_posix][interrupted]") {
    // ADR-3010 D8: the page builds no entry for a name it cannot take. Every entry is reported untyped (DT_UNKNOWN), so each
    // name the page takes costs one logged no-follow stat, and a name it refuses costs none.
    Tree t;
    make_files(t.root / "d", 30);
    const std::string dir = (t.root / "d").string();
    PosixFsOptions opts;
    opts.read_dir = [](DIR* d) {
        struct dirent* e = ::readdir(d);
        if (e != nullptr)
            e->d_type = DT_UNKNOWN;
        return e;
    };
    std::vector<std::string> log;
    // one leg per page: a page served from the set a leg kept looks nothing up, and these checks need the pass
    const auto page = [&](const ListFloor& floor) {
        const PosixFs fs{std::vector<std::string>{}, [&log](const std::string& p) { log.push_back(p); }, opts};
        return fs.list_page(dir, floor, 100, {});
    };
    const auto name_lookups = [&] { // the lookups of the page's own names (the directory's hops are logged too)
        return static_cast<std::size_t>(std::ranges::count_if(log, [&](const std::string& p) { return p.starts_with(dir + "/"); }));
    };

    // the control: with no floor every name is taken, and each is looked up once
    const ListResult all = page({});
    REQUIRE_FALSE(all.error);
    CHECK(all.entries.size() == 30);
    CHECK(name_lookups() == 30);

    // a floor at the 20th name: the 20 names at or below it are refused and never looked up, the 10 above it are
    log.clear();
    const ListResult above = page({"n000019", false});
    CHECK(names_of(above).front() == "n000020");
    CHECK(above.entries.size() == 10);
    CHECK(name_lookups() == 10);
    for (const auto& p : log)
        if (p.starts_with(dir + "/"))
            CHECK(p > dir + "/n000019");

    // a floor above every name refuses all of them: the directory is read and nothing is looked up
    log.clear();
    CHECK(page({"zzz", false}).entries.empty());
    CHECK(name_lookups() == 0);
}

TEST_CASE("fs_walk_posix: a directory of exactly kStopPollNames names is asked once, one more name is asked again, "
          "and an empty directory is never asked",
          "[fs_walk][fs_posix][interrupted]") {
    Tree t;
    make_files(t.root / "empty", 0);
    make_files(t.root / "d", kStopPollNames);
    const auto ops = make_fs_ops(std::vector<std::string>{});
    int asked = 0;
    const auto never = [&asked] {
        ++asked;
        return false;
    };

    const auto none = ops.list_page((t.root / "empty").string(), {}, 10, never);
    CHECK_FALSE(none.error);
    CHECK(none.entries.empty());
    CHECK(asked == 0); // `.` and `..` are not names the hook is asked about

    // Names 0 to 1,023: the hook is asked on name 0 only.
    const std::string dir = (t.root / "d").string();
    CHECK(ops.list_page(dir, {}, 10, never).entries.size() == 10);
    CHECK(asked == 1);

    // Name 1,024 is the next one asked: one more file, one more ask (a leg that has kept no set makes the pass).
    write_file(t.root / "d" / "zzz", "");
    asked = 0;
    CHECK(make_fs_ops(std::vector<std::string>{}).list_page(dir, {}, 10, never).entries.size() == 10);
    CHECK(asked == 2);
}

namespace {

/// The entries of a directory that is not on disk, served through the read_dir seam, with a count of the passes made
/// over them: a pass is a run of reads that starts at the first name, and the test rewinds `at` before every call
/// (a call that is served from the set a leg kept never reads, so it counts nothing). The real directory the leg
/// opens stays empty.
struct SyntheticDir {
    std::vector<std::string> names;
    std::size_t at{0};
    std::size_t passes{0};
    struct dirent entry {};

    explicit SyntheticDir(std::size_t n) {
        for (std::size_t i = 1; i <= n; ++i) {
            char name[16];
            std::snprintf(name, sizeof name, "n%05zu", i);
            names.emplace_back(name);
        }
    }

    [[nodiscard]] ReadDirFn reader() {
        return [this](DIR*) -> struct dirent* {
            if (at >= names.size())
                return nullptr;
            if (at == 0)
                ++passes;
            std::memset(&entry, 0, sizeof entry);
            std::strncpy(entry.d_name, names[at].c_str(), sizeof entry.d_name - 1);
            entry.d_type = DT_REG;
            entry.d_ino = static_cast<decltype(entry.d_ino)>(at + 1);
            ++at;
            return &entry;
        };
    }
};

/// Pages `dir` to its end with `cap` entries a page, the way the walker does, rewinding the synthetic stream before
/// every call. Returns the names in the order the pages gave them, and counts the pages.
[[nodiscard]] std::vector<std::string> page_all(const PosixFs& fs, SyntheticDir& syn, const std::string& dir,
                                                std::size_t cap, std::size_t& pages) {
    std::vector<std::string> joined;
    ListFloor floor;
    for (pages = 0;; ) {
        REQUIRE(pages < 1000);
        ++pages;
        syn.at = 0;
        const ListResult page = fs.list_page(dir, floor, cap, {});
        REQUIRE_FALSE(page.error);
        const auto names = names_of(page);
        joined.insert(joined.end(), names.begin(), names.end());
        if (!page.truncated)
            return joined;
        REQUIRE_FALSE(names.empty());
        floor = {names.back(), false};
    }
}

} // namespace

TEST_CASE("fs_walk_posix: the pages of one directory are one pass over it, and a set too small for it takes one "
          "more pass per refill",
          "[fs_walk][fs_posix][pageset]") {
    Tree t;
    make_files(t.root / "d", 0);
    const std::string dir = (t.root / "d").string();

    // 50,001 synthetic names, 51 pages of 1,000: one pass in all (no disk holds the names).
    {
        SyntheticDir syn(50'001);
        PosixFsOptions opts;
        opts.read_dir = syn.reader();
        const PosixFs fs{std::vector<std::string>{}, {}, opts};
        std::size_t pages = 0;
        const auto joined = page_all(fs, syn, dir, 1000, pages);
        CHECK(pages == 51);
        CHECK(joined == syn.names);
        CHECK(syn.passes == 1);
    }

    // A set that holds 12 of 100 names and pages of 5: a pass yields two pages and ten names (the third page finds 2
    // names left in the set, fewer than a page, and the leg reads again from its floor), so ten passes in all and no
    // name lost or repeated.
    {
        SyntheticDir syn(100);
        PosixFsOptions opts;
        opts.read_dir = syn.reader();
        opts.page_set_bytes = 12 * (syn.names.front().size() + sizeof(DirEntry));
        const PosixFs fs{std::vector<std::string>{}, {}, opts};
        std::size_t pages = 0;
        const auto joined = page_all(fs, syn, dir, 5, pages);
        CHECK(joined == syn.names);
        CHECK(syn.passes == 10);
        CHECK(pages == 20);
    }

    // A budget below one entry still holds the smallest: each page costs a pass, and every name still comes once.
    {
        SyntheticDir syn(7);
        PosixFsOptions opts;
        opts.read_dir = syn.reader();
        opts.page_set_bytes = 1;
        const PosixFs fs{std::vector<std::string>{}, {}, opts};
        std::size_t pages = 0;
        const auto joined = page_all(fs, syn, dir, 5, pages);
        CHECK(joined == syn.names);
        CHECK(syn.passes == pages);
    }
}

TEST_CASE("fs_walk_posix: the kept set is dropped for another path, for a stopped pass and for a replaced directory",
          "[fs_walk][fs_posix][pageset]") {
    Tree t;
    make_files(t.root / "a", 0);
    make_files(t.root / "b", 0);
    const std::string a = (t.root / "a").string();
    const std::string b = (t.root / "b").string();
    SyntheticDir syn(30);
    PosixFsOptions opts;
    opts.read_dir = syn.reader();
    const PosixFs fs{std::vector<std::string>{}, {}, opts};
    const auto page = [&](const std::string& dir, const ListFloor& floor, const std::function<bool()>& stop = {}) {
        syn.at = 0;
        return fs.list_page(dir, floor, 10, stop);
    };

    CHECK(page(a, {}).entries.size() == 10);
    CHECK(syn.passes == 1);
    CHECK(page(a, {"n00010", false}).entries.size() == 10); // served from the set
    CHECK(syn.passes == 1);
    CHECK(page(b, {}).entries.size() == 10); // another path
    CHECK(syn.passes == 2);
    CHECK(page(a, {"n00010", false}).entries.size() == 10); // b's pass replaced a's set
    CHECK(syn.passes == 3);

    // A pass the stop hook cuts keeps nothing: the page after it is a whole new pass, not the part that was read.
    const ListResult cut = page(b, {"n00010", false}, [] { return true; }); // a's set is for another path: a pass
    CHECK(cut.cause == ListError::interrupted);
    CHECK(syn.passes == 4);
    CHECK(page(b, {"n00010", false}).entries.size() == 10);
    CHECK(syn.passes == 5);
}

TEST_CASE("fs_walk_posix: a directory replaced by another of the same path is read again, not served from the set",
          "[fs_walk][fs_posix][pageset]") {
    Tree t;
    make_files(t.root / "d", 20);
    const std::string dir = (t.root / "d").string();
    const PosixFs fs{std::vector<std::string>{}};

    const ListResult first = fs.list_page(dir, {}, 8, {});
    REQUIRE_FALSE(first.error);
    REQUIRE(first.truncated);
    const auto last = names_of(first).back();
    const ListResult served = fs.list_page(dir, {last, false}, 8, {}); // the same directory: the set answers
    CHECK(names_of(served).front() == "n000008");
    CHECK(served.file_id == first.file_id);

    fs::rename(t.root / "d", t.root / "d.old");
    make_files(t.root / "d", 20, "o"); // sorts above the floor the next page asks for
    const ListResult replaced = fs.list_page(dir, {last, false}, 8, {});
    REQUIRE_FALSE(replaced.error);
    CHECK(replaced.file_id != first.file_id);
    for (const auto& name : names_of(replaced)) // every name is the new directory's, none the old one's
        CHECK(name.starts_with("o"));
    CHECK_FALSE(replaced.entries.empty());
}

TEST_CASE("fs_walk_posix: a directory made again under the same device and file id is walked from its own names, "
          "not the kept set's",
          "[fs_walk][fs_posix][pageset][birth]") {
    Tree t;
    make_files(t.root / "d", 0); // the real directory stays empty and keeps its identity; the names are the seam's
    const std::string root = (t.root / "d").string();
    SyntheticDir syn(30);
    std::uint64_t birth = 1'700'000'000'000'000ULL;
    const ReadDirFn inner = syn.reader();
    PosixFsOptions opts; // the default set holds the whole directory: it outlives the restart
    opts.read_dir = [&](DIR* d) {
        struct dirent* e = inner(d);
        if (e == nullptr)
            syn.at = 0; // the next pass starts at the first name
        return e;
    };
    opts.birth = [&birth](const std::string&) { return birth; };
    const auto fs = std::make_shared<PosixFs>(std::vector<std::string>{}, AccessLog{}, opts);
    FsOps ops;
    ops.list = [fs](const std::string& d, std::size_t cap) { return fs->list(d, cap); };
    ops.list_page = [fs](const std::string& d, const ListFloor& floor, std::size_t cap, const std::function<bool()>& stop) {
        return fs->list_page(d, floor, cap, stop);
    };
    ops.now = [] { return std::chrono::steady_clock::now(); };

    std::vector<std::string> visits;
    bool replaced = false;
    const OrderedVisit visit = [&](const std::string& dir, const DirEntry& e, std::uint64_t) {
        visits.push_back(walk_detail::join(dir, e.name));
        if (e.name == "n00008" && !replaced) { // the last entry of the first page
            replaced = true;
            syn.names.clear(); // another directory under the same device and file id: its names all sort below the floor
            for (std::size_t i = 1; i <= 30; ++i) {
                char name[16];
                std::snprintf(name, sizeof name, "a%05zu", i);
                syn.names.emplace_back(name);
            }
            ++birth;
        }
        return true;
    };
    WalkLimits lim;
    lim.paged_dirs = true;
    lim.max_dir_entries = 8;
    lim.max_rows = 1000;
    const auto res = walk_ordered(root, {}, lim, ops, std::chrono::steady_clock::now() + 1h, visit);
    CHECK(res.stop == Stop::complete);
    CHECK(res.restarted);
    REQUIRE(replaced);
    REQUIRE(visits.size() == 8 + 30); // the old page's eight, then every name of the new directory
    for (std::size_t i = 8; i < visits.size(); ++i) // none of the old directory's names is served after the restart
        CHECK(visits[i].starts_with(root + "/a"));
    CHECK(syn.passes == 3); // the first pass, the pass that found the stamp changed, and the restart's own
}

TEST_CASE("fs_walk_posix: a creation time is whole microseconds, and one that does not fit is unknown",
          "[fs_walk][fs_posix][birth]") {
    constexpr std::uint64_t kMax = yuzu::shared::file_search::kBirthMicrosMax;
    CHECK(birth_micros_of(1'700'000'000, 123'456'789) == 1'700'000'000'123'456ULL); // rounded down to a microsecond
    CHECK(birth_micros_of(1, 0) == 1'000'000ULL);
    CHECK(birth_micros_of(1, 999'999'999) == 1'999'999ULL);
    CHECK(birth_micros_of(0, 500) == 0);  // the epoch or earlier is the OS saying it does not know
    CHECK(birth_micros_of(-1, 0) == 0);
    CHECK(birth_micros_of(1, -1) == 0);   // a fraction that is not a count of nanoseconds
    CHECK(birth_micros_of(1, 1'000'000'000) == 0);
    constexpr std::int64_t kLastSec = static_cast<std::int64_t>(kMax / 1'000'000);
    CHECK(birth_micros_of(kLastSec, 0) == static_cast<std::uint64_t>(kLastSec) * 1'000'000);
    CHECK(birth_micros_of(kLastSec, 927'935'000) == kMax); // the last microsecond that fits
    CHECK(birth_micros_of(kLastSec, 927'936'000) == 0);    // one more does not
    CHECK(birth_micros_of(kLastSec + 1, 0) == 0); // past 56 bits: unknown, never clamped
    CHECK(birth_micros_of((std::numeric_limits<std::int64_t>::max)(), 0) == 0);
}

TEST_CASE("fs_walk_posix: every page of one unchanged directory reports the identity of the opened directory",
          "[fs_walk][fs_posix][birth]") {
    Tree t;
    make_files(t.root / "d", 20);
    const std::string dir = (t.root / "d").string();
    const PosixFs fs{std::vector<std::string>{}};
    const ListResult first = fs.list_page(dir, {}, 8, {});
    REQUIRE_FALSE(first.error);
    REQUIRE(first.truncated);
    const ListResult second = fs.list_page(dir, {names_of(first).back(), false}, 8, {}); // from the kept set
    const ListResult whole = fs.list(dir, 100);
    for (const ListResult* r : {&second, &whole}) {
        CHECK(r->dev == first.dev);
        CHECK(r->file_id == first.file_id);
        CHECK(r->birth == first.birth);
    }
#if defined(__APPLE__)
    CHECK(first.birth != 0); // macOS keeps a creation time on every volume the tests run on
#endif
    CHECK(first.birth <= yuzu::shared::file_search::kBirthMicrosMax);
}

TEST_CASE("fs_walk_posix: the search leg pages nothing: its ops carry no list_page, the generic ops do",
          "[fs_walk][fs_posix]") {
    // file_search stays off the paged mode (its limits leave paged_dirs false); a leg that never offers list_page
    // is the second lock on that, and a search leg that gained one would be paged the day a limit enabled it.
    CHECK_FALSE(search_leg().ops.list_page);
    CHECK(make_fs_ops(std::vector<std::string>{}).list_page);
}

TEST_CASE("fs_walk_posix: list_page never stats or opens a refused mount point and types it from its path",
          "[fs_walk][fs_posix]") {
    Tree t;
    make_files(t.root / "d", 6);
    REQUIRE(fs::create_directories(t.root / "d" / "n000003x"));
    const std::string mount = (t.root / "d" / "n000003x").string();
    std::vector<std::string> log;
    const auto ops = make_fs_ops(std::vector<std::string>{mount}, [&log](const std::string& p) { log.push_back(p); });
    const ListResult page = ops.list_page((t.root / "d").string(), {}, 100, {});
    REQUIRE_FALSE(page.error);
    const auto type_of = [&](const std::string& name) {
        const auto it = std::ranges::find(page.entries, name, &DirEntry::name);
        REQUIRE(it != page.entries.end());
        return it->type;
    };
    CHECK(type_of("n000003x") == Type::network_mount);
    CHECK(type_of("n000001") == Type::file);
    CHECK(std::ranges::none_of(log, [&](const std::string& p) { return p == mount || p.starts_with(mount + "/"); }));
}

TEST_CASE("fs_walk_posix: a directory replaced between two slices of a paged walk is walked again from its start (P2)",
          "[fs_walk][fs_posix]") {
    Tree t;
    make_files(t.root / "d", 30);
    const auto ops = make_fs_ops(std::vector<std::string>{});
    const std::string root = (t.root / "d").string();
    std::vector<std::string> visits;
    const OrderedVisit visit = [&](const std::string& dir, const DirEntry& e, std::uint64_t) {
        visits.push_back(walk_detail::join(dir, e.name));
        return true;
    };
    WalkLimits lim;
    lim.paged_dirs = true;
    lim.max_dir_entries = 8;
    lim.max_rows = 8; // the first slice ends after the first page

    const auto first = walk_ordered(root, {}, lim, ops, std::chrono::steady_clock::now() + 1h, visit);
    REQUIRE(first.stop == Stop::section_rows);
    REQUIRE(visits.size() == 8);
    REQUIRE(first.position.after == "n000007");
    REQUIRE(first.position.root_file_id != 0);

    // Between the slices the directory is renamed away and a new one, whose names all sort below the floor, takes its place.
    fs::rename(t.root / "d", t.root / "d_old");
    make_files(t.root / "d", 30, "a");

    visits.clear();
    lim.max_rows = 1000;
    const auto second = walk_ordered(root, first.position, lim, ops, std::chrono::steady_clock::now() + 1h, visit);
    CHECK(second.stop == Stop::complete);
    CHECK(second.restarted);
    REQUIRE(visits.size() == 30); // every name of the new directory, though all are below the stale floor
    CHECK(visits.front() == root + "/a000000");
    CHECK(visits.back() == root + "/a000029");
}

TEST_CASE("fs_walk_posix: a directory replaced between two pages of one slice is walked again from its start "
          "(real tree, a set of one page)",
          "[fs_walk][fs_posix][birth]") {
    Tree t;
    make_files(t.root / "d", 30);
    PosixFsOptions opts;
    opts.page_set_bytes = 8 * (std::string("n000000").size() + sizeof(DirEntry)); // one page: every page is a pass
    const auto fs = std::make_shared<PosixFs>(std::vector<std::string>{}, AccessLog{}, opts);
    FsOps ops;
    ops.list = [fs](const std::string& d, std::size_t cap) { return fs->list(d, cap); };
    ops.list_page = [fs](const std::string& d, const ListFloor& floor, std::size_t cap, const std::function<bool()>& stop) {
        return fs->list_page(d, floor, cap, stop);
    };
    ops.now = [] { return std::chrono::steady_clock::now(); };
    const std::string root = (t.root / "d").string();
    std::vector<std::string> visits;
    bool replaced = false;
    const OrderedVisit visit = [&](const std::string& dir, const DirEntry& e, std::uint64_t) {
        visits.push_back(walk_detail::join(dir, e.name));
        if (e.name == "n000007" && !replaced) { // the last entry of the first page
            replaced = true;
            fs::rename(t.root / "d", t.root / "d_old");
            make_files(t.root / "d", 30, "a"); // every name of the new directory sorts below the floor
        }
        return true;
    };
    WalkLimits lim;
    lim.paged_dirs = true;
    lim.max_dir_entries = 8;
    lim.max_rows = 1000;
    const auto res = walk_ordered(root, {}, lim, ops, std::chrono::steady_clock::now() + 1h, visit);
    CHECK(res.stop == Stop::complete);
    CHECK(res.restarted);
    REQUIRE(replaced);
    // the new directory is read from its start: every one of its names is visited (the old page's eight come first)
    const std::set<std::string> seen(visits.begin(), visits.end());
    for (std::size_t i = 0; i < 30; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "a%06zu", i);
        CHECK(seen.contains(root + "/" + name));
    }
    CHECK(visits.size() == 8 + 30);
}

TEST_CASE("fs_walk_posix: every page of one unchanged directory reports one identity, each page a pass of its own",
          "[fs_walk][fs_posix][birth]") {
    Tree t;
    make_files(t.root / "d", 30);
    const std::string dir = (t.root / "d").string();
    PosixFsOptions opts;
    opts.page_set_bytes = 8 * (std::string("n000000").size() + sizeof(DirEntry));
    const PosixFs fs{std::vector<std::string>{}, AccessLog{}, opts};
    std::optional<ListResult> first;
    ListFloor floor;
    std::size_t pages = 0;
    for (;; ++pages) {
        REQUIRE(pages < 20);
        const ListResult page = fs.list_page(dir, floor, 8, {});
        REQUIRE_FALSE(page.error);
        if (!first)
            first = page;
        CHECK(page.dev == first->dev);
        CHECK(page.file_id == first->file_id);
        CHECK(page.birth == first->birth);
        if (!page.truncated)
            break;
        floor = {names_of(page).back(), false};
    }
    CHECK(pages + 1 == 4); // 30 names, 8 to a page: 8, 8, 8 and 6
    CHECK(first->file_id != 0);
    CHECK(first->dev != 0);
#if defined(__APPLE__)
    CHECK(first->birth != 0);
#endif
}

namespace {
/// The size of the real-host big-directory run: YUZU_TEST_BIGDIR_ENTRIES, or 50,001 (one past the 50,000 mark the
/// paged walk is measured against). A value that is not a positive number is the default.
[[nodiscard]] std::size_t bigdir_entries() {
    constexpr std::size_t kDefault = 50001;
    const char* raw = yuzu::test::get_env("YUZU_TEST_BIGDIR_ENTRIES");
    if (raw == nullptr || *raw == '\0')
        return kDefault;
    char* end = nullptr;
    const unsigned long long n = std::strtoull(raw, &end, 10);
    return (*end == '\0' && n > 0) ? static_cast<std::size_t>(n) : kDefault;
}
} // namespace

// The real-host run: `yuzu_agent_tests "[.fs_walk_bigdir]"` on a Linux lane and a Mac host, with the size in
// YUZU_TEST_BIGDIR_ENTRIES (the #9610 and #9607 measurements read the time it reports).
TEST_CASE("fs_walk_posix: a big directory is walked completely across slices (real host)", "[.fs_walk_bigdir]") {
    const std::size_t count = bigdir_entries();
    Tree t;
    make_files(t.root / "big", count);
    const auto ops = make_fs_ops(std::vector<std::string>{});
    const std::string root = (t.root / "big").string();
    std::vector<std::string> visits;
    const OrderedVisit visit = [&](const std::string& dir, const DirEntry& e, std::uint64_t) {
        visits.push_back(walk_detail::join(dir, e.name));
        return true;
    };
    WalkLimits lim;
    lim.paged_dirs = true;
    lim.max_rows = count * 2;
    lim.max_entries = 20000;
    fsr::Position pos;
    std::size_t slices = 0;
    const auto began = std::chrono::steady_clock::now();
    for (;; ++slices) {
        REQUIRE(slices < count / lim.max_entries + 4);
        const auto res = walk_ordered(root, pos, lim, ops, std::chrono::steady_clock::now() + 10min, visit);
        if (res.stop == Stop::complete)
            break;
        REQUIRE(res.advanced);
        CHECK_FALSE(res.restarted);
        pos = res.position;
    }
    WARN(count << " entries, " << slices + 1 << " slices, "
                << std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - began).count()
                << " ms for the whole walk");
    CHECK(visits.size() == count);
    CHECK(std::set<std::string>(visits.begin(), visits.end()).size() == count); // every name once
    CHECK(std::ranges::is_sorted(visits));
}

TEST_CASE("fs_walk_posix: only_device refuses a directory on another device before one name of it is read",
          "[fs_walk][fs_posix][device]") {
    Tree t;
    make_files(t.root / "d", 3);
    const std::string dir = (t.root / "d").string();
    std::size_t reads = 0; // every readdir(3) the leg makes: the enumeration the pin must not reach
    const auto leg = [&reads](std::uint64_t only_device) {
        PosixFsOptions opts;
        opts.only_device = only_device;
        opts.read_dir = [&reads](DIR* d) {
            ++reads;
            return ::readdir(d);
        };
        return PosixFs{std::vector<std::string>{}, {}, std::move(opts)};
    };
    const std::uint64_t dev = leg(0).device_of(dir);
    REQUIRE(dev != 0);
    CHECK(leg(0).device_of((t.root / "missing").string()) == 0);

    reads = 0;
    const ListResult equal = leg(dev).list_page(dir, {}, 10, {});
    CHECK_FALSE(equal.error);
    CHECK(equal.entries.size() == 3);
    CHECK(equal.dev == dev);
    CHECK(reads > 0);

    reads = 0;
    CHECK(leg(0).list_page(dir, {}, 10, {}).entries.size() == 3); // 0 is off
    CHECK(leg(0).list(dir, 10).entries.size() == 3);

    // another device: fails closed on both listings, with no entry, no identity and not one name read
    reads = 0;
    const PosixFs pinned = leg(dev + 1);
    for (const ListResult& refused : {pinned.list_page(dir, {}, 10, {}), pinned.list(dir, 10)}) {
        CHECK(refused.error);
        CHECK(refused.cause == ListError::other_device);
        CHECK(refused.entries.empty());
        CHECK(refused.file_id == 0);
    }
    CHECK(reads == 0);
}

TEST_CASE("fs_walk_posix: a directory on a network filesystem the plan did not name is a network_mount gap",
          "[fs_walk][fs_posix][device]") {
    namespace lp = yuzu::shared::local_path;
    Tree t;
    make_files(t.root / "d", 3);
    const std::string dir = (t.root / "d").string();
    std::size_t reads = 0;
    lp::Refusal verdict = lp::Refusal::none;
    const auto leg = [&](bool judged) {
        PosixFsOptions opts;
        opts.judge_listed_fs = judged;
        opts.listed_fs_judge = [&verdict](int) { return verdict; };
        opts.read_dir = [&reads](DIR* d) {
            ++reads;
            return ::readdir(d);
        };
        return PosixFs{std::vector<std::string>{}, {}, std::move(opts)};
    };
    // A filesystem the judge accepts is listed.
    CHECK(leg(true).list_page(dir, {}, 10, {}).entries.size() == 3);

    // A network one is refused on both listings with no name read, and named as a network mount; any other refusal
    // reads as unreadable.
    reads = 0;
    verdict = lp::Refusal::network_or_device;
    const PosixFs network = leg(true);
    for (const ListResult& refused : {network.list_page(dir, {}, 10, {}), network.list(dir, 10)}) {
        CHECK(refused.error);
        CHECK(refused.cause == ListError::network_mount);
        CHECK(refused.entries.empty());
    }
    CHECK(reads == 0);
    verdict = lp::Refusal::pseudo_filesystem;
    CHECK(leg(true).list_page(dir, {}, 10, {}).cause == ListError::none);
    CHECK(leg(true).list_page(dir, {}, 10, {}).error);

    // The judge is asked only when the leg is told to judge.
    verdict = lp::Refusal::network_or_device;
    CHECK_FALSE(leg(false).list_page(dir, {}, 10, {}).error);

    // The walk records the directory as a network mount.
    const auto walked = leg(true);
    FsOps ops;
    ops.now = [] { return std::chrono::steady_clock::now(); };
    ops.list = [&walked](const std::string& d, std::size_t cap) { return walked.list(d, cap); };
    ops.list_page = [&walked](const std::string& d, const ListFloor& f, std::size_t cap, const std::function<bool()>& stop) {
        return walked.list_page(d, f, cap, stop);
    };
    WalkLimits limits;
    limits.paged_dirs = true;
    const auto result = walk_ordered(dir, {}, limits, ops, std::chrono::steady_clock::now() + 1h,
                                     [](const std::string&, const DirEntry&, std::uint64_t) { return true; });
    REQUIRE(result.gaps.size() == 1);
    CHECK(result.gaps.front().cause == fsr::GapCause::network_mount);
}

// A kept pass: the stop hook cuts a directory pass, the next call for the same directory, opened directory and floor
// continues the same stream. The synthetic reader below ignores the DIR* it is given, so the stream's position is
// `syn.at`; the test leaves it where the cut put it and never rewinds it before a continuing call.
namespace {

struct CutPass {
    Tree t;
    std::string dir;
    SyntheticDir syn{3000};
    std::vector<std::size_t> cuts; // names read when the stop hook was asked
    bool fail_read{false};         // the next readdir fails with EIO
    bool real{false};              // readdir reads the real directory, not the synthetic stream
    bool untyped_first{false};     // the first entry is one whose type cannot be learned: DT_UNKNOWN under a regular file
    struct dirent odd {};
    PosixFs fs;

    CutPass() : fs(make()) {}

    [[nodiscard]] PosixFs make() {
        make_files(t.root / "d", 0); // the real directory stays empty: its names come from the seam
        dir = (t.root / "d").string();
        PosixFsOptions opts;
        const ReadDirFn inner = syn.reader();
        opts.read_dir = [this, inner](DIR* d) -> struct dirent* {
            if (fail_read) {
                errno = EIO;
                return nullptr;
            }
            if (real)
                return ::readdir(d);
            if (untyped_first && syn.at == 0) { // "f.jar/x": the stat of it fails with ENOTDIR, not ENOENT
                ++syn.passes;
                syn.at = 1;
                std::memset(&odd, 0, sizeof odd);
                std::strncpy(odd.d_name, "f.jar/x", sizeof odd.d_name - 1);
                odd.d_type = DT_UNKNOWN;
                odd.d_ino = 1;
                return &odd;
            }
            return inner(d);
        };
        return PosixFs{std::vector<std::string>{}, {}, std::move(opts)};
    }

    // A stop hook that is true every time it is asked, and records how many names had been read.
    [[nodiscard]] std::function<bool()> always() {
        return [this] {
            cuts.push_back(syn.at);
            return true;
        };
    }
};

} // namespace

TEST_CASE("fs_walk_posix: a pass the stop hook cut is continued by the next call and equals one uninterrupted pass",
          "[fs_walk][fs_posix][kept]") {
    CutPass c;
    const auto stop = c.always();
    // The hook is asked on the first name and then every kStopPollNames names, counted over every call that
    // continues the pass: three cuts, then the end of the stream.
    for (int call = 0; call < 3; ++call) {
        const ListResult cut = c.fs.list_page(c.dir, {}, 5000, stop);
        CHECK(cut.cause == ListError::interrupted);
        CHECK(cut.entries.empty());
    }
    CHECK(c.cuts == std::vector<std::size_t>{1, 1025, 2049});
    const ListResult done = c.fs.list_page(c.dir, {}, 5000, stop);
    CHECK_FALSE(done.error);
    CHECK(c.cuts.size() == 3);   // the last call never reached another poll
    CHECK(c.syn.passes == 1);    // one stream, read once from its first name

    CutPass whole;
    const ListResult once = whole.fs.list_page(whole.dir, {}, 5000, {});
    CHECK(names_of(done) == names_of(once));
    CHECK(names_of(done).size() == 3000);
    CHECK(done.dev == once.dev);
    CHECK(done.file_id != 0);
}

TEST_CASE("fs_walk_posix: a floor change, another directory and a new identity each drop a kept pass",
          "[fs_walk][fs_posix][kept]") {
    // Each case cuts a pass at the first name, then makes the call that must NOT continue it: a new pass polls its
    // first name again (one name read), where a continued one would poll 1,024 names later.
    const auto dropped = [](const std::function<void(CutPass&, const std::function<bool()>&)>& other) {
        CutPass c;
        const auto stop = c.always();
        CHECK(c.fs.list_page(c.dir, {}, 5000, stop).cause == ListError::interrupted);
        REQUIRE(c.cuts == std::vector<std::size_t>{1});
        other(c, stop);
        c.syn.at = 0; // the stream a new pass opens starts at its first name
        CHECK(c.fs.list_page(c.dir, {}, 5000, stop).cause == ListError::interrupted);
        CHECK(c.cuts.back() == 1);
    };
    dropped([](CutPass& c, const auto&) { // the same directory above another floor
        CHECK(c.fs.list_page(c.dir, {"n00100", false}, 5000, [] { return false; }).error == false);
    });
    dropped([](CutPass& c, const auto&) { // a page of another directory
        make_files(c.t.root / "other", 2);
        CHECK_FALSE(c.fs.list_page((c.t.root / "other").string(), {}, 10, {}).error);
    });
    dropped([](CutPass& c, const auto&) { // the directory made again: another identity under the same path
        fs::rename(c.dir, c.dir + "_old");
        make_files(c.t.root / "d", 0);
    });
}

TEST_CASE("fs_walk_posix: a listing of a directory above a kept pass leaves it, and the next call for the cut directory "
          "continues it",
          "[fs_walk][fs_posix][kept]") {
    // A walk that resumes inside a directory lists every directory above it first.
    CutPass c;
    const auto stop = c.always();
    CHECK(c.fs.list_page(c.dir, {}, 5000, stop).cause == ListError::interrupted);
    REQUIRE(c.cuts == std::vector<std::size_t>{1});

    c.real = true;
    const ListResult above = c.fs.list_page(c.t.root.string(), {}, 10, {});
    c.real = false;
    CHECK_FALSE(above.error);
    CHECK(names_of(above) == std::vector<std::string>{"d"});

    CHECK(c.fs.list_page(c.dir, {}, 5000, stop).cause == ListError::interrupted);
    CHECK(c.cuts == std::vector<std::size_t>{1, 1025}); // continued: polled 1,024 names later, not at the first name
    CHECK(c.syn.passes == 1);
}

TEST_CASE("fs_walk_posix: a pass that could not type a name answers that error and is never kept, though the stop hook "
          "cut it at that name",
          "[fs_walk][fs_posix][kept]") {
    CutPass c;
    write_file(c.t.root / "d" / "f.jar", "x"); // the real directory holds a file, so "f.jar/x" is ENOTDIR
    c.untyped_first = true;
    const auto stop = c.always();
    const ListResult failed = c.fs.list_page(c.dir, {}, 5000, stop);
    CHECK(failed.error);
    CHECK(failed.cause != ListError::interrupted); // the error, not a cut page
    CHECK(c.cuts == std::vector<std::size_t>{1});

    // The next call is a new pass: it meets the name again, and polls at its first name, not 1,024 names on.
    c.syn.at = 0;
    CHECK(c.fs.list_page(c.dir, {}, 5000, stop).error);
    CHECK(c.cuts == std::vector<std::size_t>{1, 1});
    CHECK(c.syn.passes == 2);
}

TEST_CASE("fs_walk_posix: an error while a kept pass continues leaves nothing kept", "[fs_walk][fs_posix][kept]") {
    CutPass c;
    const auto stop = c.always();
    CHECK(c.fs.list_page(c.dir, {}, 5000, stop).cause == ListError::interrupted);
    c.fail_read = true;
    const ListResult failed = c.fs.list_page(c.dir, {}, 5000, stop);
    CHECK(failed.error);
    CHECK(failed.cause != ListError::interrupted);
    CHECK(failed.entries.empty());
    c.fail_read = false;
    c.syn.at = 0;
    CHECK(c.fs.list_page(c.dir, {}, 5000, stop).cause == ListError::interrupted);
    CHECK(c.cuts.back() == 1); // a new pass: polled at its first name
}

TEST_CASE("fs_walk_posix: a refused mount given with a trailing or a doubled slash is refused as the collapsed one is",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    for (const char* n : {"a", "b", "plain"}) {
        REQUIRE(fs::create_directories(t.root / n));
        write_file(t.root / n / "z.jar", "Z");
    }
    const std::string root = t.root.string();
    for (const bool doubled : {false, true}) {
        const auto spelled = [&](const char* name) { return doubled ? root + "//" + name : root + "/" + name + "/"; };
        CAPTURE(doubled);
        PosixFsOptions opts;
        opts.respelled = {spelled("b")}; // `b` is also a respelled mount, in the spelling it is refused in
        std::vector<std::string> log;
        const PosixFs fs({spelled("a"), spelled("b")}, [&log](const std::string& p) { log.push_back(p); }, opts);
        const auto touched = [&](const std::string& mount) {
            return std::ranges::any_of(
                log, [&](const std::string& p) { return p == mount || p.starts_with(mount + "/"); });
        };

        // the parent's listing types `a` a network mount with no gap, `b` as the gap other_device; neither is stat'ed
        const auto listing = fs.list(root, 100);
        REQUIRE_FALSE(listing.error);
        for (const auto& e : listing.entries) {
            CAPTURE(e.name);
            if (e.name == "a") {
                CHECK(e.type == Type::network_mount);
                CHECK_FALSE(e.gap.has_value());
            } else if (e.name == "b") {
                CHECK(e.gap == std::optional{fsr::GapCause::other_device});
            } else {
                CHECK(e.type == Type::dir);
            }
        }
        // entering either is the hop refusal, and nothing under either is opened
        CHECK(fs.list(root + "/a", 100).error);
        CHECK(fs.list(root + "/b", 100).error);
        CHECK_FALSE(fs.open_file(root + "/a/z.jar").has_value());
        CHECK_FALSE(touched(root + "/a"));
        CHECK_FALSE(touched(root + "/b"));
        // control: the plain directory lists and is recorded
        CHECK_FALSE(fs.list(root + "/plain", 100).error);
        CHECK(std::ranges::find(log, root + "/plain") != log.end());
    }
}

TEST_CASE("fs_walk_posix: a respelled entry the mount list does not name is a gap, and nothing under it is opened",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    for (const char* n : {"b", "plain"}) {
        REQUIRE(fs::create_directories(t.root / n / "inner"));
    }
    const std::string root = t.root.string();
    PosixFsOptions opts;
    opts.respelled = {root + "/b"};
    std::vector<std::string> log;
    const PosixFs fs({}, [&log](const std::string& p) { log.push_back(p); }, opts);
    const auto listing = fs.list(root, 100);
    REQUIRE_FALSE(listing.error);
    REQUIRE(listing.entries.size() == 2);
    for (const auto& e : listing.entries)
        CHECK(e.gap == (e.name == "b" ? std::optional{fsr::GapCause::other_device} : std::nullopt));
    CHECK(fs.list(root + "/b", 100).error);
    CHECK(fs.list(root + "/b/inner", 100).error);
    CHECK(std::ranges::none_of(log, [&](const std::string& p) { return p == root + "/b" || p.starts_with(root + "/b/"); }));
}

TEST_CASE("fs_walk_posix: a folded mount given with a trailing slash is the hop refusal and a network_mount gap",
          "[runtime][fs_walk][fs_posix]") {
    Tree t;
    for (const char* n : {"c", "plain"}) {
        REQUIRE(fs::create_directories(t.root / n));
        write_file(t.root / n / "z.jar", "Z");
    }
    const std::string root = t.root.string();
    PosixFsOptions opts;
    opts.folded_mounts = {root + "/c/"};
    std::vector<std::string> log;
    const PosixFs fs({}, [&log](const std::string& p) { log.push_back(p); }, opts);
    const auto listing = fs.list(root, 100);
    REQUIRE_FALSE(listing.error);
    for (const auto& e : listing.entries)
        CHECK(e.gap == (e.name == "c" ? std::optional{fsr::GapCause::network_mount} : std::nullopt));
    CHECK(fs.list(root + "/c", 100).error);
    CHECK(std::ranges::none_of(log, [&](const std::string& p) { return p == root + "/c" || p.starts_with(root + "/c/"); }));
}

#endif // !_WIN32
