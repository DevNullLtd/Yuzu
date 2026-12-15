/**
 * test_posix_secure_read.cpp -- tests for the shared no-follow directory
 * open and bounded file read primitives (agents/shared/posix_secure_read.hpp,
 * #4866). Real syscalls against a real temp tree only: no process spawn, no
 * sleeps.
 */
#if !defined(_WIN32)

#include <catch2/catch_test_macros.hpp>

#include "test_helpers.hpp"

#include <posix_dir_walk.hpp>
#include <posix_secure_read.hpp>

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <type_traits>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace yuzu::shared;
using namespace std::string_literals;

namespace {

void write_file(const fs::path& p, const std::string& body) {
    std::ofstream f(p, std::ios::binary);
    f << body;
}

} // namespace

TEST_CASE("posix_secure_read: directory opens and walks", "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "a.txt", "a");
    write_file(tmp.path / "b.txt", "b");

    auto r = open_dir_no_follow(tmp.path.string());
    REQUIRE(r.opened());
    CHECK(r.err == 0);
    CHECK(r.dir.fd() >= 0);

    std::set<std::string> seen;
    auto walk = walk_dir_capped(r.dir.get(), 100, [&](struct dirent* e) {
        seen.insert(e->d_name);
        return true;
    });
    CHECK_FALSE(walk.enumeration_error);
    CHECK(seen == std::set<std::string>{"a.txt", "b.txt"});
}

TEST_CASE("posix_secure_read: a valid child hop opens, reads through its fd and closes on scope exit",
          "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    REQUIRE(fs::create_directory(tmp.path / "child"));
    write_file(tmp.path / "child" / "f.txt", "hello");

    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());

    int child_fd = -1;
    {
        auto child = open_dir_no_follow_at(root.dir.fd(), "child");
        REQUIRE(child.opened());
        CHECK(child.err == 0);
        child_fd = child.dir.fd();
        REQUIRE(child_fd >= 0);

        auto file = read_file_no_follow_at(child_fd, "f.txt", 64);
        CHECK(file.error == ReadError::none);
        CHECK(file.data == "hello");

        // Moving the owner transfers the descriptor; the moved-from handle no longer owns it.
        ScopedDir moved{std::move(child.dir)};
        CHECK(moved.fd() == child_fd);
        CHECK(child.dir.fd() < 0);
    }
    // The only owner went out of scope, so the descriptor is closed.
    CHECK(::fcntl(child_fd, F_GETFD) == -1);
    CHECK(errno == EBADF);
}

TEST_CASE("posix_secure_read: file opens never block, follow a leaf link or adopt a controlling tty",
          "[shared][posix_secure_read]") {
    // MUTATION: dropping O_NONBLOCK hangs on a planted FIFO; dropping O_NOCTTY lets a planted
    // tty character device become the daemon's controlling terminal before the S_ISREG refusal.
    constexpr int flags = detail::kFileFlags;
    CHECK((flags & O_NOFOLLOW) == O_NOFOLLOW);
    CHECK((flags & O_NONBLOCK) == O_NONBLOCK);
    CHECK((flags & O_NOCTTY) == O_NOCTTY);
    CHECK((flags & O_CLOEXEC) == O_CLOEXEC);
    // O_RDONLY is 0, so no bit test above can see a write flag added beside it: read the access mode out.
    // MUTATION: adding O_RDWR or O_WRONLY to either set fails here.
    CHECK((flags & O_ACCMODE) == O_RDONLY);
    CHECK((detail::kDirFlags & O_ACCMODE) == O_RDONLY);
}

TEST_CASE("posix_secure_read: path forms refuse an embedded NUL and a trailing slash or dot",
          "[shared][posix_secure_read]") {
    // MUTATION: dropping is_plain_leaf_path lets "link/" follow a leaf symlink (defeating
    // O_NOFOLLOW) and lets "a\0b" silently open the prefix "a".
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    REQUIRE(fs::create_directory(tmp.path / "real"));
    write_file(tmp.path / "real" / "f.txt", "x");
    fs::create_directory_symlink(tmp.path / "real", tmp.path / "link");

    const std::string base = tmp.path.string();
    for (const std::string& bad :
         {base + "/link/", base + "/link/.", base + "/real/", base + "/real/.", base + "/real\0junk"s}) {
        INFO("path: " << bad);
        const auto d = open_dir_no_follow(bad);
        CHECK_FALSE(d.opened());
        CHECK(d.err == EINVAL);
        const auto f = read_file_no_follow(bad, 16);
        CHECK(f.error == ReadError::io);
        CHECK(f.err == EINVAL);
    }
    // The plain forms still work, and "/" alone is a legal directory path.
    CHECK(open_dir_no_follow(base + "/real").opened());
    CHECK(read_file_no_follow(base + "/real/f.txt", 16).ok());
    CHECK(open_dir_no_follow("/").opened());
}

TEST_CASE("posix_secure_read: ScopedDir is move-only and move-assign releases the old directory",
          "[shared][posix_secure_read]") {
    static_assert(!std::is_copy_constructible_v<ScopedDir>);
    static_assert(!std::is_copy_assignable_v<ScopedDir>);
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    REQUIRE(fs::create_directory(tmp.path / "a"));
    REQUIRE(fs::create_directory(tmp.path / "b"));
    auto a = open_dir_no_follow((tmp.path / "a").string());
    auto b = open_dir_no_follow((tmp.path / "b").string());
    REQUIRE(a.opened());
    REQUIRE(b.opened());
    const int a_fd = a.dir.fd();
    const int b_fd = b.dir.fd();
    a.dir = std::move(b.dir);  // closes a's old directory, takes b's
    CHECK(a.dir.fd() == b_fd);
    CHECK(b.dir.fd() < 0);
    const int closed_rc = ::fcntl(a_fd, F_GETFD);
    const int closed_errno = errno;
    CHECK(closed_rc == -1);
    CHECK(closed_errno == EBADF);
}

TEST_CASE("posix_secure_read: ScopedFile is move-only and move-assign releases the old descriptor",
          "[shared][posix_secure_read]") {
    static_assert(!std::is_copy_constructible_v<ScopedFile>);
    static_assert(!std::is_copy_assignable_v<ScopedFile>);
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "a", "a");
    write_file(tmp.path / "b", "b");
    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());
    auto a = open_file_no_follow_at(root.dir.fd(), "a");
    auto b = open_file_no_follow_at(root.dir.fd(), "b");
    REQUIRE(a.opened());
    REQUIRE(b.opened());
    const int a_fd = a.file.fd();
    const int b_fd = b.file.fd();
    a.file = std::move(b.file); // closes a's old descriptor, takes b's
    CHECK(a.file.fd() == b_fd);
    CHECK(b.file.fd() < 0);
    const int closed_rc = ::fcntl(a_fd, F_GETFD);
    const int closed_errno = errno;
    CHECK(closed_rc == -1);
    CHECK(closed_errno == EBADF);
}

TEST_CASE("posix_secure_read: symlink to directory at the leaf is refused", "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    fs::create_directory(tmp.path / "real");
    fs::create_directory_symlink(tmp.path / "real", tmp.path / "link");

    // O_DIRECTORY|O_NOFOLLOW answers ENOTDIR for a symlink leaf, not ELOOP.
    auto p = open_dir_no_follow((tmp.path / "link").string());
    CHECK_FALSE(p.opened());
    CHECK(p.err == ENOTDIR);

    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());
    auto a = open_dir_no_follow_at(root.dir.fd(), "link");
    CHECK_FALSE(a.opened());
    CHECK(a.err == ENOTDIR);
}

TEST_CASE("posix_secure_read: hop-by-hop refuses a swapped intermediate symlink",
          "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    fs::create_directories(tmp.path / "real" / "inner");
    fs::create_directory(tmp.path / "root");
    fs::create_directory_symlink(tmp.path / "real", tmp.path / "root" / "mid");

    auto root = open_dir_no_follow((tmp.path / "root").string());
    REQUIRE(root.opened());
    auto hop = open_dir_no_follow_at(root.dir.fd(), "mid");
    CHECK_FALSE(hop.opened());
    CHECK(hop.err == ENOTDIR);

    // The joined-path form follows intermediates: documented difference.
    auto joined = open_dir_no_follow((tmp.path / "root" / "mid" / "inner").string());
    CHECK(joined.opened());
}

TEST_CASE("posix_secure_read: single-component contract", "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    fs::create_directories(tmp.path / "sub" / "inner");
    write_file(tmp.path / "sub" / "inner" / "f", "x");
    write_file(tmp.path / "marker", "secret");

    auto sub = open_dir_no_follow((tmp.path / "sub").string());
    REQUIRE(sub.opened());
    const int fd = sub.dir.fd();

    for (const char* bad : {"inner/f", "..", "/etc", "", "."}) {
        INFO("name=\"" << bad << "\"");
        auto d = open_dir_no_follow_at(fd, bad);
        CHECK_FALSE(d.opened());
        CHECK(d.err == EINVAL);
        auto f = read_file_no_follow_at(fd, bad, 1024);
        CHECK(f.error == ReadError::io);
        CHECK(f.err == EINVAL);
        CHECK(f.data.empty());
    }
    auto d = open_dir_no_follow_at(fd, "sub/inner");
    CHECK(d.err == EINVAL);

    // `..` must not reach the parent: marker lives there and stays unreadable.
    auto viaDotDot = read_file_no_follow_at(fd, "../marker", 1024);
    CHECK_FALSE(viaDotDot.ok());
    CHECK(viaDotDot.err == EINVAL);
    CHECK(viaDotDot.data.empty());

    // A null name is rejected too.
    CHECK(open_dir_no_follow_at(fd, nullptr).err == EINVAL);
}

TEST_CASE("posix_secure_read: directory open errno is verbatim", "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "file", "x");

    auto missing = open_dir_no_follow((tmp.path / "nope").string());
    CHECK_FALSE(missing.opened());
    CHECK(missing.err == ENOENT);

    auto notdir = open_dir_no_follow((tmp.path / "file").string());
    CHECK_FALSE(notdir.opened());
    CHECK(notdir.err == ENOTDIR);

    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());
    CHECK(open_dir_no_follow_at(root.dir.fd(), "nope").err == ENOENT);
    CHECK(open_dir_no_follow_at(root.dir.fd(), "file").err == ENOTDIR);
}

TEST_CASE("posix_secure_read: file read and cap boundary", "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    const std::string body = "hello\0world"s;
    write_file(tmp.path / "f", body);

    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());

    auto exact = read_file_no_follow_at(root.dir.fd(), "f", body.size());
    CHECK(exact.ok());
    CHECK(exact.data == body);

    auto over = read_file_no_follow_at(root.dir.fd(), "f", body.size() - 1);
    CHECK(over.error == ReadError::oversized);
    CHECK(over.data.empty());

    auto viaPath = read_file_no_follow((tmp.path / "f").string(), body.size());
    CHECK(viaPath.ok());
    CHECK(viaPath.data == body);

    // Larger than one 8 KiB chunk: read must go to EOF across chunks.
    const std::string big(20000, 'z');
    write_file(tmp.path / "big", big);
    auto bigOk = read_file_no_follow_at(root.dir.fd(), "big", big.size());
    CHECK(bigOk.ok());
    CHECK(bigOk.data == big);
    auto bigOver = read_file_no_follow_at(root.dir.fd(), "big", big.size() - 1);
    CHECK(bigOver.error == ReadError::oversized);
    CHECK(bigOver.data.empty());

    // Read goes to EOF, never to st_size: procfs files report st_size 0.
#if defined(__linux__)
    auto proc = read_file_no_follow("/proc/version", 1 << 20);
    CHECK(proc.ok());
    CHECK_FALSE(proc.data.empty());
    CHECK(read_file_no_follow("/proc/version", 1).error == ReadError::oversized);
#endif

    auto missing = read_file_no_follow_at(root.dir.fd(), "nope", 10);
    CHECK(missing.error == ReadError::io);
    CHECK(missing.err == ENOENT);
}

TEST_CASE("posix_secure_read: non-regular and symlink leaves are refused", "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "real", "x");
    fs::create_symlink(tmp.path / "real", tmp.path / "link");
    fs::create_directory(tmp.path / "dir");
    REQUIRE(::mkfifo((tmp.path / "fifo").c_str(), 0600) == 0);

    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());
    const int fd = root.dir.fd();

    auto link = read_file_no_follow_at(fd, "link", 10);
    CHECK(link.error == ReadError::symlink_refused);
    CHECK(link.err == ELOOP);
    CHECK(read_file_no_follow((tmp.path / "link").string(), 10).error == ReadError::symlink_refused);

    // O_NONBLOCK: a FIFO with no writer must not hang the open.
    CHECK(read_file_no_follow_at(fd, "fifo", 10).error == ReadError::not_regular);
    CHECK(read_file_no_follow((tmp.path / "fifo").string(), 10).error == ReadError::not_regular);

    CHECK(read_file_no_follow_at(fd, "dir", 10).error == ReadError::not_regular);
}

TEST_CASE("posix_secure_read: unreadable file reports EACCES", "[shared][posix_secure_read]") {
    if (::geteuid() == 0) SKIP("root bypasses mode bits");
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "locked", "x");
    REQUIRE(::chmod((tmp.path / "locked").c_str(), 0) == 0);

    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());
    auto r = read_file_no_follow_at(root.dir.fd(), "locked", 10);
    CHECK(r.error == ReadError::io);
    CHECK(r.err == EACCES);
}

TEST_CASE("posix_secure_read: Leaf::follow follows a link, still refuses non-regular targets and maps a loop to io",
          "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "real", "body");
    fs::create_symlink("real", tmp.path / "link");
    fs::create_symlink("loop", tmp.path / "loop");
    fs::create_symlink("nowhere", tmp.path / "dangling");
    REQUIRE(fs::create_directory(tmp.path / "d"));
    write_file(tmp.path / "d" / "f", "in-d");
    fs::create_directory_symlink("d", tmp.path / "dlink");
    REQUIRE(::mkfifo((tmp.path / "fifo").c_str(), 0600) == 0);
    fs::create_symlink("fifo", tmp.path / "fifolink");

    const auto link = (tmp.path / "link").string();
    CHECK(read_file(link, 64, Leaf::follow).data == "body");
    CHECK(read_file(link, 64, Leaf::no_follow).error == ReadError::symlink_refused);

    const auto loop = read_file((tmp.path / "loop").string(), 64, Leaf::follow);
    CHECK(loop.error == ReadError::io);
    CHECK(loop.err == ELOOP);
    const auto dangling = read_file((tmp.path / "dangling").string(), 64, Leaf::follow);
    CHECK(dangling.error == ReadError::io);
    CHECK(dangling.err == ENOENT);
    CHECK(read_file((tmp.path / "fifolink").string(), 64, Leaf::follow).error == ReadError::not_regular);
    CHECK(read_file(link, 3, Leaf::follow).error == ReadError::oversized);
    CHECK(read_file(link + "/", 64, Leaf::follow).err == EINVAL); // plain-leaf guard holds in both modes

    auto d = open_dir((tmp.path / "dlink").string(), Leaf::follow);
    REQUIRE(d.opened());
    CHECK(read_file_at(d.dir.fd(), "f", 64, Leaf::follow).data == "in-d");
    CHECK(read_file_at(d.dir.fd(), "a/b", 64, Leaf::follow).err == EINVAL); // single-component guard holds
}

TEST_CASE("posix_secure_read: open_file_no_follow_at hands back an owned descriptor with the file's size and time",
          "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "f", "hello");

    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());

    int raw = -1;
    {
        auto f = open_file_no_follow_at(root.dir.fd(), "f");
        REQUIRE(f.opened());
        CHECK(f.error == ReadError::none);
        CHECK(f.err == 0);
        CHECK(f.size == 5);
        CHECK(f.mtime.tv_sec > 0);
        raw = f.file.fd();
        CHECK((::fcntl(raw, F_GETFD) & FD_CLOEXEC) == FD_CLOEXEC);

        // The descriptor serves ranged reads: nothing is read until the caller asks.
        char buf[8]{};
        CHECK(::pread(raw, buf, sizeof buf, 1) == 4);
        CHECK(std::string(buf, 4) == "ello");

        // Moving the owner transfers the descriptor; the moved-from handle no longer owns it.
        ScopedFile moved{std::move(f.file)};
        CHECK(moved.fd() == raw);
        CHECK(f.file.fd() < 0);
        CHECK_FALSE(f.opened());
    }
    // The only owner went out of scope, so the descriptor is closed.
    const int closed_rc = ::fcntl(raw, F_GETFD);
    const int closed_errno = errno;
    CHECK(closed_rc == -1);
    CHECK(closed_errno == EBADF);

    // A file larger than any read cap still opens: there is no cap here.
    write_file(tmp.path / "big", std::string(100000, 'z'));
    auto big = open_file_no_follow_at(root.dir.fd(), "big");
    REQUIRE(big.opened());
    CHECK(big.size == 100000);
}

TEST_CASE("posix_secure_read: open_file_no_follow_at refuses a symlink, a directory and a FIFO",
          "[shared][posix_secure_read]") {
    // MUTATION: dropping O_NOFOLLOW from the open follows the link; dropping the by-descriptor
    // S_ISREG check hands a directory or FIFO to a caller that preads it.
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "real", "x");
    fs::create_symlink(tmp.path / "real", tmp.path / "link");
    fs::create_directory(tmp.path / "dir");
    fs::create_directory_symlink(tmp.path / "dir", tmp.path / "dirlink");
    REQUIRE(::mkfifo((tmp.path / "fifo").c_str(), 0600) == 0);

    auto root = open_dir_no_follow(tmp.path.string());
    REQUIRE(root.opened());
    const int fd = root.dir.fd();

    for (const char* name : {"link", "dirlink"}) {
        INFO("name=" << name);
        const auto link = open_file_no_follow_at(fd, name);
        CHECK_FALSE(link.opened());
        CHECK(link.error == ReadError::symlink_refused);
        CHECK(link.err == ELOOP);
    }
    // O_NONBLOCK: a FIFO with no writer must not hang the open.
    const auto fifo = open_file_no_follow_at(fd, "fifo");
    CHECK_FALSE(fifo.opened());
    CHECK(fifo.error == ReadError::not_regular);
    const auto dir = open_file_no_follow_at(fd, "dir");
    CHECK_FALSE(dir.opened());
    CHECK(dir.error == ReadError::not_regular);

    const auto missing = open_file_no_follow_at(fd, "nope");
    CHECK_FALSE(missing.opened());
    CHECK(missing.error == ReadError::io);
    CHECK(missing.err == ENOENT);
}

TEST_CASE("posix_secure_read: open_file_no_follow_at keeps the single-component contract",
          "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directories(tmp.path / "sub" / "inner"));
    write_file(tmp.path / "sub" / "inner" / "f", "x");
    write_file(tmp.path / "marker", "secret");

    auto sub = open_dir_no_follow((tmp.path / "sub").string());
    REQUIRE(sub.opened());
    for (const char* bad : {"inner/f", "..", "../marker", "/etc/hosts", "", "."}) {
        INFO("name=\"" << bad << "\"");
        const auto f = open_file_no_follow_at(sub.dir.fd(), bad);
        CHECK_FALSE(f.opened());
        CHECK(f.error == ReadError::io);
        CHECK(f.err == EINVAL);
    }
    const auto null_name = open_file_no_follow_at(sub.dir.fd(), nullptr);
    CHECK_FALSE(null_name.opened());
    CHECK(null_name.err == EINVAL);
}

TEST_CASE("posix_secure_read: fdopendir failure closes its descriptor",
          "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    write_file(tmp.path / "regular", "x");
    const int raw = ::open((tmp.path / "regular").c_str(), O_RDONLY | O_CLOEXEC);
    REQUIRE(raw >= 0);

    auto result = detail::finish_dir_open(raw);
    const int state = ::fcntl(raw, F_GETFD);
    const int state_errno = errno;
    if (state != -1) ::close(raw);

    CHECK_FALSE(result.opened());
    CHECK(result.err == ENOTDIR);
    CHECK(state == -1);
    CHECK(state_errno == EBADF);
}

#endif // !_WIN32

TEST_CASE("posix_secure_read: directory_identity_no_follow names a plain directory and refuses a link at any hop",
          "[shared][posix_secure_read]") {
    yuzu::test::TempDir tmp{"yuzu_test_psr_"};
    REQUIRE(fs::create_directory(tmp.path));
    // canonical form: the temp root itself may sit behind a link (macOS /var, /tmp)
    const fs::path root = fs::canonical(tmp.path);
    REQUIRE(fs::create_directories(root / "real" / "inner"));
    fs::create_directory_symlink(root / "real", root / "alias");
    write_file(root / "file.txt", "x");

    const auto direct = directory_identity_no_follow((root / "real" / "inner").string());
    REQUIRE(direct.has_value());
    struct stat st {};
    REQUIRE(::stat((root / "real" / "inner").c_str(), &st) == 0);
    CHECK(direct->first == st.st_dev);
    CHECK(direct->second == st.st_ino);

    // a link as the leaf, as an intermediate hop, a plain file, a missing path and a relative path are all refused
    CHECK_FALSE(directory_identity_no_follow((root / "alias").string()).has_value());
    CHECK_FALSE(directory_identity_no_follow((root / "alias" / "inner").string()).has_value());
    CHECK_FALSE(directory_identity_no_follow((root / "file.txt").string()).has_value());
    CHECK_FALSE(directory_identity_no_follow((root / "missing").string()).has_value());
    CHECK_FALSE(directory_identity_no_follow("real/inner").has_value());
    // the root is a directory with an identity of its own
    CHECK(directory_identity_no_follow("/").has_value());
}
