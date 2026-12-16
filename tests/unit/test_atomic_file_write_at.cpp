// Writes relative to a held parent directory (agents/shared/atomic_file_write.hpp): what each failure,
// the stop point and the expected stamp leave behind. The syscalls and the clock are injected.
#include <catch2/catch_test_macros.hpp>

#include "test_helpers.hpp"

#include <atomic_file_write.hpp>

#ifndef _WIN32
#include <fs_walk_posix.hpp> // content_stamp: the stamp a replace is handed

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;
using yuzu::shared::PosixFdOps;
using yuzu::shared::write_file_atomic_at;
using yuzu::shared::WriteOutcome;

// One case's held directory, with the target "t" in it.
struct Held {
    yuzu::test::TempDir td{"yuzu_test_write_at_"};
    yuzu::shared::ScopedFile dir;
    Held() {
        fs::create_directory(td.path);
        put("t", "ORIGINAL");
        dir = yuzu::shared::ScopedFile(::open(td.path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        REQUIRE(dir.valid());
    }
    void put(const char* name, std::string_view bytes) const {
        std::ofstream(td.path / name, std::ios::binary) << bytes;
    }
    [[nodiscard]] std::string get(const char* name) const {
        std::ifstream in(td.path / name, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }
    [[nodiscard]] auto entries() const {
        return std::distance(fs::directory_iterator(td.path), fs::directory_iterator{});
    }
    [[nodiscard]] yuzu::shared::fs_read::FileStamp stamp(const char* name) const {
        const yuzu::shared::ScopedFile file(::open((td.path / name).c_str(), O_RDONLY | O_CLOEXEC));
        const auto stamp = yuzu::shared::fs_walk::content_stamp(file.fd());
        REQUIRE(stamp.has_value());
        return *stamp;
    }
};

const auto kStopAt = std::chrono::steady_clock::time_point{} + std::chrono::hours(1);
int g_calls = 0;
int g_stop_on_call = 0;
std::string g_target;

// The clock reaches the stop point on the g_stop_on_call-th read of it.
PosixFdOps stopping_ops(int call) {
    g_calls = 0;
    g_stop_on_call = call;
    PosixFdOps ops;
    ops.now = [] {
        return ++g_calls >= g_stop_on_call ? kStopAt : kStopAt - std::chrono::hours(1);
    };
    return ops;
}

} // namespace

TEST_CASE("WriteAt: a clean replace writes the bytes, carries the mode and leaves no temp",
          "[filesystem][write_at]") {
    const Held held;
    REQUIRE(::chmod((held.td.path / "t").c_str(), 0600) == 0);
    const auto got = write_file_atomic_at(held.dir.fd(), "t", "NEW", {.expect = held.stamp("t")});
    CHECK(got.outcome == WriteOutcome::written);
    CHECK(got.bytes_written == 3);
    CHECK(got.size == 3);
    CHECK_FALSE(got.warning.has_value());
    CHECK(held.get("t") == "NEW");
    CHECK(held.entries() == 1);
    struct stat st{};
    REQUIRE(::stat((held.td.path / "t").c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
}

TEST_CASE("WriteAt: a failure before or at the rename keeps the old file and leaves no temp",
          "[filesystem][write_at]") {
    PosixFdOps ops;
    WriteOutcome want = WriteOutcome::io;
    SECTION("stamp check") {
        ops.fstatat = [](int, const char*, struct stat*, int) {
            errno = EIO;
            return -1;
        };
    }
    SECTION("temp create") {
        ops.openat = [](int, const char*, int, mode_t) {
            errno = EACCES;
            return -1;
        };
        want = WriteOutcome::permission_denied;
    }
    SECTION("write") {
        ops.write = [](int, const void*, std::size_t) -> ssize_t {
            errno = ENOSPC;
            return -1;
        };
    }
    SECTION("flush") {
        ops.fsync = [](int) {
            errno = EIO;
            return -1;
        };
    }
    SECTION("close") {
        ops.close = [](int fd) {
            ::close(fd);
            errno = EIO;
            return -1;
        };
    }
    SECTION("rename") {
        ops.renameat = [](int, const char*, int, const char*) {
            errno = EPERM;
            return -1;
        };
        want = WriteOutcome::permission_denied;
    }
    const Held held;
    CHECK(write_file_atomic_at(held.dir.fd(), "t", "NEW", {.fd_ops = &ops}).outcome == want);
    CHECK(held.get("t") == "ORIGINAL");
    CHECK(held.entries() == 1);
}

TEST_CASE("WriteAt: a hardening failure around a completed rename is a warning",
          "[filesystem][write_at]") {
    PosixFdOps ops;
    g_calls = 0;
    bool mode = false;
    SECTION("directory re-open") {
        ops.openat = [](int d, const char* n, int f, mode_t m) {
            if (std::string_view{n} == ".") {
                errno = EACCES;
                return -1;
            }
            return ::openat(d, n, f, m);
        };
    }
    SECTION("directory flush") {
        ops.fsync = [](int fd) { return ++g_calls == 2 ? (errno = EIO, -1) : ::fsync(fd); };
    }
    SECTION("directory close") {
        ops.close = [](int fd) {
            const int rc = ::close(fd);
            return ++g_calls == 2 ? (errno = EIO, -1) : rc;
        };
    }
    SECTION("mode carry-over") {
        ops.fchmod = [](int, mode_t) {
            errno = EPERM;
            return -1;
        };
        mode = true;
    }
    const Held held;
    const auto got = write_file_atomic_at(held.dir.fd(), "t", "NEW", {.fd_ops = &ops});
    CHECK(got.outcome == WriteOutcome::written);
    REQUIRE(got.warning.has_value());
    CHECK(got.warning->mode_reassert_failed == mode);
    CHECK(got.warning->dir_fsync_failed == !mode);
    CHECK(held.get("t") == "NEW");
    CHECK(held.entries() == 1);
}

TEST_CASE("WriteAt: nothing is written or renamed at or after the stop point",
          "[filesystem][write_at]") {
    const Held held;
    const std::string bytes(3U << 20, 'x'); // three chunks
    // Reads of the clock: before the temp, before each chunk, before the rename.
    for (const int call : {1, 2, 3, 5}) {
        const PosixFdOps ops = stopping_ops(call);
        CHECK(write_file_atomic_at(held.dir.fd(), "t", bytes, {.stop_at = kStopAt, .fd_ops = &ops})
                  .outcome == WriteOutcome::not_committed);
        CHECK(held.get("t") == "ORIGINAL");
        CHECK(held.entries() == 1);
    }
}

TEST_CASE("WriteAt: a target that is not the file the caller read is not replaced",
          "[filesystem][write_at]") {
    const Held held;
    const auto expect = held.stamp("t");

    SECTION("changed before the temp") {
        held.put("t", "REWRITTEN");
        CHECK(write_file_atomic_at(held.dir.fd(), "t", "NEW", {.expect = expect}).outcome ==
              WriteOutcome::target_changed);
        CHECK(held.get("t") == "REWRITTEN");
    }
    SECTION("changed between the temp and the rename") {
        g_target = (held.td.path / "t").string();
        PosixFdOps ops;
        ops.fsync = [](int fd) {
            std::ofstream(g_target, std::ios::binary) << "REWRITTEN";
            return ::fsync(fd);
        };
        CHECK(write_file_atomic_at(held.dir.fd(), "t", "NEW", {.expect = expect, .fd_ops = &ops})
                  .outcome == WriteOutcome::target_changed);
        CHECK(held.get("t") == "REWRITTEN");
    }
    SECTION("gone") {
        fs::remove(held.td.path / "t");
        CHECK(write_file_atomic_at(held.dir.fd(), "t", "NEW", {.expect = expect}).outcome ==
              WriteOutcome::target_changed);
        CHECK(held.entries() == 0);
        return;
    }
    CHECK(held.entries() == 1);
}

TEST_CASE("WriteAt: the leaf decides what a write without an expected stamp does",
          "[filesystem][write_at]") {
    const Held held;
    const auto write = [&held](const std::string& leaf, bool create = true) {
        return write_file_atomic_at(held.dir.fd(), leaf, "NEW", {.create = create}).outcome;
    };
    CHECK(write("absent", false) == WriteOutcome::not_found);
    CHECK(held.entries() == 1);
    CHECK(write("absent") == WriteOutcome::written);
    CHECK(held.get("absent") == "NEW");

    fs::create_symlink("t", held.td.path / "link");
    fs::create_directory(held.td.path / "sub");
    CHECK(write("link") == WriteOutcome::link);
    CHECK(write("sub") == WriteOutcome::not_regular);
    for (const char* bad : {"", ".", "..", "a/b"})
        CHECK(write(bad) == WriteOutcome::invalid);
    CHECK(held.get("t") == "ORIGINAL");
    CHECK(held.entries() == 4);
}
#endif
