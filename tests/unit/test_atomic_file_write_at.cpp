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
using yuzu::shared::append_at;
using yuzu::shared::create_file_exclusive_at;
using yuzu::shared::make_temp_at;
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
    SECTION("mode carry-over") {
        ops.fchmod = [](int, mode_t) {
            errno = EPERM;
            return -1;
        };
        ops.write = [](int, const void*, std::size_t) -> ssize_t {
            FAIL_CHECK("no byte is written to a temp that does not carry the mode");
            return -1;
        };
        want = WriteOutcome::permission_denied;
    }
    const Held held;
    CHECK(write_file_atomic_at(held.dir.fd(), "t", "NEW", {.fd_ops = &ops}).outcome == want);
    CHECK(held.get("t") == "ORIGINAL");
    CHECK(held.entries() == 1);
}

TEST_CASE("WriteAt: the temp of a replacement is created owner-only, that of a new file under the umask",
          "[filesystem][write_at]") {
    PosixFdOps ops;
    ops.openat = [](int d, const char* n, int f, mode_t m) {
        if ((f & O_CREAT) != 0)
            g_calls = static_cast<int>(m);
        return ::openat(d, n, f, m);
    };
    const Held held;
    REQUIRE(::chmod((held.td.path / "t").c_str(), 0644) == 0);
    CHECK(write_file_atomic_at(held.dir.fd(), "t", "NEW", {.fd_ops = &ops}).outcome == WriteOutcome::written);
    CHECK(g_calls == 0600);
    struct stat st{};
    REQUIRE(::stat((held.td.path / "t").c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0644);
    CHECK(write_file_atomic_at(held.dir.fd(), "new", "NEW", {.fd_ops = &ops}).outcome == WriteOutcome::written);
    CHECK(g_calls == 0666);
}

TEST_CASE("WriteAt: a directory flush that fails after a completed rename is a warning",
          "[filesystem][write_at]") {
    PosixFdOps ops;
    g_calls = 0;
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
    const Held held;
    const auto got = write_file_atomic_at(held.dir.fd(), "t", "NEW", {.fd_ops = &ops});
    CHECK(got.outcome == WriteOutcome::written);
    REQUIRE(got.warning.has_value());
    CHECK(got.warning->dir_fsync_failed);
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

TEST_CASE("WriteAt: append adds the separator only where the file does not end a line",
          "[filesystem][write_at]") {
    const Held held;
    const auto got = append_at(held.dir.fd(), "t", "more", true);
    CHECK(got.outcome == WriteOutcome::written);
    CHECK(got.bytes_written == 5); // the separator counts
    CHECK(got.size == 13);
    CHECK(held.get("t") == "ORIGINAL\nmore");

    held.put("t", "line\n");
    CHECK(append_at(held.dir.fd(), "t", "x", true).size == 6);
    held.put("t", "");
    CHECK(append_at(held.dir.fd(), "t", "x", true).size == 1);
    CHECK(append_at(held.dir.fd(), "t", "y", false).size == 2);
    CHECK(held.get("t") == "xy");
    CHECK(held.entries() == 1);
}

TEST_CASE("WriteAt: append refuses a link and a FIFO at the name without waiting",
          "[filesystem][write_at]") {
    const Held held;
    fs::create_symlink("t", held.td.path / "link");
    REQUIRE(::mkfifo((held.td.path / "pipe").c_str(), 0600) == 0);
    for (const bool newline : {true, false}) {
        CHECK(append_at(held.dir.fd(), "link", "x", newline).outcome == WriteOutcome::link);
        CHECK(append_at(held.dir.fd(), "pipe", "x", newline).outcome == WriteOutcome::not_regular);
        CHECK(append_at(held.dir.fd(), "absent", "x", newline).outcome == WriteOutcome::not_found);
    }
    CHECK(held.get("t") == "ORIGINAL");
}

TEST_CASE("WriteAt: an append that fails after bytes landed is partial with the count",
          "[filesystem][write_at]") {
    const Held held;
    PosixFdOps ops;
    g_calls = 0;
    ops.write = [](int fd, const void* p, std::size_t n) -> ssize_t {
        if (++g_calls > 1) {
            errno = ENOSPC;
            return -1;
        }
        return ::write(fd, p, n / 2);
    };
    const auto got = append_at(held.dir.fd(), "t", "abcd", false, {.fd_ops = &ops});
    CHECK(got.outcome == WriteOutcome::partial);
    CHECK(got.bytes_written == 2);
    CHECK(got.size == 10);
    CHECK(held.get("t") == "ORIGINALab");

    g_calls = 1; // the first write fails: nothing landed
    CHECK(append_at(held.dir.fd(), "t", "x", false, {.fd_ops = &ops}).outcome == WriteOutcome::io);
    CHECK(append_at(held.dir.fd(), "t", "x", false, {.stop_at = {}}).outcome ==
          WriteOutcome::not_committed);
    CHECK(held.get("t") == "ORIGINALab");
}

TEST_CASE("WriteAt: an exclusive create takes only a free name and leaves nothing on a failure",
          "[filesystem][write_at]") {
    const Held held;
    fs::create_symlink("elsewhere", held.td.path / "link");
    CHECK(create_file_exclusive_at(held.dir.fd(), "t", "NEW").outcome == WriteOutcome::exists);
    CHECK(create_file_exclusive_at(held.dir.fd(), "link", "NEW").outcome == WriteOutcome::exists);
    CHECK(create_file_exclusive_at(held.dir.fd(), "t", "NEW", {.create = false}).outcome ==
          WriteOutcome::exists);
    CHECK(create_file_exclusive_at(held.dir.fd(), "n", "NEW", {.create = false}).outcome ==
          WriteOutcome::not_found);
    CHECK_FALSE(fs::exists(held.td.path / "elsewhere"));
    CHECK(held.entries() == 2);
    REQUIRE(::mkfifo((held.td.path / "pipe").c_str(), 0600) == 0); // a taken name, and never waited on
    CHECK(create_file_exclusive_at(held.dir.fd(), "pipe", "NEW").outcome == WriteOutcome::exists);
    REQUIRE(fs::remove(held.td.path / "pipe"));

    PosixFdOps ops;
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
    CHECK(create_file_exclusive_at(held.dir.fd(), "n", "NEW", {.fd_ops = &ops}).outcome ==
          WriteOutcome::io);
    CHECK(create_file_exclusive_at(held.dir.fd(), "n", "NEW", {.stop_at = {}}).outcome ==
          WriteOutcome::not_committed);
    CHECK(held.entries() == 2);

    const auto made = create_file_exclusive_at(held.dir.fd(), "n", "NEW");
    CHECK(made.outcome == WriteOutcome::written);
    CHECK(made.size == 3);
    CHECK(held.get("n") == "NEW");
}

TEST_CASE("WriteAt: a temp file and directory are owner-only, and keep=false leaves nothing",
          "[filesystem][write_at]") {
    const Held held;
    for (const bool directory : {false, true}) {
        const auto got = make_temp_at(held.dir.fd(), "yuzu_test_pre-", ".suf", directory, true);
        REQUIRE(got.outcome == WriteOutcome::written);
        CHECK(got.name.starts_with("yuzu_test_pre-"));
        CHECK(got.name.ends_with(".suf"));
        struct stat st{};
        REQUIRE(::stat((held.td.path / got.name).c_str(), &st) == 0);
        CHECK(S_ISDIR(st.st_mode) == directory);
        CHECK((st.st_mode & 0777) == (directory ? 0700 : 0600));
        CHECK(make_temp_at(held.dir.fd(), "yuzu_test_pre-", "", directory, false).outcome ==
              WriteOutcome::written);
    }
    CHECK(held.entries() == 3);
    CHECK(make_temp_at(held.dir.fd(), "a/", "", false, true).outcome == WriteOutcome::invalid);
    CHECK(make_temp_at(held.dir.fd(), "", "/b", true, true).outcome == WriteOutcome::invalid);
    CHECK(make_temp_at(held.dir.fd(), "p", "", false, true, {.stop_at = {}}).outcome ==
          WriteOutcome::not_committed);
    CHECK(held.entries() == 3);
}

TEST_CASE("WriteAt: a temp that was to be removed and could not be is io", "[filesystem][write_at]") {
    PosixFdOps ops;
    g_calls = 0;
    ops.unlinkat = [](int, const char*, int flags) {
        g_calls = flags;
        errno = EPERM;
        return -1;
    };
    const Held held;
    for (const bool directory : {false, true}) {
        CHECK(make_temp_at(held.dir.fd(), "p", "", directory, false, {.fd_ops = &ops}).outcome ==
              WriteOutcome::io);
        CHECK(g_calls == (directory ? AT_REMOVEDIR : 0));
        CHECK(make_temp_at(held.dir.fd(), "p", "", directory, true, {.fd_ops = &ops}).outcome ==
              WriteOutcome::written);
    }
    CHECK(held.entries() == 5); // the target, two that could not be removed, two that were kept
}
#else
#include <fs_walk_win.hpp> // content_stamp: the stamp a replace is handed

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

#include <sddl.h>

namespace {

namespace fs = std::filesystem;
using yuzu::shared::write_file_atomic_at;
using yuzu::shared::WriteOutcome;

// One case's held directory, with the target "t" in it.
struct Held {
    yuzu::test::TempDir td{"yuzu_test_write_at_"};
    fs::path root;
    yuzu::win::NoReparseHandle dir;
    Held() {
        fs::create_directory(td.path);
        root = fs::canonical(td.path); // the opener follows no reparse point
        put("t", "ORIGINAL");
        auto opened = yuzu::win::open_dir_no_reparse(root.wstring());
        REQUIRE(opened.status == yuzu::win::NoReparseOpen::ok);
        dir = std::move(opened.file);
    }
    void put(const char* name, std::string_view bytes) const {
        std::ofstream(root / name, std::ios::binary) << bytes;
    }
    [[nodiscard]] std::string get(const char* name) const {
        std::ifstream in(root / name, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }
    [[nodiscard]] auto entries() const {
        return std::distance(fs::directory_iterator(root), fs::directory_iterator{});
    }
    [[nodiscard]] yuzu::shared::fs_read::FileStamp stamp(const char* name) const {
        const auto file = yuzu::win::open_file_no_reparse((root / name).wstring());
        const auto stamp = yuzu::shared::fs_walk::content_stamp(file.file.get());
        REQUIRE(stamp.has_value());
        return *stamp;
    }
};

// The DACL of `file` in SDDL form.
std::wstring dacl_of(const fs::path& file) {
    DWORD need = 0;
    GetFileSecurityW(file.c_str(), DACL_SECURITY_INFORMATION, nullptr, 0, &need);
    std::vector<std::byte> sd(need);
    REQUIRE(GetFileSecurityW(file.c_str(), DACL_SECURITY_INFORMATION, sd.data(), need, &need));
    wchar_t* text = nullptr;
    REQUIRE(ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd.data(), SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &text, nullptr));
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> owned(text, &LocalFree);
    return text;
}

} // namespace

TEST_CASE("WriteAt: a clean replace keeps the target's DACL and leaves no temp",
          "[filesystem][write_at]") {
    const Held held;
    PSECURITY_DESCRIPTOR raw = nullptr;
    REQUIRE(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;FA;;;OW)", SDDL_REVISION_1, &raw, nullptr));
    const std::unique_ptr<void, decltype(&LocalFree)> sd(raw, &LocalFree);
    REQUIRE(SetFileSecurityW((held.root / "t").c_str(), DACL_SECURITY_INFORMATION, sd.get()));
    const std::wstring before = dacl_of(held.root / "t");

    const auto got = write_file_atomic_at(
        held.dir.get(), "t", "NEW",
        {.expect = held.stamp("t"), .stamp = &yuzu::shared::fs_walk::content_stamp});
    CHECK(got.outcome == WriteOutcome::written);
    CHECK_FALSE(got.warning.has_value());
    CHECK(held.get("t") == "NEW");
    CHECK(held.entries() == 1);
    CHECK(dacl_of(held.root / "t") == before);
}

TEST_CASE("WriteAt: a refused write leaves the target and no temp", "[filesystem][write_at]") {
    const Held held;
    const auto expect = held.stamp("t");
    CHECK(write_file_atomic_at(held.dir.get(), "t", "NEW",
                               {.stop_at = std::chrono::steady_clock::time_point{}})
              .outcome == WriteOutcome::not_committed);
    held.put("t", "REWRITTEN");
    CHECK(write_file_atomic_at(held.dir.get(), "t", "NEW",
                               {.expect = expect, .stamp = &yuzu::shared::fs_walk::content_stamp})
              .outcome == WriteOutcome::target_changed);
    CHECK(held.get("t") == "REWRITTEN");
    CHECK(held.entries() == 1);
    CHECK(write_file_atomic_at(held.dir.get(), "absent", "NEW", {.create = false}).outcome ==
          WriteOutcome::not_found);
    fs::create_directory(held.root / "sub");
    CHECK(write_file_atomic_at(held.dir.get(), "sub", "NEW").outcome == WriteOutcome::not_regular);
    for (const char* bad : {"", ".", "..", "a/b", "a\\b", "t:stream", "trailing."})
        CHECK(write_file_atomic_at(held.dir.get(), bad, "NEW").outcome == WriteOutcome::invalid);
    CHECK(held.entries() == 2);
}

TEST_CASE("WriteAt: append, exclusive create and temp creation in a held directory",
          "[filesystem][write_at]") {
    const Held held;
    const auto appended = yuzu::shared::append_at(held.dir.get(), "t", "more", true);
    CHECK(appended.outcome == WriteOutcome::written);
    CHECK(appended.bytes_written == 5);
    CHECK(appended.size == 13);
    CHECK(held.get("t") == "ORIGINAL\nmore");
    CHECK(yuzu::shared::append_at(held.dir.get(), "absent", "x", true).outcome ==
          WriteOutcome::not_found);

    CHECK(yuzu::shared::create_file_exclusive_at(held.dir.get(), "t", "NEW").outcome ==
          WriteOutcome::exists);
    CHECK(yuzu::shared::create_file_exclusive_at(held.dir.get(), "n", "NEW", {.stop_at = {}})
              .outcome == WriteOutcome::not_committed);
    CHECK(held.entries() == 1);
    CHECK(yuzu::shared::create_file_exclusive_at(held.dir.get(), "n", "NEW").outcome ==
          WriteOutcome::written);
    CHECK(held.get("n") == "NEW");

    for (const bool directory : {false, true}) {
        const auto got = yuzu::shared::make_temp_at(held.dir.get(), "yuzu_test_pre-", ".suf", directory, true);
        REQUIRE(got.outcome == WriteOutcome::written);
        CHECK(fs::is_directory(held.root / got.name) == directory);
        CHECK(yuzu::shared::make_temp_at(held.dir.get(), "yuzu_test_pre-", "", directory, false).outcome ==
              WriteOutcome::written);
    }
    CHECK(held.entries() == 4);
}

TEST_CASE("WriteAt: a delete by handle that fails clears its guard's flag", "[filesystem][write_at]") {
    namespace nt = yuzu::win::no_reparse_detail;
    const Held held;
    const auto opened = yuzu::win::open_in_dir(
        held.dir.get(), L"t", FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nt::kFileOpen,
        nt::kFileNonDirectoryFile | nt::kFileSynchronousIoNonalert);
    REQUIRE(opened.status == yuzu::win::NoReparseOpen::ok);
    bool deleted = true;
    {
        const yuzu::shared::detail::DeleteGuard no_right(opened.file.get(), &deleted);
    }
    CHECK_FALSE(deleted);
    CHECK(held.get("t") == "ORIGINAL");
}
#endif
