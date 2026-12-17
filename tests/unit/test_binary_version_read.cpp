/**
 * test_binary_version_read.cpp -- yuzu::agent::read_binary_version (agent-core).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so each one that
 * blocks a reader opens its gate with a ScopeExit and waits for the slot to recover. Ordering comes from
 * promises; anything an abandonable reader touches is captured BY VALUE. The real-file cases open real files
 * under a yuzu_test_ directory and run the shipped reader: the open rules (no link followed, regular files
 * only, identity) are the property under test and cannot be shown over a fake.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and the filesystem): the deadline
 * on a detached worker is the property under test (one 200 ms wait), and the open rules need a real directory
 * tree of a few small files (the committed header captures, copied once each).
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/binary_version_read.hpp>

#include "binary_header_test_util.hpp"
#include "file_search_test_support.hpp"
#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iterator>
#include <memory>
#include <string>
#include <type_traits>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <win_str.hpp>
#include <win_thread_error_mode.hpp>

#include "win_junction_test_support.hpp"
#else
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <linux_thread_caps.hpp>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BinaryVersionRead;
using yuzu::agent::BinaryVersionRequest;
using yuzu::agent::BoundedStatus;
using yuzu::agent::read_binary_version;
using yuzu::agent::read_binary_version_for_test;
using yuzu::shared::binary_version::BinaryVersionFacts;
using yuzu::shared::binary_version::Outcome;
using yuzu::shared::binary_version::VersionSource;
namespace fs = std::filesystem;

namespace {

constexpr auto kDeadline = yuzu::agent::kBinaryVersionDeadline;

BinaryVersionFacts facts_with(Outcome o) {
    BinaryVersionFacts f;
    f.outcome = o;
    return f;
}

/// The request for `file`: an absolute path on POSIX; on Windows the drive root, the directories and the leaf.
BinaryVersionRequest request_for(const fs::path& file) {
    BinaryVersionRequest r;
#ifdef _WIN32
    const auto utf8 = [](const fs::path& p) { return yuzu::win::from_wide(p.wstring().c_str()); };
    r.volume_root = utf8(file.root_path());
    std::vector<std::string> parts;
    for (const auto& piece : file.relative_path())
        parts.push_back(utf8(piece));
    r.leaf = parts.back();
    parts.pop_back();
    r.components = std::move(parts);
#else
    r.path = file.string();
#endif
    return r;
}

BinaryVersionRead read(const fs::path& file) {
    return read_binary_version(request_for(file), kDeadline);
}

void write_bytes(const fs::path& file, const std::string& bytes) {
    std::ofstream out(file, std::ios::binary);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

} // namespace

TEST_CASE("read_binary_version_for_test passes the request and the injected facts through",
          "[bounded_os_call][agent]") {
    BinaryVersionRequest request;
    request.path = "/a/b";
    request.expected_id = 9;
    const auto r = read_binary_version_for_test(request, 5000ms, [](const BinaryVersionRequest& seen) {
        BinaryVersionFacts f = facts_with(Outcome::ok);
        f.source = VersionSource::pe_fixed;
        f.version = {1, 2, 3, 4};
        f.product_name = seen.path;
        f.product_version = {static_cast<std::uint32_t>(seen.expected_id)};
        return f;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.facts.outcome == Outcome::ok);
    CHECK(r.facts.source == VersionSource::pe_fixed);
    CHECK(r.facts.version == std::vector<std::uint32_t>{1, 2, 3, 4});
    CHECK(r.facts.product_name == "/a/b");
    CHECK(r.facts.product_version == std::vector<std::uint32_t>{9});
}

TEST_CASE("a never-returning binary version reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<BinaryVersionFacts(const BinaryVersionRequest&)> stalled =
        [opened = gate.get_future().share(), entered, calls](const BinaryVersionRequest&) {
            if (++*calls == 1)
                entered->set_value();
            opened.wait();
            return BinaryVersionFacts{};
        };

    const auto first = read_binary_version_for_test({}, 200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.facts.outcome == Outcome::unreadable); // the default facts: never "declares nothing"
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_binary_version_for_test({}, 5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_binary_version_for_test({}, 5000ms,
                                            [](const BinaryVersionRequest&) { return facts_with(Outcome::ok); })
                   .status == BoundedStatus::Completed;
    }));
}

#ifdef _WIN32
TEST_CASE("a root that is neither a drive root nor a Volume GUID root answers absent",
          "[bounded_os_call][agent]") {
    for (const char* root : {"\\\\server\\share\\", "\\\\?\\C:\\", "C:", "C:\\x\\", "\\\\?\\Volume{not-a-guid}\\",
                             "\\\\?\\Volume{0f1e2d3c-1111-2222-3333-44445555aabb}", "", "/", "\\"}) {
        BinaryVersionRequest r;
        r.volume_root = root;
        r.leaf = "x.dll";
        INFO(root);
        const auto got = read_binary_version(r, kDeadline);
        REQUIRE(got.status == BoundedStatus::Completed);
        CHECK(got.facts.outcome == Outcome::absent);
    }
    BinaryVersionRequest bad_name;
    bad_name.volume_root = "C:\\";
    bad_name.leaf = "..";
    CHECK(read_binary_version(bad_name, kDeadline).facts.outcome == Outcome::absent);
    bad_name.leaf = "a";
    bad_name.components = {"ok", "a\\b"};
    CHECK(read_binary_version(bad_name, kDeadline).facts.outcome == Outcome::absent);
}
#else
TEST_CASE("a relative path, a dot component and a NUL answer absent", "[bounded_os_call][agent]") {
    for (const std::string& path : {std::string{"relative/x.bin"}, std::string{"/a/../x.bin"}, std::string{"/a/./x.bin"},
                                   std::string{"/a//x.bin"}, std::string{"/a/x\0y.bin", 10}, std::string{"/"},
                                   std::string{"/a/"}, std::string{""}}) {
        BinaryVersionRequest r;
        r.path = path;
        const auto got = read_binary_version(r, kDeadline);
        REQUIRE(got.status == BoundedStatus::Completed);
        CHECK(got.facts.outcome == Outcome::absent);
    }
}
#endif

TEST_CASE("real file: a copy of a header capture reads ok and a text file is not a binary",
          "[bounded_os_call][agent]") {
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    write_bytes(fx.root / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    write_bytes(fx.root / "notes.txt", "just some text\n");

    const auto pe = read(fx.root / "pe.dll");
    REQUIRE(pe.status == BoundedStatus::Completed);
    CHECK(pe.facts.outcome == Outcome::ok);
    CHECK(pe.facts.source == VersionSource::pe_fixed);
    CHECK(pe.facts.version == std::vector<std::uint32_t>{1, 2, 3, 4});
    CHECK(pe.facts.product_name == "Yuzu Fixture");

    const auto text = read(fx.root / "notes.txt");
    REQUIRE(text.status == BoundedStatus::Completed);
    CHECK(text.facts.outcome == Outcome::not_binary);
}

TEST_CASE("real file: a missing file is absent and a directory is refused",
          "[bounded_os_call][agent]") {
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    fs::create_directory(fx.root / "sub");
    CHECK(read(fx.root / "missing.dll").facts.outcome == Outcome::absent);
    CHECK(read(fx.root / "nodir" / "missing.dll").facts.outcome == Outcome::absent);
#ifdef _WIN32
    CHECK(read(fx.root / "sub").facts.outcome == Outcome::denied); // see the header banner: THE OPEN
#else
    CHECK(read(fx.root / "sub").facts.outcome == Outcome::not_regular);
#endif
}

#ifndef _WIN32
TEST_CASE("real file: links, a FIFO and a character device are not regular files, and a FIFO does not block",
          "[bounded_os_call][agent]") {
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    fs::create_directory(fx.root / "real");
    write_bytes(fx.root / "real" / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    fs::create_symlink(fx.root / "real" / "pe.dll", fx.root / "leaf_link.dll");
    fs::create_directory_symlink(fx.root / "real", fx.root / "dir_link");
    REQUIRE(::mkfifo((fx.root / "pipe.dll").c_str(), 0600) == 0);

    CHECK(read(fx.root / "real" / "pe.dll").facts.outcome == Outcome::ok); // the control: the same bytes
    CHECK(read(fx.root / "leaf_link.dll").facts.outcome == Outcome::not_regular);
    CHECK(read(fx.root / "dir_link" / "pe.dll").facts.outcome == Outcome::not_regular);
    const auto pipe = read(fx.root / "pipe.dll");
    REQUIRE(pipe.status == BoundedStatus::Completed); // not TimedOut: opened O_NONBLOCK
    CHECK(pipe.facts.outcome == Outcome::not_regular);
    CHECK(read("/dev/null").facts.outcome == Outcome::not_regular); // a device could block or act when read
}

TEST_CASE("real file: a file, or a directory above it, the account may not open is denied",
          "[bounded_os_call][agent]") {
    if (::geteuid() == 0) {
        WARN("denied case skipped: root opens every file");
        return;
    }
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    fs::create_directory(fx.root / "closed");
    write_bytes(fx.root / "closed" / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    write_bytes(fx.root / "mode000.dll", bhtest::load_fixture("pe_version.bin"));
    // Declared after the fixture, so the modes are restored before the fixture removes the tree.
    const yuzu::test::ScopeExit restore{[&] {
        std::error_code ec;
        fs::permissions(fx.root / "closed", fs::perms::owner_all, fs::perm_options::replace, ec);
        fs::permissions(fx.root / "mode000.dll", fs::perms::owner_read | fs::perms::owner_write,
                        fs::perm_options::replace, ec);
    }};
    fs::permissions(fx.root / "mode000.dll", fs::perms::none);
    fs::permissions(fx.root / "closed", fs::perms::none);
    CHECK(read(fx.root / "mode000.dll").facts.outcome == Outcome::denied);
    CHECK(read(fx.root / "closed" / "pe.dll").facts.outcome == Outcome::denied);
}

TEST_CASE("real file: a path of 128 components reads and one of 129 is refused as absent",
          "[bounded_os_call][agent]") {
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    // This is the POSIX count: the names after "/", being the fixture root's own components, the
    // directories below it and the leaf.
    const fs::path below_slash = fx.root.relative_path();
    const auto root_parts = static_cast<int>(std::distance(below_slash.begin(), below_slash.end()));
    REQUIRE(root_parts < 127);
    fs::path deep = fx.root;
    for (int i = 0; i < 127 - root_parts; ++i)
        deep /= "d";
    fs::create_directories(deep);
    write_bytes(deep / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    const auto at_cap = read(deep / "pe.dll");
    REQUIRE(at_cap.status == BoundedStatus::Completed);
    CHECK(at_cap.facts.outcome == Outcome::ok);

    fs::create_directory(deep / "d");
    write_bytes(deep / "d" / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    REQUIRE(fs::exists(deep / "d" / "pe.dll"));
    const auto past_cap = read(deep / "d" / "pe.dll");
    REQUIRE(past_cap.status == BoundedStatus::Completed);
    CHECK(past_cap.facts.outcome == Outcome::absent);
}

TEST_CASE("real file: an identity that does not match is changed, one that matches reads",
          "[bounded_os_call][agent]") {
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    write_bytes(fx.root / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    struct stat st {};
    REQUIRE(::stat((fx.root / "pe.dll").c_str(), &st) == 0);

    BinaryVersionRequest r = request_for(fx.root / "pe.dll");
    // widened the way the listing and the reader widen it: macOS's dev_t is signed, never sign-extended
    r.expected_dev =
        static_cast<std::uint64_t>(static_cast<std::make_unsigned_t<decltype(st.st_dev)>>(st.st_dev));
    r.expected_id = static_cast<std::uint64_t>(st.st_ino);
    CHECK(read_binary_version(r, kDeadline).facts.outcome == Outcome::ok);
    r.expected_id += 1;
    CHECK(read_binary_version(r, kDeadline).facts.outcome == Outcome::changed);
    r.expected_id -= 1;
    r.expected_dev += 1;
    CHECK(read_binary_version(r, kDeadline).facts.outcome == Outcome::changed);
}
#else
TEST_CASE("real file: the same file reads ok through its drive root and through its Volume GUID root",
          "[bounded_os_call][agent]") {
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    write_bytes(fx.root / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    BinaryVersionRequest by_drive = request_for(fx.root / "pe.dll");
    const auto drive = read_binary_version(by_drive, kDeadline);
    REQUIRE(drive.status == BoundedStatus::Completed);
    CHECK(drive.facts.outcome == Outcome::ok);
    CHECK(drive.facts.version == std::vector<std::uint32_t>{1, 2, 3, 4});

    wchar_t guid[64] = {};
    REQUIRE(GetVolumeNameForVolumeMountPointW(fx.root.root_path().wstring().c_str(), guid, 64) != 0);
    BinaryVersionRequest by_guid = by_drive;
    by_guid.volume_root = yuzu::win::from_wide(guid);
    const auto viaguid = read_binary_version(by_guid, kDeadline);
    REQUIRE(viaguid.status == BoundedStatus::Completed);
    CHECK(viaguid.facts.outcome == Outcome::ok);
    CHECK(viaguid.facts.version == std::vector<std::uint32_t>{1, 2, 3, 4});
}

TEST_CASE("real file: a directory is denied, a reparse-point leaf and a junction ancestor are not regular files",
          "[bounded_os_call][agent]") {
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    fs::create_directory(fx.root / "real");
    write_bytes(fx.root / "real" / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    REQUIRE(yuzu::test::create_junction(fx.root / "junc", fx.root / "real"));
    std::error_code ec;
    fs::create_symlink(fx.root / "real" / "pe.dll", fx.root / "leaf_link.dll", ec); // may need a privilege
    CHECK(read(fx.root / "real").facts.outcome == Outcome::denied);
    CHECK(read(fx.root / "junc" / "pe.dll").facts.outcome == Outcome::not_regular);
    if (ec)
        WARN("symlink-leaf case skipped: the account cannot create a symbolic link");
    else
        CHECK(read(fx.root / "leaf_link.dll").facts.outcome == Outcome::not_regular);
}

TEST_CASE("real file: 127 directories below the root are walked and 128 are refused as absent",
          "[bounded_os_call][agent]") {
    // A junction hop is refused as not_regular only when the cap lets the walk reach it, so the two answers
    // differ across the boundary without a deep tree: the padding past the junction is never opened.
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    fs::create_directory(fx.root / "real");
    REQUIRE(yuzu::test::create_junction(fx.root / "junc", fx.root / "real"));
    BinaryVersionRequest r = request_for(fx.root / "junc" / "x.dll");
    REQUIRE(r.components.size() < 127);
    r.components.resize(127, "d");
    CHECK(read_binary_version(r, kDeadline).facts.outcome == Outcome::not_regular);
    r.components.push_back("d");
    CHECK(read_binary_version(r, kDeadline).facts.outcome == Outcome::absent);
}

TEST_CASE("real file: an expected file id that does not match is changed", "[bounded_os_call][agent]") {
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    write_bytes(fx.root / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    BinaryVersionRequest r = request_for(fx.root / "pe.dll");
    r.expected_id = 1; // no real file has this index
    CHECK(read_binary_version(r, kDeadline).facts.outcome == Outcome::changed);
}

TEST_CASE("real file: the calling thread's cloud-files view and error mode are unchanged after a call",
          "[bounded_os_call][agent]") {
    using QueryModeFn = CHAR(NTAPI*)();
    const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    REQUIRE(ntdll != nullptr);
    const auto query_mode = reinterpret_cast<QueryModeFn>(
        reinterpret_cast<void*>(::GetProcAddress(ntdll, "RtlQueryThreadPlaceholderCompatibilityMode")));
    REQUIRE(query_mode != nullptr);
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    write_bytes(fx.root / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    const yuzu::win::ThreadErrorModeGuard mode{0}; // a known starting mode, restored on every exit
    const CHAR view_before = query_mode();
    REQUIRE(read(fx.root / "pe.dll").facts.outcome == Outcome::ok);
    CHECK(::GetThreadErrorMode() == 0); // the mode set above, not the one the thread started with
    CHECK(query_mode() == view_before);
}
#endif

#if defined(__linux__)
TEST_CASE("real file: the calling thread's effective capability set is unchanged after a call",
          "[bounded_os_call][agent]") {
    using yuzu::shared::thread_caps::detail::read_caps;
    const yuzu::file_search_test::Fixture fx{"yuzu_test_binver_"};
    write_bytes(fx.root / "pe.dll", bhtest::load_fixture("pe_version.bin"));
    const auto before = read_caps();
    REQUIRE(before.has_value());
    REQUIRE(read(fx.root / "pe.dll").facts.outcome == Outcome::ok);
    const auto after = read_caps();
    REQUIRE(after.has_value());
    CHECK(after->effective.word[0] == before->effective.word[0]);
    CHECK(after->effective.word[1] == before->effective.word[1]);
}
#endif
