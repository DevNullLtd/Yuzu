/**
 * test_file_content_read.cpp -- agent core's bounded one-chunk file read (yuzu/agent/file_content_read.hpp)
 * over the walker's legs. The bound and the seam are driven with an injected chunk function; the OS shell is
 * driven against real small files in a salted temporary directory: ranges, end of file, the special files and
 * links it must refuse, the size limits, the macOS dataless guard and, on Windows, a junction and a directory.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and the filesystem): the deadline
 * on a detached worker is the property under test (a 1 ms wait), and the real-file cases are the OS shell's
 * own cases, the only check that the shipped open and read answer (precedent: the FIFO facts case in
 * test_fs_walk_posix.cpp). The bounded cases share the production process-wide slot, so the one that blocks a
 * worker opens its gate with a ScopeExit and waits for the slot to recover; ordering comes from the gate.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - chunk_of: returning the chunk of a call that did not complete fails the unanswered assertions.
 *  - bound: running the seam function on the caller's thread, or not releasing the slot, fails the blocked case.
 *  - request limits: opening before checking a zero or out-of-range request, or not cutting a request to 1 MiB,
 *    fails the limits case.
 *  - refusals: following a link, opening a FIFO blocking, or reading a directory or a device fails the
 *    refusal case; skipping the refused-mount check fails its row.
 *  - macOS guard: not constructing the guard on the worker thread fails the policy case (a seam function reads
 *    the thread's policy from inside the worker); reading when the guard could not be engaged fails the refusal
 *    case. That the guard is held across the OS open and the read is one scope in the worker lambda: no test
 *    here stages a dataless file, so none shows it.
 *  - Windows: following a junction at an ancestor or as the leaf, or reading a directory, fails the Windows
 *    case. The order of the attribute-only probe and the data open is NOT shown here (the refusal rule is
 *    tested in test_fs_walk_win.cpp; the order is the real-host placeholder run).
 */
#include <catch2/catch_test_macros.hpp>

#include "secret_wipe_probe.hpp"
#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <yuzu/agent/file_content_read.hpp>

#include <fs_read.hpp>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "win_junction_test_support.hpp" // yuzu::test::create_junction / JunctionCleanup

#include <fs_walk_win.hpp>
#else
#include <fs_walk_posix.hpp>
#if defined(__APPLE__)
#include <macos_dataless_off.hpp>
#endif
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace std::chrono_literals;
namespace agent = yuzu::agent;
namespace fr = yuzu::shared::fs_read;
namespace fs = std::filesystem;
using agent::BoundedStatus;
using yuzu::test::WipeProbe;

namespace {

/// For reads that must complete: never the production deadline, so a slow runner cannot fail them.
constexpr auto kPatient = 30s;
constexpr std::size_t kMiB = 1024 * 1024;

[[nodiscard]] std::string pattern(std::size_t n) {
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i)
        s[i] = static_cast<char>('a' + (i * 7 + i / 251) % 26);
    return s;
}

void write_file(const fs::path& p, const std::string& body) {
    std::ofstream f(p, std::ios::binary);
    f << body;
}

/// A salted scratch tree; `root` is canonical, so no component of it is a link or reparse point.
struct Tree {
    yuzu::test::TempDir tmp{"yuzu_test_fcr_"};
    fs::path root;

    Tree() {
        REQUIRE(fs::create_directory(tmp.path));
        root = fs::canonical(tmp.path);
    }
};

/// A path as the call takes it: the walker's form (`/` separated; `X:/...` as WTF-8 on Windows).
[[nodiscard]] std::string walk_of(const fs::path& p) {
#if defined(_WIN32)
    return yuzu::shared::fs_walk::walk_path_from_native(yuzu::shared::fs_walk::wtf8_from_utf16(p.generic_u16string()));
#else
    return p.string();
#endif
}

[[nodiscard]] agent::FileContentRead read_chunk(const fs::path& p, std::uint64_t offset, std::size_t max_bytes,
                                                const std::vector<std::string>& refused = {}) {
    return agent::read_file_content_chunk(walk_of(p), refused, offset, max_bytes, kPatient);
}

// A seam function has no captures: its gate and counter are static, set at the start of the case that uses them.
std::atomic<int> g_calls{0};
std::shared_future<void> g_gate;
std::atomic<const void*> g_last_block{nullptr}; // the block of the chunk fixed_chunk last built

[[nodiscard]] fr::Chunk fixed_chunk(const std::string&, std::uint64_t, std::size_t) {
    fr::Chunk c;
    c.status = fr::ReadStatus::ok;
    c.bytes = yuzu::shared::SecretBytes(std::string_view("seam"));
    c.eof = true;
    c.stamp = {7, 8, 4, 1, 0, 1, 0};
    g_last_block.store(c.bytes.data());
    return c;
}

[[nodiscard]] fr::Chunk blocked_chunk(const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
    ++g_calls;
    g_gate.wait();
    return fixed_chunk(path, offset, max_bytes);
}

} // namespace

TEST_CASE("file content read: an installed function's chunk is returned with status Completed", "[fs_read][file_content_read]") {
    yuzu::test::ScopeExit restore{[] { agent::detail::set_file_content_for_test(nullptr, false); }};
    agent::detail::set_file_content_for_test(&fixed_chunk, true);
    agent::FileContentRead r = agent::read_file_content_chunk("/anything", {}, 0, 16, kPatient);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.chunk.status == fr::ReadStatus::ok);
    CHECK(r.chunk.bytes == "seam");
    CHECK(agent::chunk_of(std::move(r)).bytes == "seam");

    // A call that did not complete is an unanswered chunk with nothing in it, whatever the chunk held.
    for (const BoundedStatus status : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                                       BoundedStatus::Rejected}) {
        INFO("status " << static_cast<int>(status));
        agent::FileContentRead none{status, fixed_chunk({}, 0, 0)};
        const fr::Chunk c = agent::chunk_of(std::move(none));
        CHECK(c.status == fr::ReadStatus::unanswered);
        CHECK(c.bytes.empty());
    }
}

TEST_CASE("file content read: a function that blocks past the deadline answers TimedOut, the next call Abandoned, "
          "and the slot recovers after release",
          "[fs_read][file_content_read]") {
    std::promise<void> gate;
    g_gate = gate.get_future().share();
    g_calls = 0;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit restore{[&] {
        release();
        agent::detail::set_file_content_for_test(nullptr, false);
    }};
    agent::detail::set_file_content_for_test(&blocked_chunk, true);

    CHECK(agent::read_file_content_chunk("/x", {}, 0, 16, 1ms).status == BoundedStatus::TimedOut);
    // A host that stalls past the deadline before the hand-off starts no worker: ask again until one has been
    // entered (an abandoned slot starts no second one).
    REQUIRE(yuzu::test::spin_until([] {
        if (g_calls.load() == 0)
            static_cast<void>(agent::read_file_content_chunk("/x", {}, 0, 16, 1ms));
        return g_calls.load() > 0;
    }));

    CHECK(agent::read_file_content_chunk("/x", {}, 0, 16, kPatient).status == BoundedStatus::Abandoned);
    CHECK(g_calls.load() == 1);

    release();
    CHECK(yuzu::test::spin_until(
        [] { return agent::read_file_content_chunk("/x", {}, 0, 16, kPatient).status == BoundedStatus::Completed; }));
}

TEST_CASE("file content read: the late chunk of an abandoned read is wiped on the worker that destroys it",
          "[fs_read][file_content_read]") {
    WipeProbe probe; // arms the hook of this image and of agent core's
    std::promise<void> gate;
    g_gate = gate.get_future().share();
    g_calls = 0;
    g_last_block = nullptr;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit restore{[&] {
        release();
        agent::detail::set_file_content_for_test(nullptr, false);
    }};
    agent::detail::set_file_content_for_test(&blocked_chunk, true);

    CHECK(agent::read_file_content_chunk("/x", {}, 0, 16, 1ms).status == BoundedStatus::TimedOut);
    REQUIRE(yuzu::test::spin_until([] {
        if (g_calls.load() == 0)
            static_cast<void>(agent::read_file_content_chunk("/x", {}, 0, 16, 1ms));
        return g_calls.load() > 0;
    }));
    release();
    // The chunk the worker builds after the release belongs to nobody who is waiting: the call's state destroys it.
    REQUIRE(yuzu::test::spin_until([] {
        const void* block = g_last_block.load();
        return block != nullptr && WipeProbe::wiped_once(block, 4);
    }));
}

TEST_CASE("file content read: a completed read's block is wiped when the caller's result ends",
          "[fs_read][file_content_read]") {
    WipeProbe probe;
    yuzu::test::ScopeExit restore{[] { agent::detail::set_file_content_for_test(nullptr, false); }};
    agent::detail::set_file_content_for_test(&fixed_chunk, true);
    const void* block = nullptr;
    {
        agent::FileContentRead r = agent::read_file_content_chunk("/anything", {}, 0, 16, kPatient);
        REQUIRE(r.status == BoundedStatus::Completed);
        block = r.chunk.bytes.data();
        CHECK(WipeProbe::count() == 0); // moved out of the worker's state, not copied
    }
    CHECK(WipeProbe::wiped_once(block, 4));
}

TEST_CASE("file content read: chunk_of moves the chunk of a completed call, and one that did not complete is "
          "unanswered and wipes what it held",
          "[fs_read][file_content_read]") {
    WipeProbe probe;
    {
        agent::FileContentRead r{BoundedStatus::Completed, fixed_chunk({}, 0, 0)};
        const void* moved = r.chunk.bytes.data();
        fr::Chunk c = agent::chunk_of(std::move(r));
        CHECK(c.bytes.data() == moved);
        CHECK(r.chunk.bytes.empty()); // NOLINT(bugprone-use-after-move): the moved-from state is the case
        CHECK(WipeProbe::count() == 0);
    }
    CHECK(WipeProbe::count() == 1); // one block, one wipe, at its final owner

    const void* held = nullptr;
    WipeProbe again; // a fresh log: the block below may reuse the address of the one above
    {
        agent::FileContentRead none{BoundedStatus::TimedOut, fixed_chunk({}, 0, 0)};
        held = none.chunk.bytes.data();
        const fr::Chunk c = agent::chunk_of(std::move(none));
        CHECK(c.status == fr::ReadStatus::unanswered);
        CHECK(WipeProbe::count() == 0); // `none` still holds its block
    }
    CHECK(WipeProbe::wiped_once(held, 4));
}

TEST_CASE("file content read: chunk_of gives an unanswered chunk the cause of the call that did not complete",
          "[fs_read][file_content_read]") {
    // the three causes a plugin reports (bounded_cause): a deadline or a refused call, a call in flight, an abandoned worker
    for (const auto& [status, cause] : {std::pair{BoundedStatus::TimedOut, std::string_view("deadline_exceeded")},
                                        std::pair{BoundedStatus::Rejected, std::string_view("deadline_exceeded")},
                                        std::pair{BoundedStatus::Busy, std::string_view("call_in_progress")},
                                        std::pair{BoundedStatus::Abandoned, std::string_view("abandoned_call_pending")}}) {
        agent::FileContentRead none{status, fixed_chunk({}, 0, 0)};
        const fr::Chunk c = agent::chunk_of(std::move(none));
        CHECK(c.status == fr::ReadStatus::unanswered);
        CHECK(c.cause == cause);
    }
    agent::FileContentRead done{BoundedStatus::Completed, fixed_chunk({}, 0, 0)};
    CHECK(agent::chunk_of(std::move(done)).cause.empty()); // a call that completed has no cause
}

#if !defined(_WIN32)

TEST_CASE("file content read: a regular file is read at offsets, eof only on a short read, with its own stamp",
          "[fs_read][file_content_read]") {
    Tree t;
    const std::string data = pattern(3000);
    write_file(t.root / "f.bin", data);
    const auto opened = yuzu::shared::fs_walk::PosixFs{}.open_checked((t.root / "f.bin").string());
    REQUIRE(opened.has_value());
    const auto stamp = yuzu::shared::fs_walk::content_stamp(opened->file.fd());
    REQUIRE(stamp.has_value());

    const auto at = [&](std::uint64_t offset, std::size_t max_bytes) {
        agent::FileContentRead r = read_chunk(t.root / "f.bin", offset, max_bytes);
        REQUIRE(r.status == BoundedStatus::Completed);
        REQUIRE(r.chunk.status == fr::ReadStatus::ok);
        CHECK(r.chunk.stamp == *stamp);
        return std::move(r.chunk);
    };
    const fr::Chunk head = at(0, 1000);
    CHECK(head.bytes == data.substr(0, 1000));
    CHECK_FALSE(head.eof);
    const fr::Chunk mid = at(1500, 1000);
    CHECK(mid.bytes == data.substr(1500, 1000));
    CHECK_FALSE(mid.eof);
    const fr::Chunk exact = at(2000, 1000); // exactly what is left: not a short read
    CHECK(exact.bytes == data.substr(2000));
    CHECK_FALSE(exact.eof);
    const fr::Chunk tail = at(2500, 1000);
    CHECK(tail.bytes == data.substr(2500));
    CHECK(tail.eof);
    const fr::Chunk at_end = at(3000, 1000);
    CHECK(at_end.bytes.empty());
    CHECK(at_end.eof);
    const fr::Chunk past = at(5000, 1000);
    CHECK(past.bytes.empty());
    CHECK(past.eof);
}

TEST_CASE("file content read: special files, links, a directory, a missing file and a refused mount are refused",
          "[fs_read][file_content_read]") {
    Tree t;
    write_file(t.root / "plain.txt", "plain");
    REQUIRE(fs::create_directories(t.root / "dir" / "inner"));
    write_file(t.root / "dir" / "inner" / "deep.txt", "deep");
    fs::create_symlink(t.root / "plain.txt", t.root / "link_leaf");
    fs::create_directory_symlink(t.root / "dir", t.root / "link_dir");
    REQUIRE(::mkfifo((t.root / "pipe").c_str(), 0600) == 0);

    const agent::FileContentRead control = read_chunk(t.root / "plain.txt", 0, 100);
    REQUIRE(control.status == BoundedStatus::Completed);
    CHECK(control.chunk.status == fr::ReadStatus::ok); // control: the same tree reads what it should
    CHECK(control.chunk.bytes == "plain");

    const auto status_of = [&](const fs::path& p, const std::vector<std::string>& refused = {}) {
        const agent::FileContentRead r = read_chunk(p, 0, 100, refused);
        REQUIRE(r.status == BoundedStatus::Completed); // a FIFO returns at once: it is never waited on
        CHECK(r.chunk.bytes.empty());
        return r.chunk.status;
    };
    CHECK(status_of(t.root / "pipe") == fr::ReadStatus::not_regular);
    CHECK(status_of("/dev/null") == fr::ReadStatus::not_regular);
    CHECK(status_of(t.root / "link_leaf") == fr::ReadStatus::link);
    CHECK(status_of(t.root / "link_dir" / "inner" / "deep.txt") == fr::ReadStatus::link);
    CHECK(status_of(t.root / "dir") == fr::ReadStatus::not_regular);
    CHECK(status_of(t.root / "nope.txt") == fr::ReadStatus::not_found);
    CHECK(status_of(t.root / "dir" / "inner" / "deep.txt", {(t.root / "dir" / "inner").string()}) ==
          fr::ReadStatus::mount_refused);
}

TEST_CASE("file content read: a refused mount is refused on any spelling, and \"/\" refuses everything (GOV-B1)",
          "[fs_read][file_content_read]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "dir" / "inner"));
    write_file(t.root / "dir" / "inner" / "deep.txt", "deep");
    write_file(t.root / "dir" / "outer.txt", "outer");
    const std::string mount = (t.root / "dir" / "inner").string();
    const std::string deep = (t.root / "dir" / "inner" / "deep.txt").string();
    REQUIRE(deep.find("/inner/") != std::string::npos);

    const auto status_of = [&](const std::string& path, const std::vector<std::string>& refused) {
        const agent::FileContentRead r =
            agent::read_file_content_chunk(path, refused, 0, 100, kPatient);
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.chunk.bytes.empty() == (r.chunk.status != fr::ReadStatus::ok));
        return r.chunk.status;
    };
    CHECK(status_of((t.root / "dir" / "outer.txt").string(), {mount}) == fr::ReadStatus::ok); // control
    CHECK(status_of(deep, {mount}) == fr::ReadStatus::mount_refused);
    CHECK(status_of(deep, {"/"}) == fr::ReadStatus::mount_refused);
    CHECK(status_of((t.root / "dir" / "outer.txt").string(), {"/"}) == fr::ReadStatus::mount_refused);
    CHECK(status_of(deep, {mount + "/"}) == fr::ReadStatus::mount_refused);
    std::string doubled = deep;
    doubled.insert(doubled.find("/inner/"), "/");
    CHECK(status_of(doubled, {mount}) == fr::ReadStatus::mount_refused);
    CHECK(status_of("/" + deep, {mount}) == fr::ReadStatus::mount_refused);
}

TEST_CASE("file content read: one prepared list of 10000 mounts serves 200 reads and refuses what the vector form refuses",
          "[fs_read][file_content_read]") {
    Tree t;
    REQUIRE(fs::create_directories(t.root / "dir" / "inner"));
    write_file(t.root / "dir" / "inner" / "deep.txt", "d");
    write_file(t.root / "dir" / "outer.txt", "o");
    const std::string inside = walk_of(t.root / "dir" / "inner" / "deep.txt");
    const std::string outside = walk_of(t.root / "dir" / "outer.txt");
    std::vector<std::string> mounts;
    for (int i = 0; i < 10000; ++i)
        mounts.push_back("/mnt/m" + std::to_string(i));
    mounts.push_back(walk_of(t.root / "dir" / "inner"));

    const std::size_t before = agent::detail::refused_mounts_prepared_for_test();
    const auto prepared = agent::prepare_refused_mounts(mounts);
    for (int i = 0; i < 100; ++i) {
        CHECK(agent::read_file_content_chunk(prepared, outside, 0, 16, kPatient).chunk.status == fr::ReadStatus::ok);
        CHECK(agent::read_file_content_chunk(prepared, inside, 0, 16, kPatient).chunk.status ==
              fr::ReadStatus::mount_refused);
    }
    CHECK(agent::detail::refused_mounts_prepared_for_test() - before == 1);
    CHECK(agent::read_file_content_chunk(outside, mounts, 0, 16, kPatient).chunk.status == fr::ReadStatus::ok);
    CHECK(agent::read_file_content_chunk(inside, mounts, 0, 16, kPatient).chunk.status == fr::ReadStatus::mount_refused);
    CHECK(agent::read_file_content_chunk(nullptr, outside, 0, 16, kPatient).chunk.status == fr::ReadStatus::invalid);
}

#if defined(__linux__)
TEST_CASE("file content read: a pseudo-filesystem file is refused by the opened descriptor, whatever the list says",
          "[fs_read][file_content_read]") {
    // /proc/version is a regular file, so the leg opens it; the descriptor's filesystem is what refuses the read.
    const agent::FileContentRead r = agent::read_file_content_chunk("/proc/version", {}, 0, 100, kPatient);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.chunk.status == fr::ReadStatus::mount_refused);
    CHECK(r.chunk.bytes.empty());
}
#endif

TEST_CASE("file content read: a request over 1 MiB is cut, and an empty or out-of-range request is invalid (P4)",
          "[fs_read][file_content_read]") {
    Tree t;
    write_file(t.root / "big.bin", pattern(2 * kMiB + 10));

    const agent::FileContentRead big = read_chunk(t.root / "big.bin", 0, 4 * kMiB);
    REQUIRE(big.status == BoundedStatus::Completed);
    CHECK(big.chunk.status == fr::ReadStatus::ok);
    CHECK(big.chunk.bytes.size() == kMiB);
    CHECK_FALSE(big.chunk.eof);

    constexpr auto kMax = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    for (const auto& [offset, max_bytes] : {std::pair<std::uint64_t, std::size_t>{0, 0},
                                            {kMax + 1, 1},
                                            {kMax, 1},
                                            {kMax - 3, 8},
                                            {std::numeric_limits<std::uint64_t>::max(), 16}}) {
        INFO("offset " << offset << " max_bytes " << max_bytes);
        const agent::FileContentRead r = read_chunk(t.root / "big.bin", offset, max_bytes);
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.chunk.status == fr::ReadStatus::invalid);
        CHECK(r.chunk.bytes.empty());
    }
}

#if defined(__APPLE__)

namespace {

std::atomic<int> g_policy_seen{-1};

// A seam function runs on the worker: it records the dataless policy of the thread it runs on.
[[nodiscard]] fr::Chunk policy_probe_chunk(const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
    g_policy_seen = ::getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD);
    return fixed_chunk(path, offset, max_bytes);
}

} // namespace

TEST_CASE("file content read: a seam function runs on the worker under the dataless guard, and the caller's policy is untouched",
          "[fs_read][file_content_read]") {
    yuzu::test::ScopeExit restore{[] { agent::detail::set_file_content_for_test(nullptr, false); }};
    agent::detail::set_file_content_for_test(&policy_probe_chunk, true);
    const int caller_before = ::getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD);
    g_policy_seen = -1;
    const agent::FileContentRead r = agent::read_file_content_chunk("/anything", {}, 0, 16, kPatient);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(g_policy_seen.load() == IOPOL_MATERIALIZE_DATALESS_FILES_OFF); // the worker thread's policy is OFF
    CHECK(::getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD) == caller_before);
}

TEST_CASE("file content read: the dataless guard is engaged and restored, and a read refuses when it cannot be",
          "[fs_read][file_content_read]") {
    // The guard on this host.
    const int before = ::getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD);
    {
        const yuzu::shared::DatalessMaterializationOff guard;
        CHECK(guard.engaged());
        CHECK(::getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD) ==
              IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    }
    CHECK(::getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD) == before); // restored

    // P6: a failed guard refuses the read and opens nothing.
    Tree t;
    write_file(t.root / "f.txt", "content");
    CHECK(read_chunk(t.root / "f.txt", 0, 100).chunk.bytes == "content");
    yuzu::test::ScopeExit reset{[] { agent::detail::set_dataless_guard_failure_for_test(false); }};
    agent::detail::set_dataless_guard_failure_for_test(true);
    const agent::FileContentRead refused = read_chunk(t.root / "f.txt", 0, 100);
    REQUIRE(refused.status == BoundedStatus::Completed);
    CHECK(refused.chunk.status == fr::ReadStatus::refused);
    CHECK(refused.chunk.bytes.empty());
}

#endif // __APPLE__

#else // _WIN32

TEST_CASE("file content read: a regular file is read at offsets; a junction and a directory are refused",
          "[fs_read][file_content_read]") {
    Tree t;
    const std::string data = pattern(3000);
    write_file(t.root / "f.bin", data);
    const fs::path target = t.root / "target";
    REQUIRE(fs::create_directory(target));
    write_file(target / "secret.txt", "secret");
    const fs::path link = t.root / "link";
    REQUIRE(yuzu::test::create_junction(link, target));
    yuzu::test::JunctionCleanup cleanup{link};

    const agent::FileContentRead head = read_chunk(t.root / "f.bin", 0, 1000);
    REQUIRE(head.status == BoundedStatus::Completed);
    REQUIRE(head.chunk.status == fr::ReadStatus::ok);
    CHECK(head.chunk.bytes == data.substr(0, 1000));
    CHECK_FALSE(head.chunk.eof);
    CHECK(head.chunk.stamp.size == 3000);
    const agent::FileContentRead tail = read_chunk(t.root / "f.bin", 2500, 1000);
    CHECK(tail.chunk.bytes == data.substr(2500));
    CHECK(tail.chunk.eof);
    CHECK(tail.chunk.stamp == head.chunk.stamp); // two reads of an untouched file, change time included

    // The opener folds these causes together: a reparse point at an ancestor and a directory are `refused`.
    const auto status_of = [&](const fs::path& p) {
        const agent::FileContentRead r = read_chunk(p, 0, 100);
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.chunk.bytes.empty());
        return r.chunk.status;
    };
    CHECK(status_of(link / "secret.txt") == fr::ReadStatus::refused);
    CHECK(status_of(link) == fr::ReadStatus::refused); // a junction as the leaf is a directory to the kernel
    CHECK(status_of(target) == fr::ReadStatus::refused);
    CHECK(status_of(t.root / "absent.txt") == fr::ReadStatus::not_found);
}

// The real-host run: `yuzu_agent_tests "[.fs_read_placeholder]"` on a Windows host with a cloud sync root (below).
TEST_CASE("file content read: an unhydrated cloud file is a placeholder and is not recalled",
          "[.fs_read_placeholder]") {
    // The real-host run (not run by CI): YUZU_TEST_CLOUD_PLACEHOLDER names an unhydrated file of a cloud sync
    // root, YUZU_TEST_CLOUD_HYDRATED optionally a hydrated one. The lab run reads the provider's data-fetch and
    // placeholder-fetch counters before and after this case.
    const char* placeholder = yuzu::test::get_env("YUZU_TEST_CLOUD_PLACEHOLDER");
    if (placeholder == nullptr || *placeholder == '\0')
        SKIP("YUZU_TEST_CLOUD_PLACEHOLDER is not set");
    const fs::path p{placeholder};
    const auto recall_bits = [&] {
        const DWORD a = ::GetFileAttributesW(p.c_str());
        return a == INVALID_FILE_ATTRIBUTES ? 0u
                                            : (a & (FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS |
                                                    FILE_ATTRIBUTE_OFFLINE));
    };
    REQUIRE(recall_bits() != 0); // the file really is unhydrated

    const agent::FileContentRead r = read_chunk(p, 0, 4096);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.chunk.status == fr::ReadStatus::placeholder);
    CHECK(r.chunk.bytes.empty());
    CHECK(recall_bits() != 0); // still unhydrated afterwards

    if (const char* hydrated = yuzu::test::get_env("YUZU_TEST_CLOUD_HYDRATED"); hydrated != nullptr && *hydrated != '\0') {
        const agent::FileContentRead h = read_chunk(fs::path{hydrated}, 0, 16);
        WARN("a hydrated cloud file reads as: " << fr::to_token(h.chunk.status));
    }
}

#endif // _WIN32
