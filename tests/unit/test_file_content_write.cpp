/**
 * test_file_content_write.cpp -- agent core's bounded file write (yuzu/agent/file_content_write.hpp). The bound,
 * the admission and the setup are driven with an injected writer; the worker itself over a salted temporary
 * tree (real files: the confinement of the parent directory is the property under test).
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on a detached
 * worker is the property under test (a 1 ms wait). The bounded cases share the production process-wide slot, so
 * each that blocks a worker opens its gate with a ScopeExit and waits for the slot to recover; ordering comes
 * from the gate.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - bound: running the writer on the caller's thread, or not releasing the slot, fails the blocked case.
 *  - admission: waiting for a healthy write instead of answering Busy fails the overlap case.
 *  - setup: making the setup outside contained_setup fails the throwing-setup case (the exception escapes).
 *  - worker: opening the parent by plain path fails the link-hop and refused-mount rows; dropping the whole-target
 *    mount judgement fails the mounted-leaf row; not handing on the stop point fails the passed-stop-point row.
 */
#include <catch2/catch_test_macros.hpp>

#include "test_helpers.hpp"

#include <yuzu/agent/file_content_write.hpp>

#ifdef _WIN32
#include "files_dispatcher_test_support.hpp" // create_junction
#else
#include <fs_walk_posix.hpp> // content_stamp: the stamp a replace is handed

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <new>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
namespace agent = yuzu::agent;
using agent::BoundedStatus;
using agent::FileWrite;
using agent::FileWriteOp;
using agent::FileWriteRequest;
using yuzu::shared::WriteOutcome;

namespace {

/// For writes that must complete: never the production deadline, so a slow runner cannot fail them.
constexpr std::chrono::milliseconds kPatient{30000};

// A seam function has no captures: its gate and counters are static, set at the start of the case that uses them.
std::atomic<int> g_calls{0};
std::shared_future<void> g_gate;
std::atomic<std::chrono::steady_clock::duration::rep> g_stop_at{0};

[[nodiscard]] FileWrite written(const FileWriteRequest& request, std::chrono::steady_clock::time_point stop_at) {
    g_stop_at = stop_at.time_since_epoch().count();
    FileWrite out;
    out.outcome = WriteOutcome::written;
    out.bytes_written = request.bytes.size();
    return out;
}

[[nodiscard]] FileWrite blocked(const FileWriteRequest& request, std::chrono::steady_clock::time_point stop_at) {
    ++g_calls;
    g_gate.wait();
    return written(request, stop_at);
}

/// A writer installed for one case, gated; the gate is opened and the slot recovered on the way out, so a failing
/// REQUIRE never leaves a worker wedged holding the process-wide slot.
struct BlockedWriter {
    std::promise<void> gate;
    bool open = false;
    BlockedWriter() {
        g_gate = gate.get_future().share();
        g_calls = 0;
        agent::detail::set_file_write_for_test(&blocked, true);
    }
    void release() {
        if (!open) {
            open = true;
            gate.set_value();
        }
    }
    ~BlockedWriter() {
        release();
        static_cast<void>(yuzu::test::spin_until(
            [] { return agent::write_file_content({}, kPatient).status == BoundedStatus::Completed; }));
        agent::detail::set_file_write_for_test(nullptr, false);
    }
};

[[nodiscard]] FileWrite write(std::chrono::milliseconds deadline, std::string bytes = "x") {
    FileWriteRequest request;
    request.bytes = std::move(bytes);
    return agent::write_file_content(std::move(request), deadline);
}

} // namespace

TEST_CASE("file content write: an installed writer's answer is returned, stopping at three quarters of the deadline",
          "[file_content_write]") {
    yuzu::test::ScopeExit restore{[] { agent::detail::set_file_write_for_test(nullptr, false); }};
    agent::detail::set_file_write_for_test(&written, true);
    const auto before = std::chrono::steady_clock::now();
    const FileWrite got = write(kPatient, "four");
    const auto after = std::chrono::steady_clock::now();
    CHECK(got.status == BoundedStatus::Completed);
    CHECK(got.outcome == WriteOutcome::written);
    CHECK(got.bytes_written == 4);
    const std::chrono::steady_clock::time_point stop_at{std::chrono::steady_clock::duration{g_stop_at.load()}};
    CHECK(stop_at >= before + kPatient * 3 / 4);
    CHECK(stop_at <= after + kPatient * 3 / 4);
}

TEST_CASE("file content write: a writer that never returns is TimedOut, then Abandoned without a second worker",
          "[file_content_write]") {
    BlockedWriter writer;
    CHECK(write(1ms).status == BoundedStatus::TimedOut);
    // A host that stalls past the deadline before the hand-off starts no worker: ask again until one has been
    // entered (an abandoned slot starts no second one).
    REQUIRE(yuzu::test::spin_until([] {
        if (g_calls.load() == 0)
            static_cast<void>(write(1ms));
        return g_calls.load() > 0;
    }));
    std::vector<BoundedStatus> others(12);
    {
        std::vector<std::jthread> callers;
        for (BoundedStatus& status : others)
            callers.emplace_back([&status] { status = write(kPatient).status; });
    }
    CHECK(std::ranges::count(others, BoundedStatus::Abandoned) == 12);
    CHECK(g_calls.load() == 1);
    writer.release();
    CHECK(yuzu::test::spin_until([] { return write(kPatient).status == BoundedStatus::Completed; }));
}

TEST_CASE("file content write: a second write during a healthy one is Busy at once, and every caller returns",
          "[file_content_write]") {
    BlockedWriter writer;
    std::future<BoundedStatus> first = std::async(std::launch::async, [] { return write(kPatient).status; });
    REQUIRE(yuzu::test::spin_until([] { return g_calls.load() > 0; }));
    std::vector<BoundedStatus> others(12);
    {
        std::vector<std::jthread> callers;
        for (BoundedStatus& status : others)
            callers.emplace_back([&status] { status = write(kPatient).status; });
    }
    CHECK(std::ranges::count(others, BoundedStatus::Busy) == 12);
    CHECK(g_calls.load() == 1);
    writer.release();
    CHECK(first.get() == BoundedStatus::Completed);
}

TEST_CASE("file content write: a setup that throws answers the rejected cause and starts no worker",
          "[file_content_write]") {
    yuzu::test::ScopeExit restore{[] {
        agent::detail::set_file_write_setup_for_test(nullptr);
        agent::detail::set_file_write_for_test(nullptr, false);
    }};
    g_stop_at = 0;
    agent::detail::set_file_write_for_test(&written, true);
    agent::detail::set_file_write_setup_for_test(
        [](std::chrono::steady_clock::time_point&) { throw std::bad_alloc(); });
    const FileWrite got = write(kPatient);
    CHECK(got.status == BoundedStatus::Rejected);
    CHECK(agent::bounded_cause(got.status) == "deadline_exceeded");
    CHECK(g_stop_at.load() == 0);
    agent::detail::set_file_write_setup_for_test(nullptr);
    CHECK(write(kPatient).status == BoundedStatus::Completed); // the slot was never taken
}

TEST_CASE("file content write: the deadline is 5 s plus the bytes at 4 MiB/s", "[file_content_write]") {
    CHECK(agent::file_write_deadline(0) == 5000ms);
    CHECK(agent::file_write_deadline(std::size_t{1} << 20) == 5250ms);
    CHECK(agent::file_write_deadline(std::size_t{100} << 20) == 30000ms);
}

#ifndef _WIN32

namespace {

namespace fs = std::filesystem;

/// A salted directory spelled with no link in it (the worker follows none), holding "t".
struct Tree {
    yuzu::test::TempDir td{"yuzu_test_content_write_"};
    fs::path dir;
    Tree() {
        fs::create_directory(td.path);
        dir = fs::canonical(td.path);
        std::ofstream(dir / "t", std::ios::binary) << "ORIGINAL";
    }
    [[nodiscard]] std::string at(const char* name) const { return (dir / name).string(); }
    [[nodiscard]] std::string get(const std::string& path) const {
        std::ifstream in(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }
    [[nodiscard]] auto entries() const {
        return std::distance(fs::directory_iterator(dir), fs::directory_iterator{});
    }
};

[[nodiscard]] mode_t mode_of(const std::string& path) {
    struct stat st {};
    REQUIRE(::stat(path.c_str(), &st) == 0);
    return st.st_mode & 07777;
}

[[nodiscard]] yuzu::shared::fs_read::FileStamp stamp_at(const std::string& path) {
    const yuzu::shared::ScopedFile file{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    const auto stamp = yuzu::shared::fs_walk::content_stamp(file.fd());
    REQUIRE(stamp.has_value());
    return *stamp;
}

[[nodiscard]] FileWrite run(FileWriteOp op, std::string path, std::string bytes = "new") {
    FileWriteRequest request;
    request.op = op;
    request.path = std::move(path);
    request.bytes = std::move(bytes);
    return agent::write_file_content(std::move(request), kPatient);
}

} // namespace

TEST_CASE("file content write: each op writes the stated bytes, mode and name", "[file_content_write]") {
    const Tree tree;
    REQUIRE(::chmod(tree.at("t").c_str(), 0640) == 0);

    FileWriteRequest replace;
    replace.path = tree.at("t");
    replace.bytes = "REPLACED";
    replace.expect = stamp_at(tree.at("t"));
    const FileWrite replaced = agent::write_file_content(std::move(replace), kPatient);
    CHECK(replaced.status == BoundedStatus::Completed);
    CHECK(replaced.outcome == WriteOutcome::written);
    CHECK_FALSE(replaced.warnings.has_value());
    CHECK(tree.get(tree.at("t")) == "REPLACED");
    CHECK(mode_of(tree.at("t")) == 0640);

    CHECK(run(FileWriteOp::create_exclusive, tree.at("c")).outcome == WriteOutcome::written);
    CHECK(tree.get(tree.at("c")) == "new");
    CHECK(run(FileWriteOp::create_exclusive, tree.at("c"), "other").outcome == WriteOutcome::exists);
    CHECK(tree.get(tree.at("c")) == "new");

    FileWriteRequest append;
    append.op = FileWriteOp::append;
    append.path = tree.at("c");
    append.bytes = "tail";
    append.newline = true;
    const FileWrite appended = agent::write_file_content(std::move(append), kPatient);
    CHECK(appended.outcome == WriteOutcome::written);
    CHECK(tree.get(tree.at("c")) == "new\ntail");
    CHECK(appended.bytes_written == 5);
    CHECK(appended.size == 8);

    FileWriteRequest temp;
    temp.op = FileWriteOp::make_temp_file;
    temp.path = tree.dir.string();
    temp.prefix = "yuzu_test_pre-";
    temp.suffix = ".suf";
    const FileWrite file = agent::write_file_content(temp, kPatient);
    CHECK(file.outcome == WriteOutcome::written);
    CHECK(fs::path(file.created_path).parent_path() == tree.dir);
    CHECK(fs::path(file.created_path).filename().string().starts_with("yuzu_test_pre-"));
    CHECK(file.created_path.ends_with(".suf"));
    CHECK(mode_of(file.created_path) == 0600);

    temp.op = FileWriteOp::make_temp_dir;
    temp.path.clear(); // the system temporary directory
    const FileWrite made = agent::write_file_content(std::move(temp), kPatient);
    // In the system temporary directory, outside the case's tree: removed however the case ends.
    const yuzu::test::ScopeExit remove_made{[&made] {
        std::error_code ec;
        if (!made.created_path.empty())
            fs::remove(made.created_path, ec);
    }};
    CHECK(made.outcome == WriteOutcome::written);
    REQUIRE(fs::is_directory(made.created_path));
    CHECK(mode_of(made.created_path) == 0700);
    CHECK(fs::path(made.created_path).parent_path() == fs::canonical(fs::temp_directory_path()));
}

TEST_CASE("file content write: a refused parent, a changed target and a passed stop point write nothing",
          "[file_content_write]") {
    const Tree tree;
    fs::create_directory(tree.dir / "sub");
    fs::create_directory_symlink(tree.dir / "sub", tree.dir / "hop");
    const auto before = tree.entries();
    const auto replace = [](std::string path, std::vector<std::string> refused = {}) {
        FileWriteRequest request;
        request.path = std::move(path);
        request.bytes = "REPLACED";
        request.refused_mounts = std::move(refused);
        return agent::write_file_content(std::move(request), kPatient).outcome;
    };
    CHECK(replace(tree.at("t"), {tree.dir.string()}) == WriteOutcome::mount_refused);
    CHECK(replace(tree.at("t"), {tree.at("t")}) == WriteOutcome::mount_refused); // the target itself is a mount
    CHECK(replace("/proc/yuzu_test_write") == WriteOutcome::mount_refused);
    CHECK(replace((tree.dir / "hop" / "x").string()) == WriteOutcome::link);
    CHECK(replace(tree.dir.string() + "/sub/../t") == WriteOutcome::invalid);
    CHECK(replace(tree.at("t") + "/x") == WriteOutcome::not_found); // the parent is not a directory
    CHECK(replace("relative") == WriteOutcome::invalid);

    FileWriteRequest changed;
    changed.path = tree.at("t");
    changed.bytes = "REPLACED";
    changed.expect = stamp_at(tree.at("t"));
    changed.expect->size += 1;
    CHECK(agent::write_file_content(std::move(changed), kPatient).outcome == WriteOutcome::target_changed);

    {
        yuzu::test::ScopeExit restore{[] { agent::detail::set_file_write_setup_for_test(nullptr); }};
        agent::detail::set_file_write_setup_for_test(
            [](std::chrono::steady_clock::time_point& stop_at) { stop_at = std::chrono::steady_clock::now() - 1s; });
        CHECK(replace(tree.at("t")) == WriteOutcome::not_committed);
    }
    CHECK(tree.get(tree.at("t")) == "ORIGINAL");
    CHECK(tree.entries() == before); // no temp left by any of them
    CHECK(fs::is_empty(tree.dir / "sub"));
}

#else

TEST_CASE("file content write: the Windows worker writes, and refuses a junction, a changed target and a passed "
          "stop point",
          "[file_content_write]") {
    namespace fs = std::filesystem;
    namespace support = yuzu::test::filesystem_dispatcher_support;
    yuzu::test::TempDir td{"yuzu_test_content_write_"};
    fs::create_directories(td.path / "sub");
    const fs::path dir = fs::canonical(td.path);
    std::ofstream(dir / "t", std::ios::binary) << "ORIGINAL";
    REQUIRE(support::create_junction(dir / "hop", dir / "sub"));
    const support::JunctionCleanup cleanup{dir / "hop"};
    const auto get = [](const fs::path& path) {
        std::ifstream in(path, std::ios::binary);
        return std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    };
    const auto run = [](FileWriteOp op, const std::string& path, std::string bytes = "new") {
        FileWriteRequest request;
        request.op = op;
        request.path = path;
        request.bytes = std::move(bytes);
        return agent::write_file_content(std::move(request), kPatient);
    };
    const std::string target = (dir / "t").string();

    CHECK(run(FileWriteOp::replace, (dir / "hop" / "x").string()).outcome == WriteOutcome::link);
    CHECK(run(FileWriteOp::replace, dir.string() + "\\sub\\..\\t").outcome == WriteOutcome::invalid);
    CHECK(run(FileWriteOp::replace, target + "\\x").outcome == WriteOutcome::not_found);
    CHECK(run(FileWriteOp::replace, "relative").outcome == WriteOutcome::invalid);
    CHECK(run(FileWriteOp::replace, "\\\\host\\share\\f").outcome == WriteOutcome::invalid);
    {
        // The front door spells a drive root `X:`. An account that may not create there is refused by the OS,
        // never by the spelling.
        FileWriteRequest at_root;
        at_root.op = FileWriteOp::make_temp_dir;
        at_root.path = dir.root_name().string();
        at_root.prefix = "yuzu_test_";
        at_root.keep = false;
        const FileWrite rooted = agent::write_file_content(std::move(at_root), kPatient);
        CHECK((rooted.outcome == WriteOutcome::written || rooted.outcome == WriteOutcome::permission_denied));
    }
    {
        yuzu::test::ScopeExit restore{[] { agent::detail::set_file_write_setup_for_test(nullptr); }};
        agent::detail::set_file_write_setup_for_test(
            [](std::chrono::steady_clock::time_point& stop_at) { stop_at = std::chrono::steady_clock::now() - 1s; });
        CHECK(run(FileWriteOp::replace, target).outcome == WriteOutcome::not_committed);
    }
    CHECK(get(dir / "t") == "ORIGINAL");

    CHECK(run(FileWriteOp::replace, target, "REPLACED").outcome == WriteOutcome::written);
    CHECK(run(FileWriteOp::append, target, "+").outcome == WriteOutcome::written);
    CHECK(get(dir / "t") == "REPLACED+");
    CHECK(run(FileWriteOp::create_exclusive, target).outcome == WriteOutcome::exists);
    const FileWrite made = run(FileWriteOp::make_temp_dir, dir.string());
    CHECK(made.outcome == WriteOutcome::written);
    CHECK(fs::is_directory(made.created_path));
    CHECK(std::distance(fs::directory_iterator(dir), fs::directory_iterator{}) == 4); // t, sub, hop, the temp
    CHECK(fs::is_empty(dir / "sub"));
}

#endif
