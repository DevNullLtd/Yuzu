/**
 * test_mapped_file_read.cpp -- yuzu::agent::read_mapped_files (mapped_file_read.hpp).
 *
 * The injected-reader cases run on every OS over a slot of their own, so the one that blocks a
 * reader opens its gate with a ScopeExit and waits for the slot to recover. Ordering comes from
 * promises; anything an abandonable reader touches is captured BY VALUE. The real cases ask the
 * shipped reader about this process.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and this process): the deadline on a
 * detached worker is the property under test (one 200 ms wait), and the real listing of one pid is
 * what an OS leg exists to answer. No process is spawned and no host-wide listing is taken.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/mapped_file_read.hpp>

#include "bounded_run.hpp" // new_slot (agents/core/src)
#include "mapped_file_read_seam.hpp"
#include "test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#if defined(__linux__)
#include <posix_secure_read.hpp> // read_file_no_follow
#include <proc_visibility.hpp>

#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h> // _NSGetExecutablePath
#include <sys/stat.h>
#include <unistd.h>
#include <cstdlib>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::read_mapped_files;
using yuzu::agent::read_mapped_files_for_test;
namespace sh = yuzu::shared;

static_assert(yuzu::agent::kMappedFilesDeadline == 30000ms);

namespace {

sh::OpenDescriptorList listed_with_one_process() {
    sh::OpenDescriptorList list;
    list.outcome = sh::ListOutcome::listed;
    list.processes.emplace_back().pid = 7;
    return list;
}

#if defined(__linux__) || defined(__APPLE__)

/// This test binary as the listing should name it. `identity` is empty on a filesystem whose Linux
/// maps lines carry another device and inode than stat gives (overlayfs, a btrfs subvolume).
struct Executable {
    std::string path;
    std::optional<std::pair<std::uint64_t, std::uint64_t>> identity; ///< device, inode
};

Executable own_executable() {
    Executable out;
    bool comparable = true;
#if defined(__linux__)
    char path[4096] = {};
    const ssize_t length = ::readlink("/proc/self/exe", path, sizeof path - 1);
    REQUIRE(length > 0);
    out.path.assign(path, static_cast<std::size_t>(length));
    struct statfs fs{};
    REQUIRE(::statfs("/proc/self/exe", &fs) == 0);
    const auto magic = static_cast<std::uint64_t>(fs.f_type) & 0xFFFFFFFFu;
    comparable = magic != 0x794c7630u && magic != 0x9123683Eu; // overlayfs, btrfs
#else
    char raw[4096] = {};
    std::uint32_t size = sizeof raw;
    REQUIRE(::_NSGetExecutablePath(raw, &size) == 0);
    char resolved[4096] = {};
    REQUIRE(::realpath(raw, resolved) != nullptr);
    out.path = resolved;
#endif
    struct stat st{};
    REQUIRE(::stat(out.path.c_str(), &st) == 0);
    if (comparable)
        out.identity = {static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino)};
    return out;
}

std::uint32_t own_pid() { return static_cast<std::uint32_t>(::getpid()); }

#endif

} // namespace

#if defined(__linux__) || defined(__APPLE__)

TEST_CASE("a real mapped-file listing of this process holds its own executable",
          "[mapped_files][bounded_os_call][agent]") {
    const auto read = read_mapped_files(own_pid(), yuzu::agent::kMappedFilesDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    CHECK(read.list.outcome == sh::ListOutcome::listed);
    REQUIRE(read.list.processes.size() == 1); // a named pid is read alone
    const auto& process = read.list.processes[0];
    CHECK(process.pid == own_pid());
    CHECK(process.outcome == sh::ProcessOutcome::complete); // the walk ran to its end
    const Executable self = own_executable();
    const auto row = std::find_if(process.rows.begin(), process.rows.end(),
                                  [&](const auto& r) { return r.name && *r.name == self.path; });
    REQUIRE(row != process.rows.end());
    CHECK(row->kind == sh::DescriptorKind::mapped);
    if (self.identity) {
        CHECK(row->object_dev == self.identity->first);
        CHECK(row->object_id == self.identity->second);
    }
}

TEST_CASE("a mapped-file listing of a pid that cannot exist is exited",
          "[mapped_files][bounded_os_call][agent]") {
    for (const std::uint32_t pid : {0x7fffffffu, 0xffffffffu}) {
        const auto read = read_mapped_files(pid, yuzu::agent::kMappedFilesDeadline);
        REQUIRE(read.status == BoundedStatus::Completed);
        REQUIRE(read.list.processes.size() == 1);
        CHECK(read.list.processes[0].rows.empty());
        auto expected = sh::ProcessOutcome::exited;
#if defined(__linux__)
        // Where /proc may hide other accounts' processes, "no such file" says nothing about a
        // live one.
        const auto mounts = sh::read_file_no_follow("/proc/self/mountinfo", sh::kMountInfoCap);
        if (!mounts.ok() || sh::proc_visibility(mounts.data) != sh::ProcVisibility::visible)
            expected = sh::ProcessOutcome::unreadable;
#endif
        CHECK(read.list.processes[0].outcome == expected);
    }
}

#endif

TEST_CASE("a spent deadline starts no mapped-file read", "[mapped_files][bounded_os_call][agent]") {
    const auto read = read_mapped_files(std::nullopt, -5ms);
    CHECK(read.status == BoundedStatus::TimedOut);
    CHECK(read.list.outcome == sh::ListOutcome::failed);
    CHECK(read.list.processes.empty());
}

TEST_CASE("a never-returning mapped-file reader times out, then Abandoned, then recovers",
          "[mapped_files][bounded_os_call][agent]") {
    yuzu::agent::SingleFlightSlot& slot = yuzu::agent::bounded_run::new_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<sh::OpenDescriptorList()> stalled =
        [opened = gate.get_future().share(), entered, calls] {
            if (++*calls == 1)
                entered->set_value();
            opened.wait();
            return listed_with_one_process();
        };

    const auto first = read_mapped_files_for_test(slot, stalled, 200ms);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.list.processes.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    CHECK(read_mapped_files_for_test(slot, stalled, 5000ms).status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([&slot] {
        return read_mapped_files_for_test(slot, [] { return listed_with_one_process(); }, 5000ms)
                   .status == BoundedStatus::Completed;
    }));
    const auto done = read_mapped_files_for_test(slot, [] { return listed_with_one_process(); }, 5000ms);
    REQUIRE(done.list.processes.size() == 1);
    CHECK(done.list.processes[0].pid == 7);
}
