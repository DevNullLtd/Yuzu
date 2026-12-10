/**
 * test_process_detail_read.cpp -- yuzu::agent::read_process_details (process_detail_read.hpp).
 *
 * The injected-reader cases drive the same run_bounded_read<ProcessDetailRead> helper on a slot of
 * their own, so none of them touches the production slot. The last two read this host's real
 * process list.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and the host's process
 * table): the deadline on a detached worker is a property under test (one 200 ms wait, as in
 * test_win_session_task.cpp), and no fixture stands in for the OS calls of the real listing, or for
 * the count of this process's own open descriptors (three listings).
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/process_detail_read.hpp>
#include <yuzu/agent/scoped_fd.hpp>

#include "test_helpers.hpp"
#include "win_bounded_run.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>

#ifdef _WIN32
#include <process.h> // _getpid
#else
#include <fcntl.h>
#include <unistd.h>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::kProcessDetailDeadline;
using yuzu::agent::ProcessDetailRead;
using yuzu::agent::read_process_details;
using yuzu::agent::SingleFlightSlot;
using yuzu::agent::win::detail::run_bounded_read;
namespace sh = yuzu::shared;

namespace {

[[maybe_unused]] constexpr sh::ProcArch kBuildArch =
#if defined(__aarch64__) || defined(_M_ARM64)
    sh::ProcArch::arm64;
#elif defined(__x86_64__) || defined(_M_X64)
    sh::ProcArch::x64;
#else
    sh::ProcArch::unknown;
#endif

std::uint32_t own_pid() {
#ifdef _WIN32
    return static_cast<std::uint32_t>(::_getpid());
#else
    return static_cast<std::uint32_t>(::getpid());
#endif
}

/// This process's row of a real listing.
sh::ProcessDetail own_row(const ProcessDetailRead& read) {
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.listed);
    const auto self = std::find_if(read.list.rows.begin(), read.list.rows.end(),
                                   [](const sh::ProcessDetail& r) { return r.pid == own_pid(); });
    REQUIRE(self != read.list.rows.end());
    return *self;
}

} // namespace

TEST_CASE("a default ProcessDetailRead is not a listing",
          "[process_detail][bounded_os_call][agent]") {
    const ProcessDetailRead read;
    CHECK(read.status != BoundedStatus::Completed);
    CHECK_FALSE(read.list.listed);
    CHECK(read.list.rows.empty());
}

TEST_CASE("a listing that never returns times out, then Abandoned, then the slot recovers",
          "[process_detail][bounded_os_call][agent]") {
    static SingleFlightSlot& slot = yuzu::agent::win::detail::new_slot();
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave the worker wedged.
    yuzu::test::ScopeExit opener{release};
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto stalled = [opened = gate.get_future().share(), calls] {
        ++*calls;
        opened.wait();
        return ProcessDetailRead{};
    };

    const auto first = run_bounded_read<ProcessDetailRead>(slot, 200ms, "test", stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK_FALSE(first.list.listed);
    CHECK(first.list.rows.empty());

    const auto second = run_bounded_read<ProcessDetailRead>(slot, 5000ms, "test", stalled);
    CHECK(second.status == BoundedStatus::Abandoned);

    release();
    CHECK(yuzu::test::spin_until([] {
        return run_bounded_read<ProcessDetailRead>(slot, 5000ms, "test", [] {
                   return ProcessDetailRead{};
               }).status == BoundedStatus::Completed;
    }));
    CHECK(calls->load() == 1);
}

TEST_CASE("a spent deadline starts no listing and leaves the slot free",
          "[process_detail][bounded_os_call][agent]") {
    static SingleFlightSlot& slot = yuzu::agent::win::detail::new_slot();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto read = run_bounded_read<ProcessDetailRead>(slot, 0ms, "test", [calls] {
        ++*calls;
        return ProcessDetailRead{};
    });
    CHECK(read.status == BoundedStatus::TimedOut);
    CHECK(calls->load() == 0);
    CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired);
    slot.release();
}

TEST_CASE("a row-capped listing keeps its rows; a failed enumeration has none",
          "[process_detail][bounded_os_call][agent]") {
    static SingleFlightSlot& slot = yuzu::agent::win::detail::new_slot();
    const auto listing = [](sh::PidEnumeration pids) {
        return run_bounded_read<ProcessDetailRead>(slot, 5000ms, "test", [pids] {
            ProcessDetailRead out;
            out.list = sh::assemble_posix_list(
                pids, [](std::uint32_t pid, sh::ProcessDetail& row, sh::ProcAccessTally&) {
                    row.pid = pid;
                    return sh::RowOutcome::row;
                });
            return out;
        });
    };

    const auto capped = listing({.pids = {1, 2}, .more = true});
    CHECK(capped.status == BoundedStatus::Completed);
    CHECK(capped.list.listed);
    CHECK(capped.list.truncated);
    CHECK(capped.list.rows.size() == 2);

    const auto failed = listing({.pids = {1, 2}, .error = EIO});
    CHECK(failed.status == BoundedStatus::Completed);
    CHECK_FALSE(failed.list.listed);
    CHECK(failed.list.rows.empty());
}

TEST_CASE("the real listing holds this process",
          "[process_detail][process_detail_real][bounded_os_call][agent]") {
    const auto self = own_row(read_process_details(kProcessDetailDeadline));
    CHECK(self.start_token.has_value());
    CHECK(self.start_unix_ms.has_value());
    CHECK(self.threads.value_or(0) >= 1);
    CHECK(self.resident_bytes.value_or(0) > 0);
    CHECK(self.cpu_time_100ns.has_value());
    CHECK(self.handles.has_value());
#ifdef _WIN32
    CHECK(self.integrity_rid.has_value());
    CHECK(self.elevated.has_value());
#else
    CHECK(self.state.has_value());
    REQUIRE(self.real_uid.has_value());
    CHECK(*self.real_uid == ::getuid());
#endif
#if defined(_WIN32) || defined(__APPLE__)
    REQUIRE(self.arch.has_value());
    CHECK(*self.arch == kBuildArch);
#endif
}

#ifndef _WIN32
// An allocated table size, in place of a count of open descriptors, fails both comparisons.
TEST_CASE("the handle count follows this process's real descriptors",
          "[process_detail][process_detail_fd][bounded_os_call][agent]") {
    const yuzu::agent::ScopedFd base{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    REQUIRE(base.valid());
    const auto handles = [] {
        const auto self = own_row(read_process_details(kProcessDetailDeadline));
        REQUIRE(self.handles.has_value());
        return *self.handles;
    };
    const std::uint64_t before = handles();
    {
        std::array<yuzu::agent::ScopedFd, 8> extra;
        for (auto& fd : extra) {
            fd = yuzu::agent::ScopedFd{::dup(base.get())};
            REQUIRE(fd.valid());
        }
        CHECK(handles() == before + 8);
    }
    CHECK(handles() == before);
}
#endif
