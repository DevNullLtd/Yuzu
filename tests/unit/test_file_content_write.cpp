/**
 * test_file_content_write.cpp -- agent core's bounded file write (yuzu/agent/file_content_write.hpp). The bound,
 * the admission and the setup are driven with an injected writer.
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
 */
#include <catch2/catch_test_macros.hpp>

#include "test_helpers.hpp"

#include <yuzu/agent/file_content_write.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <future>
#include <new>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
namespace agent = yuzu::agent;
using agent::BoundedStatus;
using agent::FileWrite;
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
        yuzu::test::spin_until([] { return agent::write_file_content({}, kPatient).status == BoundedStatus::Completed; });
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
    CHECK(write(kPatient).status == BoundedStatus::Abandoned);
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
    agent::detail::set_file_write_setup_for_test([] { throw std::bad_alloc(); });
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
