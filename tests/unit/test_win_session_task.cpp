/**
 * test_win_session_task.cpp -- the bounded Task Scheduler calls of the session helper
 * (agents/core/src/win_session_task.hpp).
 *
 * The injected-runner cases run on every OS and share the production process-wide run slot, so the
 * one that blocks a runner opens its gate with a ScopeExit and waits for the slot to recover.
 * Ordering comes from promises; anything an abandonable runner touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and, in the one real
 * case, an OS service): the deadline on a detached worker is the property under test (one 200 ms
 * wait, as in test_win_wts_sessions.cpp). The real case is one bounded call of a task that does not
 * exist; on Windows it is the only check that the shipped runner reaches Task Scheduler at all.
 */

#include <catch2/catch_test_macros.hpp>

#include "session_bridge_win_rules.hpp"
#include "win_session_task.hpp"

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <future>
#include <memory>
#include <random>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::kHresultInvalidArg;
using yuzu::agent::win::kHresultNotImpl;
using yuzu::agent::win::register_session_task;
using yuzu::agent::win::run_named_session_task_for_test;
using yuzu::agent::win::run_session_task;
using yuzu::agent::win::run_session_task_for_test;
using yuzu::agent::win::SessionTaskResult;

namespace {

constexpr const char* kSuffix = "0123456789abcdef0123456789abcdef";

/// 16 hex characters from the OS entropy source: a name that no installed host has registered. It
/// is never used for a security decision.
std::string random_hex16() {
    std::random_device entropy;
    char text[17];
    std::snprintf(text, sizeof(text), "%08x%08x", static_cast<unsigned>(entropy()),
                  static_cast<unsigned>(entropy()));
    return text;
}

} // namespace

TEST_CASE("run_session_task_for_test returns the injected result", "[bounded_os_call][agent]") {
    const auto r = run_session_task_for_test(5000ms, [] {
        SessionTaskResult out;
        out.hresult = static_cast<std::int32_t>(0x80070002u);
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.hresult == yuzu::agent::win::kHresultFileNotFound);
}

TEST_CASE("a never-returning task runner times out, then Abandoned, then recovers",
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
    const std::function<SessionTaskResult()> stalled = [opened = gate.get_future().share(), entered,
                                                        calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return SessionTaskResult{};
    };

    const auto first = run_session_task_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = run_session_task_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return run_session_task_for_test(5000ms, [] { return SessionTaskResult{}; }).status ==
               BoundedStatus::Completed;
    }));
}

TEST_CASE("a request that cannot be valid is refused before any call", "[bounded_os_call][agent]") {
    const auto refused = [](const SessionTaskResult& r) {
        return r.status == BoundedStatus::Completed && r.hresult == kHresultInvalidArg;
    };
    SECTION("run: a bad suffix or an idle time of 0") {
        CHECK(refused(run_session_task(1, "not-a-suffix", 60, 5000ms)));
        CHECK(refused(run_session_task(1, "0123456789ABCDEF0123456789ABCDEF", 60, 5000ms)));
        CHECK(refused(run_session_task(1, "", 60, 5000ms)));
        CHECK(refused(run_session_task(1, kSuffix, 0, 5000ms)));
        CHECK(refused(run_named_session_task_for_test("", 1, kSuffix, 60, 5000ms)));
    }
    SECTION("register: no helper path, a quote in it, or a descriptor that is not the task's") {
        const auto sddl = yuzu::agent::task_sddl("S-1-5-80-1-2-3-4-5");
        REQUIRE(sddl.has_value());
        CHECK(refused(register_session_task("", *sddl, 5000ms)));
        CHECK(refused(register_session_task("C:\\Program Files\\Yuzu\" /c calc\\h.exe", *sddl, 5000ms)));
        CHECK(refused(register_session_task("C:\\Program Files\\Yuzu\\h.exe", "", 5000ms)));
        CHECK(refused(register_session_task("C:\\Program Files\\Yuzu\\h.exe", "D:P(A;;GA;;;WD) x", 5000ms)));
    }
}

TEST_CASE("run_named_session_task_for_test with a task nobody registered starts nothing",
          "[bounded_os_call][agent]") {
    // V2-P11: never the production task name, which an installed host has.
    const auto r = run_named_session_task_for_test("YuzuSessionHelperTest-" + random_hex16(), 1,
                                                   kSuffix, 60, 10000ms);
    REQUIRE(r.status == BoundedStatus::Completed);
#ifdef _WIN32
    CHECK(r.hresult < 0); // a failing HRESULT: the task does not exist (or Task Scheduler is off)
#else
    CHECK(r.hresult == kHresultNotImpl);
#endif
}
