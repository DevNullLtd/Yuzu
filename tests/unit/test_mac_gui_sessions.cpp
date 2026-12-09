/**
 * test_mac_gui_sessions.cpp -- the bounded read of the macOS graphical sessions
 * (agents/core/src/mac_gui_sessions.hpp).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so the one
 * that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover. Ordering
 * comes from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on a
 * detached worker is the property under test (one 200 ms wait, as in test_win_session_task.cpp).
 */

#include <catch2/catch_test_macros.hpp>

#include "mac_gui_sessions.hpp"

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::GuiSession;
using yuzu::agent::GuiSessionsRead;
using yuzu::agent::kGuiSessionsDeadline;
using yuzu::agent::read_gui_sessions;
using yuzu::agent::read_gui_sessions_for_test;

TEST_CASE("read_gui_sessions_for_test returns the injected rows", "[bounded_os_call][agent][mac_gui]") {
    const auto r = read_gui_sessions_for_test(5000ms, [] {
        GuiSessionsRead out;
        out.well_formed = true;
        out.sessions.push_back(GuiSession{501, 100015, "alex", true, true});
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.well_formed);
    REQUIRE(r.sessions.size() == 1);
    CHECK(r.sessions[0].uid == 501);
    CHECK(r.sessions[0].asid == 100015);
    CHECK(r.sessions[0].user == "alex");
}

TEST_CASE("a never-returning reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent][mac_gui]") {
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
    const std::function<GuiSessionsRead()> stalled = [opened = gate.get_future().share(), entered,
                                                      calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return GuiSessionsRead{};
    };

    const auto first = read_gui_sessions_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK_FALSE(first.well_formed); // no answer is never an empty usable list
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_gui_sessions_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_gui_sessions_for_test(5000ms, [] { return GuiSessionsRead{}; }).status ==
               BoundedStatus::Completed;
    }));
}

#ifdef __APPLE__
// The one automated run of the Core Foundation path: the real SystemConfiguration read and the row parse,
// on the real driver and the real slot, with the production deadline (ADR-3008 D3: the worker owns and
// frees every value it takes). It answers in microseconds and spawns no process. A host with nobody on
// the console answers a well-formed empty list; any row it does return carries a user name.
TEST_CASE("read_gui_sessions completes against the real dynamic store on macOS",
          "[bounded_os_call][agent][mac_gui]") {
    const auto r = read_gui_sessions(kGuiSessionsDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    if (r.well_formed) {
        for (const auto& session : r.sessions)
            CHECK_FALSE(session.user.empty());
    }
}
#endif

#ifndef __APPLE__
TEST_CASE("read_gui_sessions answers Rejected off macOS", "[bounded_os_call][agent][mac_gui]") {
    const auto r = read_gui_sessions(5000ms);
    CHECK(r.status == BoundedStatus::Rejected);
    CHECK_FALSE(r.well_formed);
    CHECK(r.sessions.empty());
}
#endif
