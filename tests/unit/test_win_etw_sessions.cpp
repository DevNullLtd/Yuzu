/**
 * test_win_etw_sessions.cpp -- yuzu::agent::win::read_etw_sessions (agent-core).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so the
 * one that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover.
 * Ordering comes from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and, in the one real
 * case, an OS read): the deadline on a detached worker is the property under test (one 200 ms
 * wait). The real case is one bounded read of the host's trace sessions; on Windows it is the only
 * check that the shipped reader answers at all.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_etw_sessions.hpp>

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::EtwSession;
using yuzu::agent::win::EtwSessionsRead;
using yuzu::agent::win::read_etw_sessions;
using yuzu::agent::win::read_etw_sessions_for_test;

TEST_CASE("read_etw_sessions_for_test returns the injected read", "[bounded_os_call][agent]") {
    const auto r = read_etw_sessions_for_test(5000ms, [] {
        EtwSessionsRead out;
        EtwSession s;
        s.name = "session-a";
        s.logger_mode = 0x98800180u;
        s.events_lost = 1;
        s.rt_buffers_lost = 2;
        s.buffers = 3;
        out.sessions.push_back(std::move(s));
        out.session_count = 9;
        out.max_loggers = 128;
        out.caller_unrestricted = true;
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.session_count == 9);
    CHECK(r.max_loggers == 128);
    CHECK(r.max_loggers_error == 0);
    CHECK(r.caller_unrestricted);
    REQUIRE(r.sessions.size() == 1);
    const auto& s = r.sessions.front();
    CHECK(s.name == "session-a");
    CHECK(s.logger_mode == 0x98800180u);
    CHECK(s.events_lost == 1);
    CHECK(s.rt_buffers_lost == 2);
    CHECK(s.buffers == 3);
}

TEST_CASE("a never-returning ETW reader times out, then Abandoned, then recovers",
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
    const std::function<EtwSessionsRead()> stalled = [opened = gate.get_future().share(), entered,
                                                      calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return EtwSessionsRead{};
    };

    const auto first = read_etw_sessions_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.sessions.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_etw_sessions_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_etw_sessions_for_test(5000ms, [] { return EtwSessionsRead{}; }).status ==
               BoundedStatus::Completed;
    }));
}

TEST_CASE("read_etw_sessions completes with this OS's answer", "[bounded_os_call][agent]") {
    const auto r = read_etw_sessions(yuzu::agent::win::kEtwSessionsDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
#ifdef _WIN32
    // The entry count is sized from the host's own limit, so ERROR_INVALID_PARAMETER (87) is
    // never expected; 5 is a refused query and 234 a host with more sessions than the array.
    CHECK((r.win_error == 0 || r.win_error == 5 || r.win_error == 234));
    CHECK(r.sessions.size() <= yuzu::agent::win::kMaxEtwSessions);
    if (r.win_error == 0)
        CHECK(r.session_count == r.sessions.size());
#else
    CHECK(r.win_error == 120);
    CHECK(r.sessions.empty());
    CHECK_FALSE(r.caller_unrestricted);
#endif
}
