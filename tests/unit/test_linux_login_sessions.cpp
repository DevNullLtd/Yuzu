/**
 * test_linux_login_sessions.cpp -- the bounded read of the Linux login sessions
 * (agents/core/src/linux_login_sessions.hpp).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so the one
 * that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover. Ordering
 * comes from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on a
 * detached worker is the property under test (one 200 ms wait, as in test_mac_gui_sessions.cpp).
 */

#include <catch2/catch_test_macros.hpp>

#include "linux_login_sessions.hpp"

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::kLoginSessionsDeadline;
using yuzu::agent::LoginSession;
using yuzu::agent::LoginSessionsRead;
using yuzu::agent::read_login_sessions;
using yuzu::agent::read_login_sessions_for_test;

TEST_CASE("read_login_sessions_for_test returns the injected rows",
          "[bounded_os_call][agent][session_bridge][linux_login]") {
    const auto r = read_login_sessions_for_test(5000ms, [] {
        LoginSessionsRead out;
        out.well_formed = true;
        out.sessions.push_back(LoginSession{"c2", 1000, "user", "wayland", "active", true, "user1"});
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.well_formed);
    REQUIRE(r.sessions.size() == 1);
    CHECK(r.sessions[0].id == "c2");
    CHECK(r.sessions[0].uid == 1000);
    CHECK(r.sessions[0].cls == "user");
    CHECK(r.sessions[0].type == "wayland");
    CHECK(r.sessions[0].state == "active");
    CHECK(r.sessions[0].is_display);
    CHECK(r.sessions[0].user == "user1");
}

TEST_CASE("a never-returning reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent][session_bridge][linux_login]") {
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
    const std::function<LoginSessionsRead()> stalled = [opened = gate.get_future().share(), entered,
                                                        calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return LoginSessionsRead{};
    };

    const auto first = read_login_sessions_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK_FALSE(first.well_formed); // no answer is never an empty usable list
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_login_sessions_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_login_sessions_for_test(5000ms, [] { return LoginSessionsRead{}; }).status ==
               BoundedStatus::Completed;
    }));
}

#ifndef __linux__
TEST_CASE("read_login_sessions answers Rejected off Linux",
          "[bounded_os_call][agent][session_bridge][linux_login]") {
    const auto r = read_login_sessions(5000ms);
    CHECK(r.status == BoundedStatus::Rejected);
    CHECK_FALSE(r.well_formed);
    CHECK(r.sessions.empty());
}
#else
// The one automated run of the sd-login path: the real read and its row parse, on the real driver and the
// real slot, with the production deadline (ADR-3008 D3: the worker owns and frees every value it takes).
// A host that did not boot with systemd, or a build without libsystemd, has nothing to read: the case
// names itself and SKIPs rather than passing.
TEST_CASE("read_login_sessions completes against the real logind on Linux",
          "[bounded_os_call][agent][session_bridge][linux_login]") {
    if (!std::filesystem::exists("/run/systemd/sessions"))
        SKIP("no logind: /run/systemd/sessions is absent on this host");
    const auto r = read_login_sessions(kLoginSessionsDeadline);
    if (r.status == BoundedStatus::Rejected)
        SKIP("this build has no libsystemd: the real read is not built");
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.well_formed);
    for (const auto& session : r.sessions) {
        CHECK_FALSE(session.id.empty());
        CHECK(session.cls == "user");
    }
}
#endif
