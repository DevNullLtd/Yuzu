/**
 * test_mac_session_watch.cpp -- the macOS console-user watch (agents/core/src/mac_session_watch.hpp).
 *
 * The gate cases run on every OS: they hold the rule that a notification calls the function only while the
 * watch is live and that close() returns only after a call in flight has returned. The gate's function is a
 * plain pointer, so each case shares its state through one file-local probe.
 *
 * TEST-EFFICIENCY JUSTIFICATION (a clock wait): the overlap case needs to see that close() has NOT returned
 * while the function is held, which no promise can show; it waits 100 ms once for a close that must not come.
 * Every other wait is on a promise.
 */

#include <catch2/catch_test_macros.hpp>

#include "mac_session_watch.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::SessionWatchGate;

namespace {

/// What the gate's plain function reports to. Reset by each case.
struct Probe {
    std::atomic<int> calls{0};
    std::promise<void> entered;       ///< set when the function is inside
    std::shared_future<void> release; ///< the function leaves once this is ready
    std::mutex log_mu;
    std::vector<std::string> log;
    void note(std::string line) {
        const std::lock_guard lock{log_mu};
        log.push_back(std::move(line));
    }
};
Probe* g_probe = nullptr;

void count_call() noexcept { ++g_probe->calls; }

void hold_inside() noexcept {
    ++g_probe->calls;
    g_probe->note("function entered");
    g_probe->entered.set_value();
    g_probe->release.wait();
    g_probe->note("function returned");
}

} // namespace

TEST_CASE("session watch gate: fire calls the function while live", "[session_bridge][mac_watch]") {
    Probe probe;
    g_probe = &probe;
    SessionWatchGate gate{count_call};
    gate.fire();
    gate.fire();
    CHECK(probe.calls == 2);
}

TEST_CASE("session watch gate: a fire after close calls nothing", "[session_bridge][mac_watch]") {
    Probe probe;
    g_probe = &probe;
    SessionWatchGate gate{count_call};
    gate.fire();
    gate.close();
    gate.fire();
    gate.close(); // closing again is harmless
    gate.fire();
    CHECK(probe.calls == 1);
}

TEST_CASE("session watch gate: a close that overlaps a fire in flight returns after the function",
          "[session_bridge][mac_watch]") {
    Probe probe;
    g_probe = &probe;
    std::promise<void> let_go;
    probe.release = let_go.get_future().share();
    SessionWatchGate gate{hold_inside};

    std::thread firing{[&] { gate.fire(); }};
    probe.entered.get_future().wait(); // the function is inside the gate
    std::promise<void> closing_started;
    std::promise<void> closed;
    auto closed_f = closed.get_future();
    std::thread closer{[&] {
        closing_started.set_value();
        gate.close();
        probe.note("close returned");
        closed.set_value();
    }};
    closing_started.get_future().wait();
    // close() must not return while the function is held: a gate that let it go would show here.
    CHECK(closed_f.wait_for(100ms) == std::future_status::timeout);
    let_go.set_value();
    firing.join();
    closer.join();

    const std::vector<std::string> expected{"function entered", "function returned", "close returned"};
    CHECK(probe.log == expected);
    gate.fire(); // closed for good
    CHECK(probe.calls == 1);
}
