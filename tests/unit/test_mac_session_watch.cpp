/**
 * test_mac_session_watch.cpp -- the macOS console-user watch (agents/core/src/mac_session_watch.hpp).
 *
 * The gate cases run on every OS: they hold the rule that a notification calls the function only while the
 * watch is live and that close() returns only after a call in flight has returned. The gate's function is a
 * plain pointer, so each case shares its state through one file-local probe.
 *
 * The darwin cases drive the watch's own queue through its delivery seam: a change of the console user cannot be
 * raised in a test, so the store's own delivery is proven by the real-host login-to-start run. The 200
 * construct-and-destroy rounds each open a dynamic store once (microseconds).
 *
 * TEST-EFFICIENCY JUSTIFICATION (a clock wait): the overlap cases need to see that close() has NOT returned
 * while the function is held, which no promise can show; it waits 100 ms once for a close that must not come.
 * Every other wait is on a promise.
 */

#include <catch2/catch_test_macros.hpp>

#include "mac_session_watch.hpp"

#include "test_helpers.hpp"

#include <atomic>
#include <memory>
#include <chrono>
#include <functional>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::SessionWatchGate;
#ifdef __APPLE__
using yuzu::agent::MacSessionWatch;
#endif

// ADR-3008 D5: the seam takes a plain function pointer, never a std::function, and no default argument. A
// default argument would make the watch default-constructible. These fail the build if either stops holding.
static_assert(std::is_same_v<yuzu::agent::SessionWatchFn, void (*)() noexcept>);
#ifdef __APPLE__
static_assert(!std::is_default_constructible_v<MacSessionWatch>);
static_assert(std::is_constructible_v<MacSessionWatch, yuzu::agent::SessionWatchFn>);
static_assert(!std::is_constructible_v<MacSessionWatch, std::function<void()>>);
#endif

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

/// The first call lets a waiting test go.
void signal_first_call() noexcept {
    if (g_probe->calls.fetch_add(1) == 0)
        g_probe->entered.set_value();
}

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

#ifdef __APPLE__
namespace {
constexpr auto kTestBound = 10s; // a wait that should return at once; expiry is a failure
}

TEST_CASE("mac session watch: a delivery on the watch's queue reaches the function once",
          "[session_bridge][mac_watch]") {
    Probe probe;
    g_probe = &probe;
    auto entered = probe.entered.get_future();
    MacSessionWatch watch{signal_first_call};
    watch.deliver_for_test();
    REQUIRE(entered.wait_for(kTestBound) == std::future_status::ready);
    CHECK(probe.calls == 1);
}

TEST_CASE("mac session watch: destroying straight after constructing, 200 times, neither blocks nor crashes",
          "[session_bridge][mac_watch]") {
    Probe probe;
    g_probe = &probe;
    for (int i = 0; i < 200; ++i) {
        MacSessionWatch watch{count_call}; // set-up is queued; the destructor queues the teardown behind it
    }
    SUCCEED();
}

TEST_CASE("mac session watch: destroying while a delivery is inside the function returns after it",
          "[session_bridge][mac_watch]") {
    Probe probe;
    g_probe = &probe;
    std::promise<void> let_go;
    probe.release = let_go.get_future().share();
    auto watch = std::make_unique<MacSessionWatch>(hold_inside);
    watch->deliver_for_test();
    REQUIRE(probe.entered.get_future().wait_for(kTestBound) == std::future_status::ready);

    std::promise<void> destroying_started;
    std::promise<void> destroyed;
    auto destroyed_f = destroyed.get_future();
    std::thread destroyer{[&] {
        destroying_started.set_value();
        watch.reset();
        probe.note("destroy returned");
        destroyed.set_value();
    }};
    destroying_started.get_future().wait();
    // The destructor must not return while the function is held.
    CHECK(destroyed_f.wait_for(100ms) == std::future_status::timeout);
    let_go.set_value();
    destroyer.join();

    const std::vector<std::string> expected{"function entered", "function returned", "destroy returned"};
    CHECK(probe.log == expected);
    CHECK(probe.calls == 1);
}
#endif
