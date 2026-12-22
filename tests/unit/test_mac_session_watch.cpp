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

/// Lets the held function go, once; a second open() is harmless. Built before any thread or watch that could
/// reach the function, because it publishes the probe's release future.
class ReleaseLatch {
public:
    explicit ReleaseLatch(Probe& probe) { probe.release = gate_.get_future().share(); }
    ReleaseLatch(const ReleaseLatch&) = delete;
    ReleaseLatch& operator=(const ReleaseLatch&) = delete;
    void open() { std::call_once(once_, [this] { gate_.set_value(); }); }

private:
    std::promise<void> gate_;
    std::once_flag once_;
};

/// Opens the latch when the case ends, however it ends. Declared last in a case, so it runs before the threads
/// join and before a watch is destroyed: both wait on a function that only the latch can release.
struct OpenOnExit {
    ReleaseLatch& latch;
    ~OpenOnExit() { latch.open(); }
};

constexpr auto kTestBound = 10s; // a wait that should return at once; expiry is a failure

void count_call() noexcept { ++g_probe->calls; }

/// The first call lets a waiting test go.
void signal_first_call() noexcept {
    if (g_probe->calls.fetch_add(1) == 0)
        g_probe->entered.set_value();
}

void hold_inside() noexcept {
    // Only the first call signals: a second notification must not set the promise twice inside a noexcept function.
    if (g_probe->calls.fetch_add(1) != 0)
        return;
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
    ReleaseLatch let_go{probe};
    SessionWatchGate gate{hold_inside};
    auto entered = probe.entered.get_future();
    std::promise<void> closing_started;
    std::promise<void> closed;
    auto closed_f = closed.get_future();
    std::jthread firing{[&] { gate.fire(); }};
    std::jthread closer;
    const OpenOnExit open_on_exit{let_go};

    REQUIRE(entered.wait_for(kTestBound) == std::future_status::ready); // the function is inside the gate
    closer = std::jthread{[&] {
        closing_started.set_value();
        gate.close();
        probe.note("close returned");
        closed.set_value();
    }};
    REQUIRE(closing_started.get_future().wait_for(kTestBound) == std::future_status::ready);
    // close() must not return while the function is held: a gate that let it go would show here.
    CHECK(closed_f.wait_for(100ms) == std::future_status::timeout);
    let_go.open();
    firing.join();
    closer.join();

    const std::vector<std::string> expected{"function entered", "function returned", "close returned"};
    CHECK(probe.log == expected);
    gate.fire(); // closed for good
    CHECK(probe.calls == 1);
}

#ifdef __APPLE__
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
    auto entered = probe.entered.get_future();
    ReleaseLatch let_go{probe};
    auto watch = std::make_unique<MacSessionWatch>(hold_inside);
    std::promise<void> destroying_started;
    std::promise<void> destroyed;
    auto destroyed_f = destroyed.get_future();
    std::jthread destroyer;
    const OpenOnExit open_on_exit{let_go};

    watch->deliver_for_test();
    REQUIRE(entered.wait_for(kTestBound) == std::future_status::ready);
    destroyer = std::jthread{[&] {
        destroying_started.set_value();
        watch.reset();
        probe.note("destroy returned");
        destroyed.set_value();
    }};
    REQUIRE(destroying_started.get_future().wait_for(kTestBound) == std::future_status::ready);
    // The destructor must not return while the function is held.
    CHECK(destroyed_f.wait_for(100ms) == std::future_status::timeout);
    let_go.open();
    destroyer.join();

    const std::vector<std::string> expected{"function entered", "function returned", "destroy returned"};
    CHECK(probe.log == expected);
    CHECK(probe.calls == 1);
}
#endif
