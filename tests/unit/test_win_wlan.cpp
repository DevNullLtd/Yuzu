/**
 * test_win_wlan.cpp -- yuzu::agent::win::read_wlan_* (agent-core).
 *
 * The injected-reader cases run on every OS and use the seam's OWN slot, so a reader that blocks
 * never abandons a slot the real reads answer on: the last case (non-Windows builds, where the
 * production reads answer from the stub) holds the test slot and reads both production slots.
 * Ordering comes from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on
 * a detached worker is the property under test (one 200 ms wait). The production reads are
 * driven only where they answer without the OS (the non-Windows stub).
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_wlan.hpp>

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::WlanRead;
using yuzu::agent::win::read_wlan_connections;
using yuzu::agent::win::read_wlan_for_test;
using yuzu::agent::win::read_wlan_networks;

TEST_CASE("read_wlan_for_test returns the injected answer", "[bounded_os_call][agent]") {
    const auto r = read_wlan_for_test(5000ms, [] {
        WlanRead out;
        yuzu::agent::win::WlanInterface wi;
        wi.description = "adapter-a";
        wi.state = 1;
        wi.has_connection = true;
        wi.connection.ssid = "net-a";
        wi.connection.channel = 36;
        wi.connection.signal_quality = 80;
        out.interfaces.push_back(std::move(wi));
        out.interfaces_truncated = true;
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.open_error == 0);
    CHECK(r.enum_error == 0);
    CHECK(r.interfaces_truncated);
    REQUIRE(r.interfaces.size() == 1);
    const auto& wi = r.interfaces.front();
    CHECK(wi.description == "adapter-a");
    CHECK(wi.connection.ssid == "net-a");
    CHECK(wi.connection.channel == 36);
    CHECK(wi.connection.signal_quality == 80);
}

namespace {

/// A reader that signals `entered`, then blocks on `opened`; `calls` counts how often it ran.
std::function<WlanRead()> stalled_reader(std::shared_future<void> opened,
                                         std::shared_ptr<std::promise<void>> entered,
                                         std::shared_ptr<std::atomic<int>> calls) {
    return [opened, entered, calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return WlanRead{};
    };
}

} // namespace

TEST_CASE("a never-returning WLAN reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the test slot.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto stalled = stalled_reader(gate.get_future().share(), entered, calls);

    const auto first = read_wlan_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.interfaces.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_wlan_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_wlan_for_test(5000ms, [] { return WlanRead{}; }).status ==
               BoundedStatus::Completed;
    }));
}

#ifndef _WIN32 // on Windows the production reads call the WLAN service: the real-host run covers them

TEST_CASE("a blocked test reader leaves the production reads answering", "[bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto stalled = stalled_reader(gate.get_future().share(), entered, calls);

    CHECK(read_wlan_for_test(200ms, stalled).status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    for (const auto& r : {read_wlan_networks(yuzu::agent::win::kWlanDeadline),
                          read_wlan_connections(yuzu::agent::win::kWlanDeadline)}) {
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.open_error == 120);
        CHECK(r.interfaces.empty());
    }
    release();
}

#endif // !_WIN32
