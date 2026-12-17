/**
 * test_win_physical_drives.cpp -- yuzu::agent::win::read_physical_drives (agent-core).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so the
 * one that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover.
 * Ordering comes from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on a
 * detached worker is the property under test (one 200 ms wait). The real case is one read with no
 * drive asked for, so it touches no device on any OS.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_physical_drives.hpp>

#include "test_bounded_return.hpp"
#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <stdexcept>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::DriveIdentity;
using yuzu::agent::win::PhysicalDrives;
using yuzu::agent::win::read_physical_drives;
using yuzu::agent::win::read_physical_drives_for_test;

namespace {
using Read = std::function<std::optional<DriveIdentity>(std::uint32_t)>;
constexpr auto kNeverHit = 60s;

/// True once the process-wide slot answers a read again (an abandoned worker has returned).
bool slot_recovered() {
    return yuzu::test::spin_until([] {
        return read_physical_drives_for_test(kNeverHit, {0u}, [](std::uint32_t) {
                   return std::optional<DriveIdentity>{DriveIdentity{17, false}};
               }).status == BoundedStatus::Completed;
    });
}
} // namespace

TEST_CASE("read_physical_drives reads each present index below the limit, in order",
          "[bounded_os_call][agent]") {
    auto asked = std::make_shared<std::vector<std::uint32_t>>(); // read after completion only
    const std::vector<std::optional<std::uint32_t>> indices{5u, 63u, 64u, std::nullopt, 2u, 0u};
    const auto r = read_physical_drives_for_test(
        kNeverHit, indices, [asked](std::uint32_t index) -> std::optional<DriveIdentity> {
            asked->push_back(index);
            if (index == 2)
                return std::nullopt;                  // this drive would not open or answer
            return DriveIdentity{index, index == 5}; // the index echoed, so a slot mix-up shows
        });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(*asked == std::vector<std::uint32_t>{5, 63, 2, 0});
    REQUIRE(r.identities.size() == 6);
    REQUIRE(r.identities[0]);
    CHECK(r.identities[0]->bus_type == 5);
    CHECK(r.identities[0]->seek_penalty == std::optional<bool>{true});
    REQUIRE(r.identities[1]);
    CHECK(r.identities[1]->bus_type == 63);
    CHECK_FALSE(r.identities[2]); // at the limit
    CHECK_FALSE(r.identities[3]); // no index
    CHECK_FALSE(r.identities[4]); // the read answered nothing
    REQUIRE(r.identities[5]);
    CHECK(r.identities[5]->bus_type == 0);
}

TEST_CASE("a drive whose read throws keeps no answer and the others still do",
          "[bounded_os_call][agent]") {
    const auto r = read_physical_drives_for_test(
        kNeverHit, {0u, 1u, 2u}, [](std::uint32_t index) -> std::optional<DriveIdentity> {
            if (index == 1)
                throw std::runtime_error("drive read failed");
            return DriveIdentity{17, false};
        });
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.identities.size() == 3);
    CHECK(r.identities[0]);
    CHECK_FALSE(r.identities[1]);
    CHECK(r.identities[2]);
}

TEST_CASE("a never-returning drive read times out, then Abandoned, then recovers",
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
    yuzu::test::ScopeExit opener{[&] {
        release();
        slot_recovered(); // a failing case must not leave the slot to the next one
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const Read stalled = [opened = gate.get_future().share(), entered,
                          calls](std::uint32_t) -> std::optional<DriveIdentity> {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return DriveIdentity{17, false};
    };

    PhysicalDrives first;
    yuzu::test::must_return_within(10s, "drive read, never returns", [&] {
        first = read_physical_drives_for_test(200ms, {0u, 1u}, stalled);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    REQUIRE(first.identities.size() == 2); // one entry per index, none kept
    CHECK_FALSE(first.identities[0]);
    CHECK_FALSE(first.identities[1]);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    PhysicalDrives second;
    yuzu::test::must_return_within(10s, "drive read on an abandoned slot", [&] {
        second = read_physical_drives_for_test(kNeverHit, {0u}, stalled);
    });
    CHECK(second.status == BoundedStatus::Abandoned);
    REQUIRE(second.identities.size() == 1);
    CHECK_FALSE(second.identities[0]);
    CHECK(calls->load() == 1);

    release();
    REQUIRE(slot_recovered());
}

TEST_CASE("a drive read waits for a healthy one inside its deadline, then reads for itself",
          "[bounded_os_call][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // Declared BEFORE the guard: locals die in reverse order, so the guard opens the gate before an
    // async future's destructor waits for its call, and a failing REQUIRE fails at once.
    std::future<PhysicalDrives> first, second;
    yuzu::test::ScopeExit opener{[&] {
        release();
        slot_recovered();
    }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto active = std::make_shared<std::atomic<int>>(0);
    auto most = std::make_shared<std::atomic<int>>(0);
    auto fast_calls = std::make_shared<std::atomic<int>>(0);
    const auto enter = [active, most] {
        const int now = ++*active;
        int seen = most->load();
        while (now > seen && !most->compare_exchange_weak(seen, now)) {}
    };
    const Read healthy = [opened = gate.get_future().share(), entered, active,
                          enter](std::uint32_t index) -> std::optional<DriveIdentity> {
        enter();
        entered->set_value();
        opened.wait();
        --*active;
        return DriveIdentity{index, false};
    };
    const Read fast = [active, fast_calls,
                       enter](std::uint32_t index) -> std::optional<DriveIdentity> {
        enter();
        ++*fast_calls;
        --*active;
        return DriveIdentity{index, true};
    };

    first = std::async(std::launch::async,
                       [&] { return read_physical_drives_for_test(kNeverHit, {1u}, healthy); });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    // A caller whose budget ends while the healthy read is still running is told Busy and its
    // reader never starts.
    PhysicalDrives short_budget;
    yuzu::test::must_return_within(10s, "drive read behind a healthy one, short budget", [&] {
        short_budget = read_physical_drives_for_test(200ms, {2u}, fast);
    });
    CHECK(short_budget.status == BoundedStatus::Busy);
    REQUIRE(short_budget.identities.size() == 1);
    CHECK_FALSE(short_budget.identities[0]);
    CHECK(fast_calls->load() == 0);

    // One with budget waits for it and then reads for itself.
    second = std::async(std::launch::async,
                        [&] { return read_physical_drives_for_test(kNeverHit, {3u}, fast); });
    CHECK(second.wait_for(300ms) == std::future_status::timeout); // parked, not answered Busy
    release();
    const auto a = first.get();
    const auto b = second.get();
    REQUIRE(a.status == BoundedStatus::Completed);
    REQUIRE(a.identities.size() == 1);
    REQUIRE(a.identities[0]);
    CHECK(a.identities[0]->bus_type == 1);
    REQUIRE(b.status == BoundedStatus::Completed);
    REQUIRE(b.identities.size() == 1);
    REQUIRE(b.identities[0]);
    CHECK(b.identities[0]->bus_type == 3);
    CHECK(most->load() == 1); // never two readers at once
}

#ifndef _WIN32
TEST_CASE("read_physical_drives keeps no answer for a drive on a host with no physical drives",
          "[bounded_os_call][agent]") {
    const auto r = read_physical_drives(yuzu::agent::win::kPhysicalDrivesDeadline,
                                        {0u, 63u, 64u, std::nullopt});
    CHECK(r.status == BoundedStatus::Completed);
    REQUIRE(r.identities.size() == 4);
    for (const auto& id : r.identities)
        CHECK_FALSE(id);
}
#endif

TEST_CASE("read_physical_drives asked for no drive completes with no answer",
          "[bounded_os_call][agent]") {
    const auto r = read_physical_drives(yuzu::agent::win::kPhysicalDrivesDeadline, {});
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.identities.empty());
}
