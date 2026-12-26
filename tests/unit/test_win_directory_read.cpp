/**
 * test_win_directory_read.cpp -- yuzu::agent::win::read_computer_dn and read_directory_site
 * (agent-core), through their injected-reader seams. Every case runs on every OS.
 *
 * The seams use slots of their own, so a reader the test blocks never holds the production slot:
 * one case proves it. Ordering comes from promises; anything an abandonable reader touches is
 * captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on
 * a detached worker is the property under test (one 200 ms wait per function).
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_directory_read.hpp>

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::ComputerDnRead;
using yuzu::agent::win::DirectorySiteRead;
using yuzu::agent::win::read_computer_dn;
using yuzu::agent::win::read_computer_dn_for_test;
using yuzu::agent::win::read_directory_site;
using yuzu::agent::win::read_directory_site_for_test;

namespace {

/// A never-returning reader: TimedOut, then Abandoned without a second call, then recovery.
/// `read(deadline, reader)` is one of the _for_test seams. `while_blocked` runs once the
/// reader is blocked and the second call has been answered.
template <typename R, typename Read, typename WhileBlocked>
void check_stall_and_recovery(Read read, WhileBlocked while_blocked) {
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
    const std::function<R()> stalled = [opened = gate.get_future().share(), entered, calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return R{};
    };

    CHECK(read(200ms, stalled).status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    CHECK(read(5000ms, stalled).status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    while_blocked();

    release();
    CHECK(yuzu::test::spin_until(
        [&] { return read(5000ms, [] { return R{}; }).status == BoundedStatus::Completed; }));
}

} // namespace

TEST_CASE("read_computer_dn_for_test returns the injected answer", "[bounded_os_call][agent]") {
    const auto r = read_computer_dn_for_test(5000ms, [] {
        ComputerDnRead out;
        out.win_error = 5;
        out.dn = "CN=name-a,OU=ou-a,DC=example,DC=test";
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 5);
    CHECK(r.dn == "CN=name-a,OU=ou-a,DC=example,DC=test");
}

TEST_CASE("a never-returning computer-DN reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    check_stall_and_recovery<ComputerDnRead>(
        [](std::chrono::milliseconds deadline, const std::function<ComputerDnRead()>& reader) {
            return read_computer_dn_for_test(deadline, reader);
        },
        [] {});
}

TEST_CASE("a blocked test reader leaves the production computer-DN slot answering",
          "[bounded_os_call][agent]") {
    check_stall_and_recovery<ComputerDnRead>(
        [](std::chrono::milliseconds deadline, const std::function<ComputerDnRead()>& reader) {
            return read_computer_dn_for_test(deadline, reader);
        },
        [] {
            const auto r = read_computer_dn(5000ms);
            CHECK(r.status == BoundedStatus::Completed);
#ifndef _WIN32
            CHECK(r.win_error == 120); // no directory on this OS
            CHECK(r.dn.empty());
#endif
        });
}

TEST_CASE("read_directory_site_for_test returns the injected answer", "[bounded_os_call][agent]") {
    const auto r = read_directory_site_for_test(5000ms, [] {
        DirectorySiteRead out;
        out.win_error = 1919;
        out.site = "site-a";
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 1919);
    CHECK(r.site == "site-a");
}

TEST_CASE("a never-returning directory-site reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    check_stall_and_recovery<DirectorySiteRead>(
        [](std::chrono::milliseconds deadline, const std::function<DirectorySiteRead()>& reader) {
            return read_directory_site_for_test(deadline, reader);
        },
        [] {});
}

TEST_CASE("a blocked test reader leaves the production directory-site slot answering",
          "[bounded_os_call][agent]") {
    check_stall_and_recovery<DirectorySiteRead>(
        [](std::chrono::milliseconds deadline, const std::function<DirectorySiteRead()>& reader) {
            return read_directory_site_for_test(deadline, reader);
        },
        [] {
            const auto r = read_directory_site(5000ms);
            CHECK(r.status == BoundedStatus::Completed);
#ifndef _WIN32
            CHECK(r.win_error == 120); // no directory on this OS
            CHECK(r.site.empty());
#endif
        });
}
