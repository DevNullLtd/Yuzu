/**
 * test_win_account_sid.cpp -- yuzu::agent::win::read_account_sids (agent-core).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so each
 * one that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover.
 * Ordering comes from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and, in the one real
 * case, an OS service): the deadline on a detached worker is the property under test (one 200 ms
 * wait, as in test_win_wts_sessions.cpp). The real case is one bounded lookup of a well-known name;
 * on Windows it is the only check that the shipped reader answers at all.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_account_sid.hpp>

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::AccountSid;
using yuzu::agent::win::AccountSidsRead;
using yuzu::agent::win::read_account_sids;
using yuzu::agent::win::read_account_sids_for_test;

TEST_CASE("read_account_sids_for_test returns the injected entries", "[bounded_os_call][agent]") {
    const auto r = read_account_sids_for_test(5000ms, [] {
        AccountSidsRead out;
        out.entries.push_back({"CORP\\jsmith", "S-1-5-21-1111111111-2222222222-3333333333-1001", 1, 0});
        out.entries.push_back({"CORP\\nobody", "", 0, 1332});
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.entries.size() == 2);
    CHECK(r.entries[0].account == "CORP\\jsmith");
    CHECK(r.entries[0].sid == "S-1-5-21-1111111111-2222222222-3333333333-1001");
    CHECK(r.entries[0].sid_use == yuzu::agent::win::kSidTypeUser);
    CHECK(r.entries[0].win_error == 0);
    CHECK(r.entries[1].win_error == 1332);
    CHECK(r.entries[1].sid.empty());
}

TEST_CASE("a never-returning SID reader times out, then Abandoned, then recovers",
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
    const std::function<AccountSidsRead()> stalled = [opened = gate.get_future().share(), entered,
                                                      calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return AccountSidsRead{};
    };

    const auto first = read_account_sids_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.entries.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_account_sids_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_account_sids_for_test(5000ms, [] { return AccountSidsRead{}; }).status ==
               BoundedStatus::Completed;
    }));
}

TEST_CASE("too many names, or a NUL in a name, is refused for every entry and looks nothing up",
          "[bounded_os_call][agent]") {
    SECTION("65 names") {
        const std::vector<std::string> names(yuzu::agent::win::kMaxAccountSidNames + 1, "CORP\\jsmith");
        const auto r = read_account_sids(names, yuzu::agent::win::kAccountSidDeadline);
        REQUIRE(r.status == BoundedStatus::Completed);
        REQUIRE(r.entries.size() == names.size());
        for (const auto& e : r.entries) {
            CHECK(e.win_error == 87);
            CHECK(e.sid.empty());
        }
    }
    SECTION("a name holding a NUL") {
        const std::vector<std::string> names{"CORP\\jsmith", std::string{"CORP\\js\0mith", 12}};
        const auto r = read_account_sids(names, yuzu::agent::win::kAccountSidDeadline);
        REQUIRE(r.status == BoundedStatus::Completed);
        REQUIRE(r.entries.size() == 2);
        CHECK(r.entries[0].win_error == 87); // the whole request is refused, not just that name
        CHECK(r.entries[1].win_error == 87);
    }
}

TEST_CASE("read_account_sids completes with this OS's answer", "[bounded_os_call][agent]") {
    const auto r = read_account_sids({"NT AUTHORITY\\SYSTEM"}, yuzu::agent::win::kAccountSidDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.entries.size() == 1);
#ifdef _WIN32
    CHECK(r.entries[0].win_error == 0);
    CHECK(r.entries[0].sid == "S-1-5-18");
#else
    CHECK(r.entries[0].win_error == 120);
    CHECK(r.entries[0].sid.empty());
#endif
}
