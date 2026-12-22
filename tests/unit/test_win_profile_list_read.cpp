/**
 * test_win_profile_list_read.cpp -- yuzu::agent::win::read_profile_list (agent-core).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so each
 * one that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover.
 * Ordering comes from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and, in the one real
 * case, the registry): the deadline on a detached worker is the property under test (one 200 ms
 * wait). The real case is one bounded read of this host's ProfileList; on Windows it is the only
 * check that the shipped reader answers at all.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_profile_list_read.hpp>

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <string>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::kProfileListNoMoreItems;
using yuzu::agent::win::kProfileListNotImplemented;
using yuzu::agent::win::ProfileListRead;
using yuzu::agent::win::read_profile_list;
using yuzu::agent::win::read_profile_list_for_test;

TEST_CASE("read_profile_list_for_test returns the injected list and the hive names", "[bounded_os_call][agent]") {
    const auto r = read_profile_list_for_test(5000ms, [] {
        ProfileListRead out;
        out.last_rc = kProfileListNoMoreItems;
        out.at_cap = true;
        out.truncated = true;
        out.record_failures = 2;
        out.records.push_back({"S-1-5-21-1-2-3-1001", "C:\\Users\\jsmith", false});
        out.records.push_back({"S-1-5-21-1-2-3-1002", "", true});
        out.hku_names = {"S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001_Classes"};
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.root_rc == 0);
    CHECK(r.last_rc == kProfileListNoMoreItems);
    CHECK(r.at_cap);
    CHECK(r.truncated);
    CHECK(r.record_failures == 2);
    REQUIRE(r.records.size() == 2);
    CHECK(r.records[0].sid == "S-1-5-21-1-2-3-1001");
    CHECK(r.records[0].profile_image_path == "C:\\Users\\jsmith");
    CHECK_FALSE(r.records[0].profile_image_path_unreadable);
    CHECK(r.records[1].profile_image_path.empty());
    CHECK(r.records[1].profile_image_path_unreadable);
    CHECK(r.hku_error.empty());
    CHECK(r.hku_names.size() == 2);
}

TEST_CASE("the answer of read_profile_list_for_test holds copies, not what the reader owned",
          "[bounded_os_call][agent]") {
    auto owned = std::make_shared<ProfileListRead>();
    owned->records.push_back({"S-1-5-18", "C:\\Windows\\system32\\config\\systemprofile", false});
    owned->hku_names = {"S-1-5-18"};
    const auto r = read_profile_list_for_test(5000ms, [owned] { return *owned; });
    REQUIRE(r.status == BoundedStatus::Completed);
    // what the reader held changes after the call returns: the answer does not
    owned->records.clear();
    owned->hku_names.clear();
    owned->records.push_back({"S-1-5-19", "elsewhere", true});
    REQUIRE(r.records.size() == 1);
    CHECK(r.records[0].sid == "S-1-5-18");
    CHECK(r.hku_names == std::vector<std::string>{"S-1-5-18"});
}

TEST_CASE("a never-returning profile list reader times out, then Abandoned, then recovers",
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
    const std::function<ProfileListRead()> stalled = [opened = gate.get_future().share(), entered, calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return ProfileListRead{};
    };

    const auto first = read_profile_list_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.records.empty());
    CHECK(first.hku_names.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_profile_list_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1); // the second call's reader never ran

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_profile_list_for_test(5000ms, [] { return ProfileListRead{}; }).status == BoundedStatus::Completed;
    }));
}

TEST_CASE("read_profile_list completes with this OS's answer", "[bounded_os_call][agent]") {
    const auto r = read_profile_list(yuzu::agent::win::kProfileListDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
#ifdef _WIN32
    CHECK(r.root_rc == 0); // every Windows host has a ProfileList
    CHECK_FALSE(r.records.empty());
    CHECK((r.hku_error.empty() ? !r.hku_names.empty() : r.hku_names.empty())); // a failed listing hands back no names
#else
    CHECK(r.root_rc == kProfileListNotImplemented);
    CHECK_FALSE(r.hku_error.empty());
    CHECK(r.records.empty());
    CHECK(r.hku_names.empty());
#endif
}
