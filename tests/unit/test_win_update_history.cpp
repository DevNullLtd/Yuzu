/**
 * test_win_update_history.cpp -- yuzu::agent::win::read_update_history (agent-core): the bounded
 * Windows Update Agent history read. The injected-reader cases run on every OS and use the seam's own
 * slot, so a blocked test reader never makes the production read answer Abandoned. The COM walk itself
 * runs only on Windows, where the last case reads this machine's real history.
 *
 * Ordering comes from promises; anything an abandonable reader touches is captured BY VALUE.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_update_history.hpp>

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <memory>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::kUpdateHistoryDeadline;
using yuzu::agent::win::read_update_history;
using yuzu::agent::win::read_update_history_for_test;
using yuzu::agent::win::UpdateHistoryRead;
using yuzu::agent::win::UpdateHistoryStage;

TEST_CASE("read_update_history_for_test returns the injected answer",
          "[bounded_os_call][update_history][agent]") {
    const auto r = read_update_history_for_test(5000ms, [] {
        UpdateHistoryRead out;
        out.total = 1;
        out.entries.push_back({"Update (KB1)", "id-1", 46357.5, 1, 2, 0});
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.stage == UpdateHistoryStage::none);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].title == "Update (KB1)");
    CHECK(r.entries[0].update_id == "id-1");
    CHECK(r.entries[0].date == 46357.5);
    CHECK(r.entries[0].operation == 1);
    CHECK(r.entries[0].result_code == 2);
}

TEST_CASE("a never-returning history reader times out, then Abandoned, then recovers",
          "[bounded_os_call][update_history][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the seam's slot.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<UpdateHistoryRead()> stalled = [opened = gate.get_future().share(), entered,
                                                        calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return UpdateHistoryRead{};
    };

    const auto first = read_update_history_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.entries.empty());
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    // The production slot is not the seam's: while the test reader is blocked it still answers.
    CHECK(read_update_history(kUpdateHistoryDeadline).status == BoundedStatus::Completed);

    const auto second = read_update_history_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_update_history_for_test(5000ms, [] { return UpdateHistoryRead{}; }).status ==
               BoundedStatus::Completed;
    }));
}

TEST_CASE("read_update_history completes with this OS's answer",
          "[bounded_os_call][update_history][agent]") {
    const auto r = read_update_history(kUpdateHistoryDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
#ifdef _WIN32
    CHECK(r.api_available);
    INFO("stage " << static_cast<int>(r.stage) << " hresult " << r.hresult);
    CHECK(r.stage == UpdateHistoryStage::none);
    CHECK(r.entries.size() <= yuzu::agent::win::kMaxUpdateHistoryEntries);
#else
    CHECK_FALSE(r.api_available);
    CHECK(r.stage == UpdateHistoryStage::none);
    CHECK(r.entries.empty());
#endif
}
