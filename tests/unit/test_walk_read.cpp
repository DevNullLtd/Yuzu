/**
 * test_walk_read.cpp -- agent core's bounded walk reads (yuzu/agent/walk_read.hpp): a read stalled on its
 * worker is left behind once the stop flag is set, and is never an answer. What the reads say about a real
 * tree is covered through the Imprint shell (test_imprint_fs_posix.cpp).
 *
 * TEST-EFFICIENCY JUSTIFICATION: the property is a wait that ends; one case waits out the give-up grace
 * (two seconds) and starts one worker. Nothing is timed to pass.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/walk_read.hpp>

#include "test_bounded_return.hpp"
#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <memory>

namespace {

using namespace std::chrono_literals;

std::shared_future<void>& stall() {
    static std::shared_future<void> gate;
    return gate;
}

} // namespace

TEST_CASE("walk read: a stalled worker holds neither the caller nor the next call once the stop flag is set",
          "[walk_read][bounded_os_call][agent]") {
    std::promise<void> release;
    stall() = release.get_future().share();
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] { stall().wait(); });
    const auto stop = std::make_shared<std::atomic<bool>>(true);
    const yuzu::agent::WalkVolume volume{};

    yuzu::test::must_return_within(60s, "a stamp stalled on its worker", [&] {
        const auto first = yuzu::agent::read_walk_stamp(volume, "/", "x", stop, 10min);
        CHECK(first.status == yuzu::agent::BoundedStatus::TimedOut);
        const auto next = yuzu::agent::read_walk_stamp(volume, "/", "x", stop, 10min);
        CHECK(next.status == yuzu::agent::BoundedStatus::Abandoned);
    });

    yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
    release.set_value();
    CHECK(yuzu::test::spin_until([&] {
        return yuzu::agent::read_walk_stamp(volume, "/", "x", nullptr, 10s).status ==
               yuzu::agent::BoundedStatus::Completed;
    }));
}
