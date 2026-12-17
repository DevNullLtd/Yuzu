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

#include "device_load_read.hpp" // set_device_load_for_test

#include "test_bounded_return.hpp"
#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <fstream>
#include <future>
#include <filesystem>
#include <memory>

namespace {

using namespace std::chrono_literals;

std::shared_future<void>& stall() {
    static std::shared_future<void> gate;
    return gate;
}

std::atomic<int> g_load_reads{0};

yuzu::shared::DeviceLoadReading counted_busy_reading(yuzu::agent::DeviceLoadBaseline&) {
    ++g_load_reads;
    yuzu::shared::DeviceLoadReading r;
    r.cpu_pct = 99.0;
    return r;
}

} // namespace

TEST_CASE("walk read: the free-space probe answers bytes, and a stalled one is left behind", "[walk_read][agent]") {
    const auto here = std::filesystem::temp_directory_path();
    const auto read = yuzu::agent::read_free_space(here, nullptr, 10s);
    CHECK(read.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(read.bytes.value_or(0) > 0);
    std::promise<void> release;
    stall() = release.get_future().share();
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] { stall().wait(); });
    const auto stop = std::make_shared<std::atomic<bool>>(true);
    yuzu::test::must_return_within(60s, "a stalled free-space probe", [&] {
        CHECK_FALSE(yuzu::agent::read_free_space(here, stop, 10min).bytes);
    });
    yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
    release.set_value();
    CHECK(yuzu::test::spin_until([&] {
        return yuzu::agent::read_free_space(here, nullptr, 10s).status == yuzu::agent::BoundedStatus::Completed;
    }));
}

TEST_CASE("walk read: a second caller waits behind a healthy read", "[walk_read][bounded_os_call][agent]") {
    std::promise<void> release;
    stall() = release.get_future().share();
    static std::atomic<int> entered;
    entered = 0;
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] {
        if (entered.fetch_add(1) == 0)
            stall().wait();
    });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_read_hook_for_test(nullptr); }};
    const yuzu::agent::WalkVolume volume{};
    auto read = [&volume] { return yuzu::agent::read_walk_stamp(volume, "/", "x", nullptr, 30s).status; };
    auto first = std::async(std::launch::async, read);
    CHECK(yuzu::test::spin_until([] { return entered.load() == 1; }));
    auto second = std::async(std::launch::async, read);
    // It cannot be answered while the first holds the slot: an immediate answer would be `Busy`.
    CHECK(second.wait_for(200ms) == std::future_status::timeout);
    release.set_value();
    CHECK(first.get() == yuzu::agent::BoundedStatus::Completed);
    CHECK(second.get() == yuzu::agent::BoundedStatus::Completed);
}

#if !defined(_WIN32)
TEST_CASE("walk read: a hash reads the device's load between its reads", "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_read_"};
    std::filesystem::create_directories(tmp.path);
    const auto file = std::filesystem::canonical(tmp.path) / "big";
    std::ofstream(file, std::ios::binary) << std::string(4 * 1024 * 1024, 'z');
    yuzu::shared::file_search::GovernorLimits pace;
    pace.work_quantum = 1ms;
    pace.load.interval = 1ms;
    pace.load.busy_pause = 1ms;
    yuzu::agent::detail::set_device_load_for_test(&counted_busy_reading, true);
    const yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_device_load_for_test(nullptr, false); }};
    const auto r = yuzu::agent::hash_walk_file({}, file.string(), pace, nullptr, 60s);
    CHECK(r.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(g_load_reads.load() > 0);
}
#endif

TEST_CASE("walk read: a read that never returns holds its own volume's slot and no other",
          "[walk_read][bounded_os_call][agent]") {
    std::promise<void> release;
    stall() = release.get_future().share();
    static std::atomic<int> entered;
    entered = 0;
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] {
        if (entered.fetch_add(1) == 0)
            stall().wait();
    });
    const auto stop = std::make_shared<std::atomic<bool>>(true);
    const yuzu::agent::WalkVolume hung{"/yuzu_test_hung", {}, {}};
    const yuzu::agent::WalkVolume healthy{"/yuzu_test_healthy", {}, {}};
    yuzu::test::must_return_within(60s, "a stamp stalled on its worker", [&] {
        CHECK(yuzu::agent::read_walk_stamp(hung, "/", "x", stop, 10min).status == yuzu::agent::BoundedStatus::TimedOut);
    });
    CHECK(yuzu::agent::read_walk_stamp(healthy, "/", "x", nullptr, 10s).status == yuzu::agent::BoundedStatus::Completed);
    CHECK(yuzu::agent::read_walk_stamp(hung, "/", "x", nullptr, 10s).status == yuzu::agent::BoundedStatus::Abandoned);
    yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
    release.set_value();
    CHECK(yuzu::test::spin_until([&] {
        return yuzu::agent::read_walk_stamp(hung, "/", "x", nullptr, 10s).status == yuzu::agent::BoundedStatus::Completed;
    }));
}

#if defined(__APPLE__)
TEST_CASE("walk read: nothing is opened or read when cloud files cannot be kept unmaterialised", "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_dataless_"};
    std::filesystem::create_directories(tmp.path);
    const auto dir = std::filesystem::canonical(tmp.path);
    std::ofstream(dir / "a", std::ios::binary) << "abc";
    static std::atomic<int> reads;
    reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++reads; });
    yuzu::agent::detail::set_walk_dataless_failure_for_test(true);
    const yuzu::test::ScopeExit restore{[] {
        yuzu::agent::detail::set_walk_dataless_failure_for_test(false);
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
    }};
    const yuzu::agent::WalkVolume volume{dir.string(), {}, "apfs"};
    const auto page = yuzu::agent::read_walk_page(volume, dir.string(), {}, 10, nullptr, 30s);
    CHECK(page.status == yuzu::agent::BoundedStatus::Rejected);
    CHECK(page.list.entries.empty());
    CHECK(yuzu::agent::read_walk_stamp(volume, dir.string(), "a", nullptr, 30s).status ==
          yuzu::agent::BoundedStatus::Rejected);
    CHECK(yuzu::agent::hash_walk_file(volume, (dir / "a").string(), {}, nullptr, 30s).status ==
          yuzu::agent::BoundedStatus::Rejected);
    CHECK(reads.load() == 0);
    CHECK_FALSE(yuzu::agent::walk_thread_scope());
}
#endif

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
