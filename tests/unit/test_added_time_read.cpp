/**
 * test_added_time_read.cpp -- yuzu::agent::read_added_times (added_time_read.hpp). Every case but
 * the last injects the per-path read through the seam.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on the disk): no fixture stands in for
 * getattrlist itself, so one case reads this test's own temporary file.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/added_time_read.hpp>

#include "test_helpers.hpp"

#include <cerrno>
#include <chrono>
#include <fstream>
#include <functional>
#include <future>
#include <new>
#include <string>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::AddedTime;
using yuzu::agent::AddedTimesRead;
using yuzu::agent::BoundedStatus;
using yuzu::agent::kAddedTimeDeadline;
using yuzu::agent::kMaxAddedTimePaths;
using yuzu::agent::read_added_times;
using yuzu::agent::read_added_times_for_test;
using State = AddedTime::State;

namespace {

AddedTime by_name(const std::string& path) {
    if (path == "read")
        return {State::read, 1767225600};
    if (path == "none")
        return {State::not_stored};
    return {State::failed, 0, EACCES};
}

/// A reader whose copy fails once `*armed`: the pass cannot be set up.
struct ThrowingCopy {
    const bool* armed;
    explicit ThrowingCopy(const bool* a) : armed(a) {}
    ThrowingCopy(const ThrowingCopy& other) : armed(other.armed) {
        if (*armed)
            throw std::bad_alloc{};
    }
    AddedTime operator()(const std::string&) const { return {State::not_stored}; }
};

} // namespace

TEST_CASE("a completed pass has one answer per path, in order",
          "[added_time][bounded_os_call][agent]") {
    const auto r = read_added_times_for_test({"read", "none", "bad"}, kAddedTimeDeadline, by_name);
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.times.size() == 3);
    CHECK(r.times[0].state == State::read);
    CHECK(r.times[0].seconds == 1767225600);
    CHECK(r.times[1].state == State::not_stored);
    CHECK(r.times[2].state == State::failed);
    CHECK(r.times[2].error == EACCES);
}

TEST_CASE("a path past the cap is not read", "[added_time][bounded_os_call][agent]") {
    const std::vector<std::string> paths(kMaxAddedTimePaths + 1, "read");
    const auto r = read_added_times_for_test(paths, kAddedTimeDeadline, by_name);
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.times.size() == paths.size());
    CHECK(r.times[kMaxAddedTimePaths - 1].state == State::read);
    CHECK(r.times.back().state == State::failed);
    CHECK(r.times.back().error == E2BIG);
}

TEST_CASE("a blocked read times out with no answers", "[added_time][bounded_os_call][agent]") {
    std::promise<void> gate;
    auto opened = gate.get_future().share();
    AddedTimesRead r;
    {
        // Opens the gate on every way out, so no worker is left holding the slot.
        yuzu::test::ScopeExit opener{[&] { gate.set_value(); }};
        r = read_added_times_for_test({"a"}, 50ms, [opened](const std::string&) {
            opened.wait();
            return AddedTime{State::not_stored};
        });
    }
    CHECK(r.status == BoundedStatus::TimedOut);
    CHECK(r.times.empty());
    CHECK(yuzu::test::spin_until([] {
        return read_added_times_for_test({}, kAddedTimeDeadline, by_name).status ==
               BoundedStatus::Completed;
    }));
}

TEST_CASE("a pass that cannot be set up is Rejected", "[added_time][bounded_os_call][agent]") {
    bool armed = false;
    const std::function<AddedTime(const std::string&)> reader = ThrowingCopy{&armed};
    armed = true;
    const auto r = read_added_times_for_test({"a"}, kAddedTimeDeadline, reader);
    CHECK(r.status == BoundedStatus::Rejected);
    CHECK(r.times.empty());
}

TEST_CASE("the real pass reads a new file's added time", "[added_time][bounded_os_call][agent]") {
    const yuzu::test::TempDbFile file{"yuzu_test_added_time_"};
    std::ofstream{file.path} << "x";
    const std::string missing = file.path.string() + ".absent";
    const auto r = read_added_times({file.path.string(), missing}, kAddedTimeDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.times.size() == 2);
#ifdef __APPLE__
    CHECK(r.times[0].state == State::read);
    CHECK(r.times[0].seconds > 1767225600);
    CHECK(r.times[1].state == State::failed);
    CHECK(r.times[1].error == ENOENT);
#else
    CHECK(r.times[0].state == State::not_stored);
    CHECK(r.times[1].state == State::not_stored);
#endif
}
