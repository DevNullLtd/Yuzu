/**
 * test_open_descriptor_probe_lane.cpp -- the probe lane (agents/core/src/
 * open_descriptor_probe_lane.hpp) over an injected job that records its order. No OS handle, so it
 * runs on every host. A case that expects an answer gives a stall no healthy thread reaches; a job
 * that blocks does so on a latch the case holds, so no verdict depends on timing.
 */

#include <catch2/catch_test_macros.hpp>

#include "open_descriptor_probe_lane.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

using yuzu::agent::detail::ProbeLane;
using yuzu::agent::detail::ProbeMiss;
using yuzu::agent::detail::ProbeThreadStart;

namespace {

constexpr auto kLong = std::chrono::seconds{30};

/// What the jobs of one case did, in order, and the threads they were released on.
struct Trace {
    std::mutex mutex;
    std::vector<std::string> lines;
    std::vector<std::thread::id> closed_on;

    void add(std::string line) {
        const std::lock_guard lock{mutex};
        if (line == "close")
            closed_on.push_back(std::this_thread::get_id());
        lines.push_back(std::move(line));
    }
    std::vector<std::string> read() {
        const std::lock_guard lock{mutex};
        return lines;
    }
};

/// Three queries on what it owns, and the release of it. A moved-from job owns nothing.
struct FakeJob {
    std::shared_ptr<Trace> trace;

    explicit FakeJob(std::shared_ptr<Trace> t) : trace(std::move(t)) {}
    FakeJob(FakeJob&&) noexcept = default;
    ~FakeJob() {
        if (trace)
            trace->add("close");
    }

    std::string run(const std::atomic<bool>& retired) noexcept {
        for (int step = 1; step <= 3; ++step) {
            if (step > 1 && retired)
                break;
            trace->add("use" + std::to_string(step));
        }
        return "answer";
    }
};

const std::vector<std::string> kOneProbe{"use1", "use2", "use3", "close"};

} // namespace

TEST_CASE("probe lane: the job runs and is released on the lane thread before the answer",
          "[open_descriptors][bounded_os_call][agent]") {
    auto trace = std::make_shared<Trace>();
    ProbeLane<FakeJob> lane;
    const auto first = lane.ask({}, FakeJob{trace}, kLong);
    REQUIRE(first);
    CHECK(*first == "answer");
    CHECK(trace->read() == kOneProbe);
    REQUIRE(lane.ask({}, FakeJob{trace}, kLong));
    CHECK(trace->read().size() == 2 * kOneProbe.size());
    REQUIRE(trace->closed_on.size() == 2); // once per job
    CHECK(trace->closed_on[0] != std::this_thread::get_id());
    CHECK(trace->closed_on[0] == trace->closed_on[1]); // one thread serves both
}

TEST_CASE("probe lane: a thread that cannot start leaves the job with the caller",
          "[open_descriptors][bounded_os_call][agent]") {
    auto trace = std::make_shared<Trace>();
    ProbeLane<FakeJob> lane{[](std::function<void()>) {
        throw std::system_error{std::make_error_code(std::errc::resource_unavailable_try_again)};
    }};
    {
        FakeJob job{trace};
        const auto got = lane.ask({}, std::move(job), kLong);
        REQUIRE_FALSE(got);
        CHECK(got.error() == ProbeMiss::no_lane);
        CHECK(job.trace == trace); // not moved from
        CHECK(trace->read().empty());
    }
    CHECK(trace->read() == std::vector<std::string>{"close"});
    CHECK(trace->closed_on == std::vector{std::this_thread::get_id()});
}

TEST_CASE("probe lane: the thread starts at the first ask and ends with the lane",
          "[open_descriptors][bounded_os_call][agent]") {
    auto ended = std::make_shared<std::promise<void>>();
    auto done = ended->get_future();
    std::size_t started = 0;
    const ProbeThreadStart watched = [ended, &started](std::function<void()> body) {
        ++started;
        std::thread([ended, body = std::move(body)] {
            body();
            ended->set_value();
        }).detach();
    };
    { const ProbeLane<FakeJob> idle{watched}; }
    CHECK(started == 0);
    {
        ProbeLane<FakeJob> lane{watched};
        REQUIRE(lane.ask({}, FakeJob{std::make_shared<Trace>()}, kLong));
        CHECK(started == 1);
    }
    CHECK(done.wait_for(kLong) == std::future_status::ready);
}
