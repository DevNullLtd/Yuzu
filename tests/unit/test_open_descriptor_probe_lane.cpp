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

using yuzu::agent::detail::ProbeKey;
using yuzu::agent::detail::ProbeLane;
using yuzu::agent::detail::ProbeMiss;
using yuzu::agent::detail::ProbeRegistry;
using yuzu::agent::detail::ProbeThreadStart;

namespace {

constexpr auto kLong = std::chrono::seconds{30};
constexpr auto kStall = std::chrono::milliseconds{5}; ///< only for a job held on a latch

std::chrono::steady_clock::time_point soon() {
    return std::chrono::steady_clock::now() + kLong;
}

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
    std::shared_future<void> gate; ///< waited on inside query `block_at`
    int block_at{0};
    std::string answer{"answer"};

    explicit FakeJob(std::shared_ptr<Trace> t, std::shared_future<void> g = {}, int at = 0)
        : trace(std::move(t)), gate(std::move(g)), block_at(at) {}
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
            if (step == block_at)
                gate.wait();
        }
        return answer;
    }
};

const std::vector<std::string> kOneProbe{"use1", "use2", "use3", "close"};

} // namespace

TEST_CASE("probe lane: the job runs and is released on the lane thread before the answer",
          "[open_descriptors][bounded_os_call][agent]") {
    auto trace = std::make_shared<Trace>();
    ProbeLane<FakeJob> lane{std::make_shared<ProbeRegistry>(), 4};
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
    auto registry = std::make_shared<ProbeRegistry>();
    ProbeLane<FakeJob> lane{registry, 4, [](std::function<void()>) {
                                throw std::system_error{std::make_error_code(
                                    std::errc::resource_unavailable_try_again)};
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
    CHECK(registry->wait_idle(std::chrono::steady_clock::now()) == 0);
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
    auto registry = std::make_shared<ProbeRegistry>();
    { const ProbeLane<FakeJob> idle{registry, 4, watched}; }
    CHECK(started == 0);
    {
        ProbeLane<FakeJob> lane{registry, 4, watched};
        REQUIRE(lane.ask({}, FakeJob{std::make_shared<Trace>()}, kLong));
        CHECK(started == 1);
    }
    CHECK(done.wait_for(kLong) == std::future_status::ready);
}

TEST_CASE("probe lane: a blocked job is stalled and parked, and a fresh thread serves the next",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    auto blocked = std::make_shared<Trace>();
    auto healthy = std::make_shared<Trace>();
    std::promise<void> release;
    {
        ProbeLane<FakeJob> lane{registry, 4};
        FakeJob job{blocked, release.get_future().share(), 1};
        job.answer = "stale";
        const auto first = lane.ask({}, std::move(job), kStall);
        REQUIRE_FALSE(first);
        CHECK(first.error() == ProbeMiss::stalled);
        CHECK(registry->parked() == 1);
        const auto second = lane.ask({}, FakeJob{healthy}, kLong);
        REQUIRE(second);
        CHECK(*second == "answer");
        CHECK(healthy->read() == kOneProbe);
        release.set_value();
        // The retired thread posts nothing: a later ask gets its own job's answer.
        const auto third = lane.ask({}, FakeJob{healthy}, kLong);
        REQUIRE(third);
        CHECK(*third == "answer");
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK(registry->parked() == 0);
    // Released inside the first query: no further query, one release, on the lane thread.
    CHECK(blocked->read() == std::vector<std::string>{"use1", "close"});
    REQUIRE(blocked->closed_on.size() == 1);
    CHECK(blocked->closed_on[0] != std::this_thread::get_id());
    CHECK(blocked->closed_on[0] != healthy->closed_on.at(0));
}

TEST_CASE("probe lane: a retire during the second query stops the third",
          "[open_descriptors][bounded_os_call][agent]") {
    // A thread slow to start can be retired before it reaches the second query. The stall then
    // grows until the retire lands inside it; no attempt may run the third.
    std::vector<std::string> log;
    for (auto stall = kStall; stall <= kStall * 1000; stall *= 10) {
        auto registry = std::make_shared<ProbeRegistry>();
        auto trace = std::make_shared<Trace>();
        std::promise<void> release;
        {
            ProbeLane<FakeJob> lane{registry, 4};
            const auto got = lane.ask({}, FakeJob{trace, release.get_future().share(), 2}, stall);
            REQUIRE_FALSE(got);
            release.set_value();
        }
        REQUIRE(registry->wait_idle(soon()) == 0);
        log = trace->read();
        if (log.size() == 3)
            break;
        CHECK(log == std::vector<std::string>{"use1", "close"});
    }
    CHECK(log == std::vector<std::string>{"use1", "use2", "close"});
}

TEST_CASE("probe lane: at the parked cap no thread starts and the job stays with the caller",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    auto trace = std::make_shared<Trace>();
    std::promise<void> release;
    const std::shared_future<void> gate = release.get_future().share();
    std::atomic<int> started{0};
    const ProbeThreadStart counted = [&started](std::function<void()> body) {
        ++started;
        std::thread(std::move(body)).detach();
    };
    {
        ProbeLane<FakeJob> lane{registry, 2, counted};
        for (int i = 0; i < 2; ++i)
            REQUIRE_FALSE(lane.ask({}, FakeJob{trace, gate, 1}, kStall));
        CHECK(registry->parked() == 2);
        FakeJob kept{trace};
        const auto got = lane.ask({}, std::move(kept), kLong);
        REQUIRE_FALSE(got);
        CHECK(got.error() == ProbeMiss::no_lane);
        CHECK(kept.trace == trace);
        CHECK(registry->parked() == 2);
        CHECK(started == 2);
        release.set_value();
        REQUIRE(registry->wait_idle(soon()) == 0); // both lane threads were retired
        CHECK(registry->parked() == 0);
        CHECK(lane.ask({}, FakeJob{trace}, kLong)); // room again
    }
    CHECK(registry->wait_idle(soon()) == 0);
}

TEST_CASE("probe lane: a parked thread outlives its lane and the caller's registry reference",
          "[open_descriptors][bounded_os_call][agent]") {
    auto trace = std::make_shared<Trace>();
    std::promise<void> release;
    auto ended = std::make_shared<std::promise<void>>();
    auto done = ended->get_future();
    {
        ProbeLane<FakeJob> lane{std::make_shared<ProbeRegistry>(), 4,
                                [ended](std::function<void()> body) {
                                    std::thread([ended, body = std::move(body)] {
                                        body();
                                        ended->set_value();
                                    }).detach();
                                }};
        REQUIRE_FALSE(lane.ask({}, FakeJob{trace, release.get_future().share(), 1}, kStall));
    }
    release.set_value();
    REQUIRE(done.wait_for(kLong) == std::future_status::ready);
    CHECK(trace->read() == std::vector<std::string>{"use1", "close"});
}

TEST_CASE("probe lane: a stuck object is skipped by its address, else by its exact handle",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    auto trace = std::make_shared<Trace>();
    std::promise<void> release;
    const std::shared_future<void> gate = release.get_future().share();
    std::atomic<int> started{0};
    ProbeLane<FakeJob> lane{registry, 4, [&started](std::function<void()> body) {
                                ++started;
                                std::thread(std::move(body)).detach();
                            }};
    constexpr std::uint64_t kObject = 0xFFFF'A801'0000'1000;
    const ProbeKey addressed{.object = kObject, .pid = 10, .created = 100, .value = 4};
    const ProbeKey unaddressed{.object = 0, .pid = 10, .created = 100, .value = 8};
    REQUIRE_FALSE(lane.ask(addressed, FakeJob{trace, gate, 1}, kStall));
    REQUIRE_FALSE(lane.ask(unaddressed, FakeJob{trace, gate, 1}, kStall));

    CHECK(lane.stuck(addressed));
    CHECK(lane.stuck({kObject, 99, 5, 12})); // the same object, whoever holds it
    CHECK_FALSE(lane.stuck({kObject + 8, 10, 100, 4}));
    CHECK(lane.stuck({0, 10, 100, 4})); // no address to compare: the same handle
    CHECK(lane.stuck(unaddressed));
    CHECK(lane.stuck({kObject + 8, 10, 100, 8}));
    CHECK_FALSE(lane.stuck({0, 10, 101, 8})); // the pid was reused
    CHECK_FALSE(lane.stuck({0, 10, 100, 12}));
    CHECK_FALSE(lane.stuck({0, 11, 100, 8}));
    CHECK(started == 2); // asking whether it is stuck starts nothing

    release.set_value();
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK_FALSE(lane.stuck(addressed)); // the object is probed again
    CHECK_FALSE(lane.stuck(unaddressed));
    CHECK(lane.ask(addressed, FakeJob{trace}, kLong));
}
