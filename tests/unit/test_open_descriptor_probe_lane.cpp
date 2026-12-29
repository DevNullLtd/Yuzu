/**
 * test_open_descriptor_probe_lane.cpp -- the probe lane (agents/core/src/
 * open_descriptor_probe_lane.hpp) over an injected job that records its order. No OS handle, so it
 * runs on every host. A case that expects an answer gives a stall no healthy thread reaches; a job
 * that blocks does so on a latch the case holds, so no verdict depends on timing.
 */

#include <catch2/catch_test_macros.hpp>

#include "open_descriptor_probe_lane.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <future>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

using yuzu::agent::detail::HeldProbeHandle;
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

/// A destructor the case holds: it sets `entered` and returns once `release` is set.
struct Hold {
    std::promise<void> entered;
    std::promise<void> release;
    std::shared_future<void> released = release.get_future().share();
};

/// Three queries on what it owns, and the release of it. A moved-from job owns nothing.
struct FakeJob {
    std::shared_ptr<Trace> trace;
    std::shared_future<void> gate; ///< waited on inside query `block_at`
    int block_at{0};
    std::string answer{"answer"};
    std::shared_ptr<Hold> hold{}; ///< keeps the destructor from returning
    bool retired_first{false};    ///< reads `retired` before its first query, as the Windows job does
    std::unique_ptr<HeldProbeHandle> held{};

    /// The registry ticket of the duplicate the job holds, 0 for none.
    std::uint64_t held_ticket() const noexcept { return held ? held->ticket() : 0; }

    explicit FakeJob(std::shared_ptr<Trace> t, std::shared_future<void> g = {}, int at = 0)
        : trace(std::move(t)), gate(std::move(g)), block_at(at) {}
    FakeJob(FakeJob&&) noexcept = default;
    ~FakeJob() {
        if (!trace)
            return;
        if (hold) {
            hold->entered.set_value();
            hold->released.wait();
        }
        trace->add("close");
    }

    std::string run(const std::atomic<bool>& retired) noexcept {
        for (int step = 1; step <= 3; ++step) {
            if ((step > 1 || retired_first) && retired)
                break;
            trace->add("use" + std::to_string(step));
            if (step == block_at)
                gate.wait();
        }
        return answer;
    }
};

const std::vector<std::string> kOneProbe{"use1", "use2", "use3", "close"};

/// The factory `ProbeLane::ask` takes: makes one job when the lane asks, counted in `made`.
auto make_job(std::shared_ptr<Trace> trace, std::shared_future<void> gate = {}, int block_at = 0,
              int* made = nullptr, std::shared_ptr<Hold> hold = {}) {
    return [=]() noexcept -> std::optional<FakeJob> {
        if (made)
            ++*made;
        FakeJob job{trace, gate, block_at};
        job.hold = hold;
        return job;
    };
}

} // namespace

TEST_CASE("probe lane: the job runs and is released on the lane thread before the answer",
          "[open_descriptors][bounded_os_call][agent]") {
    auto trace = std::make_shared<Trace>();
    ProbeLane<FakeJob> lane{std::make_shared<ProbeRegistry>(), 4};
    const auto first = lane.ask({}, kLong, make_job(trace));
    REQUIRE(first);
    CHECK(*first == "answer");
    CHECK(trace->read() == kOneProbe);
    REQUIRE(lane.ask({}, kLong, make_job(trace)));
    CHECK(trace->read().size() == 2 * kOneProbe.size());
    REQUIRE(trace->closed_on.size() == 2); // once per job
    CHECK(trace->closed_on[0] != std::this_thread::get_id());
    CHECK(trace->closed_on[0] == trace->closed_on[1]); // one thread serves both
}

TEST_CASE("probe lane: a thread that cannot start makes no job",
          "[open_descriptors][bounded_os_call][agent]") {
    auto trace = std::make_shared<Trace>();
    auto registry = std::make_shared<ProbeRegistry>();
    ProbeLane<FakeJob> lane{registry, 4, [](std::function<void()>) {
                                throw std::system_error{std::make_error_code(
                                    std::errc::resource_unavailable_try_again)};
                            }};
    int made = 0;
    const auto got = lane.ask({}, kLong, make_job(trace, {}, 0, &made));
    REQUIRE_FALSE(got);
    CHECK(got.error() == ProbeMiss::no_lane);
    CHECK(made == 0); // so nothing is released on the caller's thread
    CHECK(trace->read().empty());
    CHECK(registry->wait_idle(std::chrono::steady_clock::now()) == 0);
}

TEST_CASE("probe lane: a factory that answers nothing hands no job over",
          "[open_descriptors][bounded_os_call][agent]") {
    auto trace = std::make_shared<Trace>();
    ProbeLane<FakeJob> lane{std::make_shared<ProbeRegistry>(), 4};
    const auto got =
        lane.ask({}, kLong, []() noexcept -> std::optional<FakeJob> { return std::nullopt; });
    REQUIRE_FALSE(got);
    CHECK(got.error() == ProbeMiss::no_job);
    REQUIRE(lane.ask({}, kLong, make_job(trace))); // the thread is still there
    CHECK(trace->read() == kOneProbe);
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
        REQUIRE(lane.ask({}, kLong, make_job(std::make_shared<Trace>())));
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
        const std::shared_future<void> gate = release.get_future().share();
        const auto first = lane.ask({}, kStall, [&]() noexcept -> std::optional<FakeJob> {
            FakeJob job{blocked, gate, 1};
            job.answer = "stale";
            return job;
        });
        REQUIRE_FALSE(first);
        CHECK(first.error() == ProbeMiss::stalled);
        CHECK(registry->parked() == 1);
        const auto second = lane.ask({}, kLong, make_job(healthy));
        REQUIRE(second);
        CHECK(*second == "answer");
        CHECK(healthy->read() == kOneProbe);
        release.set_value();
        // The retired thread posts nothing: a later ask gets its own job's answer.
        const auto third = lane.ask({}, kLong, make_job(healthy));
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
            const auto got = lane.ask({}, stall, make_job(trace, release.get_future().share(), 2));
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

TEST_CASE("probe lane: at the parked cap no thread starts and no job is made",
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
            REQUIRE_FALSE(lane.ask({}, kStall, make_job(trace, gate, 1)));
        CHECK(registry->parked() == 2);
        int made = 0;
        const auto got = lane.ask({}, kLong, make_job(trace, {}, 0, &made));
        REQUIRE_FALSE(got);
        CHECK(got.error() == ProbeMiss::no_lane);
        CHECK(made == 0);
        CHECK(registry->parked() == 2);
        CHECK(started == 2);
        release.set_value();
        REQUIRE(registry->wait_idle(soon()) == 0); // both lane threads were retired
        CHECK(registry->parked() == 0);
        CHECK(lane.ask({}, kLong, make_job(trace))); // room again
    }
    CHECK(registry->wait_idle(soon()) == 0);
}

TEST_CASE("probe lane: a retired thread counts against the cap until its job is destroyed",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    auto trace = std::make_shared<Trace>();
    auto hold = std::make_shared<Hold>();
    std::promise<void> release;
    const ProbeKey key{.pid = 10, .created = 100, .value = 4};
    {
        ProbeLane<FakeJob> lane{registry, 1};
        REQUIRE_FALSE(lane.ask(
            key, kStall, make_job(trace, release.get_future().share(), 1, nullptr, hold)));
        CHECK(lane.stuck(key));
        release.set_value();
        REQUIRE(hold->entered.get_future().wait_for(kLong) == std::future_status::ready);
        // Inside the destructor: the probe is unlisted, and the thread is still counted.
        CHECK_FALSE(lane.stuck(key));
        CHECK(registry->parked() == 1);
        int made = 0;
        const auto got = lane.ask(key, kLong, make_job(trace, {}, 0, &made));
        REQUIRE_FALSE(got);
        CHECK(got.error() == ProbeMiss::no_lane);
        CHECK(made == 0);
        hold->release.set_value();
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK(registry->parked() == 0);
}

TEST_CASE("probe lane: a retire while a job is being destroyed posts no answer",
          "[open_descriptors][bounded_os_call][agent]") {
    // The job answers at once and then holds its destructor, so the stall retires the thread there.
    // A thread slow to start can be retired earlier; the stall then grows until it is not.
    const ProbeKey key{.pid = 10, .created = 100, .value = 4};
    bool in_destructor = false;
    for (auto stall = kStall; !in_destructor && stall <= kStall * 1000; stall *= 10) {
        auto registry = std::make_shared<ProbeRegistry>();
        auto hold = std::make_shared<Hold>();
        {
            ProbeLane<FakeJob> lane{registry, 1};
            const auto got = lane.ask(
                key, stall, make_job(std::make_shared<Trace>(), {}, 0, nullptr, hold));
            REQUIRE_FALSE(got); // never the answer of a job still being destroyed
            CHECK(got.error() == ProbeMiss::stalled);
            REQUIRE(hold->entered.get_future().wait_for(kLong) == std::future_status::ready);
            in_destructor = lane.stuck(key); // listed still: the retire found it in the destructor
            CHECK(registry->parked() == 1);
            hold->release.set_value();
        }
        REQUIRE(registry->wait_idle(soon()) == 0);
        CHECK(registry->parked() == 0);
        CHECK_FALSE(registry->stuck(key));
    }
    CHECK(in_destructor);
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
        REQUIRE_FALSE(lane.ask({}, kStall, make_job(trace, release.get_future().share(), 1)));
    }
    release.set_value();
    REQUIRE(done.wait_for(kLong) == std::future_status::ready);
    CHECK(trace->read() == std::vector<std::string>{"use1", "close"});
}

TEST_CASE("probe lane: a stuck handle is skipped by its pid, creation stamp and value",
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
    const ProbeKey first{.pid = 10, .created = 100, .value = 4};
    const ProbeKey second{.pid = 10, .created = 100, .value = 8};
    REQUIRE_FALSE(lane.ask(first, kStall, make_job(trace, gate, 1)));
    REQUIRE_FALSE(lane.ask(second, kStall, make_job(trace, gate, 1)));

    CHECK(lane.stuck(first));
    CHECK(lane.stuck(second));
    CHECK_FALSE(lane.stuck({10, 101, 8})); // the pid was reused
    CHECK_FALSE(lane.stuck({10, 100, 12}));
    CHECK_FALSE(lane.stuck({11, 100, 8}));
    CHECK(started == 2); // asking whether it is stuck starts nothing

    release.set_value();
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK_FALSE(lane.stuck(first)); // the handle is probed again
    CHECK_FALSE(lane.stuck(second));
    CHECK(lane.ask(first, kLong, make_job(trace)));
}

TEST_CASE("probe lane: a handle some probe holds is stuck until its name is destroyed",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    const ProbeLane<FakeJob> other{registry, 4}; // another listing's lane
    const ProbeKey own{.pid = 5, .created = 100, .value = 8};
    {
        HeldProbeHandle held{registry};
        CHECK_FALSE(other.stuck(own));
        held.hold(5, 8);
        CHECK(other.stuck(own));
        CHECK_FALSE(other.stuck({5, 100, 12}));
        CHECK_FALSE(other.stuck({6, 100, 8}));
    }
    CHECK_FALSE(other.stuck(own)); // a reuse of the value is asked about
}

TEST_CASE("probe lane: a parked job's own duplicate is stuck although no address matches",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    std::promise<void> release;
    // The probe asks about a handle of process 10; its duplicate is handle 8 of process 5.
    const ProbeKey target{.pid = 10, .created = 100, .value = 4};
    const ProbeKey duplicate{.pid = 5, .created = 200, .value = 8};
    {
        ProbeLane<FakeJob> lane{registry, 4};
        const std::shared_future<void> gate = release.get_future().share();
        auto held = std::make_unique<HeldProbeHandle>(registry);
        REQUIRE_FALSE(lane.ask(target, kStall, [&]() noexcept -> std::optional<FakeJob> {
            held->hold(5, 8);
            FakeJob job{std::make_shared<Trace>(), gate, 1};
            job.held = std::move(held);
            return job;
        }));
        CHECK(lane.stuck(duplicate));
        release.set_value();
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK_FALSE(registry->stuck(duplicate));
}

// ── a new duplicate against the parked ones ─────────────────────────────────

namespace {

/// Handle values stand for kernel handles: this table says which object each one names, and the
/// count says how often the comparison was made.
std::map<std::uintptr_t, int>& object_of() {
    static std::map<std::uintptr_t, int> table;
    return table;
}
std::atomic<int> g_compared{0};

bool same_object(void* a, void* b) noexcept {
    ++g_compared;
    const auto& table = object_of();
    const auto x = table.find(reinterpret_cast<std::uintptr_t>(a));
    const auto y = table.find(reinterpret_cast<std::uintptr_t>(b));
    return x != table.end() && y != table.end() && x->second == y->second;
}

void* handle(std::uintptr_t value) {
    return reinterpret_cast<void*>(value);
}

} // namespace

TEST_CASE("probe lane: a new duplicate matches a parked one by its object, whatever its value",
          "[open_descriptors][bounded_os_call][agent]") {
    object_of() = {{8, 1}, {12, 1}, {16, 2}};
    auto registry = std::make_shared<ProbeRegistry>();
    std::promise<void> release;
    const ProbeKey target{.pid = 10, .created = 100, .value = 4};
    {
        ProbeLane<FakeJob> lane{registry, 4};
        const std::shared_future<void> gate = release.get_future().share();
        auto held = std::make_unique<HeldProbeHandle>(registry);
        // The probe of handle 4 of process 10 holds duplicate 8 of this process, object 1, and stalls.
        REQUIRE_FALSE(lane.ask(target, kStall, [&]() noexcept -> std::optional<FakeJob> {
            held->hold(5, 8);
            FakeJob job{std::make_shared<Trace>(), gate, 1};
            job.held = std::move(held);
            return job;
        }));
        // The same object under another value (the target's handle churned) is the parked one.
        CHECK(registry->same_as_parked(handle(12), 12, same_object));
        CHECK_FALSE(registry->same_as_parked(handle(16), 16, same_object)); // another object
        // A duplicate is never compared with itself.
        g_compared = 0;
        CHECK_FALSE(registry->same_as_parked(handle(8), 8, same_object));
        CHECK(g_compared == 0);
        release.set_value();
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    // The duplicate is closed and its entry gone with it: nothing is compared with a closed handle.
    g_compared = 0;
    CHECK_FALSE(registry->same_as_parked(handle(12), 12, same_object));
    CHECK(g_compared == 0);
}

TEST_CASE("probe lane: a job still running is never a match, nor is a duplicate with no mark",
          "[open_descriptors][bounded_os_call][agent]") {
    object_of() = {{8, 1}, {12, 1}};
    g_compared = 0;
    auto registry = std::make_shared<ProbeRegistry>();
    HeldProbeHandle running{registry}; // a job of another lane, not retired
    running.hold(5, 8);
    CHECK_FALSE(registry->same_as_parked(handle(12), 12, same_object));
    CHECK(g_compared == 0);
}

TEST_CASE("probe lane: a mark made for a duplicate that is gone lands on no other",
          "[open_descriptors][bounded_os_call][agent]") {
    object_of() = {{8, 1}, {12, 1}};
    auto registry = std::make_shared<ProbeRegistry>();
    std::uint64_t gone = 0;
    {
        HeldProbeHandle first{registry};
        first.hold(5, 8);
        gone = first.ticket();
        CHECK(gone != 0);
    }
    HeldProbeHandle reused{registry}; // the OS gave the same value to the next duplicate
    reused.hold(5, 8);
    CHECK(reused.ticket() != gone);
    std::list<ProbeKey> node(1);
    const auto listed = registry->park(node, gone); // the late retire of the first job
    CHECK_FALSE(registry->same_as_parked(handle(12), 12, same_object));
    registry->unlist(listed);
    registry->unpark();
    CHECK(registry->parked() == 0);
}

// ── a job that answers stuck ────────────────────────────────────────────────

namespace {

struct MatchAnswer {
    bool stuck{false};
};

/// What the Windows probe job does first, over the table above: it asks whether its own duplicate
/// is of the object a parked probe holds, and answers `stuck` with no query when it is. A job that
/// goes on queries once, and waits on `gate` there. Its destructor is the one of FakeJob.
struct MatchJob {
    std::shared_ptr<Trace> trace;
    std::unique_ptr<HeldProbeHandle> held;
    std::uintptr_t value{0}; ///< its duplicate's handle value
    std::shared_future<void> gate;
    std::shared_ptr<Hold> hold; ///< keeps the destructor from returning

    std::uint64_t held_ticket() const noexcept { return held ? held->ticket() : 0; }

    MatchJob(std::shared_ptr<Trace> t, std::unique_ptr<HeldProbeHandle> h, std::uintptr_t v,
             std::shared_future<void> g, std::shared_ptr<Hold> d)
        : trace(std::move(t)), held(std::move(h)), value(v), gate(std::move(g)), hold(std::move(d)) {}
    MatchJob(MatchJob&&) noexcept = default;
    ~MatchJob() {
        if (!trace)
            return;
        if (hold) {
            hold->entered.set_value();
            hold->released.wait();
        }
        trace->add("close");
    }

    MatchAnswer run(const std::atomic<bool>&) noexcept {
        if (held->same_as_parked(handle(value), same_object))
            return {.stuck = true};
        trace->add("query");
        if (gate.valid())
            gate.wait();
        return {};
    }
};

} // namespace

TEST_CASE("probe lane: a job that answers stuck makes no query and is released on the lane thread",
          "[open_descriptors][bounded_os_call][agent]") {
    object_of() = {{8, 1}, {12, 1}};
    auto registry = std::make_shared<ProbeRegistry>();
    auto trace = std::make_shared<Trace>();
    auto hold = std::make_shared<Hold>();
    std::promise<void> release;
    const auto make = [&](std::uintptr_t value, std::shared_future<void> gate,
                          std::shared_ptr<Hold> destructor) {
        return [=, &registry]() noexcept -> std::optional<MatchJob> {
            auto held = std::make_unique<HeldProbeHandle>(registry);
            held->hold(5, value);
            return MatchJob{trace, std::move(held), value, gate, destructor};
        };
    };
    {
        ProbeLane<MatchJob> lane{registry, 4};
        // The first probe's query blocks: it is retired and parked, its duplicate (8) still open.
        REQUIRE_FALSE(lane.ask({.pid = 10, .created = 100, .value = 4}, kStall,
                               make(8, release.get_future().share(), nullptr)));
        CHECK(registry->parked() == 1);
        // The next handle of that object (duplicate 12) is answered stuck at once; its release then
        // blocks, so the stall wait ends first and the thread stays counted.
        const auto second =
            lane.ask({.pid = 10, .created = 100, .value = 6}, kStall, make(12, {}, hold));
        REQUIRE_FALSE(second);
        CHECK(second.error() == ProbeMiss::stalled);
        REQUIRE(hold->entered.get_future().wait_for(kLong) == std::future_status::ready);
        CHECK(registry->parked() == 2);
        CHECK(std::ranges::count(trace->read(), "query") == 1); // the first probe's alone
        hold->release.set_value();
        release.set_value();
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK(registry->parked() == 0);
    REQUIRE(trace->closed_on.size() == 2);
    for (const auto& id : trace->closed_on)
        CHECK(id != std::this_thread::get_id());
}

// ── a retired probe and a closing one ───────────────────────────────────────

TEST_CASE("probe lane: a retired job makes no first query",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    auto trace = std::make_shared<Trace>();
    std::promise<void> start;
    {
        // The thread does not run until the case lets it, so the stall retires the job unread.
        ProbeLane<FakeJob> lane{
            registry, 4, [gate = start.get_future().share()](std::function<void()> body) {
                std::thread([gate, body = std::move(body)] {
                    gate.wait();
                    body();
                }).detach();
            }};
        const auto got = lane.ask({.pid = 10, .created = 100, .value = 4}, kStall, [&]() noexcept {
            FakeJob job{trace};
            job.retired_first = true;
            return std::optional<FakeJob>{std::move(job)};
        });
        REQUIRE_FALSE(got);
        CHECK(got.error() == ProbeMiss::stalled);
        CHECK(registry->parked() == 1);
        start.set_value();
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK(registry->parked() == 0);
    CHECK(trace->read() == std::vector<std::string>{"close"}); // released, never asked
}

TEST_CASE("probe lane: a duplicate stays named through its close and is not compared from then on",
          "[open_descriptors][bounded_os_call][agent]") {
    object_of() = {{8, 1}, {12, 1}};
    g_compared = 0;
    auto registry = std::make_shared<ProbeRegistry>();
    auto hold = std::make_shared<Hold>();
    const ProbeKey duplicate{.pid = 5, .created = 200, .value = 8};
    {
        ProbeLane<FakeJob> lane{registry, 4};
        // The job answers at once and then blocks in its release; the stall retires the thread
        // there, or earlier when the thread starts slowly.
        const auto got = lane.ask({.pid = 10, .created = 100, .value = 4}, kStall, [&]() noexcept {
            auto held = std::make_unique<HeldProbeHandle>(registry);
            held->hold(5, 8);
            FakeJob job{std::make_shared<Trace>()};
            job.hold = hold;
            job.held = std::move(held);
            return std::optional<FakeJob>{std::move(job)};
        });
        REQUIRE_FALSE(got);
        REQUIRE(hold->entered.get_future().wait_for(kLong) == std::future_status::ready);
        CHECK(registry->parked() == 1);
        CHECK(registry->stuck(duplicate)); // still named: no listing duplicates a closing handle
        // And no comparison reaches it, whichever of the retire and the release came first.
        CHECK_FALSE(registry->same_as_parked(handle(12), 12, same_object));
        CHECK(g_compared == 0);
        hold->release.set_value();
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK(registry->parked() == 0);
    CHECK_FALSE(registry->stuck(duplicate)); // forgotten once the release returned
}

// ── a move-only answer ──────────────────────────────────────────────────────

namespace {

/// The threads the payloads of one case were destroyed on.
struct Dropped {
    std::mutex mutex;
    std::vector<std::thread::id> on;

    void add() {
        const std::lock_guard lock{mutex};
        on.push_back(std::this_thread::get_id());
    }
    std::vector<std::thread::id> read() {
        const std::lock_guard lock{mutex};
        return on;
    }
};

struct Payload {
    std::shared_ptr<Dropped> dropped;
    explicit Payload(std::shared_ptr<Dropped> d) : dropped(std::move(d)) {}
    ~Payload() { dropped->add(); }
};

/// Answers one payload that cannot be copied; its destructor can be held, so the stall retires it.
struct PayloadJob {
    std::shared_ptr<Dropped> dropped;
    std::shared_ptr<Hold> hold;

    std::uint64_t held_ticket() const noexcept { return 0; }

    PayloadJob(std::shared_ptr<Dropped> d, std::shared_ptr<Hold> h)
        : dropped(std::move(d)), hold(std::move(h)) {}
    PayloadJob(PayloadJob&&) noexcept = default;
    ~PayloadJob() {
        if (hold) {
            hold->entered.set_value();
            hold->released.wait();
        }
    }

    std::unique_ptr<Payload> run(const std::atomic<bool>&) noexcept {
        return std::make_unique<Payload>(dropped);
    }
};

} // namespace

TEST_CASE("probe lane: a move-only answer is delivered once and destroyed on the lane thread when dropped",
          "[open_descriptors][bounded_os_call][agent]") {
    auto dropped = std::make_shared<Dropped>();
    auto registry = std::make_shared<ProbeRegistry>();
    auto hold = std::make_shared<Hold>();
    const ProbeKey key{.pid = 10, .created = 100, .value = 4};
    {
        ProbeLane<PayloadJob> lane{registry, 4};
        auto got = lane.ask(key, kLong, [&]() noexcept {
            return std::optional<PayloadJob>{PayloadJob{dropped, nullptr}};
        });
        REQUIRE(got);
        REQUIRE(*got);
        CHECK(dropped->read().empty()); // the caller has it, whole
        got->reset();
        REQUIRE(dropped->read().size() == 1);
        CHECK(dropped->read()[0] == std::this_thread::get_id());
        // A job whose release blocks past the stall: its answer is dropped by the lane thread.
        const auto late = lane.ask(key, kStall, [&]() noexcept {
            return std::optional<PayloadJob>{PayloadJob{dropped, hold}};
        });
        REQUIRE_FALSE(late);
        REQUIRE(hold->entered.get_future().wait_for(kLong) == std::future_status::ready);
        hold->release.set_value();
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    REQUIRE(dropped->read().size() == 2);
    CHECK(dropped->read()[1] != std::this_thread::get_id());
}

// ── one cap across the lanes of a registry ──────────────────────────────────

TEST_CASE("probe lane: an ask in flight on one lane counts against the cap of another",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    auto trace = std::make_shared<Trace>();
    std::promise<void> release_parked;
    std::promise<void> release_asking;
    std::promise<void> made_asking;
    std::optional<std::expected<std::string, ProbeMiss>> asking_answer;
    std::thread asking;
    {
        // One thread of the cap of two is parked, on its own lane.
        ProbeLane<FakeJob> parked_lane{registry, 2};
        REQUIRE_FALSE(parked_lane.ask({}, kStall,
                                      make_job(trace, release_parked.get_future().share(), 1)));
        CHECK(registry->parked() == 1);

        // A second lane's ask is in flight on a job that waits: it may park too.
        ProbeLane<FakeJob> asking_lane{registry, 2};
        asking = std::thread([&] {
            asking_answer = asking_lane.ask({}, kLong, [&]() noexcept -> std::optional<FakeJob> {
                made_asking.set_value();
                return FakeJob{trace, release_asking.get_future().share(), 1};
            });
        });
        REQUIRE(made_asking.get_future().wait_for(kLong) == std::future_status::ready);

        // So a third ask finds the cap reached: the parked thread and the one in flight make two.
        ProbeLane<FakeJob> third_lane{registry, 2};
        int made = 0;
        const auto refused = third_lane.ask({}, kLong, make_job(trace, {}, 0, &made));
        REQUIRE_FALSE(refused);
        CHECK(refused.error() == ProbeMiss::no_lane);
        CHECK(made == 0);

        // Once the ask in flight has answered its place is free again.
        release_asking.set_value();
        asking.join();
        REQUIRE(asking_answer);
        CHECK(*asking_answer);
        CHECK(third_lane.ask({}, kLong, make_job(trace, {}, 0, &made)));
        CHECK(made == 1);
        release_parked.set_value();
    }
    REQUIRE(registry->wait_idle(soon()) == 0);
    CHECK(registry->parked() == 0);
}

// ── the count a case waits down to ──────────────────────────────────────────

TEST_CASE("probe lane: the thread count is waited down to a baseline, not to none",
          "[open_descriptors][bounded_os_call][agent]") {
    auto registry = std::make_shared<ProbeRegistry>();
    const auto now = [] { return std::chrono::steady_clock::now(); };
    // A thread the host already has, which the baseline is sampled with.
    auto host = std::make_unique<yuzu::agent::detail::ProbeThreadCount>(registry);
    const auto baseline = registry->wait_until_at_most(now(), 1);
    CHECK(baseline == 1);
    {
        const yuzu::agent::detail::ProbeThreadCount mine{registry};
        CHECK(registry->wait_until_at_most(now(), baseline) == 2); // the case's own is counted
    }
    CHECK(registry->wait_until_at_most(soon(), baseline) == 1); // back at the baseline
    CHECK(registry->wait_idle(now()) == 1);                     // never idle while the host's stays
    host.reset();
    CHECK(registry->wait_idle(soon()) == 0);
}
