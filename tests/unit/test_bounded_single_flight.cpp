/**
 * test_bounded_single_flight.cpp -- yuzu::agent::SingleFlightSlot, detail::bounded_single_flight,
 * the BoundedStatus mapping (bounded_status.hpp) and the Net* page loop
 * bounded_run::drain_net_pages and contained_setup (bounded_run.hpp).
 *
 * The driver is instantiated in THIS image with test-owned static slots (a slot must outlive any
 * abandoned worker). Ordering comes from promises and the slot's waiter count, every gate is
 * opened by a ScopeExit, waiters and recovery are awaited with yuzu::test::spin_until, and
 * anything an abandonable call touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and on thread creation): a deadline
 * on a detached worker is the property under test. The cases wait out a few deadlines of at most
 * one second each and start short-lived threads only; nothing touches disk or network.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/bounded_single_flight.hpp>

#include "local_dispatcher.hpp"
#include "test_bounded_return.hpp"
#include "test_helpers.hpp"
#include "thread_pool.hpp"
#include "bounded_run.hpp" // agents/core/src

#include <spdlog/sinks/base_sink.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <future>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

// The driver refuses to instantiate in a TU that links agent-core from outside it and is not a
// test image, which is every plugin. This TU is such a consumer, so it pins the refusal's trigger.
#if !defined(YUZU_AGENT_CORE_CONSUMER)
#error "yuzu_agent_core_dep no longer defines YUZU_AGENT_CORE_CONSUMER: plugins are unguarded"
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedFlight;
using yuzu::agent::BoundedStatus;
using yuzu::agent::SingleFlightSlot;
using yuzu::agent::SlotWait;
using yuzu::agent::detail::bounded_single_flight;
using yuzu::agent::bounded_run::contained_setup;
using yuzu::agent::bounded_run::drain_net_pages;
using yuzu::agent::bounded_run::Drained;
using yuzu::agent::bounded_run::kMaxNetPages;
using yuzu::agent::bounded_run::NetPage;
using yuzu::agent::bounded_run::run_bounded_read;

namespace {

/// What an abandonable call blocks on. Copy `opened` into the call; open() is idempotent, so a
/// ScopeExit and the test body may both call it.
struct Gate {
    std::promise<void> promise;
    std::shared_future<void> opened = promise.get_future().share();
    bool done = false;
    void open() {
        if (!done) {
            done = true;
            promise.set_value();
        }
    }
};

/// True once the slot admits and completes a call again.
bool recovers(SingleFlightSlot& slot) {
    return yuzu::test::spin_until([&slot] {
        return bounded_single_flight(slot, 5000ms, SlotWait::none, [] { return 0; }).status ==
               BoundedStatus::Completed;
    });
}

/// What a read answers through run_bounded_read: a Result with the `status` member it sets.
struct ReadAnswer {
    BoundedStatus status = BoundedStatus::Completed;
    int value = 0;
};

/// A log sink that keeps every line and lets a test wait for one: the worker that writes the late-return line is a
/// detached thread, so the test is signalled by the line and never sleeps for it.
class LineSink final : public spdlog::sinks::base_sink<std::mutex> {
public:
    [[nodiscard]] bool wait_for_line(std::string_view needle, std::chrono::milliseconds limit) {
        std::unique_lock lock{seen_};
        return cv_.wait_for(lock, limit, [&] { return count_locked(needle) != 0; });
    }
    [[nodiscard]] std::size_t count(std::string_view needle) {
        const std::lock_guard lock{seen_};
        return count_locked(needle);
    }
    [[nodiscard]] std::vector<std::string> lines() {
        const std::lock_guard lock{seen_};
        return lines_;
    }

protected:
    void sink_it_(const spdlog::details::log_msg& msg) override {
        {
            const std::lock_guard lock{seen_};
            lines_.emplace_back(msg.payload.data(), msg.payload.size());
        }
        cv_.notify_all();
    }
    void flush_() override {}

private:
    [[nodiscard]] std::size_t count_locked(std::string_view needle) const {
        return static_cast<std::size_t>(std::ranges::count_if(
            lines_, [&](const std::string& l) { return l.find(needle) != std::string::npos; }));
    }
    std::mutex seen_;
    std::condition_variable cv_;
    std::vector<std::string> lines_;
};

/// Makes `sink` the default logger at info level and puts the previous one back on destruction.
struct SinkAsDefaultLogger {
    explicit SinkAsDefaultLogger(const std::shared_ptr<LineSink>& sink)
        : prev_(spdlog::default_logger()), prev_level_(spdlog::get_level()) {
        auto logger = std::make_shared<spdlog::logger>("bounded_read_lines", sink);
        logger->set_level(spdlog::level::info);
        spdlog::set_default_logger(logger);
        spdlog::set_level(spdlog::level::info);
    }
    ~SinkAsDefaultLogger() {
        spdlog::drop("bounded_read_lines");
        spdlog::set_default_logger(prev_);
        spdlog::set_level(prev_level_);
    }
    SinkAsDefaultLogger(const SinkAsDefaultLogger&) = delete;
    SinkAsDefaultLogger& operator=(const SinkAsDefaultLogger&) = delete;

private:
    std::shared_ptr<spdlog::logger> prev_;
    spdlog::level::level_enum prev_level_;
};

/// Drains a scripted pager: `calls` counts the pages asked for, and one past the script throws.
Drained<int> drain_script(std::size_t max_entries, const std::vector<NetPage<int>>& script,
                          std::size_t& calls) {
    calls = 0;
    return drain_net_pages<int>(max_entries, [&] { return script.at(calls++); });
}

// The fake plugin behind the forward_bounded_failure case; execute runs on the test's thread.
BoundedStatus g_forward_status = BoundedStatus::Completed;
bool g_forwarded = false;

int forward_execute(YuzuCommandContext* raw, const char*, const YuzuParam*, std::size_t) {
    yuzu::CommandContext ctx{raw};
    g_forwarded = yuzu::agent::forward_bounded_failure(ctx, g_forward_status, "src");
    return 0;
}

} // namespace

TEST_CASE("bounded_cause names every status that is not Completed", "[bounded_os_call][agent]") {
    using yuzu::agent::bounded_cause;
    CHECK(bounded_cause(BoundedStatus::Completed).empty());
    CHECK(bounded_cause(BoundedStatus::TimedOut) == "deadline_exceeded");
    CHECK(bounded_cause(BoundedStatus::Rejected) == "deadline_exceeded");
    CHECK(bounded_cause(BoundedStatus::Busy) == "call_in_progress");
    CHECK(bounded_cause(BoundedStatus::Abandoned) == "abandoned_call_pending");
}

TEST_CASE("carries_bounded_cause reads the provenance forward_bounded_failure writes",
          "[bounded_os_call][agent]") {
    using yuzu::agent::carries_bounded_cause;
    CHECK(carries_bounded_cause("windows:volumes:deadline_exceeded"));
    CHECK(carries_bounded_cause("windows:volumes:call_in_progress"));
    CHECK(carries_bounded_cause("windows:volumes:abandoned_call_pending"));
    CHECK(carries_bounded_cause(":deadline_exceeded"));
    CHECK_FALSE(carries_bounded_cause(""));
    CHECK_FALSE(carries_bounded_cause("deadline_exceeded")); // a bare cause, no prefix
    CHECK_FALSE(carries_bounded_cause("wmi_deadline_exceeded"));
    CHECK_FALSE(carries_bounded_cause("windows:volumes:deadline_exceeded:extra"));
    CHECK_FALSE(carries_bounded_cause("windows:volumes:unread"));
    // A comma-separated list: every token counts, not only the last.
    CHECK(carries_bounded_cause("win:join_info:deadline_exceeded,win:enrollments:win32_13"));
    CHECK(carries_bounded_cause("win:join_info:win32_5,win:enrollments:call_in_progress"));
    CHECK_FALSE(carries_bounded_cause("win:a:unread,win:b:deadline_exceeded:extra"));
    CHECK_FALSE(carries_bounded_cause("win:a:unread,wmi_deadline_exceeded"));
    CHECK_FALSE(carries_bounded_cause("win:a:unread,"));
    // Every cause forward_bounded_failure can write is one it recognises.
    for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Busy,
                              BoundedStatus::Abandoned, BoundedStatus::Rejected})
        CHECK(carries_bounded_cause("src:" + std::string{yuzu::agent::bounded_cause(status)}));
}

TEST_CASE("forward_bounded_failure reports CONSTRAINED and PARTIAL with prefix:cause",
          "[bounded_os_call][agent]") {
    YuzuPluginDescriptor descriptor{};
    descriptor.execute = &forward_execute;
    yuzu::agent::LocalDispatcher dispatcher;
    for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Busy,
                              BoundedStatus::Abandoned, BoundedStatus::Rejected}) {
        g_forward_status = status;
        const auto r = dispatcher.run(&descriptor, "probe");
        CHECK(g_forwarded);
        CHECK(r.result_status == YUZU_RESULT_STATUS_CONSTRAINED);
        CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
        CHECK(r.result_provenance == "src:" + std::string{yuzu::agent::bounded_cause(status)});
    }
    g_forward_status = BoundedStatus::Completed;
    const auto r = dispatcher.run(&descriptor, "probe");
    CHECK_FALSE(g_forwarded);
    CHECK(r.result_status == YUZU_RESULT_STATUS_UNDECLARED);
    CHECK(r.result_provenance.empty());
}

TEST_CASE("acquire_until takes a free slot, gives up on a held one and sees abandonment",
          "[bounded_os_call][agent]") {
    using Slot = SingleFlightSlot;
    Slot slot;
    // Free: taken even though the time point has passed by the time it is looked at.
    const auto t = slot.acquire_until(std::chrono::steady_clock::now());
    REQUIRE(t.result == Slot::Acquire::acquired);
    CHECK(slot.acquire_until(std::chrono::steady_clock::now() + 20ms).result ==
          Slot::Acquire::busy);
    slot.mark_abandoned(t.generation);
    Slot::Ticket u;
    yuzu::test::must_return_within(10s, "acquire_until on an abandoned slot", [&] {
        u = slot.acquire_until(std::chrono::steady_clock::now() + 1h);
    });
    CHECK(u.result == Slot::Acquire::abandoned);
    slot.release();
}

TEST_CASE("a wait for a held slot ends within the grace once the caller's stop flag is set",
          "[bounded_os_call][agent]") {
    using Slot = SingleFlightSlot;
    Slot slot;
    const auto held = slot.try_acquire();
    REQUIRE(held.result == Slot::Acquire::acquired);
    yuzu::test::ScopeExit free_it{[&slot] { slot.release(); }};
    std::atomic<bool> stop{false};
    auto waiter = std::async(std::launch::async, [&] {
        return slot.acquire_until(std::chrono::steady_clock::now() + 1h, &stop);
    });
    // the waiter is parked: the stop flag is raised after it, and nothing else ends the wait
    REQUIRE(yuzu::test::spin_until([&slot] { return slot.waiters() == 1; }));
    stop = true;
    yuzu::test::must_return_within(60s, "a slot wait with the stop flag set", [&] {
        CHECK(waiter.get().result == Slot::Acquire::busy);
    });
}

TEST_CASE("a slot wait with a stop flag that is not set still takes the slot when it is released",
          "[bounded_os_call][agent]") {
    using Slot = SingleFlightSlot;
    Slot slot;
    REQUIRE(slot.try_acquire().result == Slot::Acquire::acquired);
    std::atomic<bool> stop{false};
    auto waiter = std::async(std::launch::async, [&] {
        return slot.acquire_until(std::chrono::steady_clock::now() + 1h, &stop);
    });
    REQUIRE(yuzu::test::spin_until([&slot] { return slot.waiters() == 1; }));
    slot.release();
    yuzu::test::must_return_within(60s, "a slot wait that is released", [&] {
        CHECK(waiter.get().result == Slot::Acquire::acquired);
    });
    slot.release();
}

TEST_CASE("a spent budget releases the slot, starts nothing and answers TimedOut",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    auto calls = std::make_shared<std::atomic<int>>(0);
    for (const auto wait : {SlotWait::none, SlotWait::within_deadline}) {
        const auto r = bounded_single_flight(slot, 0ms, wait, [calls] { return ++*calls; });
        CHECK(r.status == BoundedStatus::TimedOut);
        CHECK_FALSE(r.value.has_value());
        const auto t = slot.try_acquire();
        CHECK(t.result == SingleFlightSlot::Acquire::acquired);
        slot.release();
    }
    CHECK(calls->load() == 0);
}

TEST_CASE("a negative deadline reads as spent and a huge one is clamped before it becomes a time point",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    auto calls = std::make_shared<std::atomic<int>>(0);
    for (const auto wait : {SlotWait::none, SlotWait::within_deadline}) {
        const auto spent = bounded_single_flight(slot, -5s, wait, [calls] { return ++*calls; });
        CHECK(spent.status == BoundedStatus::TimedOut);
        CHECK_FALSE(spent.value.has_value());
        CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired);
        slot.release();
    }
    CHECK(calls->load() == 0);

    // milliseconds::max() added to now() would overflow the clock's rep; clamped, the call runs.
    for (const auto wait : {SlotWait::none, SlotWait::within_deadline}) {
        const auto r =
            bounded_single_flight(slot, std::chrono::milliseconds::max(), wait, [] { return 7; });
        CHECK(r.status == BoundedStatus::Completed);
        REQUIRE(r.value.has_value());
        CHECK(*r.value == 7);
    }
}

TEST_CASE("a call that throws answers TimedOut with threw set; a call that stalls answers it clear",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    BoundedFlight<int> thrown;
    // An hour of deadline inside a ten-second bound: the answer comes from the exception.
    yuzu::test::must_return_within(10s, "bounded call that throws", [&] {
        thrown = bounded_single_flight(slot, 1h, SlotWait::within_deadline,
                                       []() -> int { throw std::runtime_error("read"); });
    });
    CHECK(thrown.status == BoundedStatus::TimedOut);
    CHECK(thrown.threw);
    CHECK_FALSE(thrown.value.has_value());
    // The worker released the slot while it unwound, before the caller was told.
    CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired);
    slot.release();

    Gate gate;
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
    BoundedFlight<int> stalled;
    yuzu::test::must_return_within(10s, "bounded call that stalls", [&] {
        stalled = bounded_single_flight(slot, 50ms, SlotWait::within_deadline,
                                        [opened = gate.opened] {
                                            opened.wait();
                                            return 1;
                                        });
    });
    CHECK(stalled.status == BoundedStatus::TimedOut);
    CHECK_FALSE(stalled.threw);
    gate.open();
    CHECK(recovers(slot));
}

TEST_CASE("a never-returning call times out, then the slot answers Abandoned until it returns",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    Gate gate;
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto stalled = [opened = gate.opened, entered, calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return 1;
    };

    BoundedFlight<int> first;
    std::chrono::steady_clock::duration took{};
    yuzu::test::must_return_within(10s, "bounded call, never returns", [&] {
        const auto began = std::chrono::steady_clock::now();
        first = bounded_single_flight(slot, 200ms, SlotWait::within_deadline, stalled);
        took = std::chrono::steady_clock::now() - began;
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK_FALSE(first.value.has_value());
    CHECK(took >= 150ms); // at the deadline, not before it (slack for coarse timers)
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    // Answered at once although this call may wait: the holder is past its deadline.
    BoundedFlight<int> next;
    yuzu::test::must_return_within(10s, "bounded call on an abandoned slot", [&] {
        next = bounded_single_flight(slot, 1h, SlotWait::within_deadline, stalled);
    });
    CHECK(next.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    gate.open();
    CHECK(recovers(slot));
}

TEST_CASE("a healthy call is waited for with within_deadline and answered Busy with none",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    Gate gate;
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    std::future<BoundedFlight<int>> first;
    std::future<BoundedFlight<int>> second;
    // Declared AFTER the futures: destructs first, so a failing REQUIRE opens the gate before a
    // future's destructor joins.
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};

    first = std::async(std::launch::async, [opened = gate.opened, entered, calls] {
        return bounded_single_flight(slot, 30000ms, SlotWait::within_deadline,
                                     [opened, entered, calls] {
                                         ++*calls;
                                         entered->set_value();
                                         opened.wait();
                                         return 1;
                                     });
    });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    BoundedFlight<int> none;
    yuzu::test::must_return_within(10s, "bounded call, SlotWait::none on a held slot", [&] {
        none = bounded_single_flight(slot, 1h, SlotWait::none, [calls] { return ++*calls; });
    });
    CHECK(none.status == BoundedStatus::Busy);
    CHECK_FALSE(none.value.has_value());

    second = std::async(std::launch::async, [calls] {
        return bounded_single_flight(slot, 30000ms, SlotWait::within_deadline, [calls] {
            ++*calls;
            return 2;
        });
    });
    // Parked behind the healthy call before the gate opens, so only release() can wake it in time.
    REQUIRE(yuzu::test::spin_until([] { return slot.waiters() == 1; }));
    CHECK(calls->load() == 1);

    gate.open();
    const auto a = first.get();
    const auto b = second.get();
    REQUIRE(a.status == BoundedStatus::Completed);
    REQUIRE(b.status == BoundedStatus::Completed);
    CHECK(a.value == 1);
    CHECK(b.value == 2);
    CHECK(calls->load() == 2);
}

// No deadline orders this case: the test holds the slot and abandons it only once the caller is
// parked, so a slow runner cannot reorder the two.
TEST_CASE("mark_abandoned wakes a parked caller, which is answered Abandoned",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    const auto held = slot.try_acquire();
    REQUIRE(held.result == SingleFlightSlot::Acquire::acquired);
    auto calls = std::make_shared<std::atomic<int>>(0);
    std::future<BoundedFlight<int>> queued;
    // After the future: releases the slot first, so a failing REQUIRE cannot leave it parked.
    yuzu::test::ScopeExit releaser{[] { slot.release(); }};

    queued = std::async(std::launch::async, [calls] {
        return bounded_single_flight(slot, 1h, SlotWait::within_deadline,
                                     [calls] { return ++*calls; });
    });
    REQUIRE(yuzu::test::spin_until([] { return slot.waiters() == 1; }));
    slot.mark_abandoned(held.generation);
    REQUIRE(queued.wait_for(10s) == std::future_status::ready);
    CHECK(queued.get().status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 0);
}

// The same through the driver's own timeout. The second caller may park before that deadline or,
// on a slow runner, arrive after it: the answer is Abandoned either way.
TEST_CASE("a caller queued behind a call that times out is answered Abandoned",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    Gate gate;
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    std::future<BoundedFlight<int>> first;
    std::future<BoundedFlight<int>> queued;
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }}; // after the futures (see above)

    first = std::async(std::launch::async, [opened = gate.opened, entered, calls] {
        return bounded_single_flight(slot, 1000ms, SlotWait::within_deadline,
                                     [opened, entered, calls] {
                                         ++*calls;
                                         entered->set_value();
                                         opened.wait();
                                         return 1;
                                     });
    });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    queued = std::async(std::launch::async, [calls] {
        return bounded_single_flight(slot, 1h, SlotWait::within_deadline,
                                     [calls] { return ++*calls; });
    });
    // The gate is still shut: only the first call's deadline can release this caller.
    REQUIRE(queued.wait_for(10s) == std::future_status::ready);
    CHECK(queued.get().status == BoundedStatus::Abandoned);
    CHECK(first.get().status == BoundedStatus::TimedOut);
    CHECK(calls->load() == 1);

    gate.open();
    CHECK(recovers(slot));
}

TEST_CASE("a set give_up flag ends the wait for a stalled call long before its deadline",
          "[bounded_os_call][agent]") {
    static yuzu::agent::SingleFlightSlot slot;
    Gate gate;
    const yuzu::test::ScopeExit open_gate{[&] { gate.open(); }};
    const std::atomic<bool> stop{true};
    yuzu::test::must_return_within(20s, "the given-up call", [&] {
        const auto r = yuzu::agent::detail::bounded_single_flight(
            slot, std::chrono::minutes{10}, yuzu::agent::SlotWait::none,
            [opened = gate.opened] {
                opened.wait();
                return 1;
            },
            &stop);
        CHECK(r.status == yuzu::agent::BoundedStatus::TimedOut);
        CHECK_FALSE(r.value);
    });
    CHECK(slot.try_acquire().result == yuzu::agent::SingleFlightSlot::Acquire::abandoned);
}

TEST_CASE("a Rejected admission leaves the slot free", "[bounded_os_call][agent]") {
    using yuzu::shared::detail::g_outstanding_bounded_calls;
    using yuzu::shared::detail::kMaxOutstandingBoundedCalls;
    const auto drained = [] {
        return g_outstanding_bounded_calls.load() == 0;
    };

    // Starts from zero outstanding calls in this image (sibling tests' guards are released on
    // their own threads shortly after they finish).
    REQUIRE(yuzu::test::spin_until(drained, 10s));

    static SingleFlightSlot slot;
    auto calls = std::make_shared<std::atomic<int>>(0);
    {
        Gate gate;
        yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
        for (int i = 0; i < kMaxOutstandingBoundedCalls; ++i) {
            auto parked = yuzu::shared::bounded_call_ex(1ms, [opened = gate.opened] {
                opened.wait();
                return true;
            });
            REQUIRE(parked.status == yuzu::shared::BoundedCallStatus::TimedOut);
        }

        const auto r = bounded_single_flight(slot, 5000ms, SlotWait::within_deadline,
                                             [calls] { return ++*calls; });
        CHECK(r.status == BoundedStatus::Rejected);
        CHECK_FALSE(r.value.has_value());
        CHECK(calls->load() == 0);
        // The worker never ran, so the caller released the slot: it is acquirable again.
        CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired);
        slot.release();
    }
    CHECK(yuzu::test::spin_until(drained, 10s)); // later cases need admissions again
}

TEST_CASE("run_bounded_read answers Rejected when the outstanding-call ceiling refuses it",
          "[bounded_os_call][agent]") {
    using yuzu::shared::detail::g_outstanding_bounded_calls;
    using yuzu::shared::detail::kMaxOutstandingBoundedCalls;
    const auto drained = [] {
        return g_outstanding_bounded_calls.load() == 0;
    };
    REQUIRE(yuzu::test::spin_until(drained, 10s));

    static SingleFlightSlot slot;
    auto calls = std::make_shared<std::atomic<int>>(0);
    auto sink = std::make_shared<LineSink>();
    const SinkAsDefaultLogger as_default{sink};
    {
        Gate gate;
        yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
        for (int i = 0; i < kMaxOutstandingBoundedCalls; ++i) {
            auto parked = yuzu::shared::bounded_call_ex(1ms, [opened = gate.opened] {
                opened.wait();
                return true;
            });
            REQUIRE(parked.status == yuzu::shared::BoundedCallStatus::TimedOut);
        }
        const ReadAnswer r = run_bounded_read<ReadAnswer>(slot, 5000ms, "test read", [calls] {
            ++*calls;
            return ReadAnswer{BoundedStatus::Completed, 7};
        });
        CHECK(r.status == BoundedStatus::Rejected);
        CHECK(sink->lines() == std::vector<std::string>{
                                   "test read: read not started (refused by the outstanding-call "
                                   "ceiling or thread setup)"});
        CHECK(r.value == 0); // the default Result, never what the read would have answered
        CHECK(calls->load() == 0);
        CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired); // the caller gave the slot back
        slot.release();
    }
    CHECK(yuzu::test::spin_until(drained, 10s)); // later cases need admissions again
}

TEST_CASE("run_bounded_read: a held worker times out, the next call is Abandoned and a second slot completes",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    static SingleFlightSlot other; // a second test-owned slot: one stalled read does not hold another
    Gate gate;
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto held = std::make_shared<std::atomic<int>>(0);

    ReadAnswer first;
    std::chrono::steady_clock::duration took{};
    yuzu::test::must_return_within(10s, "run_bounded_read, never returns", [&] {
        const auto began = std::chrono::steady_clock::now();
        first = run_bounded_read<ReadAnswer>(slot, 200ms, "held read", [opened = gate.opened, entered, held] {
            ++*held;
            entered->set_value();
            opened.wait();
            return ReadAnswer{BoundedStatus::Completed, 1};
        });
        took = std::chrono::steady_clock::now() - began;
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.value == 0);
    CHECK(took >= 150ms); // at the deadline, not before it (slack for coarse timers)
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready); // the worker is in, and held on the latch

    // The next call on that slot is answered Abandoned at once, though its deadline is long, and its function never runs.
    auto next_calls = std::make_shared<std::atomic<int>>(0);
    ReadAnswer next;
    yuzu::test::must_return_within(10s, "run_bounded_read on an abandoned slot", [&] {
        next = run_bounded_read<ReadAnswer>(slot, 1h, "next read", [next_calls] {
            ++*next_calls;
            return ReadAnswer{BoundedStatus::Completed, 2};
        });
    });
    CHECK(next.status == BoundedStatus::Abandoned);
    CHECK(next.value == 0);
    CHECK(next_calls->load() == 0);

    // A read on the other slot completes while the first worker is still held.
    const ReadAnswer meanwhile =
        run_bounded_read<ReadAnswer>(other, 5000ms, "other read", [] { return ReadAnswer{BoundedStatus::Completed, 3}; });
    CHECK(meanwhile.status == BoundedStatus::Completed);
    CHECK(meanwhile.value == 3);
    CHECK(held->load() == 1);

    gate.open();
    CHECK(recovers(slot));
}

TEST_CASE("release reports whether the slot was abandoned", "[bounded_os_call][agent]") {
    SingleFlightSlot slot;
    const auto healthy = slot.try_acquire();
    REQUIRE(healthy.result == SingleFlightSlot::Acquire::acquired);
    CHECK_FALSE(slot.release()); // a call that answered in time

    const auto stale = slot.try_acquire();
    REQUIRE(stale.result == SingleFlightSlot::Acquire::acquired);
    CHECK_FALSE(slot.release());
    const auto current = slot.try_acquire();
    REQUIRE(current.result == SingleFlightSlot::Acquire::acquired);
    slot.mark_abandoned(stale.generation); // a late mark from the call before: it lands on nothing
    CHECK_FALSE(slot.release());

    const auto held = slot.try_acquire();
    REQUIRE(held.result == SingleFlightSlot::Acquire::acquired);
    slot.mark_abandoned(held.generation);
    CHECK(slot.release()); // the caller gave up on this one
    CHECK_FALSE(slot.release()); // and the slot is free: a second release is no late return
    CHECK(slot.try_acquire().result == SingleFlightSlot::Acquire::acquired);
    slot.release();
}

TEST_CASE("the late-return hook runs once for a worker that returns after its caller gave up",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    Gate gate;
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto late = std::make_shared<std::atomic<int>>(0);
    auto late_signal = std::make_shared<std::promise<void>>();
    auto late_f = late_signal->get_future();
    const auto on_late = [late, late_signal]() noexcept {
        if (++*late == 1)
            late_signal->set_value();
    };

    BoundedFlight<int> first;
    yuzu::test::must_return_within(10s, "bounded call with a late-return hook, never returns", [&] {
        first = bounded_single_flight(
            slot, 200ms, SlotWait::within_deadline,
            [opened = gate.opened, entered] {
                entered->set_value();
                opened.wait();
                return 1;
            },
            /*give_up=*/nullptr, on_late);
    });
    CHECK(first.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    CHECK(late->load() == 0); // the worker is held: nothing has returned late yet

    gate.open();
    REQUIRE(late_f.wait_for(5s) == std::future_status::ready);
    CHECK(recovers(slot));
    CHECK(late->load() == 1);

    // a worker that answers in time never calls it
    const auto timely = bounded_single_flight(slot, 5000ms, SlotWait::within_deadline, [] { return 2; }, /*give_up=*/nullptr, on_late);
    CHECK(timely.status == BoundedStatus::Completed);
    CHECK(late->load() == 1);
}

TEST_CASE("run_bounded_read writes a line at the caller's timeout and one when the abandoned read returns",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    auto sink = std::make_shared<LineSink>();
    const SinkAsDefaultLogger as_default{sink};
    Gate gate;
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();

    // a read that answers in time writes nothing at this level
    const ReadAnswer timely =
        run_bounded_read<ReadAnswer>(slot, 5000ms, "timely read", [] { return ReadAnswer{BoundedStatus::Completed, 1}; });
    CHECK(timely.status == BoundedStatus::Completed);
    CHECK(sink->lines().empty());

    const ReadAnswer held = run_bounded_read<ReadAnswer>(slot, 200ms, "held read", [opened = gate.opened, entered] {
        entered->set_value();
        opened.wait();
        return ReadAnswer{BoundedStatus::Completed, 2};
    });
    CHECK(held.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    // the caller's line, unchanged: the name and the deadline
    REQUIRE(sink->lines().size() == 1);
    CHECK(sink->lines()[0] == "held read: no answer (deadline 200 ms)");

    gate.open();
    REQUIRE(sink->wait_for_line("the abandoned read returned after", 5s)); // signalled by the line, no sleep
    const auto lines = sink->lines();
    REQUIRE(lines.size() == 2);
    const std::string_view late = lines[1];
    CHECK(late.starts_with("held read: the abandoned read returned after "));
    CHECK(late.ends_with(" ms"));
    const std::string_view digits = late.substr(std::string_view("held read: the abandoned read returned after ").size());
    CHECK(std::ranges::all_of(digits.substr(0, digits.size() - 3), [](char c) { return c >= '0' && c <= '9'; }));
    CHECK(recovers(slot));
    CHECK(sink->count("returned after") == 1); // written once
}

TEST_CASE("run_bounded_read's four-argument form waits behind a healthy read",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    Gate gate;
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    std::future<ReadAnswer> first;
    std::future<ReadAnswer> second;
    // Declared AFTER the futures: destructs first, so a failing REQUIRE opens the gate before a
    // future's destructor joins.
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};

    first = std::async(std::launch::async, [opened = gate.opened, entered, calls] {
        return run_bounded_read<ReadAnswer>(slot, 30000ms, "held read", [opened, entered, calls] {
            ++*calls;
            entered->set_value();
            opened.wait();
            return ReadAnswer{BoundedStatus::Completed, 1};
        });
    });
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    second = std::async(std::launch::async, [calls] {
        return run_bounded_read<ReadAnswer>(slot, 30000ms, "waiting read", [calls] {
            ++*calls;
            return ReadAnswer{BoundedStatus::Completed, 2};
        });
    });
    // Parked behind the healthy read before the gate opens; a Busy answer would never park.
    REQUIRE(yuzu::test::spin_until([] { return slot.waiters() == 1; }));
    CHECK(calls->load() == 1);

    gate.open();
    const ReadAnswer a = first.get();
    const ReadAnswer b = second.get();
    CHECK(a.status == BoundedStatus::Completed);
    CHECK(a.value == 1);
    CHECK(b.status == BoundedStatus::Completed);
    CHECK(b.value == 2);
    CHECK(calls->load() == 2);
}

TEST_CASE("run_bounded_read with SlotWait::none answers Busy and Abandoned at once, and logs an "
          "abandoned read's return",
          "[bounded_os_call][agent]") {
    static SingleFlightSlot slot;
    auto sink = std::make_shared<LineSink>();
    const SinkAsDefaultLogger as_default{sink};
    spdlog::default_logger()->set_level(spdlog::level::debug); // the Busy and Abandoned lines
    const auto read = [](std::chrono::milliseconds deadline, std::string_view what, auto fn) {
        return run_bounded_read<ReadAnswer>(slot, deadline, SlotWait::none, what, std::move(fn));
    };
    const auto answer = [] { return ReadAnswer{BoundedStatus::Completed, 1}; };
    const auto no_answer = [](std::string_view what, BoundedStatus status) {
        return std::string(what) + ": no answer (" + std::string(bounded_cause(status)) + ")";
    };

    { // a healthy read in flight: Busy at once, a debug line and no warning
        Gate gate;
        auto entered = std::make_shared<std::promise<void>>();
        auto entered_f = entered->get_future();
        std::future<ReadAnswer> first; // declared before the opener, so the gate opens first
        yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
        first = std::async(std::launch::async, [&read, opened = gate.opened, entered] {
            return read(5000ms, "healthy read", [opened, entered] {
                entered->set_value();
                opened.wait();
                return ReadAnswer{BoundedStatus::Completed, 2};
            });
        });
        REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
        CHECK(read(5000ms, "second read", answer).status == BoundedStatus::Busy);
        CHECK(sink->lines() ==
              std::vector<std::string>{no_answer("second read", BoundedStatus::Busy)});
        gate.open();
        CHECK(first.get().value == 2);
        CHECK(sink->lines().size() == 1);
    }

    Gate gate;
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};
    const ReadAnswer held = read(200ms, "held read", [opened = gate.opened] {
        opened.wait();
        return ReadAnswer{BoundedStatus::Completed, 3};
    });
    CHECK(held.status == BoundedStatus::TimedOut);
    CHECK(read(5000ms, "next read", answer).status == BoundedStatus::Abandoned);
    REQUIRE(sink->lines().size() == 3);
    CHECK(sink->lines()[1] == "held read: no answer (deadline 200 ms)");
    CHECK(sink->lines()[2] == no_answer("next read", BoundedStatus::Abandoned));

    gate.open();
    REQUIRE(sink->wait_for_line("held read: the abandoned read returned after", 5s));
    CHECK(sink->count("returned after") == 1);
    CHECK(recovers(slot));
}

TEST_CASE("a stalled slot does not wedge the thread pool", "[bounded_os_call][agent]") {
    constexpr std::size_t kTasks = 12;
    static SingleFlightSlot slot;
    Gate gate;
    std::mutex m;
    std::condition_variable cv;
    std::vector<BoundedStatus> seen;
    std::promise<void> plain_ran;
    auto plain_f = plain_ran.get_future();
    // Declared after everything the tasks touch, so its destructor joins them first.
    yuzu::agent::ThreadPool pool(4);
    yuzu::test::ScopeExit opener{[&gate] { gate.open(); }};

    for (std::size_t i = 0; i < kTasks; ++i) {
        REQUIRE(pool.submit([&, opened = gate.opened] {
            const auto r = bounded_single_flight(slot, 200ms, SlotWait::within_deadline, [opened] {
                opened.wait();
                return 0;
            });
            const std::lock_guard lock{m};
            seen.push_back(r.status);
            cv.notify_all();
        }));
    }
    {
        std::unique_lock lock{m};
        REQUIRE(cv.wait_for(lock, 30s, [&] { return seen.size() == kTasks; }));
        CHECK(std::ranges::count(seen, BoundedStatus::TimedOut) == 1);
        CHECK(std::ranges::all_of(seen, [](BoundedStatus s) {
            return s == BoundedStatus::TimedOut || s == BoundedStatus::Abandoned ||
                   s == BoundedStatus::Busy;
        }));
    }

    REQUIRE(pool.submit([&plain_ran] { plain_ran.set_value(); }));
    CHECK(plain_f.wait_for(10s) == std::future_status::ready);

    gate.open();
    CHECK(recovers(slot));
}

TEST_CASE("drain_net_pages returns every item of every page in order", "[bounded_os_call][agent]") {
    std::size_t calls = 0;
    const auto one = drain_script(10, {{0, 2, {1, 2}}}, calls);
    CHECK(one.items == std::vector<int>{1, 2});
    CHECK(one.nerr == 0);
    CHECK_FALSE(one.truncated);
    CHECK_FALSE(one.no_progress);
    CHECK(calls == 1);

    // The second page read an entry the caller did not copy: that is still progress.
    const auto paged =
        drain_script(10, {{234, 2, {1, 2}}, {234, 1, {}}, {234, 1, {3}}, {0, 1, {4}}}, calls);
    CHECK(paged.items == std::vector<int>{1, 2, 3, 4});
    CHECK(paged.nerr == 0);
    CHECK_FALSE(paged.truncated);
    CHECK_FALSE(paged.no_progress);
    CHECK(calls == 4);
}

TEST_CASE("drain_net_pages stops at the entry past max_entries", "[bounded_os_call][agent]") {
    std::size_t calls = 0;
    const auto over = drain_script(3, {{234, 2, {1, 2}}, {234, 2, {3, 4}}}, calls);
    CHECK(over.items == std::vector<int>{1, 2, 3});
    CHECK(over.truncated);
    CHECK_FALSE(over.no_progress);
    CHECK(over.nerr == 0);
    CHECK(calls == 2);

    const auto exact = drain_script(3, {{0, 3, {1, 2, 3}}}, calls);
    CHECK(exact.items.size() == 3);
    CHECK_FALSE(exact.truncated);

    // A more-data page that fills the cap: cut, and no further page is asked for.
    const auto filled = drain_script(3, {{234, 3, {1, 2, 3}}}, calls);
    CHECK(filled.items == std::vector<int>{1, 2, 3});
    CHECK(filled.truncated);
    CHECK(filled.nerr == 0);
    CHECK(calls == 1);
}

TEST_CASE("drain_net_pages ends a pager that makes no progress", "[bounded_os_call][agent]") {
    std::size_t calls = 0;
    const auto empty = drain_script(10, {{234, 0, {}}}, calls);
    CHECK(empty.no_progress);
    CHECK_FALSE(empty.truncated);
    CHECK(empty.nerr == 0);
    CHECK(calls == 1);

    calls = 0;
    const auto endless = drain_net_pages<int>(kMaxNetPages + 1, [&calls] {
        ++calls;
        return NetPage<int>{234, 1, {7}};
    });
    CHECK(calls == kMaxNetPages);
    CHECK(endless.items.size() == kMaxNetPages);
    CHECK(endless.no_progress);
    CHECK_FALSE(endless.truncated);
    CHECK(endless.nerr == 0);
}

TEST_CASE("drain_net_pages keeps earlier pages when a later one fails",
          "[bounded_os_call][agent]") {
    std::size_t calls = 0;
    const auto r = drain_script(10, {{234, 2, {1, 2}}, {5, 1, {3}}}, calls);
    CHECK(r.nerr == 5);
    CHECK(r.items == std::vector<int>{1, 2});
    CHECK_FALSE(r.truncated);
    CHECK_FALSE(r.no_progress);
    CHECK(calls == 2);
}

TEST_CASE("contained_setup returns what the setup made", "[bounded_os_call][agent]") {
    const auto number = contained_setup([] { return 7; });
    REQUIRE(number.has_value());
    CHECK(*number == 7);

    // A move-only result passes through, and a null one is still a value (the caller judges it).
    const auto owner = contained_setup([] { return std::make_unique<int>(9); });
    REQUIRE(owner.has_value());
    REQUIRE(*owner != nullptr);
    CHECK(**owner == 9);
    const auto none = contained_setup([] { return std::unique_ptr<int>{}; });
    REQUIRE(none.has_value());
    CHECK(*none == nullptr);
}

TEST_CASE("contained_setup answers nullopt for std::bad_alloc and for any other exception",
          "[bounded_os_call][agent]") {
    CHECK_FALSE(contained_setup([]() -> int { throw std::bad_alloc(); }).has_value());
    CHECK_FALSE(contained_setup([]() -> int { throw std::runtime_error("setup"); }).has_value());
    CHECK_FALSE(contained_setup([]() -> int { throw 5; }).has_value());
    static_assert(noexcept(contained_setup([]() -> int { throw 5; })));
}
