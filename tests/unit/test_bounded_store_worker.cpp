/**
 * test_bounded_store_worker.cpp -- yuzu::agent::detail::StoreWorker, the one-thread worker behind
 * BoundedStore (ADR-3008). No SQLite: the context and the jobs are injected.
 *
 * A blocked job is a job waiting on a gate the test holds, so it cannot complete early. Ordering
 * comes from the gate's "entered" latch, never from a sleep. Healthy calls get 30 s; a call that is
 * meant to miss its deadline gets kMissed, and the gate shows that its job was taken.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and on thread creation): a deadline
 * on a detached worker is the property under test. Short-lived threads only; no disk, no network.
 */

#include <catch2/catch_test_macros.hpp>

#include "bounded_store_gate.hpp"
#include "bounded_store_worker.hpp" // agents/core/src
#include "test_bounded_return.hpp"

#include <atomic>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::detail::g_abandoned_store_workers;
using yuzu::agent::detail::kDetachedThread;
using yuzu::agent::detail::kMaxAbandonedStoreWorkers;
using yuzu::test::Gate;
using yuzu::test::GateOpener;
using yuzu::test::Joined;
using yuzu::test::kHung;
using yuzu::test::kMissed;
using yuzu::test::must_return_within;

namespace {

struct Probe {
    std::atomic<int> destroyed{0};
    std::atomic<std::thread::id> built_on{};
    std::atomic<std::thread::id> destroyed_on{};
};

struct Context {
    std::shared_ptr<Probe> probe; // set by a job
    ~Context() {
        if (probe) {
            probe->destroyed_on = std::this_thread::get_id();
            ++probe->destroyed;
        }
    }
};

using Worker = yuzu::agent::detail::StoreWorker<Context>;

std::shared_ptr<Worker> started() {
    std::shared_ptr<Worker> worker;
    REQUIRE(Worker::start(worker, kDetachedThread) == BoundedStatus::Completed);
    return worker;
}

auto soon() {
    return std::chrono::steady_clock::now() + 30s;
}
auto shortly() {
    return std::chrono::steady_clock::now() + 100ms;
}
auto missed() {
    return std::chrono::steady_clock::now() + kMissed;
}

Worker::Job blocked_on(const std::shared_ptr<Gate>& gate) {
    return [gate](Context&, const std::atomic<bool>&) {
        gate->block();
        return true;
    };
}

} // namespace

TEST_CASE("store worker: a call completes on the worker thread", "[bounded_store][agent]") {
    const auto worker = started();
    const auto ran_on = std::make_shared<std::thread::id>();
    REQUIRE(worker->run(soon(), [ran_on](Context&, const std::atomic<bool>&) {
        *ran_on = std::this_thread::get_id();
        return true;
    }) == BoundedStatus::Completed);
    CHECK(*ran_on != std::this_thread::get_id());
    worker->request_stop();
    CHECK(worker->wait_exited(30s));
}

TEST_CASE("store worker: a second caller is Busy at its deadline and its job never runs",
          "[bounded_store][agent]") {
    const auto worker = started();
    const auto gate = std::make_shared<Gate>();
    const auto ran = std::make_shared<std::atomic<int>>(0);
    BoundedStatus first = BoundedStatus::Rejected;
    {
        Joined caller{[&] { first = worker->run(soon(), blocked_on(gate)); }};
        const GateOpener opener{gate};
        REQUIRE(gate->wait_entered());
        must_return_within(kHung, "run behind a held turn", [&] {
            CHECK(worker->run(shortly(), [ran](Context&, const std::atomic<bool>&) {
                ++*ran;
                return true;
            }) == BoundedStatus::Busy);
        });
    }
    CHECK(first == BoundedStatus::Completed);
    CHECK(*ran == 0);
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
          BoundedStatus::Completed);
    worker->request_stop();
    CHECK(worker->wait_exited(30s));
}

TEST_CASE("store worker: a job that throws answers TimedOut without terminating",
          "[bounded_store][agent]") {
    const auto worker = started();
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) -> bool {
        throw std::runtime_error{"x"};
    }) == BoundedStatus::TimedOut);
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
          BoundedStatus::Abandoned);
    CHECK(worker->wait_exited(30s));
}

TEST_CASE("store worker: a thread that cannot start is Rejected", "[bounded_store][agent]") {
    const int before = yuzu::agent::detail::g_live_store_workers.load();
    std::shared_ptr<Worker> worker;
    CHECK(Worker::start(worker, [](auto) {
              throw std::system_error{
                  std::make_error_code(std::errc::resource_unavailable_try_again)};
          }) == BoundedStatus::Rejected);
    CHECK(worker == nullptr);
    CHECK(yuzu::agent::detail::g_live_store_workers.load() == before);
}

TEST_CASE("store worker: the context is destroyed once, on the worker, before the last answer",
          "[bounded_store][agent]") {
    const auto worker = started();
    const auto probe = std::make_shared<Probe>();
    REQUIRE(worker->run(soon(), [probe](Context& context, const std::atomic<bool>&) {
        context.probe = probe;
        probe->built_on = std::this_thread::get_id();
        return true;
    }) == BoundedStatus::Completed);
    CHECK(probe->destroyed == 0);
    REQUIRE(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return false; }) ==
            BoundedStatus::Completed);
    CHECK(probe->destroyed == 1);
    CHECK(probe->destroyed_on.load() == probe->built_on.load());
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
          BoundedStatus::Rejected);
    CHECK(worker->wait_exited(30s));
}

TEST_CASE("store worker: a job past its deadline is TimedOut and ends the worker",
          "[bounded_store][agent]") {
    const auto worker = started();
    const auto gate = std::make_shared<Gate>();
    const auto ran = std::make_shared<std::atomic<int>>(0);
    const auto probe = std::make_shared<Probe>();
    REQUIRE(worker->run(soon(), [probe](Context& context, const std::atomic<bool>&) {
        context.probe = probe;
        return true;
    }) == BoundedStatus::Completed);
    {
        const GateOpener opener{gate};
        must_return_within(kHung, "run past its deadline", [&] {
            CHECK(worker->run(missed(), blocked_on(gate)) == BoundedStatus::TimedOut);
        });
        CHECK(gate->wait_entered());
        CHECK(worker->run(soon(), [ran](Context&, const std::atomic<bool>&) {
            ++*ran;
            return true;
        }) == BoundedStatus::Abandoned);
        CHECK(probe->destroyed == 0); // the context belongs to the blocked worker
    }
    REQUIRE(worker->wait_exited(30s));
    CHECK(probe->destroyed == 1);
    CHECK(*ran == 0);
    CHECK(g_abandoned_store_workers == 0);
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
          BoundedStatus::Abandoned);
}

TEST_CASE("store worker: a spent budget is TimedOut, runs nothing and keeps the worker",
          "[bounded_store][agent]") {
    const auto worker = started();
    const auto ran = std::make_shared<std::atomic<int>>(0);
    CHECK(worker->run(std::chrono::steady_clock::now() - 1s,
                      [ran](Context&, const std::atomic<bool>&) {
                          ++*ran;
                          return true;
                      }) == BoundedStatus::TimedOut);
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
          BoundedStatus::Completed);
    CHECK(*ran == 0);
    worker->request_stop();
    CHECK(worker->wait_exited(30s));
}

TEST_CASE("store worker: a job the thread has not taken is withdrawn at the deadline",
          "[bounded_store][agent]") {
    const auto hold = std::make_shared<Gate>();
    const auto ran = std::make_shared<std::atomic<int>>(0);
    std::shared_ptr<Worker> worker;
    {
        const GateOpener opener{hold};
        // A thread that waits before it serves, so it cannot take the job in time.
        REQUIRE(Worker::start(worker, [hold](auto body) {
                    std::thread{[hold, body = std::move(body)]() mutable {
                        hold->block();
                        body();
                    }}.detach();
                }) == BoundedStatus::Completed);
        must_return_within(kHung, "run on a thread not serving yet", [&] {
            CHECK(worker->run(shortly(), [ran](Context&, const std::atomic<bool>&) {
                ++*ran;
                return true;
            }) == BoundedStatus::TimedOut);
        });
        CHECK(g_abandoned_store_workers == 0);
    }
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
          BoundedStatus::Completed);
    CHECK(*ran == 0);
    worker->request_stop();
    CHECK(worker->wait_exited(30s));
}

TEST_CASE("store worker: a queued caller's job runs on what is left of its one deadline",
          "[bounded_store][agent]") {
    const auto worker = started();
    const auto first_gate = std::make_shared<Gate>();
    const auto second_gate = std::make_shared<Gate>();
    BoundedStatus queued = BoundedStatus::Rejected;
    {
        const GateOpener second_opener{second_gate};
        {
            const GateOpener first_opener{first_gate};
            Joined holder{[&] { (void)worker->run(soon(), blocked_on(first_gate)); }};
            CHECK(first_gate->wait_entered());
            Joined waiter{[&] {
                must_return_within(kHung, "queued run past its deadline", [&] {
                    queued = worker->run(std::chrono::steady_clock::now() + 2 * kMissed,
                                         blocked_on(second_gate));
                });
            }};
            CHECK(worker->wait_queued(30s));
            first_gate->open();
        }
        CHECK(second_gate->wait_entered());
        CHECK(queued == BoundedStatus::TimedOut);
        CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
              BoundedStatus::Abandoned);
    }
    CHECK(worker->wait_exited(30s));
}

TEST_CASE("store worker: a result at the deadline agrees with what the next call sees",
          "[bounded_store][agent]") {
    // Either side of the race is correct; what must hold is that the next call agrees with it.
    for (int i = 0; i < 50; ++i) {
        const auto worker = started();
        const auto ran = std::make_shared<std::atomic<bool>>(false);
        const auto outcome = worker->run(std::chrono::steady_clock::now() + 1ms,
                                         [ran](Context&, const std::atomic<bool>&) {
                                             *ran = true;
                                             return true;
                                         });
        const auto next =
            worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; });
        worker->request_stop();
        REQUIRE(worker->wait_exited(30s));
        if (outcome == BoundedStatus::TimedOut) {
            // The job started and the worker ended, or it never ran and the worker is healthy.
            CHECK(next == (*ran ? BoundedStatus::Abandoned : BoundedStatus::Completed));
        } else {
            CHECK(outcome == BoundedStatus::Completed);
            CHECK(next == BoundedStatus::Completed);
        }
        CHECK(g_abandoned_store_workers == 0);
    }
}

TEST_CASE("store worker: at the abandoned cap no worker starts", "[bounded_store][agent]") {
    const auto gate = std::make_shared<Gate>();
    std::vector<std::shared_ptr<Worker>> stuck;
    std::shared_ptr<Worker> refused;
    {
        const GateOpener opener{gate};
        for (int i = 0; i < kMaxAbandonedStoreWorkers; ++i) {
            stuck.push_back(started());
            // The warm-up call leaves the thread waiting for work: only a job it has taken
            // keeps it stuck.
            REQUIRE(stuck.back()->run(soon(), [](Context&, const std::atomic<bool>&) {
                return true;
            }) == BoundedStatus::Completed);
            must_return_within(kHung, "run on a worker to be stuck", [&] {
                CHECK(stuck.back()->run(missed(), blocked_on(gate)) == BoundedStatus::TimedOut);
            });
        }
        CHECK(g_abandoned_store_workers == kMaxAbandonedStoreWorkers);
        CHECK(Worker::start(refused, kDetachedThread) == BoundedStatus::Abandoned);
        CHECK(refused == nullptr);
    }
    for (const auto& worker : stuck)
        REQUIRE(worker->wait_exited(30s));
    CHECK(g_abandoned_store_workers == 0);
    const auto again = started();
    again->request_stop();
    CHECK(again->wait_exited(30s));
}

TEST_CASE("store worker: stop ends an in-flight wait and refuses later calls",
          "[bounded_store][agent]") {
    const auto worker = started();
    const auto gate = std::make_shared<Gate>();
    const auto ran = std::make_shared<std::atomic<int>>(0);
    BoundedStatus first = BoundedStatus::Rejected;
    {
        const GateOpener opener{gate};
        {
            // An hour: only the stop can end this wait while the gate is shut.
            Joined caller{[&] {
                must_return_within(kHung, "run ended by request_stop", [&] {
                    first = worker->run(std::chrono::steady_clock::now() + 1h, blocked_on(gate));
                });
            }};
            CHECK(gate->wait_entered()); // not REQUIRE: the stop below frees the caller
            worker->request_stop();
        } // joined with the job still blocked
        CHECK(first == BoundedStatus::TimedOut);
        CHECK(worker->run(soon(), [ran](Context&, const std::atomic<bool>&) {
            ++*ran;
            return true;
        }) == BoundedStatus::Rejected);
        CHECK(g_abandoned_store_workers == 1);
    }
    REQUIRE(worker->wait_exited(30s));
    CHECK(*ran == 0);
    CHECK(g_abandoned_store_workers == 0);
}

TEST_CASE("store worker: a caller waiting for the turn when a stop comes is TimedOut",
          "[bounded_store][agent]") {
    const auto worker = started();
    const auto gate = std::make_shared<Gate>();
    const auto ran = std::make_shared<std::atomic<int>>(0);
    BoundedStatus first = BoundedStatus::Rejected;
    BoundedStatus queued = BoundedStatus::Rejected;
    {
        const GateOpener opener{gate};
        {
            Joined holder{[&] {
                first = worker->run(std::chrono::steady_clock::now() + 1h, blocked_on(gate));
            }};
            CHECK(gate->wait_entered());
            Joined waiter{[&] {
                must_return_within(kHung, "queued run ended by request_stop", [&] {
                    queued = worker->run(std::chrono::steady_clock::now() + 1h,
                                         [ran](Context&, const std::atomic<bool>&) {
                                             ++*ran;
                                             return true;
                                         });
                });
            }};
            CHECK(worker->wait_queued(30s));
            worker->request_stop();
        }
        CHECK(first == BoundedStatus::TimedOut);
        CHECK(queued == BoundedStatus::TimedOut);
        CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
              BoundedStatus::Rejected);
    }
    REQUIRE(worker->wait_exited(30s));
    CHECK(*ran == 0);
}

TEST_CASE("store worker: a stop leaves an ended worker answering Abandoned",
          "[bounded_store][agent]") {
    const auto worker = started();
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) -> bool {
        throw std::runtime_error{"x"};
    }) == BoundedStatus::TimedOut);
    worker->request_stop();
    CHECK(worker->run(soon(), [](Context&, const std::atomic<bool>&) { return true; }) ==
          BoundedStatus::Abandoned);
    CHECK(worker->wait_exited(30s));
}

TEST_CASE("store worker: a caller waiting for the turn of an ended worker is Abandoned",
          "[bounded_store][agent]") {
    const auto worker = started();
    const auto gate = std::make_shared<Gate>();
    BoundedStatus first = BoundedStatus::Rejected;
    BoundedStatus queued = BoundedStatus::Rejected;
    {
        const GateOpener opener{gate};
        Joined holder{[&] {
            first = worker->run(std::chrono::steady_clock::now() + 2 * kMissed, blocked_on(gate));
        }};
        CHECK(gate->wait_entered());
        Joined waiter{[&] {
            must_return_within(kHung, "queued run behind an ended worker", [&] {
                queued = worker->run(std::chrono::steady_clock::now() + 1h,
                                     [](Context&, const std::atomic<bool>&) { return true; });
            });
        }};
        CHECK(worker->wait_queued(30s));
    }
    CHECK(first == BoundedStatus::TimedOut);
    CHECK(queued == BoundedStatus::Abandoned);
    CHECK(worker->wait_exited(30s));
}
