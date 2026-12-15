/**
 * test_sse_blocked_writer.cpp — publishing must not depend on how fast a stream's client
 * reads.
 *
 * Every SSE surface keeps one queue per connection. A bus listener appends to that queue
 * under the connection's mutex; the response's content provider takes events off it and
 * writes them to the socket. The provider therefore writes with the mutex released, and
 * the queue is bounded.
 *
 * Each case blocks a writer (or a listener) on a latch and asserts that a publisher
 * elsewhere still completes. A case that cannot see a held lock would pass for the wrong
 * reason, so every assertion is about a publisher finishing while the writer is held.
 *
 * Covered here:
 *   - the shared provider (`detail::sse_content_provider`, used by the legacy `/events`
 *     route) and the legacy bus-wide publish, the queue's event and byte bounds and the gap
 *     frame;
 *   - `detail::take_queued_events`, the helper the two inline providers (the workflow
 *     stream and `/api/v1/events`) take their batch with;
 *   - the execution bus sweep and subscriber total, which must not wait on a channel
 *     whose mutex is held.
 *
 * Not covered: the two inline providers themselves, which need a live response to run.
 */

#include "event_bus.hpp"
#include "execution_event_bus.hpp"

#include <catch2/catch_test_macros.hpp>
#include <httplib.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <utility>

using namespace std::chrono_literals;
using namespace yuzu::server;

namespace {

/// A thread that joins when it goes out of scope. `std::jthread` is not used: Apple Clang's
/// libc++ does not provide it.
class JoiningThread {
public:
    template <class F> explicit JoiningThread(F&& fn) : thread_(std::forward<F>(fn)) {}
    JoiningThread(const JoiningThread&) = delete;
    JoiningThread& operator=(const JoiningThread&) = delete;
    ~JoiningThread() {
        if (thread_.joinable())
            thread_.join();
    }

private:
    std::thread thread_;
};

/// Holds a thread until `release()`. `entered()` says a thread has arrived.
class Latch {
public:
    void wait() {
        entered_.store(true);
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [this] { return open_; });
    }
    void release() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            open_ = true;
        }
        cv_.notify_all();
    }
    bool entered() const { return entered_.load(); }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    bool open_ = false;
    std::atomic<bool> entered_{false};
};

/// Releases the latch when it goes out of scope. Declare it AFTER the threads that wait
/// on the latch, so it is destroyed first and those threads can be joined even when a
/// CHECK above has already failed.
struct ReleaseOnExit {
    Latch& latch;
    ~ReleaseOnExit() { latch.release(); }
};

template <class Pred> bool wait_until(Pred pred, std::chrono::milliseconds budget = 2000ms) {
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred())
            return true;
        std::this_thread::sleep_for(5ms);
    }
    return pred();
}

/// Runs `fn` on its own thread and reports whether it returned within the budget. It
/// releases `latch` before it joins, so a publisher that is stuck behind the latch (the
/// failure these tests look for) ends the test with a failed CHECK instead of a hang.
class Probe {
public:
    template <class F>
    Probe(Latch& latch, F fn)
        : latch_(latch), thread_([this, fn = std::move(fn)]() mutable {
              fn();
              done_.store(true);
          }) {}
    ~Probe() { latch_.release(); }
    bool finished_within(std::chrono::milliseconds budget = 2000ms) {
        return wait_until([this] { return done_.load(); }, budget);
    }

private:
    Latch& latch_;
    std::atomic<bool> done_{false};
    JoiningThread thread_;
};

} // namespace

TEST_CASE("legacy bus: a blocked socket write does not stall another publish",
          "[sse][blocked_writer][event_bus]") {
    detail::EventBus bus;
    auto stalled = std::make_shared<detail::SseSinkState>();
    stalled->sub_id = bus.subscribe([stalled](const detail::SseEvent& ev) {
        detail::enqueue_capped(stalled, ev);
        stalled->cv.notify_one();
    });
    std::atomic<int> healthy_seen{0};
    bus.subscribe([&healthy_seen](const detail::SseEvent&) { healthy_seen.fetch_add(1); });

    Latch socket;
    httplib::DataSink sink;
    sink.write = [&socket](const char*, size_t) {
        socket.wait(); // the client has stopped reading
        return true;
    };

    bus.publish("refresh", "first"); // something for the provider to write
    JoiningThread provider([&] { detail::sse_content_provider(stalled, 0, sink, nullptr); });
    ReleaseOnExit release{socket};
    REQUIRE(wait_until([&] { return socket.entered(); }));

    // The provider is now inside a socket write. A publish elsewhere must still finish,
    // and must still reach the connection that is not stalled.
    Probe publisher(socket, [&] { bus.publish("refresh", "second"); });
    CHECK(publisher.finished_within());
    CHECK(healthy_seen.load() == 2);
}

TEST_CASE("take_queued_events hands over the queue and releases the connection mutex",
          "[sse][blocked_writer][event_bus]") {
    detail::SseSinkState st;
    std::unique_lock<std::mutex> lk(st.mu);
    st.queue.push_back({"a", "1"});
    st.queue.push_back({"b", "2"});

    auto batch = detail::take_queued_events(lk, st);

    CHECK(batch.size() == 2);
    CHECK(st.queue.empty());
    CHECK_FALSE(lk.owns_lock());
    // Released, so a listener can enqueue while the caller writes the batch out.
    CHECK(st.mu.try_lock());
    st.mu.unlock();
}

TEST_CASE("execution bus: a held channel mutex does not stall another run's publish or the sweep",
          "[sse][blocked_writer][execution_event_bus]") {
    std::atomic<std::int64_t> fake_now{1'000'000};
    Latch held; // declared before the bus: the listener below captures it
    ExecutionEventBus bus;
    bus.set_clock_fn([&] { return fake_now.load(); });

    // A listener that never returns holds run-A's channel mutex for as long as it waits.
    bus.subscribe("run-A", [&held](const ExecutionEvent&) { held.wait(); });
    JoiningThread blocked([&] { bus.publish("run-A", "agent-transition", "{}"); });
    ReleaseOnExit release{held};
    REQUIRE(wait_until([&] { return held.entered(); }));

    // The sweep is due: every publish ends by trying it.
    fake_now.fetch_add(ExecutionEventBus::kMinGcIntervalMs + 1);

    Probe other_run(held, [&] { bus.publish("run-B", "agent-transition", "{}"); });
    CHECK(other_run.finished_within());

    // And a run that did not exist yet can still be created and published to.
    Probe new_run(held, [&] { bus.publish("run-C", "agent-transition", "{}"); });
    CHECK(new_run.finished_within());
}

TEST_CASE("execution bus: a reader of the subscriber total does not hold off channel creation",
          "[sse][blocked_writer][execution_event_bus]") {
    Latch held;
    ExecutionEventBus bus;
    bus.subscribe("run-A", [&held](const ExecutionEvent&) { held.wait(); });
    JoiningThread blocked([&] { bus.publish("run-A", "agent-transition", "{}"); });
    ReleaseOnExit release{held};
    REQUIRE(wait_until([&] { return held.entered(); }));

    // The total has to wait for run-A's channel, which is held. While it waits it must not
    // hold the map lock, or a publish that creates a channel waits behind it.
    //
    // Nothing observes that the reader is blocked on run-A, so instead of one creation
    // after a fixed pause, channels are created continuously from the moment the reader has
    // started until a window has passed. A reader that holds the map lock while it waits
    // stops the creator for good, whenever it reaches run-A inside that window; a reader
    // that does not hold it never stops the creator.
    std::atomic<bool> reader_started{false};
    Probe total(held, [&] {
        reader_started.store(true);
        (void)bus.subscribers_total();
    });
    REQUIRE(wait_until([&] { return reader_started.load(); }));

    std::atomic<int> created{0};
    std::atomic<bool> window_open{true};
    Probe creator(held, [&] {
        for (int i = 0; window_open.load(); ++i) {
            bus.publish("run-new-" + std::to_string(i), "agent-transition", "{}");
            created.store(i + 1);
            std::this_thread::sleep_for(200us);
        }
    });
    std::this_thread::sleep_for(300ms); // the window in which the reader reaches run-A
    const int before_close = created.load();
    window_open.store(false);
    CHECK(creator.finished_within());
    CHECK(before_close > 0);
}

TEST_CASE("execution bus: concurrent publishers sweep once per interval",
          "[sse][blocked_writer][execution_event_bus]") {
    std::atomic<std::int64_t> fake_now{1'000'000};
    // Both publishers reach the sweep's clock read together, so both see the same due
    // sweep before either has recorded it. Only the claim keeps the second one out.
    struct Meet {
        std::atomic<int> arrived{0};
    } meet;
    thread_local int clock_calls = 0;
    thread_local bool racing = false;
    ExecutionEventBus bus;
    bus.set_clock_fn([&]() -> std::int64_t {
        // A publish reads the clock twice: for the event, then for the sweep.
        if (racing && ++clock_calls == 2) {
            meet.arrived.fetch_add(1);
            wait_until([&] { return meet.arrived.load() >= 2; });
        }
        return fake_now.load();
    });
    bus.publish("seed", "agent-transition", "{}"); // the first sweep happens here
    fake_now.fetch_add(ExecutionEventBus::kMinGcIntervalMs + 1);
    const auto before = bus.gc_sweeps_total();

    {
        std::vector<std::unique_ptr<JoiningThread>> threads;
        for (int i = 0; i < 2; ++i) {
            threads.push_back(std::make_unique<JoiningThread>([&bus, i] {
                racing = true;
                bus.publish("run-" + std::to_string(i), "agent-transition", "{}");
            }));
        }
    } // joins both publishers

    // Exactly one publisher claims the sweep that is due.
    CHECK(bus.gc_sweeps_total() - before == 1);
}

TEST_CASE("a connection queue holds at most the cap, drops the oldest and reports the gap",
          "[sse][blocked_writer][event_bus]") {
    auto st = std::make_shared<detail::SseSinkState>();
    for (int i = 0; i < 5; ++i)
        detail::enqueue_capped(st, {"e", std::to_string(i)}, /*cap=*/3);

    CHECK(st->queue.size() == 3);
    CHECK(st->queue.front().data == "2"); // 0 and 1 were the oldest
    CHECK(st->dropped_total.load() == 2);

    std::string wire;
    httplib::DataSink sink;
    sink.write = [&wire](const char* p, size_t n) {
        wire.append(p, n);
        return true;
    };
    CHECK(detail::sse_content_provider(st, 0, sink, nullptr));

    // The gap is reported once, ahead of the events that follow it, and the count resets.
    const auto gap = wire.find("event: events-dropped\n");
    const auto first = wire.find("data: 2\n");
    REQUIRE(gap != std::string::npos);
    REQUIRE(first != std::string::npos);
    CHECK(gap < first);
    CHECK(wire.find("\"dropped_count\":2") != std::string::npos);
    CHECK(st->dropped_total.load() == 0);
}

TEST_CASE("a connection queue is bounded in bytes as well as in events",
          "[sse][blocked_writer][event_bus]") {
    SECTION("older events are dropped to stay inside the byte budget") {
        auto st = std::make_shared<detail::SseSinkState>();
        for (int i = 0; i < 4; ++i) // each event is 4 bytes: "e" + "123"
            detail::enqueue_capped(st, {"e", "123"}, /*cap=*/500, /*max_bytes=*/10);

        CHECK(st->queue.size() == 2); // 8 bytes; a third would make 12
        CHECK(st->queued_bytes == 8);
        CHECK(st->dropped_total.load() == 2);
    }
    SECTION("an event larger than the whole budget is dropped, not queued") {
        auto st = std::make_shared<detail::SseSinkState>();
        detail::enqueue_capped(st, {"e", "123"}, 500, 10);
        detail::enqueue_capped(st, {"e", std::string(20, 'x')}, 500, 10);

        CHECK(st->queue.size() == 1);
        CHECK(st->queue.front().data == "123");
        CHECK(st->dropped_total.load() == 1);
    }
    SECTION("taking the queue clears the byte count") {
        auto st = std::make_shared<detail::SseSinkState>();
        detail::enqueue_capped(st, {"e", "123"}, 500, 10);
        std::unique_lock<std::mutex> lk(st->mu);
        auto batch = detail::take_queued_events(lk, *st);
        CHECK(batch.size() == 1);
        CHECK(st->queued_bytes == 0);
    }
    SECTION("the route bound holds five 2 MiB output lines to the budget") {
        auto st = std::make_shared<detail::SseSinkState>();
        const std::string line(2 * 1024 * 1024, 'x'); // the largest plugin output line
        for (int i = 0; i < 5; ++i)
            detail::enqueue_bounded(st, {"output", line});

        CHECK(st->queue.size() == 3); // 6 MiB; a fourth would pass the 8 MiB budget
        CHECK(st->dropped_total.load() == 2);
        CHECK(st->queued_bytes <= detail::kPerConnectionQueueBytesDefault);
    }
    SECTION("without a byte budget the count cap alone applies (the MCP stream's use)") {
        auto st = std::make_shared<detail::SseSinkState>();
        detail::enqueue_capped(st, {"e", std::string(1000, 'x')}, /*cap=*/2);
        detail::enqueue_capped(st, {"e", std::string(1000, 'x')}, 2);
        detail::enqueue_capped(st, {"e", std::string(1000, 'x')}, 2);

        CHECK(st->queue.size() == 2);
        CHECK(st->queued_bytes == 0); // not tracked without a budget
    }
}

TEST_CASE("a drop with nothing left to send wakes the provider at once",
          "[sse][blocked_writer][event_bus]") {
    auto st = std::make_shared<detail::SseSinkState>();
    detail::enqueue_capped(st, {"e", std::string(20, 'x')}, 500, /*max_bytes=*/10); // dropped
    REQUIRE(st->queue.empty());
    REQUIRE(st->dropped_total.load() == 1);

    std::string wire;
    httplib::DataSink sink;
    sink.write = [&wire](const char* p, size_t n) {
        wire.append(p, n);
        return true;
    };
    const auto start = std::chrono::steady_clock::now();
    CHECK(detail::sse_content_provider(st, 0, sink, nullptr));
    const auto waited = std::chrono::steady_clock::now() - start;

    // The provider's wait runs for up to 3 s when nothing is queued.
    CHECK(waited < 1500ms);
    CHECK(wire.find("event: events-dropped\n") != std::string::npos);
}
