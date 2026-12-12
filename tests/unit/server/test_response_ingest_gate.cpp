// ResponseIngestGate (response_ingest_gate.hpp): the admission bound on response ingest.
// Pins: the bound; FIFO admission within a path; the reserved share each path leaves the other;
// one stream holds at most one permit and re-queues behind waiters (a flooder cannot starve);
// the wait deadline (timed-out entry is not admitted, reported to the observer); the retry yield
// (permit given back across a retry, lost slot when re-admission misses the deadline);
// re-entrancy; capacity 0 unbounded; the boot arithmetic.

#include "response_ingest_gate.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using yuzu::server::IngestPath;
using yuzu::server::resolve_response_ingest_capacity;
using yuzu::server::resolve_response_ingest_reserve;
using yuzu::server::ResponseIngestGate;
using namespace std::chrono_literals;

namespace {

// Spin (bounded) until `pred` holds; returns whether it did.
template <class Pred> bool eventually(Pred pred, std::chrono::milliseconds limit = 2000ms) {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!pred()) {
        if (std::chrono::steady_clock::now() > end)
            return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

struct Order {
    std::mutex mu;
    std::vector<std::string> seq;
    void add(const std::string& s) {
        std::lock_guard l(mu);
        seq.push_back(s);
    }
    std::vector<std::string> get() {
        std::lock_guard l(mu);
        return seq;
    }
};

} // namespace

TEST_CASE("response ingest: capacity is half the pool, reserve a quarter of it", "[ingest_gate]") {
    CHECK(resolve_response_ingest_capacity(16) == 8);
    CHECK(resolve_response_ingest_capacity(96) == 48);
    CHECK(resolve_response_ingest_capacity(3) == 1);
    CHECK(resolve_response_ingest_capacity(0) == 1);
    CHECK(resolve_response_ingest_reserve(8) == 2); // each path at most 6, guaranteed 2
    CHECK(resolve_response_ingest_reserve(48) == 12);
    CHECK(resolve_response_ingest_reserve(3) == 1);
    CHECK(resolve_response_ingest_reserve(2) == 1);
    CHECK(resolve_response_ingest_reserve(1) == 0);             // one permit, shared
    CHECK(yuzu::server::kResponseIngestWaitBudget == 10'000ms); // < the gateway's 30 s send-stall
}

TEST_CASE("ResponseIngestGate: holders never exceed the path's share and every waiter is admitted",
          "[ingest_gate]") {
    ResponseIngestGate gate(4); // reserve 1: a path holds at most 3
    std::atomic<int> inside{0}, peak{0}, done{0}, waited{0};
    gate.set_wait_observer([&](IngestPath, auto, bool admitted, std::size_t) {
        if (admitted)
            ++waited;
    });
    std::vector<std::thread> threads;
    for (int i = 0; i < 24; ++i) {
        threads.emplace_back([&] {
            auto permit = gate.enter(IngestPath::kDirect);
            if (!permit.admitted())
                return;
            const int now = ++inside;
            int prev = peak.load();
            while (now > prev && !peak.compare_exchange_weak(prev, now)) {}
            std::this_thread::sleep_for(5ms);
            --inside;
            ++done;
        });
    }
    for (auto& t : threads)
        t.join();
    CHECK(done == 24);
    CHECK(peak <= 3);
    CHECK(waited > 0);
    CHECK(gate.in_use() == 0);
    CHECK(gate.waiting() == 0);
}

TEST_CASE("ResponseIngestGate: admission is FIFO within a path", "[ingest_gate]") {
    ResponseIngestGate gate(1);
    Order order;
    auto held = gate.enter(IngestPath::kDirect);
    std::vector<std::thread> ts;
    for (int i = 0; i < 5; ++i) {
        ts.emplace_back([&, i] {
            auto p = gate.enter(IngestPath::kDirect);
            if (p.admitted())
                order.add(std::to_string(i));
        });
        REQUIRE(eventually([&] { return gate.waiting() == static_cast<std::size_t>(i + 1); }));
    }
    { auto release = std::move(held); }
    for (auto& t : ts)
        t.join();
    CHECK(order.get() == std::vector<std::string>{"0", "1", "2", "3", "4"});
}

TEST_CASE("ResponseIngestGate: direct streams cannot take the gateway path's reserved permits, "
          "nor the reverse",
          "[ingest_gate]") {
    ResponseIngestGate gate(4); // reserve 1
    std::vector<std::thread> holders;
    std::atomic<bool> release{false};
    for (int i = 0; i < 3; ++i) // three direct streams take the direct share (3 of 4)
        holders.emplace_back([&] {
            auto p = gate.enter(IngestPath::kDirect);
            while (p.admitted() && !release)
                std::this_thread::sleep_for(1ms);
        });
    REQUIRE(eventually([&] { return gate.in_use(IngestPath::kDirect) == 3; }));
    // A fourth direct stream waits although a permit is free...
    std::atomic<bool> fourth_in{false};
    std::thread fourth([&] {
        auto p = gate.enter(IngestPath::kDirect);
        fourth_in = p.admitted();
    });
    REQUIRE(eventually([&] { return gate.waiting(IngestPath::kDirect) == 1; }));
    CHECK_FALSE(fourth_in);
    // ...and the gateway path gets that permit at once.
    std::atomic<bool> gw_in{false};
    std::thread gw([&] {
        auto p = gate.enter(IngestPath::kGateway);
        gw_in = p.admitted();
    });
    gw.join();
    CHECK(gw_in);
    CHECK_FALSE(fourth_in);
    release = true;
    for (auto& t : holders)
        t.join();
    fourth.join();
    CHECK(fourth_in);

    // The reverse: the gateway path is capped at 3 too, leaving one for direct streams.
    std::vector<std::thread> gws;
    release = false;
    for (int i = 0; i < 3; ++i)
        gws.emplace_back([&] {
            auto p = gate.enter(IngestPath::kGateway);
            while (p.admitted() && !release)
                std::this_thread::sleep_for(1ms);
        });
    REQUIRE(eventually([&] { return gate.in_use(IngestPath::kGateway) == 3; }));
    {
        auto d = gate.enter(IngestPath::kDirect);
        CHECK(d.admitted());
    }
    release = true;
    for (auto& t : gws)
        t.join();
    CHECK(gate.in_use() == 0);
}

TEST_CASE("ResponseIngestGate: a flooding stream re-queues behind a waiting stream",
          "[ingest_gate]") {
    ResponseIngestGate gate(1);
    Order order;
    auto held = gate.enter(IngestPath::kDirect);
    // The flooder is first in line; the victim queues behind it.
    std::thread flooder([&] {
        for (int i = 0; i < 3; ++i) {
            auto p = gate.enter(IngestPath::kDirect);
            if (p.admitted())
                order.add("flood");
        }
    });
    REQUIRE(eventually([&] { return gate.waiting() == 1; }));
    std::thread victim([&] {
        auto p = gate.enter(IngestPath::kDirect);
        if (p.admitted())
            order.add("victim");
    });
    REQUIRE(eventually([&] { return gate.waiting() == 2; }));
    { auto release = std::move(held); }
    flooder.join();
    victim.join();
    // One flooder frame, then the victim: the flooder never holds two permits and never takes
    // two admissions in a row while another stream waits.
    const auto seq = order.get();
    REQUIRE(seq.size() == 4);
    CHECK(seq[0] == "flood");
    CHECK(seq[1] == "victim");
}

TEST_CASE("ResponseIngestGate: a wait past the budget is not admitted and is reported",
          "[ingest_gate]") {
    ResponseIngestGate gate(1, 100ms);
    std::atomic<int> timeouts{0};
    gate.set_wait_observer([&](IngestPath path, auto waited, bool admitted, std::size_t) {
        if (!admitted && path == IngestPath::kGateway && waited >= 90ms)
            ++timeouts;
    });
    auto held = gate.enter(IngestPath::kDirect);
    std::atomic<bool> admitted{true};
    std::thread t([&] {
        auto p = gate.enter(IngestPath::kGateway);
        admitted = p.admitted();
    });
    t.join();
    CHECK_FALSE(admitted);
    CHECK(timeouts == 1);
    CHECK(gate.waiting() == 0); // the timed-out waiter left the queue
    CHECK(gate.in_use() == 1);  // and took nothing
    { auto release = std::move(held); }
    CHECK(gate.in_use() == 0);
}

TEST_CASE("ResponseIngestGate: the retry yield gives the permit back and re-queues at the tail",
          "[ingest_gate]") {
    ResponseIngestGate gate(1);
    Order order;
    std::atomic<bool> yielded{false};
    std::atomic<bool> lost_after{true};
    std::thread retrier([&] {
        auto p = gate.enter(IngestPath::kDirect);
        if (!p.admitted())
            return;
        if (!eventually([&] { return gate.waiting() == 1; }))
            return;
        order.add("yield");
        yielded = gate.yield_for_retry(); // the waiter goes first, then this thread again
        order.add("retry");
        lost_after = gate.this_thread_lost_slot();
    });
    REQUIRE(eventually([&] { return gate.in_use() == 1; }));
    std::thread other([&] {
        auto p = gate.enter(IngestPath::kDirect);
        if (p.admitted())
            order.add("other");
    });
    retrier.join();
    other.join();
    CHECK(yielded);
    CHECK_FALSE(lost_after);
    CHECK(order.get() == std::vector<std::string>{"yield", "other", "retry"});
    CHECK(gate.in_use() == 0);
    CHECK(gate.yield_for_retry()); // a thread outside the gate simply retries
}

TEST_CASE("ResponseIngestGate: a retry yield that misses the deadline loses the slot",
          "[ingest_gate]") {
    ResponseIngestGate gate(1, 150ms);
    std::atomic<bool> other_in{false}, other_release{false};
    std::atomic<bool> yield_ok{true}, lost{false}, nested_admitted{true};
    std::thread retrier([&] {
        auto p = gate.enter(IngestPath::kGateway);
        if (p.admitted() && eventually([&] { return gate.waiting() == 1; })) {
            yield_ok = gate.yield_for_retry(); // the other holder keeps it past this deadline
            lost = gate.this_thread_lost_slot();
            auto nested = gate.enter(IngestPath::kGateway); // nested: still not admitted
            nested_admitted = nested.admitted();
        }
        other_release = true;
    });
    std::thread other([&] {
        if (!eventually([&] { return gate.in_use() == 1; }))
            return;
        auto p = gate.enter(IngestPath::kGateway);
        other_in = p.admitted();
        eventually([&] { return other_release.load(); }, 5000ms);
    });
    retrier.join();
    other.join();
    CHECK(other_in);
    CHECK_FALSE(yield_ok);
    CHECK(lost);
    CHECK_FALSE(nested_admitted);
    CHECK(gate.in_use() == 0); // the lost slot was not released twice
    CHECK(gate.waiting() == 0);
    // The thread state clears with its outer permit.
    auto again = gate.enter(IngestPath::kGateway);
    CHECK(again.admitted());
    CHECK_FALSE(gate.this_thread_lost_slot());
}

TEST_CASE("ResponseIngestGate: a thread already inside passes through (no self-deadlock)",
          "[ingest_gate]") {
    ResponseIngestGate gate(1);
    auto outer = gate.enter(IngestPath::kDirect);
    {
        auto inner = gate.enter(IngestPath::kGateway); // would block forever without re-entrancy
        CHECK(inner.admitted());
        CHECK(gate.in_use() == 1);
    }
    CHECK(gate.in_use() == 1);
    std::atomic<bool> got{false};
    std::thread other([&] {
        auto p = gate.enter(IngestPath::kDirect);
        got = p.admitted();
    });
    std::this_thread::sleep_for(30ms);
    CHECK_FALSE(got);
    { auto release = std::move(outer); }
    other.join();
    CHECK(got);
    CHECK(gate.in_use() == 0);
}

TEST_CASE("ResponseIngestGate: capacity 0 is unbounded", "[ingest_gate]") {
    ResponseIngestGate gate;
    std::vector<std::thread> threads;
    std::atomic<int> entered{0};
    for (int i = 0; i < 8; ++i)
        threads.emplace_back([&] {
            auto p = gate.enter(IngestPath::kDirect);
            if (p.admitted())
                ++entered;
            std::this_thread::sleep_for(20ms);
        });
    for (auto& t : threads)
        t.join();
    CHECK(entered == 8);
}
