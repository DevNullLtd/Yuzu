// ResponseIngestGate (response_ingest_gate.hpp): the admission bound on response ingest.
// Pins: never more than `capacity` holders; waiters are admitted (never refused) as holders
// leave; a thread already inside passes through (no self-deadlock); capacity 0 is unbounded;
// the boot arithmetic is half the pool, at least one.

#include "response_ingest_gate.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

using yuzu::server::resolve_response_ingest_capacity;
using yuzu::server::ResponseIngestGate;
using namespace std::chrono_literals;

TEST_CASE("resolve_response_ingest_capacity: half the pool, at least one", "[ingest_gate]") {
    CHECK(resolve_response_ingest_capacity(16) == 8);
    CHECK(resolve_response_ingest_capacity(96) == 48);
    CHECK(resolve_response_ingest_capacity(3) == 1);
    CHECK(resolve_response_ingest_capacity(1) == 1);
    CHECK(resolve_response_ingest_capacity(0) == 1);
}

TEST_CASE("ResponseIngestGate: holders never exceed capacity and every waiter is admitted",
          "[ingest_gate]") {
    ResponseIngestGate gate(3);
    std::atomic<int> inside{0};
    std::atomic<int> peak{0};
    std::atomic<int> done{0};
    std::atomic<int> waited{0};
    gate.set_wait_observer([&](auto, std::size_t) { ++waited; });
    std::vector<std::thread> threads;
    for (int i = 0; i < 24; ++i) {
        threads.emplace_back([&] {
            auto permit = gate.enter();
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
    CHECK(done == 24); // nobody refused
    CHECK(peak <= 3);  // the bound held
    CHECK(waited > 0); // and it was exercised
    CHECK(gate.in_use() == 0);
    CHECK(gate.waiting() == 0);
}

TEST_CASE("ResponseIngestGate: a thread already inside passes through (no self-deadlock)",
          "[ingest_gate]") {
    ResponseIngestGate gate(1);
    auto outer = gate.enter();
    {
        auto inner = gate.enter(); // would block forever without re-entrancy
        CHECK(gate.in_use() == 1);
    }
    CHECK(gate.in_use() == 1);
    // Another thread must still wait for the outer permit.
    std::atomic<bool> got{false};
    std::thread other([&] {
        auto p = gate.enter();
        got = true;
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
            auto p = gate.enter();
            ++entered;
            std::this_thread::sleep_for(20ms);
        });
    for (auto& t : threads)
        t.join();
    CHECK(entered == 8);
}
