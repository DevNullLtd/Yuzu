// test_spark_worker_pulse.cpp - SparkWorkerPulse, the one definition of "inside a pass" for a
// Spark mechanism worker (agents/core/src/spark_worker_pulse.hpp, #8985). Cross-platform: the
// header names no OS type, so these cases run on Linux, macOS and Windows.
//
// Every case is tagged [8985][pulse]. The pure cases use synthetic nanosecond values and read no
// clock. The object cases read the steady clock only to let a real interval pass (a short sleep
// against a 1 ns deadline), so none of them is timing sensitive: they assert lower bounds only,
// never an upper bound. The age is measured on the steady clock and the sleep is timed by the
// platform's sleep clock, which need not be the same clock, so a 2 ms sleep is checked against
// a 1 ms floor rather than against 2 ms.
//
// What is NOT tested here: the concurrent ordering of a writer and a reader. That is argued in
// the header (one word, so each store is a complete state; the reader reads the clock first and
// then loads once, so it can only under-report). The mechanism-level behaviour (a stalled worker
// reads inert) is tested with the mechanisms in test_spark_mechanism.cpp.
//
// Each case names the mutation that would break it.

#include "spark_worker_pulse.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <thread>
#include <type_traits>

using namespace std::chrono_literals;
using yuzu::agent::SparkWorkerPulse;
namespace pulse = yuzu::agent::spark_pulse;

namespace {

constexpr std::int64_t kSecond = 1'000'000'000;

// A short real interval: long enough that a 1 ns deadline is exceeded on any clock.
void let_interval_pass() {
    std::this_thread::sleep_for(2ms);
}

} // namespace

// The interval guard must stay pinned in place: copying or moving it could close an interval
// twice or leave one open. Mutation: drop any of the four deleted special members.
static_assert(!std::is_copy_constructible_v<SparkWorkerPulse::Scope> &&
              !std::is_copy_assignable_v<SparkWorkerPulse::Scope> &&
              !std::is_move_constructible_v<SparkWorkerPulse::Scope> &&
              !std::is_move_assignable_v<SparkWorkerPulse::Scope>);

TEST_CASE("pulse: the shipped stall deadline is 180 s", "[8985][pulse]") {
    // Mutation: any other value (Ruling 66 fixes it).
    STATIC_REQUIRE(yuzu::agent::kSparkWorkerStallDeadline == std::chrono::seconds{180});
}

TEST_CASE("pulse: a parked word is never stalled", "[8985][pulse]") {
    // Mutation: drop the active test from the predicate (a parked word reads stalled).
    CHECK_FALSE(pulse::is_active(pulse::kParked));
    CHECK_FALSE(pulse::stalled(pulse::kParked, 1000 * kSecond, 1));
    // A stale stamp on a parked word (end() always stores kParked, but the function must not
    // depend on that) is still not stalled.
    CHECK_FALSE(pulse::stalled(pulse::pack(5, false), 1000 * kSecond, 1));
}

TEST_CASE("pulse: active under, at and over the deadline", "[8985][pulse]") {
    // Mutation: `>` becomes `>=` (the "at" row reads stalled); invert the active test (every
    // row flips).
    const std::int64_t deadline = 180 * kSecond;
    const std::int64_t w = pulse::pack(1000, true);
    CHECK(pulse::is_active(w));
    CHECK(pulse::stamp_ns(w) == 1000);
    CHECK_FALSE(pulse::stalled(w, 1000 + deadline - 1, deadline));
    CHECK_FALSE(pulse::stalled(w, 1000 + deadline, deadline)); // strictly greater
    CHECK(pulse::stalled(w, 1000 + deadline + 1, deadline));
}

TEST_CASE("pulse: equal readings still read active", "[8985][pulse]") {
    // The case two stamps could not express: the begin lands on the same nanosecond as the end
    // before it. Active is the low bit, not a comparison of two stamps. Mutation: derive
    // "active" from a stamp comparison.
    const std::int64_t t = 424242;
    CHECK(pulse::pack(t, true) != pulse::pack(t, false));
    CHECK(pulse::is_active(pulse::pack(t, true)));
    CHECK_FALSE(pulse::is_active(pulse::pack(t, false)));
    // Active at stamp 0 is not the parked word.
    CHECK(pulse::pack(0, true) != pulse::kParked);
    CHECK(pulse::is_active(pulse::pack(0, true)));
}

TEST_CASE("pulse: a begin after the clock read is a negative age, not stalled", "[8985][pulse]") {
    // The reader reads the clock first; a worker that begins after that read leaves a stamp in
    // the reader's future. Mutation: take the absolute age.
    const std::int64_t w = pulse::pack(5000, true);
    CHECK_FALSE(pulse::stalled(w, 1000, 1));
    CHECK_FALSE(pulse::stalled(w, 1000, 0));
}

TEST_CASE("pulse: a fresh or reset object is parked", "[8985][pulse]") {
    // Mutation: reset() leaves the word alone.
    SparkWorkerPulse p;
    CHECK_FALSE(p.stalled(0ns));
    CHECK(p.active_for() == 0ns);
    p.begin();
    let_interval_pass();
    REQUIRE(p.stalled(1ns));
    p.reset();
    CHECK_FALSE(p.stalled(0ns));
    CHECK(p.active_for() == 0ns);
}

TEST_CASE("pulse: begin opens an interval and end closes it", "[8985][pulse]") {
    // Mutation: end() does not park; begin() does not open.
    SparkWorkerPulse p;
    p.begin();
    let_interval_pass();
    CHECK(p.stalled(1ns));
    CHECK_FALSE(p.stalled(1h)); // under a long deadline the same interval is fine
    CHECK(p.active_for() >= 1ms);
    p.end();
    CHECK_FALSE(p.stalled(0ns));
    CHECK(p.active_for() == 0ns);
}

TEST_CASE("pulse: begin after end opens a new interval", "[8985][pulse]") {
    // The recovery shape: the worker leaves a wait and begins again. Mutation: begin() is a
    // no-op when the word was parked by an earlier end().
    SparkWorkerPulse p;
    p.begin();
    p.end();
    p.begin();
    let_interval_pass();
    CHECK(p.stalled(1ns));
}

TEST_CASE("pulse: Scope closes on a normal exit", "[8985][pulse]") {
    // Mutation: Scope's destructor does not end().
    SparkWorkerPulse p;
    {
        SparkWorkerPulse::Scope s(p);
        let_interval_pass();
        CHECK(p.stalled(1ns));
    }
    CHECK_FALSE(p.stalled(0ns));
}

TEST_CASE("pulse: Scope closes on a break out of a loop", "[8985][pulse]") {
    // The worker's loop breaks on stop and on a fatal wait: the pulse must be parked after
    // either. Mutation: close the pulse only at the bottom of the loop body.
    SparkWorkerPulse p;
    for (;;) {
        SparkWorkerPulse::Scope s(p);
        let_interval_pass();
        REQUIRE(p.stalled(1ns));
        break;
    }
    CHECK_FALSE(p.stalled(0ns));
}

TEST_CASE("pulse: Scope closes on a throw", "[8985][pulse]") {
    // Mutation: the destructor is not run on unwinding (a bare begin() with no scope).
    SparkWorkerPulse p;
    try {
        SparkWorkerPulse::Scope s(p);
        let_interval_pass();
        REQUIRE(p.stalled(1ns));
        throw std::runtime_error("worker body failed");
    } catch (const std::runtime_error&) {
        CHECK_FALSE(p.stalled(0ns));
    }
}

namespace {

// The shape of the Service mechanisms' run(): a function-try-block whose handler reads the
// pulse. The Scope is a local of the try body, so it is destroyed during unwinding, BEFORE the
// handler runs.
void worker_with_function_try_block(SparkWorkerPulse& p, bool& stalled_before_throw,
                                    bool& stalled_in_handler) try {
    SparkWorkerPulse::Scope s(p);
    let_interval_pass();
    stalled_before_throw = p.stalled(1ns);
    throw std::runtime_error("worker body failed");
} catch (...) {
    stalled_in_handler = p.stalled(0ns);
}

} // namespace

TEST_CASE("pulse: inside a function-try-block the pulse is already parked when the handler runs",
          "[8985][pulse]") {
    // This pins the C++ rule the death sites depend on: a dead worker never reads stalled while
    // its handler publishes the death. Mutation: place the Scope outside the try body (the
    // handler would then run with the interval still open). The positive control makes the
    // case non-vacuous: the interval WAS open before the throw.
    SparkWorkerPulse p;
    bool stalled_before_throw = false;
    bool stalled_in_handler = true;
    worker_with_function_try_block(p, stalled_before_throw, stalled_in_handler);
    CHECK(stalled_before_throw);
    CHECK_FALSE(stalled_in_handler);
}

TEST_CASE("pulse: active_for is zero when parked and grows while active", "[8985][pulse]") {
    // Mutation: active_for() ignores the parked state and measures from a stale stamp.
    SparkWorkerPulse p;
    CHECK(p.active_for() == 0ns);
    p.begin();
    let_interval_pass();
    const auto first = p.active_for();
    CHECK(first >= 1ms);
    std::this_thread::sleep_for(2ms);
    CHECK(p.active_for() > first);
    p.end();
    CHECK(p.active_for() == 0ns);
}
