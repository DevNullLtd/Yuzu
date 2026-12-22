/**
 * test_outbound_send_pacer.cpp -- PR 1.7 (outbound REST engine): the in-memory spacing of sends
 * to one connection (outbound_send_pacer.hpp). An injected `now`; no sleeping.
 */
#include "outbound_send_pacer.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using Clock = OutboundSendPacer::Clock;

namespace {
const Clock::time_point t0 = Clock::time_point{} + 1000s;
}

TEST_CASE("pacer: a connection never sent to has no wait", "[outbound_pacer]") {
    OutboundSendPacer pacer;
    CHECK(pacer.wait_needed(7, t0) == 0ms);
    CHECK(pacer.tracked() == 0);
}

TEST_CASE("pacer: the minimum interval counts from the end of the last send", "[outbound_pacer]") {
    OutboundSendPacer pacer{250ms};
    pacer.note_send_end(7, t0);
    CHECK(pacer.wait_needed(7, t0) == 250ms);
    CHECK(pacer.wait_needed(7, t0 + 100ms) == 150ms);
    CHECK(pacer.wait_needed(7, t0 + 249ms) == 1ms);
    CHECK(pacer.wait_needed(7, t0 + 250ms) == 0ms);
    CHECK(pacer.wait_needed(7, t0 + 10s) == 0ms);
    // Another connection is not spaced by this one.
    CHECK(pacer.wait_needed(8, t0) == 0ms);
}

TEST_CASE("pacer: an interval of zero never waits", "[outbound_pacer]") {
    OutboundSendPacer pacer{0ms};
    pacer.note_send_end(7, t0);
    CHECK(pacer.wait_needed(7, t0) == 0ms);
}

TEST_CASE("pacer: a hold waits its whole time, and only ever extends", "[outbound_pacer]") {
    OutboundSendPacer pacer{250ms};
    pacer.hold_for(7, 60s, t0);
    CHECK(pacer.wait_needed(7, t0) == 60s);
    CHECK(pacer.wait_needed(7, t0 + 59s) == 1s);
    CHECK(pacer.wait_needed(7, t0 + 60s) == 0ms);
}

TEST_CASE("pacer: a shorter hold leaves the one in force, a longer one replaces it",
          "[outbound_pacer]") {
    OutboundSendPacer pacer{250ms};
    pacer.hold_for(7, 60s, t0);
    pacer.hold_for(7, 10s, t0 + 5s);
    CHECK(pacer.wait_needed(7, t0 + 5s) == 55s);
    pacer.hold_for(7, 600s, t0 + 5s);
    CHECK(pacer.wait_needed(7, t0 + 5s) == 600s);
    // The wait is the larger of the hold and the interval.
    pacer.note_send_end(7, t0 + 604s);
    CHECK(pacer.wait_needed(7, t0 + 604s) == 1s); // the hold ends 1 s later, the interval 250 ms
}

TEST_CASE("pacer: a non-positive hold changes nothing", "[outbound_pacer]") {
    OutboundSendPacer pacer;
    pacer.hold_for(7, 0s, t0);
    pacer.hold_for(7, -5s, t0);
    CHECK(pacer.wait_needed(7, t0) == 0ms);
}

TEST_CASE("pacer: an entry that has elapsed is dropped", "[outbound_pacer]") {
    OutboundSendPacer pacer{250ms};
    pacer.note_send_end(7, t0);
    CHECK(pacer.tracked() == 1);
    CHECK(pacer.wait_needed(7, t0 + 1s) == 0ms);
    CHECK(pacer.tracked() == 0);
}

TEST_CASE("pacer: the table is bounded and an untracked connection is simply not spaced",
          "[outbound_pacer]") {
    OutboundSendPacer pacer{250ms};
    for (std::int64_t id = 0; id < static_cast<std::int64_t>(OutboundSendPacer::kMaxConnections);
         ++id)
        pacer.hold_for(id, 3600s, t0);
    CHECK(pacer.tracked() == OutboundSendPacer::kMaxConnections);
    pacer.hold_for(100000, 3600s, t0);
    CHECK(pacer.tracked() == OutboundSendPacer::kMaxConnections);
    CHECK(pacer.wait_needed(100000, t0) == 0ms);
    CHECK(pacer.wait_needed(5, t0) == 3600s);
    // Once the holds have elapsed there is room again.
    pacer.hold_for(100000, 60s, t0 + 3601s);
    CHECK(pacer.wait_needed(100000, t0 + 3601s) == 60s);
}

TEST_CASE("pacer: state is not kept across a restart", "[outbound_pacer]") {
    {
        OutboundSendPacer pacer;
        pacer.hold_for(7, 900s, t0);
        CHECK(pacer.wait_needed(7, t0) == 900s);
    }
    OutboundSendPacer fresh; // a new process, a new leader: nothing is remembered
    CHECK(fresh.wait_needed(7, t0) == 0ms);
}
