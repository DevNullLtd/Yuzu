// The per-agent response frame budget (response_frame_budget.hpp): what one agent's answer to one
// command may cost before any database work. Pure; the clock is injected.

#include "response_frame_budget.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>

using namespace yuzu::server;
using namespace std::chrono_literals;
using Clock = PairFrameBudget::Clock;

namespace {
FrameCapLimits small_limits() {
    FrameCapLimits l;
    l.output_frames = 3;
    l.timing_frames = 1;
    l.keepalive_min_interval = 60s;
    l.capped_audit_frames = 2;
    return l;
}
} // namespace

TEST_CASE("frame budget: only agent control frames use the timing and keepalive budgets",
          "[frame_budget]") {
    const auto classify = [](bool running, const std::string& output) {
        using Response = ::yuzu::agent::v1::CommandResponse;
        Response frame;
        frame.set_status(running ? Response::RUNNING : Response::SUCCESS);
        frame.set_output(output);
        return classify_response_frame(frame);
    };
    CHECK(classify(false, "") == ResponseFrameKind::kTerminal);
    CHECK(classify(false, "__keepalive__") == ResponseFrameKind::kTerminal);
    CHECK(classify(true, "__timing__|exec=12") == ResponseFrameKind::kTiming);
    CHECK(classify(true, "__keepalive__") == ResponseFrameKind::kKeepalive);
    CHECK(classify(true, "__keepalive__ ") == ResponseFrameKind::kOutput);
    CHECK(classify(true, "row|1") == ResponseFrameKind::kOutput);
    CHECK(classify(true, "") == ResponseFrameKind::kOutput);

    ::yuzu::agent::v1::CommandResponse frame;
    frame.set_status(::yuzu::agent::v1::CommandResponse::RUNNING);
    frame.set_output("__keepalive__");
    frame.set_response_frame_position(1);
    CHECK(classify_response_frame(frame) == ResponseFrameKind::kOutput);
    frame.clear_response_frame_position();
    frame.set_action("query");
    CHECK(classify_response_frame(frame) == ResponseFrameKind::kOutput);
    frame.clear_action();
    frame.set_response_frame_repaired(true);
    CHECK(classify_response_frame(frame) == ResponseFrameKind::kOutput);
}

TEST_CASE("frame budget: output frames past the budget are dropped, the first terminal never is",
          "[frame_budget]") {
    const auto l = small_limits();
    PairFrameBudget b;
    const auto now = Clock::now();
    for (int i = 0; i < 3; ++i)
        CHECK(b.admit(ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit);
    CHECK(b.admit(ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kDropOutput);
    CHECK(b.admit(ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kDropOutput);
    // A capped command still records its outcome.
    CHECK(b.admit(ResponseFrameKind::kTerminal, now, l) == FrameCapVerdict::kAdmit);
    CHECK(b.terminal_seen());
}

TEST_CASE("frame budget: repeated terminal frames are charged to the output budget, not free",
          "[frame_budget]") {
    const auto l = small_limits();
    PairFrameBudget b;
    const auto now = Clock::now();
    CHECK(b.admit(ResponseFrameKind::kTerminal, now, l) == FrameCapVerdict::kAdmit);
    // Three replays fit the output budget (as the store keeps rows below its cap) ...
    for (int i = 0; i < 3; ++i)
        CHECK(b.admit(ResponseFrameKind::kTerminal, now, l) == FrameCapVerdict::kAdmit);
    // ... and from then on neither a terminal nor an output frame gets past.
    for (int i = 0; i < 100; ++i)
        CHECK(b.admit(ResponseFrameKind::kTerminal, now, l) ==
              FrameCapVerdict::kDropRepeatTerminal);
    CHECK(b.admit(ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kDropOutput);
    CHECK(b.output_frames() == 3);
}

TEST_CASE("frame budget: keepalives renew at most once per interval, for as long as the command runs",
          "[frame_budget]") {
    const auto l = small_limits();
    PairFrameBudget b;
    auto t = Clock::now();
    CHECK(b.admit(ResponseFrameKind::kKeepalive, t, l) == FrameCapVerdict::kAdmit);
    CHECK(b.admit(ResponseFrameKind::kKeepalive, t + 1s, l) == FrameCapVerdict::kDropKeepalive);
    CHECK(b.admit(ResponseFrameKind::kKeepalive, t + 59s, l) == FrameCapVerdict::kDropKeepalive);
    CHECK(b.admit(ResponseFrameKind::kKeepalive, t + 60s, l) == FrameCapVerdict::kAdmit);
    // The agent's real cadence (every 300 s) is admitted for a day and more, and keepalives never
    // spend the output budget.
    t += 60s;
    for (int i = 0; i < 24 * 12 + 10; ++i) {
        t += 300s;
        CHECK(b.admit(ResponseFrameKind::kKeepalive, t, l) == FrameCapVerdict::kAdmit);
    }
    CHECK(b.output_frames() == 0);
    CHECK(b.admit(ResponseFrameKind::kOutput, t, l) == FrameCapVerdict::kAdmit);
}

TEST_CASE("frame budget: timing frames have their own small budget", "[frame_budget]") {
    const auto l = small_limits();
    PairFrameBudget b;
    const auto now = Clock::now();
    CHECK(b.admit(ResponseFrameKind::kTiming, now, l) == FrameCapVerdict::kAdmit);
    CHECK(b.admit(ResponseFrameKind::kTiming, now, l) == FrameCapVerdict::kDropTiming);
    CHECK(b.output_frames() == 0);
}

TEST_CASE("frame budget: the default output budget is the store's row cap; every legitimate frame "
          "of a 16 MiB answer is admitted",
          "[frame_budget]") {
    const FrameCapLimits l; // defaults
    REQUIRE(l.output_frames == 256);
    PairFrameBudget b;
    auto t = Clock::now();
    // What the agent sends for 256 x 64 KiB of output over an hour: 256 output frames, a
    // keepalive every 300 s, one timing frame, one duplicate-in-flight answer to a re-send
    // (an output frame, it is stored), then the terminal frame.
    int admitted = 0;
    for (int i = 0; i < 255; ++i) {
        if (i % 20 == 0) {
            t += 300s;
            admitted += b.admit(ResponseFrameKind::kKeepalive, t, l) == FrameCapVerdict::kAdmit;
        }
        admitted += b.admit(ResponseFrameKind::kOutput, t, l) == FrameCapVerdict::kAdmit;
    }
    admitted += b.admit(ResponseFrameKind::kOutput, t, l) == FrameCapVerdict::kAdmit; // re-send
    admitted += b.admit(ResponseFrameKind::kTiming, t, l) == FrameCapVerdict::kAdmit;
    admitted += b.admit(ResponseFrameKind::kTerminal, t, l) == FrameCapVerdict::kAdmit;
    CHECK(admitted == 13 + 256 + 1 + 1);
}

TEST_CASE("frame budget: note_once and the capped-audit allowance", "[frame_budget]") {
    const auto l = small_limits();
    PairFrameBudget b;
    CHECK(b.note_once());
    CHECK_FALSE(b.note_once());
    CHECK(b.take_capped_audit_frame(l));
    CHECK(b.take_capped_audit_frame(l));
    CHECK_FALSE(b.take_capped_audit_frame(l));
    CHECK_FALSE(b.take_capped_audit_frame(l));
}

TEST_CASE("stream frame budgets: one budget per command id, independent of each other",
          "[frame_budget]") {
    const auto l = small_limits();
    StreamFrameBudgets s(8);
    const auto now = Clock::now();
    for (int i = 0; i < 3; ++i) {
        CHECK(s.admit("c1", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit);
        CHECK(s.admit("c2", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit);
    }
    CHECK(s.admit("c1", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kDropOutput);
    CHECK(s.admit("c2", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kDropOutput);
    CHECK(s.admit("c3", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit);
    PairFrameBudget* b = nullptr;
    CHECK(s.admit("c1", ResponseFrameKind::kTerminal, now, l, &b) == FrameCapVerdict::kAdmit);
    REQUIRE(b != nullptr);
    CHECK(b->terminal_seen());
    CHECK(s.size() == 3);
}

TEST_CASE("stream frame budgets: a closed command stays charged; only closed entries are evicted",
          "[frame_budget]") {
    const auto l = small_limits();
    StreamFrameBudgets s(2);
    const auto now = Clock::now();
    CHECK(s.admit("done", ResponseFrameKind::kTerminal, now, l) == FrameCapVerdict::kAdmit);
    for (int i = 0; i < 3; ++i)
        CHECK(s.admit("done", ResponseFrameKind::kTerminal, now, l) == FrameCapVerdict::kAdmit);
    CHECK(s.admit("done", ResponseFrameKind::kTerminal, now, l) ==
          FrameCapVerdict::kDropRepeatTerminal);
    // An open entry fills the second slot; a third id evicts the CLOSED one, never the open one.
    for (int i = 0; i < 3; ++i)
        CHECK(s.admit("open", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit);
    CHECK(s.admit("new", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit);
    CHECK(s.size() == 2);
    CHECK(s.admit("open", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kDropOutput);
}

TEST_CASE("stream frame budgets: a table full of open entries charges new ids to one overflow "
          "budget whose terminal frames count as repeats",
          "[frame_budget]") {
    const auto l = small_limits();
    StreamFrameBudgets s(2);
    const auto now = Clock::now();
    CHECK(s.admit("a", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit);
    CHECK(s.admit("b", ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit);
    // Fresh made-up ids share ONE budget: cycling ids buys nothing past it.
    int admitted = 0;
    for (int i = 0; i < 100; ++i) {
        const std::string id = "fresh-" + std::to_string(i);
        admitted += s.admit(id, ResponseFrameKind::kOutput, now, l) == FrameCapVerdict::kAdmit;
        admitted += s.admit(id, ResponseFrameKind::kTerminal, now, l) == FrameCapVerdict::kAdmit;
    }
    CHECK(admitted == 3);
    CHECK(s.size() == 2);
}

TEST_CASE("stream frame budgets: an over-long command id costs no memory", "[frame_budget]") {
    const auto l = small_limits();
    StreamFrameBudgets s(4);
    const std::string huge(1 << 20, 'x');
    CHECK(s.admit(huge, ResponseFrameKind::kOutput, Clock::now(), l) == FrameCapVerdict::kAdmit);
    CHECK(s.size() == 1);
}
