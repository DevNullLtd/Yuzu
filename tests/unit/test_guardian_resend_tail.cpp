/**
 * test_guardian_resend_tail.cpp - the agent's copy of sent Guardian reports (#11101).
 *
 * The tail is pure: every case passes its own clock reading and random draw. The last cases drive
 * the real resender thread with a zero stagger.
 */

#include "guardian_resend_tail.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using yuzu::agent::GuardianResender;
using yuzu::agent::GuardianResendTail;
namespace gr = yuzu::agent::guardian_resend;
using Tail = GuardianResendTail;
using Kind = Tail::Step::Kind;
using Cls = gr::ReportClass;
using namespace std::chrono_literals;

namespace {

const Tail::Clock::time_point t0 = Tail::Clock::time_point{} + std::chrono::hours(1);

std::uint64_t draw_zero(std::uint64_t) {
    return 0;
}
std::uint64_t draw_max(std::uint64_t bound) {
    return bound;
}

struct FakeEvent {
    std::string rule;
    std::string type;
    const std::string& rule_id() const { return rule; }
    const std::string& event_type() const { return type; }
};

gr::ReportInfo verdict(const std::string& slot = "r") {
    return {Cls::Verdict, slot};
}
gr::ReportInfo fix(const std::string& rule = "r") {
    return {Cls::FixResult, rule};
}
gr::ReportInfo observation() {
    return {Cls::Observation, {}};
}

/// A well-formed ack that names no held report: "acks are arriving".
std::string other_ack() {
    return std::string(16, 'z');
}

struct Round {
    std::vector<std::string> sent;
    std::optional<std::string> done;
};

/// Drive the current round to its end, one paced step at a time, every write succeeding.
Round run_round(Tail& tail, Tail::Clock::time_point& now) {
    Round out;
    for (int i = 0; i < 2000; ++i) {
        const auto step = tail.next(now);
        if (step.kind == Kind::Done) {
            out.done = step.command_id;
            return out;
        }
        if (step.kind == Kind::Send) {
            out.sent.push_back(step.payload);
            tail.sent(step, true, now);
        }
        const auto wake = tail.next_wake();
        if (!wake || *wake - now > 1s)
            return out;
        now = std::max(*wake, now);
    }
    return out;
}

/// What a replay sends now: the tail's content in order. Each call moves past the replay floor.
std::vector<std::string> held_now(Tail& tail, Tail::Clock::time_point& now) {
    now += 31s;
    REQUIRE(tail.replay("probe", now));
    now += gr::kReplayStagger;
    return run_round(tail, now).sent;
}

} // namespace

TEST_CASE("resend tail: the report ref is the pinned vector", "[guardian][resend]") {
    const auto ref = gr::report_ref("guardian-ack-vector-1");
    REQUIRE(ref.size() == 16);
    static constexpr char hex[] = "0123456789abcdef";
    std::string got;
    for (const unsigned char c : ref) {
        got += hex[c >> 4];
        got += hex[c & 0xF];
    }
    CHECK(got == "eb09015fef9aa47f3d51120d45a360d3");
}

TEST_CASE("resend tail: the constants match the gateway's", "[guardian][resend]") {
    CHECK(gr::kTailEntries == 384);
    CHECK(gr::kTailBytes == 786432);
    CHECK(gr::kFrameOverheadBytes == 172);
    CHECK(gr::kMaxPayloadBytes == 131072);
    CHECK(gr::kReplayFloor == 30'000ms);
    CHECK(gr::kResendCap == 8);
    CHECK(gr::kMaxAckRefs == 256);
    CHECK(std::string(gr::kAckOptIn) == "ack1");
}

TEST_CASE("resend tail: lifecycle reports are not kept and the rest are classed",
          "[guardian][resend]") {
    for (const char* type : {"guard.armed", "guard.disarmed", "guard.errored"})
        CHECK_FALSE(gr::classify_report(FakeEvent{"r", type}).has_value());
    CHECK(gr::classify_report(FakeEvent{"__observation__", "process.crashed"})->cls ==
          Cls::Observation);
    CHECK(gr::classify_report(FakeEvent{"r", "drift.remediated"})->cls == Cls::FixResult);
    CHECK(gr::classify_report(FakeEvent{"r", "remediation.failed"})->cls == Cls::FixResult);
    const auto drift = gr::classify_report(FakeEvent{"r", "drift.detected"});
    const auto compliant = gr::classify_report(FakeEvent{"r", "guard.compliant"});
    const auto unhealthy = gr::classify_report(FakeEvent{"r", "guard.unhealthy"});
    CHECK(drift->cls == Cls::Verdict);
    CHECK(drift->slot == compliant->slot);
    CHECK(drift->slot != unhealthy->slot);
}

TEST_CASE("resend tail: only a well-formed matching ack releases", "[guardian][resend]") {
    Tail tail(draw_zero);
    CHECK(tail.keep("a", verdict(), t0));
    CHECK(tail.keep("b", verdict("q"), t0));
    CHECK(tail.ack(other_ack()));
    CHECK(tail.stats().unacked == 2);
    CHECK_FALSE(tail.ack(""));
    CHECK_FALSE(tail.ack(gr::report_ref("a").substr(0, 15)));
    CHECK_FALSE(tail.ack(gr::report_ref("a") + "x"));
    std::string too_many;
    for (int i = 0; i < 257; ++i)
        too_many += gr::report_ref("a");
    CHECK_FALSE(tail.ack(too_many));
    CHECK(tail.stats().unacked == 2);
    CHECK(tail.ack(gr::report_ref("a")));
    CHECK(tail.stats().unacked == 1);
    CHECK(tail.ack(gr::report_ref("a"))); // repeated: ignored
    CHECK(tail.ack(too_many.substr(0, 256 * 16)));
    CHECK(tail.stats().unacked == 1);
    CHECK(tail.ack(gr::report_ref("b")));
    CHECK(tail.stats().unacked == 0);
    CHECK(tail.bytes() == 0);
}

TEST_CASE("resend tail: nothing is discarded for its age and the same bytes are held once",
          "[guardian][resend]") {
    Tail tail(draw_zero);
    CHECK(tail.keep("a", verdict(), t0));
    CHECK(tail.keep("a", verdict(), t0 + 1s));
    CHECK(tail.stats().unacked == 1);
    CHECK(tail.next(t0 + std::chrono::hours(48)).kind == Kind::Idle);
    CHECK(tail.stats().unacked == 1);
    CHECK(tail.keep("b", verdict("q"), t0 + std::chrono::hours(49)));
    CHECK(tail.stats().unacked == 2);
}

TEST_CASE("resend tail: the 15 minute resend needs an ack first and pauses while held",
          "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.keep("a", verdict(), t0);
    CHECK(tail.next(t0 + 2000s).kind == Kind::Idle); // no ack seen yet
    CHECK_FALSE(tail.next_wake().has_value());
    tail.ack(other_ack());
    CHECK(tail.next(t0 + 899s).kind == Kind::Idle);
    CHECK(tail.next_wake() == t0 + 900s);
    tail.hold();
    CHECK(tail.next(t0 + 2000s).kind == Kind::Idle);
    CHECK_FALSE(tail.next_wake().has_value());

    Tail free_tail(draw_zero);
    free_tail.keep("a", verdict(), t0);
    free_tail.ack(other_ack());
    const auto step = free_tail.next(t0 + 900s);
    REQUIRE(step.kind == Kind::Send);
    CHECK(step.payload == "a");
    free_tail.sent(step, true, t0 + 900s);
    CHECK(free_tail.next(t0 + 1799s).kind == Kind::Idle);
    CHECK(free_tail.next(t0 + 1800s).kind == Kind::Send);
}

TEST_CASE("resend tail: the retry jitter is per entry and bounded, and resends are paced",
          "[guardian][resend]") {
    Tail late(draw_max);
    late.keep("a", verdict(), t0);
    late.ack(other_ack());
    CHECK(late.next(t0 + 900s + 89s).kind == Kind::Idle);
    CHECK(late.next(t0 + 900s + 90s).kind == Kind::Send);

    Tail tail(draw_zero);
    tail.keep("a", verdict(), t0);
    tail.keep("b", verdict("q"), t0);
    tail.ack(other_ack());
    auto now = t0 + 900s;
    auto step = tail.next(now);
    REQUIRE(step.kind == Kind::Send);
    tail.sent(step, true, now);
    CHECK(tail.next(now + 9ms).kind == Kind::Idle);
    CHECK(tail.next(now + 10ms).kind == Kind::Send);
}

TEST_CASE("resend tail: a replay resends the unacked in order and then says done",
          "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.keep("a", verdict("a"), t0);
    tail.keep("b", fix("b"), t0);
    tail.keep("c", observation(), t0);
    tail.ack(gr::report_ref("b"));
    auto now = t0 + 1s;
    REQUIRE(tail.replay("gwg-1", now)); // honoured although nothing is owed to the timer
    auto step = tail.next(now);
    REQUIRE(step.kind == Kind::Send);
    CHECK(step.payload == "a");
    tail.sent(step, true, now);
    CHECK(tail.next(now + 9ms).kind == Kind::Idle);
    step = tail.next(now + 10ms);
    REQUIRE(step.kind == Kind::Send);
    CHECK(step.payload == "c");
    tail.sent(step, true, now + 10ms);
    step = tail.next(now + 20ms);
    REQUIRE(step.kind == Kind::Done);
    CHECK(step.command_id == "gwg-1");
    CHECK(tail.stats().unacked == 2); // a done releases nothing
    CHECK(tail.next(now + 30ms).kind == Kind::Idle);
}

TEST_CASE("resend tail: a replay is honoured with no ack ever seen", "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.keep("a", verdict(), t0);
    tail.connected(t0);
    auto now = t0;
    REQUIRE(tail.replay("gwg-1", now));
    const auto round = run_round(tail, now);
    CHECK(round.sent == std::vector<std::string>{"a"});
    CHECK(round.done == "gwg-1");
}

TEST_CASE("resend tail: the replay floor and the start delay", "[guardian][resend]") {
    Tail tail(draw_max);
    tail.keep("a", verdict(), t0);
    REQUIRE(tail.replay("one", t0));
    CHECK(tail.next(t0 + 9999ms).kind == Kind::Idle);
    CHECK(tail.next_wake() == t0 + 10s);
    CHECK(tail.next(t0 + 10s).kind == Kind::Send);
    CHECK_FALSE(tail.replay("two", t0 + 29'999ms));
    CHECK(tail.replay("three", t0 + 30s));
}

TEST_CASE("resend tail: a failed write ends the round with no done", "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.keep("a", verdict("a"), t0);
    tail.keep("b", verdict("b"), t0);
    REQUIRE(tail.replay("gwg-1", t0));
    const auto step = tail.next(t0);
    REQUIRE(step.kind == Kind::Send);
    tail.sent(step, false, t0);
    CHECK(tail.next(t0 + 1s).kind == Kind::Idle);
    CHECK(tail.stats().unacked == 2);
}

TEST_CASE("resend tail: a replay round clears the hold", "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.keep("a", verdict(), t0);
    tail.ack(other_ack());
    tail.hold();
    auto now = t0 + 1s;
    REQUIRE(tail.replay("gwg-1", now));
    REQUIRE(run_round(tail, now).done.has_value());
    CHECK(tail.next(now + 1000s).kind == Kind::Send);
}

TEST_CASE("resend tail: a quiet agent resends its copy after a reconnect with no ack",
          "[guardian][resend]") {
    Tail tail(draw_max);
    tail.keep("old", verdict("a"), t0);
    tail.ack(other_ack());
    tail.hold();
    tail.connected(t0 + 1s);
    tail.keep("new", verdict("b"), t0 + 2s);
    CHECK(tail.next_wake() == t0 + 31s); // start delay drawn at the reconnect, at most 30 s
    CHECK(tail.next(t0 + 30s).kind == Kind::Idle);
    auto now = t0 + 100s;
    const auto round = run_round(tail, now);
    CHECK(round.sent == std::vector<std::string>{"old"}); // not what this stream carried
    CHECK_FALSE(round.done.has_value());
}

TEST_CASE("resend tail: with no ack a reconnect resend arms no timer and drops nothing",
          "[guardian][resend]") {
    Tail tail(draw_zero); // a directly connected agent: no ack ever
    tail.keep("a", verdict(), t0);
    auto now = t0;
    for (int i = 0; i < 12; ++i) { // past the resend cap: every reconnect still sends it
        now += 1000s;
        tail.connected(now);
        const auto round = run_round(tail, now);
        CHECK(round.sent == std::vector<std::string>{"a"});
        CHECK(tail.next(now + 2000s).kind == Kind::Idle); // no 15 minute retry
        CHECK_FALSE(tail.next_wake().has_value());
    }
    CHECK(tail.stats().capped == 0);
    CHECK(tail.stats().unacked == 1);
}

TEST_CASE("resend tail: a disconnect stops the round and the timer", "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.keep("a", verdict(), t0);
    tail.ack(other_ack());
    REQUIRE(tail.replay("gwg-1", t0));
    tail.disconnected();
    CHECK(tail.next(t0 + 2000s).kind == Kind::Idle);
    CHECK_FALSE(tail.next_wake().has_value());
    CHECK(tail.stats().unacked == 1);
}

TEST_CASE("resend tail: dropped after 8 resends while acks arrive", "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.keep("a", verdict(), t0);
    auto now = t0;
    for (int i = 0; i < 8; ++i) {
        tail.ack(other_ack());
        now += 900s;
        const auto step = tail.next(now);
        REQUIRE(step.kind == Kind::Send);
        tail.sent(step, true, now);
    }
    CHECK(tail.stats().capped == 0);
    tail.ack(other_ack());
    now += 900s;
    CHECK(tail.next(now).kind == Kind::Idle);
    CHECK(tail.stats().capped == 1);
    CHECK(tail.stats().unacked == 0);
}

TEST_CASE("resend tail: never dropped while no ack arrives", "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.keep("a", verdict(), t0);
    tail.ack(other_ack());
    auto now = t0;
    for (int i = 0; i < 20; ++i) {
        now += 900s;
        const auto step = tail.next(now);
        REQUIRE(step.kind == Kind::Send);
        tail.sent(step, true, now);
    }
    CHECK(tail.stats().capped == 0);
    CHECK(tail.stats().unacked == 1);
    tail.ack(other_ack()); // the silent resends did not count towards the cap
    CHECK(tail.next(now + 900s).kind == Kind::Send);

    Tail outage(draw_zero); // 8 counted resends, then the acks stop: still held
    outage.keep("a", verdict(), t0);
    auto when = t0;
    for (int i = 0; i < 9; ++i) {
        if (i < 8)
            outage.ack(other_ack());
        when += 900s;
        const auto step = outage.next(when);
        REQUIRE(step.kind == Kind::Send);
        outage.sent(step, true, when);
    }
    CHECK(outage.stats().capped == 0);

    Tail silent(draw_zero); // a gateway that never acks asks again and again
    silent.keep("a", verdict(), t0);
    auto at = t0;
    for (int i = 0; i < 20; ++i)
        CHECK(held_now(silent, at) == std::vector<std::string>{"a"});
    CHECK(silent.stats().capped == 0);
}

TEST_CASE("resend tail: the eviction order", "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.ack(other_ack());
    auto now = t0;
    tail.keep("fix-x", fix("x"), now);
    tail.keep("fix-y1", fix("y"), now);
    tail.keep("fix-y2", fix("y"), now);
    tail.keep("single", verdict("single"), now);
    tail.keep("superseded", verdict("s"), now);
    tail.keep("current", verdict("s"), now);
    tail.keep("obs", observation(), now);
    for (int i = 0; i < 500 && tail.stats().unacked < 384; ++i)
        tail.keep("pad" + std::to_string(i), fix("p" + std::to_string(i)), now);
    int extra = 0;
    const auto add_one = [&] {
        ++extra;
        tail.keep("more" + std::to_string(extra), fix("m" + std::to_string(extra)), now);
    };
    const auto holds = [&](const std::string& what) {
        const auto all = held_now(tail, now);
        return std::find(all.begin(), all.end(), what) != all.end();
    };
    add_one();
    CHECK_FALSE(holds("obs"));
    CHECK(holds("superseded"));
    add_one();
    CHECK_FALSE(holds("superseded"));
    CHECK(holds("single"));
    add_one();
    CHECK_FALSE(holds("single"));
    CHECK(holds("current"));
    add_one();
    CHECK_FALSE(holds("current"));
    CHECK(holds("fix-x"));
    add_one(); // the oldest result of the rule that has most of them
    CHECK_FALSE(holds("fix-y1"));
    CHECK(holds("fix-x"));
    CHECK(tail.stats().evicted == 5);
    CHECK(tail.stats().unacked == 384);
}

TEST_CASE("resend tail: losses are counted only once an ack has been seen", "[guardian][resend]") {
    Tail tail(draw_zero);
    for (int i = 0; i < 390; ++i)
        tail.keep("p" + std::to_string(i), verdict("p" + std::to_string(i)), t0);
    CHECK(tail.stats().unacked == 384);
    CHECK(tail.stats().evicted == 0);
    tail.ack(other_ack());
    tail.keep("one-more", verdict("one-more"), t0);
    CHECK(tail.stats().evicted == 1);
}

TEST_CASE("resend tail: the byte cap and the report cap", "[guardian][resend]") {
    Tail tail(draw_zero);
    tail.ack(other_ack());
    for (char c = 'a'; c < 'f'; ++c)
        CHECK(tail.keep(std::string(131072, c), verdict(std::string(1, c)), t0));
    CHECK(tail.stats().unacked == 5);
    tail.keep(std::string(131072, 'f'), verdict("f"), t0);
    CHECK(tail.stats().unacked == 5);
    CHECK(tail.bytes() <= 786432);
    CHECK(tail.stats().evicted == 1);
    CHECK_FALSE(tail.keep(std::string(131073, 'g'), verdict("g"), t0));
    CHECK(tail.stats().unacked == 5);
    CHECK(tail.stats().evicted == 2);
}

// ── the thread ──────────────────────────────────────────────────────────────

namespace {

struct Wire {
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::string> log;
    bool block{false};
    bool blocked{false};

    void start(GuardianResender& r) {
        r.start(
            [this](const std::string& p) {
                std::unique_lock lock(mu);
                blocked = block;
                cv.notify_all();
                cv.wait(lock, [this] { return !block; });
                log.push_back(p);
                cv.notify_all();
                return true;
            },
            [this](const std::string& id) {
                std::lock_guard lock(mu);
                log.push_back("done:" + id);
                cv.notify_all();
                return true;
            });
    }
    bool wait_for_size(std::size_t n) {
        std::unique_lock lock(mu);
        return cv.wait_for(lock, 10s, [&] { return log.size() >= n; });
    }
};

} // namespace

TEST_CASE("resender: the signal replies", "[guardian][resend]") {
    Wire wire;
    GuardianResender r(draw_zero);
    wire.start(r);
    CHECK_FALSE(r.on_signal("push_rules", "c", "", true).handled);
    const auto hold = r.on_signal("hold", "gwg-h", "", true);
    CHECK(hold.handled);
    CHECK(std::string(hold.reply) == "held");
    CHECK(r.keep(FakeEvent{"r", "drift.detected"}, "a"));
    CHECK_FALSE(r.keep(FakeEvent{"r", "guard.armed"}, "life"));
    const auto ack = r.on_signal("ack", "gwg-a", other_ack(), true);
    CHECK(ack.handled);
    CHECK(ack.reply == nullptr);
    const auto first = r.on_signal("replay", "gwg-1", "", true);
    CHECK(first.handled);
    CHECK(first.reply == nullptr); // `done` comes from the thread, after the reports
    REQUIRE(wire.wait_for_size(2));
    CHECK(wire.log == std::vector<std::string>{"a", "done:gwg-1"});
    const auto again = r.on_signal("replay", "gwg-2", "", true);
    CHECK(std::string(again.reply) == "busy");
}

TEST_CASE("resender: with no engine an empty copy answers a replay at once", "[guardian][resend]") {
    GuardianResender r(draw_zero);
    const auto reply = r.on_signal("replay", "gwg-1", "", false);
    CHECK(reply.handled);
    CHECK(std::string(reply.reply) == "done");
}

TEST_CASE("resender: a report that cannot be copied does not throw", "[guardian][resend]") {
    struct Bad {
        std::string rule_id() const { throw std::runtime_error("x"); }
        std::string event_type() const { return "drift.detected"; }
    };
    GuardianResender r(draw_zero);
    CHECK_FALSE(r.keep(Bad{}, "a"));
}

TEST_CASE("resender: the lock is not held across a write", "[guardian][resend]") {
    Wire wire;
    wire.block = true;
    GuardianResender r(draw_zero);
    wire.start(r);
    r.keep(FakeEvent{"r", "drift.detected"}, "a");
    (void)r.on_signal("replay", "gwg-1", "", true);
    {
        std::unique_lock lock(wire.mu);
        REQUIRE(wire.cv.wait_for(lock, 10s, [&] { return wire.blocked; }));
    }
    // Each of these would deadlock here if the writer held the tail's mutex.
    CHECK(r.keep(FakeEvent{"q", "drift.detected"}, "b"));
    CHECK(r.on_signal("ack", "gwg-a", gr::report_ref("a"), true).handled);
    CHECK(r.stats().unacked == 1);
    {
        std::lock_guard lock(wire.mu);
        wire.block = false;
    }
    wire.cv.notify_all();
    CHECK(wire.wait_for_size(1));
    r.stop();
}

TEST_CASE("resender: stop interrupts a start delay", "[guardian][resend]") {
    Wire wire;
    GuardianResender r(draw_max);
    wire.start(r);
    r.keep(FakeEvent{"r", "drift.detected"}, "a");
    (void)r.on_signal("replay", "gwg-1", "", true);
    std::this_thread::sleep_for(200ms); // let the thread reach its 10 s wait
    const auto before = std::chrono::steady_clock::now();
    r.stop();
    CHECK(std::chrono::steady_clock::now() - before < 5s);
    CHECK(wire.log.empty());
}
