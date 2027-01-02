/**
 * test_stream_authority_watch.cpp -- #7815: the StreamAuthorityWatch state machine.
 *
 * Pure unit tests: an injected clock and an injected recheck callable, no store, no socket, no
 * sleeps. Each case drives `on_pass()` and asserts the exact decision and the exact number of
 * rechecks that ran. The per-route wiring cases live with the routes.
 */

#include "../../../server/core/src/authz_model.hpp"
#include "../../../server/core/src/stream_revalidate.hpp"

#include <yuzu/server/auth_types.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <chrono>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>

namespace sr = yuzu::server::stream_revalidate;
using yuzu::server::auth::CredentialCheck;
using namespace std::chrono_literals;

namespace {

using Watch = sr::StreamAuthorityWatch;
using Reason = sr::StreamCloseReason;
using Cause = sr::StreamCloseCause;
using Act = Watch::Action;

sr::ScopeSet set_of(std::initializer_list<const char*> ids) {
    std::unordered_set<std::string> s;
    for (const char* id : ids)
        s.insert(id);
    return s;
}

sr::ScopeRead admitted(sr::ScopeSet scope) {
    return {sr::ScopeAnswer::kAdmitted, std::move(scope)};
}

// A stream watched under a fake clock with no jitter. `answer` is what the next recheck returns;
// `calls` counts how many rechecks ran.
struct Fixture {
    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} + 1h};
    sr::StreamRecheck answer;
    int calls = 0;
    bool throw_next = false;
    std::chrono::milliseconds recheck_takes{0}; // how far the clock moves inside a recheck
    Watch::Config cfg;
    std::unique_ptr<Watch> watch;

    explicit Fixture(std::vector<sr::ScopeSet> attach = {set_of({"a1", "a2"})}) {
        cfg.tick_jitter_max = 0ms;
        cfg.grace_jitter_max = 0ms;
        cfg.lifetime_jitter_max = 0ms;
        answer = {CredentialCheck::kValid, {admitted(attach.empty() ? sr::ScopeSet{} : attach[0])}};
        if (attach.size() > 1) {
            answer.scopes.clear();
            for (const auto& s : attach)
                answer.scopes.push_back(admitted(s));
        }
        make(std::move(attach));
    }

    void make(std::vector<sr::ScopeSet> attach) {
        watch = std::make_unique<Watch>(
            "alice", std::move(attach), cfg, [this] { return now; },
            [this]() -> sr::StreamRecheck {
                ++calls;
                now += recheck_takes;
                if (throw_next)
                    throw std::runtime_error("store exploded");
                return answer;
            });
    }

    void advance(std::chrono::milliseconds d) { now += d; }
    // Move to the instant the next recheck is due and take one pass.
    Watch::Decision pass_at_next_check() {
        advance(cfg.tick);
        return watch->on_pass();
    }
};

} // namespace

TEST_CASE("ScopeSet is the authorization layer's VisibleSet", "[stream][watch][7815]") {
    static_assert(std::is_same_v<sr::ScopeSet, yuzu::server::authz::VisibleSet>);
    SUCCEED();
}

TEST_CASE("the fixed cadence constants are the ruled values", "[stream][watch][7815]") {
    CHECK(sr::kStreamRecheckTick == 10s);
    CHECK(sr::kStreamRecheckGrace == 30s);
    CHECK(sr::kStreamMaxLifetime == 30min);
    CHECK(sr::kStreamLifetimeJitterMax == 3min);
    Watch::Config cfg;
    CHECK(cfg.tick == sr::kStreamRecheckTick);
    CHECK(cfg.grace == sr::kStreamRecheckGrace);
    CHECK(cfg.lifetime == std::chrono::milliseconds(30min));
    CHECK(cfg.lifetime_jitter_max == std::chrono::milliseconds(3min));
}

TEST_CASE("no recheck runs before the tick is due", "[stream][watch][7815]") {
    Fixture f;
    f.advance(f.cfg.tick - 1ms);
    CHECK(f.watch->on_pass().action == Act::kContinue);
    CHECK(f.calls == 0);
    f.advance(1ms);
    CHECK(f.watch->on_pass().action == Act::kContinue);
    CHECK(f.calls == 1);
}

TEST_CASE("a recheck runs once per tick, not once per pass", "[stream][watch][7815]") {
    Fixture f;
    f.advance(f.cfg.tick);
    for (int i = 0; i < 100; ++i)
        REQUIRE(f.watch->on_pass().action == Act::kContinue);
    CHECK(f.calls == 1);
    f.advance(f.cfg.tick - 1ms);
    for (int i = 0; i < 100; ++i)
        REQUIRE(f.watch->on_pass().action == Act::kContinue);
    CHECK(f.calls == 1);
    f.advance(1ms);
    CHECK(f.watch->on_pass().action == Act::kContinue);
    CHECK(f.calls == 2);
}

TEST_CASE("a recheck slower than the tick is not due again as soon as it returns",
          "[stream][watch][7815]") {
    const bool throws = GENERATE(false, true);
    CAPTURE(throws);
    Fixture f;
    f.recheck_takes = f.cfg.tick + 5s;
    f.throw_next = throws;
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    REQUIRE(f.calls == 1);
    CHECK_FALSE(f.watch->authority_due()); // what a provider asks between two frames
    CHECK(f.watch->on_pass().action == Act::kContinue);
    CHECK(f.calls == 1);
    f.advance(f.cfg.tick); // one tick after it returned
    CHECK(f.watch->authority_due());
}

TEST_CASE("a valid credential with an unchanged scope keeps the stream", "[stream][watch][7815]") {
    Fixture f;
    for (int i = 0; i < 5; ++i)
        REQUIRE(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.calls == 5);
    CHECK_FALSE(f.watch->closed());
}

TEST_CASE("a revoked credential closes at once and stays closed", "[stream][watch][7815]") {
    Fixture f;
    f.answer.credential = CredentialCheck::kRevoked;
    const auto d = f.pass_at_next_check();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kCredentialRevoked);
    CHECK(d.cause == Cause::kCredentialRevoked);
    CHECK(f.watch->closed());
    // A second pass is inert: the same decision, and the recheck does not run again.
    f.advance(1h);
    const auto again = f.watch->on_pass();
    CHECK(again.action == Act::kClose);
    CHECK(again.reason == Reason::kCredentialRevoked);
    CHECK(f.calls == 1);
}

TEST_CASE("a changed scope closes with the direction of the change", "[stream][watch][7815]") {
    struct Case {
        const char* name;
        sr::ScopeSet attach;
        sr::ScopeSet now;
        Cause cause;
    };
    const Case cases[] = {
        {"a member removed", set_of({"a1", "a2"}), set_of({"a1"}), Cause::kScopeShrunk},
        {"a member added", set_of({"a1", "a2"}), set_of({"a1", "a2", "a3"}), Cause::kScopeGrew},
        {"swapped member", set_of({"a1"}), set_of({"a2"}), Cause::kScopeShrunk},
        {"unfiltered to filtered", std::nullopt, set_of({"a1"}), Cause::kScopeShrunk},
        {"filtered to unfiltered", set_of({"a1"}), std::nullopt, Cause::kScopeGrew},
        {"filtered to deny-all", set_of({"a1"}), set_of({}), Cause::kScopeShrunk},
        {"deny-all to filtered", set_of({}), set_of({"a1"}), Cause::kScopeGrew},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        Fixture f({c.attach});
        f.answer.scopes = {admitted(c.now)};
        const auto d = f.pass_at_next_check();
        CHECK(d.action == Act::kClose);
        CHECK(d.reason == Reason::kAuthorityChanged);
        CHECK(d.cause == c.cause);
    }
}

TEST_CASE("an identical scope is no change, whatever its shape", "[stream][watch][7815]") {
    for (const auto& scope : {sr::ScopeSet{}, set_of({}), set_of({"a1"}), set_of({"a2", "a1"})}) {
        Fixture f({scope});
        f.answer.scopes = {admitted(scope)};
        CHECK(f.pass_at_next_check().action == Act::kContinue);
    }
    CHECK(sr::classify_scope_change(std::nullopt, std::nullopt) == Cause::kNone);
    // An unfiltered scope and an empty (deny-all) scope are NOT the same.
    CHECK(sr::classify_scope_change(std::nullopt, set_of({})) == Cause::kScopeShrunk);
    CHECK(sr::classify_scope_change(set_of({}), std::nullopt) == Cause::kScopeGrew);
}

TEST_CASE("a forbidden or invariant answer closes authority_changed", "[stream][watch][7815]") {
    {
        Fixture f;
        f.answer.scopes = {{sr::ScopeAnswer::kForbidden, {}}};
        const auto d = f.pass_at_next_check();
        CHECK(d.action == Act::kClose);
        CHECK(d.reason == Reason::kAuthorityChanged);
        CHECK(d.cause == Cause::kForbidden);
    }
    {
        Fixture f;
        f.answer.scopes = {{sr::ScopeAnswer::kInvariantViolated, {}}};
        const auto d = f.pass_at_next_check();
        CHECK(d.action == Act::kClose);
        CHECK(d.reason == Reason::kAuthorityChanged);
        CHECK(d.cause == Cause::kInvariant);
    }
    {
        Fixture f;
        f.answer.scopes = {{static_cast<sr::ScopeAnswer>(200), {}}}; // an answer nobody defined
        const auto d = f.pass_at_next_check();
        CHECK(d.action == Act::kClose);
        CHECK(d.cause == Cause::kInvariant);
    }
}

TEST_CASE("an answer for a different number of scopes fails closed", "[stream][watch][7815]") {
    Fixture f;
    f.answer.scopes.clear();
    auto d = f.pass_at_next_check();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthorityChanged);
    CHECK(d.cause == Cause::kInvariant);

    Fixture g;
    g.answer.scopes = {admitted(set_of({"a1", "a2"})), admitted(set_of({"a1", "a2"}))};
    CHECK(g.pass_at_next_check().action == Act::kClose);
}

TEST_CASE("an unreadable credential store rides the grace window, then closes", "[stream][watch][7815]") {
    Fixture f;
    f.answer.credential = CredentialCheck::kIndeterminate;
    // Attach is the last confirmation. Passes at 10 s and 20 s are inside the 30 s grace.
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    // The pass at 30 s sits ON the deadline: still inside (the machine closes strictly after).
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    f.advance(1ms); // just past it, with no recheck due
    const int calls = f.calls;
    const auto d = f.watch->on_pass();
    CHECK(f.calls == calls); // judged between rechecks, without a store read
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthUnavailable);
    CHECK(d.cause == Cause::kDegradedGraceExpired);
}

TEST_CASE("an answer from an unconfirmed cache rides the grace from the confirmation it names",
          "[stream][watch][7815]") {
    Fixture f;
    f.answer.credential = CredentialCheck::kValidStale;
    f.answer.confirmation_age = 8s; // confirmed 2 s after attach, seen at the 10 s tick
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    f.answer.confirmation_age = 18s;
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    f.advance(30s - 20s); // the deadline: 30 s after attach, the older of the two marks
    CHECK(f.watch->on_pass().action == Act::kContinue);
    f.advance(1ms);
    const auto d = f.watch->on_pass();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthUnavailable);
}

TEST_CASE("an unconfirmed cache answer still closes on a definitive change",
          "[stream][watch][7815]") {
    Fixture f;
    f.answer.credential = CredentialCheck::kValidStale;
    f.answer.scopes = {admitted(set_of({"a1"}))};
    const auto d = f.pass_at_next_check();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthorityChanged);
}

TEST_CASE("the grace after a confirmed answer is measured from when the database confirmed it",
          "[stream][watch][7815]") {
    Fixture f;
    f.answer.confirmation_age = 4s;
    REQUIRE(f.pass_at_next_check().action == Act::kContinue); // at 10 s: confirmed at 6 s
    f.answer.credential = CredentialCheck::kIndeterminate;
    f.answer.confirmation_age = 0ms;
    CHECK(f.pass_at_next_check().action == Act::kContinue); // 20 s
    CHECK(f.pass_at_next_check().action == Act::kContinue); // 30 s
    f.advance(6s);                                          // 36 s: on the deadline
    CHECK(f.watch->on_pass().action == Act::kContinue);
    f.advance(1ms);
    CHECK(f.watch->on_pass().action == Act::kClose);
}

TEST_CASE("the grace bound holds with tick and grace jitter enabled: the provider's wait lands "
          "just past the grace deadline",
          "[stream][watch][7815]") {
    // The production cadence: 10 s + [0, 2] s rechecks, 30 s + [0, 5] s grace. A provider that
    // waits exactly `wait_hint` each time must close within (30 s, 35 s + 1 ms] of the last
    // confirmation (the attach), however the jitter falls.
    for (int round = 0; round < 40; ++round) {
        Fixture f;
        f.cfg = Watch::Config{};
        f.make({set_of({"a1", "a2"})});
        f.answer.credential = CredentialCheck::kIndeterminate;
        const auto attach = f.now;
        Watch::Decision d;
        for (int pass = 0; pass < 100 && d.action == Act::kContinue; ++pass) {
            f.advance(f.watch->wait_hint(3000ms));
            d = f.watch->on_pass();
        }
        REQUIRE(d.action == Act::kClose);
        CHECK(d.reason == Reason::kAuthUnavailable);
        CHECK(f.now - attach > 30s);
        CHECK(f.now - attach <= 35s + 1ms);
    }
}

TEST_CASE("a recovery inside the grace clears it and the next outage gets a fresh window",
          "[stream][watch][7815]") {
    Fixture f;
    f.answer.credential = CredentialCheck::kIndeterminate;
    CHECK(f.pass_at_next_check().action == Act::kContinue); // 10 s
    CHECK(f.pass_at_next_check().action == Act::kContinue); // 20 s
    f.answer.credential = CredentialCheck::kValid;
    CHECK(f.pass_at_next_check().action == Act::kContinue); // 30 s, confirmed
    f.answer.credential = CredentialCheck::kIndeterminate;
    // A new spell is measured from the 30 s confirmation: 40 s, 50 s, 60 s inside, 70 s outside.
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.pass_at_next_check().action == Act::kClose);
}

TEST_CASE("an unreadable scope store with a valid credential rides the same grace",
          "[stream][watch][7815]") {
    Fixture f;
    f.answer.scopes = {{sr::ScopeAnswer::kDegraded, {}}};
    // The stream keeps its attach-time scope and is never widened while it waits.
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    const auto d = f.pass_at_next_check();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthUnavailable);
    CHECK(d.cause == Cause::kDegradedGraceExpired);
}

TEST_CASE("a definitive deny on one scope beats a degraded read on another", "[stream][watch][7815]") {
    Fixture f({std::nullopt, std::nullopt});
    f.answer.scopes = {{sr::ScopeAnswer::kDegraded, {}}, {sr::ScopeAnswer::kForbidden, {}}};
    const auto d = f.pass_at_next_check();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthorityChanged);
    CHECK(d.cause == Cause::kForbidden);
}

TEST_CASE("two scopes (the legacy /events shape) are compared position by position",
          "[stream][watch][7815]") {
    Fixture f({std::nullopt, std::nullopt});
    f.answer.scopes = {admitted(std::nullopt), admitted(std::nullopt)};
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    // Either one becoming engaged closes the stream.
    f.answer.scopes = {admitted(std::nullopt), admitted(set_of({"a1"}))};
    const auto d = f.pass_at_next_check();
    CHECK(d.action == Act::kClose);
    CHECK(d.cause == Cause::kScopeShrunk);
}

TEST_CASE("a recheck that throws is an unreadable store, not a pass and not a revocation",
          "[stream][watch][7815]") {
    Fixture f;
    f.throw_next = true;
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    CHECK(f.pass_at_next_check().action == Act::kContinue);
    const auto d = f.pass_at_next_check();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthUnavailable);
}

TEST_CASE("an unknown credential verdict closes", "[stream][watch][7815]") {
    Fixture f;
    f.answer.credential = static_cast<CredentialCheck>(77);
    const auto d = f.pass_at_next_check();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthUnavailable);
}

TEST_CASE("each stream's lifetime is shortened by its own amount and never lengthened",
          "[stream][watch][7815]") {
    Fixture f;
    f.cfg.tick = 1h; // no recheck is due inside the lifetime
    f.cfg.lifetime_jitter_max = sr::kStreamLifetimeJitterMax;
    constexpr int kStreams = 64;
    std::vector<std::unique_ptr<Watch>> streams;
    for (int i = 0; i < kStreams; ++i) {
        f.make({set_of({"a1", "a2"})});
        streams.push_back(std::move(f.watch));
    }
    f.advance(27min - 1ms);
    for (auto& w : streams)
        REQUIRE(w->on_pass().action == Act::kContinue);
    f.advance(90s + 1ms);
    int closed = 0;
    for (auto& w : streams)
        closed += w->on_pass().action == Act::kClose ? 1 : 0;
    CHECK(closed > 0);
    CHECK(closed < kStreams);
    f.advance(90s);
    for (auto& w : streams) {
        const auto d = w->on_pass();
        CHECK(d.action == Act::kClose);
        CHECK(d.reason == Reason::kLifetimeExpired);
    }
}

TEST_CASE("the grace is measured from when the confirming recheck was asked, not when it returned",
          "[stream][watch][7815]") {
    Fixture f;
    f.recheck_takes = 4s;
    REQUIRE(f.pass_at_next_check().action == Act::kContinue);
    const auto asked = f.now - 4s;
    f.recheck_takes = 0ms;
    f.answer.credential = CredentialCheck::kIndeterminate;
    REQUIRE(f.pass_at_next_check().action == Act::kContinue);
    f.now = asked + 30s;
    CHECK(f.watch->on_pass().action == Act::kContinue);
    f.advance(1ms);
    const auto d = f.watch->on_pass();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthUnavailable);
}

TEST_CASE("an answer from a stale view confirms the attach scope and is not acted on otherwise",
          "[stream][watch][7815]") {
    const bool wider = GENERATE(false, true);
    CAPTURE(wider);
    Fixture f; // attached with a1, a2
    f.answer.scopes[0].stale_view = true;
    for (int i = 0; i < 12; ++i) // two minutes: the equal answer keeps confirming
        REQUIRE(f.pass_at_next_check().action == Act::kContinue);
    f.answer.scopes[0].scope = wider ? set_of({"a1", "a2", "a3"}) : set_of({"a1"});
    REQUIRE(f.pass_at_next_check().action == Act::kContinue);
    f.advance(30s);
    const auto d = f.watch->on_pass();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kAuthUnavailable);
    CHECK(d.cause == Cause::kDegradedGraceExpired);
}

TEST_CASE("the lifetime closes the stream without needing a recheck", "[stream][watch][7815]") {
    Fixture f;
    f.cfg.tick = 1h; // no recheck is due inside the lifetime
    f.make({set_of({"a1", "a2"})});
    f.advance(30min - 1ms);
    CHECK(f.watch->on_pass().action == Act::kContinue);
    f.advance(1ms);
    const auto d = f.watch->on_pass();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kLifetimeExpired);
    CHECK(d.cause == Cause::kLifetime);
    CHECK(f.calls == 0);
}

TEST_CASE("a stream past its lifetime AND no longer authorised closes with the audited reason",
          "[stream][watch][7815]") {
    Fixture f;
    f.answer.credential = CredentialCheck::kRevoked;
    f.advance(31min);
    const auto d = f.watch->on_pass();
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kCredentialRevoked);
}

TEST_CASE("a recheck that crosses the lifetime closes the stream on that same pass",
          "[stream][watch][7815]") {
    Fixture f;
    f.cfg.tick = 29min; // the one recheck falls due 1 minute before the lifetime
    f.make({set_of({"a1", "a2"})});
    f.recheck_takes = 2min; // and returns 1 minute after it
    f.advance(29min);
    const auto d = f.watch->on_pass();
    CHECK(f.calls == 1);
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kLifetimeExpired);
    CHECK(d.cause == Cause::kLifetime);
}

TEST_CASE("a healthy stream is rechecked until its lifetime and then ends", "[stream][watch][7815]") {
    Fixture f;
    int passes = 0;
    Watch::Decision d;
    do {
        f.advance(f.cfg.tick);
        d = f.watch->on_pass();
        ++passes;
    } while (d.action == Act::kContinue && passes < 1000);
    CHECK(d.reason == Reason::kLifetimeExpired);
    CHECK(passes == 180);   // 30 min / 10 s
    CHECK(f.calls == 180);  // the lifetime pass still runs its due recheck first
}

TEST_CASE("due and authority_due: what a provider asks between the frames of a batch",
          "[stream][watch][7815]") {
    Fixture f;
    CHECK_FALSE(f.watch->due());
    f.advance(f.cfg.tick);
    CHECK(f.watch->authority_due()); // a recheck is due
    CHECK(f.watch->due());
    (void)f.watch->on_pass();
    CHECK_FALSE(f.watch->due());

    Fixture g;
    g.cfg.tick = 1h;
    g.make({set_of({"a1", "a2"})});
    g.advance(g.cfg.lifetime);
    CHECK_FALSE(g.watch->authority_due()); // the lifetime is no finding about authority
    CHECK(g.watch->due());

    // An unreadable spell's deadline counts too, even with the next recheck far off.
    Fixture h;
    h.cfg.tick = 1h;
    h.cfg.grace = 90min;
    h.cfg.lifetime = 24h;
    h.make({set_of({"a1", "a2"})});
    h.answer.credential = CredentialCheck::kIndeterminate;
    h.advance(1h);
    CHECK(h.watch->on_pass().action == Act::kContinue); // armed, deadline at 90 min
    CHECK_FALSE(h.watch->authority_due());
    h.advance(30min + 1ms);
    CHECK(h.watch->authority_due());
}

TEST_CASE("wait_hint: the provider wakes for the next recheck or the lifetime", "[stream][watch][7815]") {
    Fixture f;
    const auto cap = 3000ms;
    CHECK(f.watch->wait_hint(cap) == cap);
    f.advance(f.cfg.tick - 2500ms);
    CHECK(f.watch->wait_hint(cap) == 2500ms);
    f.advance(2499ms);
    CHECK(f.watch->wait_hint(cap) == 1ms);
    f.advance(1ms);
    CHECK(f.watch->wait_hint(cap) == 0ms); // due
    (void)f.watch->on_pass();
    CHECK(f.watch->wait_hint(cap) == cap); // next interval a tick away
}

TEST_CASE("wait_hint rounds a fractional remainder up, never to a zero-length wait",
          "[stream][watch][7815]") {
    Fixture f;
    f.now += f.cfg.tick - std::chrono::microseconds(1500);
    CHECK(f.watch->wait_hint(3000ms) == 2ms);
    f.now += std::chrono::microseconds(1499);
    CHECK(f.watch->wait_hint(3000ms) == 1ms); // 1 microsecond left still waits one millisecond
}

TEST_CASE("wait_hint is bounded by the lifetime when it is nearer than the next recheck",
          "[stream][watch][7815]") {
    Fixture f;
    f.cfg.tick = 1h;
    f.make({set_of({"a1", "a2"})});
    f.advance(30min - 700ms);
    CHECK(f.watch->wait_hint(3000ms) == 700ms);
}

TEST_CASE("tick jitter stays inside [tick, tick + jitter_max] on every interval",
          "[stream][watch][7815]") {
    Fixture f;
    f.cfg.tick_jitter_max = 2000ms;
    f.make({set_of({"a1", "a2"})});
    for (int round = 0; round < 50; ++round) {
        // Step 1 ms at a time until the recheck fires; the elapsed time is the interval.
        const int before = f.calls;
        std::chrono::milliseconds waited{0};
        while (f.calls == before && waited < 20s) {
            f.advance(1ms);
            waited += 1ms;
            (void)f.watch->on_pass();
        }
        REQUIRE(f.calls == before + 1);
        CHECK(waited >= f.cfg.tick - 0ms);
        CHECK(waited <= f.cfg.tick + 2000ms);
        if (f.watch->closed())
            break;
    }
}

TEST_CASE("reason and cause text are the closed wire/label sets", "[stream][watch][7815]") {
    CHECK(std::string(sr::close_reason_text(Reason::kCredentialRevoked)) == "credential_revoked");
    CHECK(std::string(sr::close_reason_text(Reason::kAuthorityChanged)) == "authority_changed");
    CHECK(std::string(sr::close_reason_text(Reason::kAuthUnavailable)) == "auth_unavailable");
    CHECK(std::string(sr::close_reason_text(Reason::kLifetimeExpired)) == "lifetime_expired");
    CHECK(std::string(sr::close_reason_text(static_cast<Reason>(99))) == "auth_unavailable");
    CHECK(std::string(sr::close_cause_text(Cause::kNone)) == "none");
    CHECK(std::string(sr::close_cause_text(Cause::kCredentialRevoked)) == "credential_revoked");
    CHECK(std::string(sr::close_cause_text(Cause::kScopeShrunk)) == "scope_shrunk");
    CHECK(std::string(sr::close_cause_text(Cause::kScopeGrew)) == "scope_grew");
    CHECK(std::string(sr::close_cause_text(Cause::kForbidden)) == "forbidden");
    CHECK(std::string(sr::close_cause_text(Cause::kDegradedGraceExpired)) ==
          "degraded_grace_expired");
    CHECK(std::string(sr::close_cause_text(Cause::kInvariant)) == "invariant");
    CHECK(std::string(sr::close_cause_text(Cause::kLifetime)) == "lifetime");
}
