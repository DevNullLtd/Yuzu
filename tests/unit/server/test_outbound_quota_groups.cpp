/**
 * test_outbound_quota_groups.cpp -- PR 2.1 (outbound REST engine): the quota groups
 * (outbound_quota_groups.hpp). An injected `now`; no sleeping. The engine's own rules: the group
 * hold, the learned budget, the tickets, the bounds, the seeded series, two properties over seeded
 * random schedules against a fake vendor, and four threads on one budget.
 */
#include "outbound_quota_groups.hpp"

#include "outbound_connection.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using Clock = OutboundQuotaGroups::Clock;
using State = QuotaTicket::State;

namespace {

const Clock::time_point t0 = Clock::time_point{} + 1000s;

/// An answer that carried a remaining count and a reset.
std::optional<BudgetReading> budget(std::int64_t remaining, std::chrono::seconds reset) {
    BudgetReading r;
    r.remaining = remaining;
    r.reset_in = reset;
    return r;
}

/// An answer that carried a limit and a reset, and no remaining count.
std::optional<BudgetReading> limit_only(std::int64_t limit, std::chrono::seconds reset) {
    BudgetReading r;
    r.limit = limit;
    r.reset_in = reset;
    return r;
}

/// An answer that was read and carried no budget header at all.
const std::optional<BudgetReading> kNoBudgetHeader{BudgetReading{}};

/// One send under `scope` of group "g": admitted, sent and answered with `reading` at `now`.
void learn(OutboundQuotaGroups& q, const std::optional<BudgetReading>& reading,
           Clock::time_point now, std::string_view scope = "") {
    auto a = q.admit("g", scope, true, now);
    REQUIRE(a.admitted());
    q.mark_sent(a.ticket);
    q.observe(a.ticket, reading, true, now);
}

/// Admits as many sends as the engine allows at `now` and returns their tickets.
std::vector<QuotaTicket> take_all(OutboundQuotaGroups& q, Clock::time_point now,
                                  std::string_view scope = "") {
    std::vector<QuotaTicket> out;
    for (int i = 0; i < 1000; ++i) {
        auto a = q.admit("g", scope, true, now);
        if (!a.admitted())
            break;
        out.push_back(std::move(a.ticket));
    }
    return out;
}

double value(yuzu::MetricsRegistry& m, const char* name, const yuzu::Labels& labels = {}) {
    return labels.empty() ? m.counter(name).value() : m.counter(name, labels).value();
}

} // namespace

// --- the key ---------------------------------------------------------------------------------

TEST_CASE("quota: a connection with no group is alone, with a group it shares",
          "[outbound_quota]") {
    ConnectionSpec spec;
    CHECK(quota_group_key(spec, 7) == "c:7");
    CHECK(quota_group_key(spec, 8) == "c:8");
    spec.quota_group = "payroll";
    CHECK(quota_group_key(spec, 7) == "payroll");
    CHECK(quota_group_key(spec, 8) == "payroll");
    // A colon is not in an identifier, so a group can never spell another connection's own key.
    ConnectionSpec named_c;
    named_c.quota_group = "c";
    CHECK(quota_group_key(named_c, 7) != quota_group_key(spec, 7));
    CHECK(quota_group_key(named_c, 7) != "c:7");
}

// --- the group hold --------------------------------------------------------------------------

TEST_CASE("quota: a held group waits its whole time, and only that group", "[outbound_quota]") {
    OutboundQuotaGroups q;
    q.hold_group("g", 60s, t0);
    const auto held = q.admit("g", "", false, t0);
    CHECK_FALSE(held.admitted());
    CHECK(held.why == QuotaWhy::GroupHeld);
    CHECK(held.wait == 60s);
    CHECK(held.ticket.state() == State::Empty);
    CHECK(q.admit("g", "", false, t0 + 59s).wait == 1s);
    CHECK(q.admit("other", "", false, t0).admitted());
    CHECK(q.admit("g", "", false, t0 + 60s).admitted());
}

TEST_CASE("quota: a shorter hold leaves the one in force, a longer one replaces it",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    q.hold_group("g", 60s, t0);
    q.hold_group("g", 10s, t0 + 5s);
    CHECK(q.admit("g", "", false, t0 + 5s).wait == 55s);
    q.hold_group("g", 600s, t0 + 5s);
    CHECK(q.admit("g", "", false, t0 + 5s).wait == 600s);
    CHECK(q.admit("g", "", false, t0 + 605s).admitted());
    CHECK(q.tracked() == 0); // the elapsed hold is dropped
}

TEST_CASE("quota: a non-positive hold changes nothing", "[outbound_quota]") {
    OutboundQuotaGroups q;
    q.hold_group("g", 0s, t0);
    q.hold_group("g", -5s, t0);
    CHECK(q.admit("g", "", false, t0).admitted());
    CHECK(q.tracked() == 0);
}

TEST_CASE("quota: a hold is held at the cap of 72 hours", "[outbound_quota]") {
    OutboundQuotaGroups q;
    q.hold_group("g", 1000h, t0);
    CHECK(q.admit("g", "", false, t0).wait == kRetryAfterHorizonCap);
    CHECK(q.admit("g", "", false, t0 + kRetryAfterHorizonCap).admitted());
}

TEST_CASE("quota: a hold applies to a budgeted send and to every scope, and makes no bucket",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    q.hold_group("g", 60s, t0);
    CHECK(q.admit("g", "", true, t0).why == QuotaWhy::GroupHeld);
    CHECK(q.admit("g", "create_record", true, t0).why == QuotaWhy::GroupHeld);
    CHECK(q.admit("g", "@token", true, t0).why == QuotaWhy::GroupHeld);
    CHECK(q.tracked() == 1); // the hold only
}

TEST_CASE("quota: a hold is a floor that an answer or a shorter hold does not lower",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, kNoBudgetHeader, t0);
    auto in_flight = q.admit("g", "", true, t0);
    REQUIRE(in_flight.admitted());
    q.mark_sent(in_flight.ticket);
    q.hold_group("g", 600s, t0 + 1s); // the hold ends at t0 + 601 s
    q.observe(in_flight.ticket, budget(5, 5s), true, t0 + 2s);
    CHECK(q.admit("g", "", true, t0 + 2s).wait == 599s);
    q.hold_group("g", 5s, t0 + 3s);
    CHECK(q.admit("g", "", true, t0 + 3s).wait == 598s);
}

// --- a pack that declares no budget ----------------------------------------------------------

TEST_CASE("quota: a send without a declared budget makes no bucket and is never held back",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    for (int i = 0; i < 20; ++i) {
        const auto a = q.admit("g", "", false, t0);
        CHECK(a.admitted());
        CHECK(a.ticket.state() == State::Empty);
    }
    CHECK(q.tracked() == 0);
}

// --- learning --------------------------------------------------------------------------------

TEST_CASE(
    "quota: one send learns, the others wait a second, then an answer with no header lifts it",
    "[outbound_quota]") {
    OutboundQuotaGroups q;
    auto first = q.admit("g", "", true, t0);
    REQUIRE(first.admitted());
    CHECK(first.ticket.state() == State::Reserved);
    const auto second = q.admit("g", "", true, t0);
    CHECK(second.why == QuotaWhy::Learning);
    CHECK(second.wait == 1s);
    CHECK(second.ticket.state() == State::Empty);
    q.mark_sent(first.ticket);
    CHECK(first.ticket.state() == State::Sent);
    q.observe(first.ticket, kNoBudgetHeader, true, t0 + 1s);
    CHECK(first.ticket.state() == State::Observed);
    // No budget header: no restriction, and many sends may be in flight.
    CHECK(take_all(q, t0 + 1s).size() == 1000);
}

TEST_CASE("quota: a send with no answer leaves the bucket learning", "[outbound_quota]") {
    OutboundQuotaGroups q;
    auto x = q.admit("g", "", true, t0);
    REQUIRE(x.admitted());
    q.mark_sent(x.ticket);
    x = QuotaAdmission{}; // dropped unanswered: an ambiguous send
    auto y = q.admit("g", "", true, t0 + 1s);
    CHECK(y.admitted());
    CHECK(q.admit("g", "", true, t0 + 1s).why ==
          QuotaWhy::Learning); // still learning, not unlimited
}

TEST_CASE("quota: a ticket dropped after the send frees the learning slot", "[outbound_quota]") {
    OutboundQuotaGroups q;
    {
        auto x = q.admit("g", "", true, t0);
        REQUIRE(x.admitted());
        q.mark_sent(x.ticket);
    } // destroyed unobserved: an ambiguous send
    auto y = q.admit("g", "", true, t0);
    CHECK(y.admitted());
    CHECK(q.admit("g", "", true, t0).why == QuotaWhy::Learning);
}

TEST_CASE("quota: a ticket dropped before the send frees the learning slot", "[outbound_quota]") {
    OutboundQuotaGroups q;
    {
        const auto x = q.admit("g", "", true, t0);
        REQUIRE(x.admitted());
    }
    CHECK(q.admit("g", "", true, t0).admitted());
}

// --- the budget ------------------------------------------------------------------------------

TEST_CASE("quota: a remaining count and a reset allow that many sends, then wait for the reset",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(3, 60s), t0); // the window ends at t0 + 60 s
    auto tickets = take_all(q, t0);
    CHECK(tickets.size() == 3);
    const auto denied = q.admit("g", "", true, t0);
    CHECK(denied.why == QuotaWhy::BudgetExhausted);
    CHECK(denied.wait == 60s);
    CHECK(q.admit("g", "", true, t0 + 30s).wait == 30s);
    tickets.clear();                         // three unsent tickets give their units back
    CHECK(take_all(q, t0 + 1s).size() == 3); // the same window
    CHECK(q.admit("g", "", true, t0 + 60s).admitted()); // a new window: one send learns it
}

TEST_CASE("quota: a window is held at 72 hours, however far the vendor's reset is",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(0, 80h), t0);
    CHECK(q.admit("g", "", true, t0 + kRetryAfterHorizonCap - 1s).why == QuotaWhy::BudgetExhausted);
    CHECK(q.admit("g", "", true, t0 + kRetryAfterHorizonCap - 1s).wait == 1s);
    CHECK(q.admit("g", "", true, t0 + kRetryAfterHorizonCap).admitted()); // a new window
}

TEST_CASE("quota: when the window ends one send learns the next one", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(0, 60s), t0);
    CHECK(q.admit("g", "", true, t0 + 59s).why == QuotaWhy::BudgetExhausted);
    auto next = q.admit("g", "", true, t0 + 60s);
    CHECK(next.admitted());
    CHECK(q.admit("g", "", true, t0 + 60s).why == QuotaWhy::Learning);
    q.mark_sent(next.ticket);
    q.observe(next.ticket, budget(2, 60s), true, t0 + 60s);
    CHECK(take_all(q, t0 + 60s).size() == 2);
}

TEST_CASE("quota: a budget wait is at least a second", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(0, 1s), t0);
    const auto denied = q.admit("g", "", true, t0 + 600ms);
    CHECK(denied.why == QuotaWhy::BudgetExhausted);
    CHECK(denied.wait == 1s);
}

TEST_CASE("quota: a limit and a reset, with no remaining count, count the engine's own sends",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, limit_only(5, 60s), t0); // the learning send is the first of five
    CHECK(take_all(q, t0).size() == 4);
}

TEST_CASE("quota: the sends in flight are taken off a remaining count", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, kNoBudgetHeader, t0); // unrestricted
    auto a = q.admit("g", "", true, t0);
    auto b = q.admit("g", "", true, t0);
    auto c = q.admit("g", "", true, t0);
    REQUIRE((a.admitted() && b.admitted() && c.admitted()));
    q.mark_sent(a.ticket);
    q.observe(a.ticket, budget(5, 60s), true, t0); // two more are in flight: 5 - 2 are left
    CHECK(take_all(q, t0).size() == 3);
}

TEST_CASE("quota: an answer older than the last one applied is not applied", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, kNoBudgetHeader, t0);
    auto older = q.admit("g", "", true, t0);
    auto newer = q.admit("g", "", true, t0);
    REQUIRE((older.admitted() && newer.admitted()));
    q.mark_sent(older.ticket);
    q.mark_sent(newer.ticket);
    q.observe(newer.ticket, budget(4, 60s), true, t0); // one other in flight: 3 left
    q.observe(older.ticket, budget(9, 60s), true, t0); // arrives late: not applied
    CHECK(take_all(q, t0).size() == 3);
}

TEST_CASE("quota: a send that never reached the vendor gives its unit back", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(2, 60s), t0);
    auto x = q.admit("g", "", true, t0);
    REQUIRE(x.admitted());
    q.mark_sent(x.ticket);
    q.observe(x.ticket, std::nullopt, false, t0);
    CHECK(take_all(q, t0).size() == 2);
}

TEST_CASE("quota: a ticket dropped before the send gives its unit back", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(2, 60s), t0);
    {
        const auto x = q.admit("g", "", true, t0);
        REQUIRE(x.admitted());
    }
    CHECK(take_all(q, t0).size() == 2);
}

TEST_CASE("quota: an answer with no reading is an answer with no budget header",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, std::nullopt, t0);
    CHECK(take_all(q, t0).size() == 1000); // unrestricted
}

TEST_CASE("quota: a ticket dropped after the send keeps its unit", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(2, 60s), t0);
    {
        auto x = q.admit("g", "", true, t0);
        REQUIRE(x.admitted());
        q.mark_sent(x.ticket);
    }
    CHECK(take_all(q, t0).size() == 1);
}

TEST_CASE("quota: a send kept as ambiguous is counted until a newer answer covers it",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(5, 60s), t0);
    auto older = q.admit("g", "", true, t0);
    auto newer = q.admit("g", "", true, t0);
    REQUIRE((older.admitted() && newer.admitted()));
    q.mark_sent(older.ticket);
    q.mark_sent(newer.ticket);
    newer = QuotaAdmission{}; // dropped unanswered: it may have reached the vendor
    // The older answer was made before the newer send: the newer one is not in its count.
    q.observe(older.ticket, budget(4, 60s), true, t0);
    CHECK(take_all(q, t0).size() == 3);
}

TEST_CASE("quota: an answer from a window that has ended is not applied", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(2, 60s), t0);
    auto old = q.admit("g", "", true, t0);
    REQUIRE(old.admitted());
    q.mark_sent(old.ticket);
    // The window ends while the send is out: nothing else goes until it is answered.
    CHECK(q.admit("g", "", true, t0 + 60s).why == QuotaWhy::Learning);
    q.observe(old.ticket, budget(100, 60s), true, t0 + 61s);
    auto learner = q.admit("g", "", true, t0 + 61s);
    CHECK(learner.admitted());
    CHECK(q.admit("g", "", true, t0 + 61s).why == QuotaWhy::Learning); // still learning
}

TEST_CASE("quota: a reading that is neither a budget nor empty is ignored", "[outbound_quota]") {
    OutboundQuotaGroups q;
    BudgetReading partial;
    partial.remaining = 3; // no reset: not a usable budget
    learn(q, partial, t0);
    // The bucket is still learning: one send goes (its ticket is held, so its slot stays taken),
    // the next waits.
    const auto learner = q.admit("g", "", true, t0);
    CHECK(learner.admitted());
    CHECK(q.admit("g", "", true, t0).why == QuotaWhy::Learning);
}

TEST_CASE("quota: buckets are separate by scope and share the group's hold", "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(1, 60s), t0, "create_record");
    CHECK(take_all(q, t0, "create_record").size() == 1);
    // The token scope has learned nothing yet: one send goes.
    CHECK(q.admit("g", "@token", true, t0).admitted());
    // The group's own scope is another bucket again.
    CHECK(q.admit("g", "", true, t0).admitted());
    q.hold_group("g", 30s, t0);
    CHECK(q.admit("g", "create_record", true, t0).why == QuotaWhy::GroupHeld);
    CHECK(q.admit("g", "@token", true, t0).why == QuotaWhy::GroupHeld);
}

TEST_CASE("quota: a probe in the empty scope draws on the same bucket as a request",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    learn(q, budget(2, 60s), t0);
    const auto request = q.admit("g", "", true, t0);
    const auto probe = q.admit("g", "", true, t0);
    CHECK(request.admitted());
    CHECK(probe.admitted());
    CHECK(q.admit("g", "", true, t0).why == QuotaWhy::BudgetExhausted);
}

// --- the bounds ------------------------------------------------------------------------------

TEST_CASE("quota: the bucket table is bounded and an untracked bucket is simply not budgeted",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    for (std::size_t i = 0; i < OutboundQuotaGroups::kMaxBuckets; ++i)
        learn(q, budget(10, 3600s), t0, std::to_string(i));
    CHECK(q.tracked() == OutboundQuotaGroups::kMaxBuckets);
    auto extra = q.admit("g", "extra", true, t0);
    CHECK(extra.admitted());
    CHECK(extra.ticket.state() == State::Empty);
    CHECK(q.tracked() == OutboundQuotaGroups::kMaxBuckets);
    // Once the windows have run out there is room again.
    const auto later = q.admit("g", "extra", true, t0 + 3601s);
    CHECK(later.ticket.state() == State::Reserved);
    CHECK(q.tracked() == 1);
}

TEST_CASE("quota: a bucket with a send in flight is never dropped for room", "[outbound_quota]") {
    OutboundQuotaGroups q;
    auto kept = q.admit("g", "kept", true, t0);
    REQUIRE(kept.admitted());
    for (std::size_t i = 1; i < OutboundQuotaGroups::kMaxBuckets; ++i)
        learn(q, kNoBudgetHeader, t0, std::to_string(i));
    CHECK(q.tracked() == OutboundQuotaGroups::kMaxBuckets);
    // A new key makes room by dropping buckets with nothing in flight and no window running.
    CHECK(q.admit("g", "new", true, t0).ticket.state() == State::Reserved);
    CHECK(q.tracked() == 2);
    CHECK(q.admit("g", "kept", true, t0).why == QuotaWhy::Learning); // its send is still out
}

TEST_CASE("quota: the table of holds is bounded and an untracked group is simply not held",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    for (std::size_t i = 0; i < OutboundQuotaGroups::kMaxGroups; ++i)
        q.hold_group("g" + std::to_string(i), 3600s, t0);
    CHECK(q.tracked() == OutboundQuotaGroups::kMaxGroups);
    q.hold_group("extra", 60s, t0);
    CHECK(q.tracked() == OutboundQuotaGroups::kMaxGroups);
    CHECK(q.admit("extra", "", false, t0).admitted());
    CHECK(q.admit("g5", "", false, t0).why == QuotaWhy::GroupHeld);
    q.hold_group("extra", 60s, t0 + 3601s);
    CHECK(q.tracked() == 1);
    CHECK(q.admit("extra", "", false, t0 + 3601s).why == QuotaWhy::GroupHeld);
}

TEST_CASE("quota: held() is true from the throttle until its time ends, for that group only",
          "[outbound_quota]") {
    OutboundQuotaGroups q;
    CHECK_FALSE(q.held("g", t0));
    q.hold_group("g", 60s, t0);
    CHECK(q.held("g", t0));
    CHECK(q.held("g", t0 + 59s));
    CHECK_FALSE(q.held("g", t0 + 60s));
    CHECK_FALSE(q.held("other", t0));
    // Asking changes nothing: the hold is still there for an earlier time, and still counted.
    CHECK(q.held("g", t0 + 1s));
    CHECK(q.tracked() == 1);
    // A used-up budget is a wait, not a hold.
    OutboundQuotaGroups budget_only;
    learn(budget_only, budget(0, 60s), t0, "x");
    CHECK_FALSE(budget_only.admit("g", "x", true, t0).admitted());
    CHECK_FALSE(budget_only.held("g", t0));
}

TEST_CASE("quota: state is not kept across a restart", "[outbound_quota]") {
    {
        OutboundQuotaGroups q;
        q.hold_group("g", 900s, t0);
        CHECK_FALSE(q.admit("g", "", false, t0).admitted());
    }
    OutboundQuotaGroups fresh; // a new process, a new leader: nothing is remembered
    CHECK(fresh.admit("g", "", false, t0).admitted());
}

// --- the series -----------------------------------------------------------------------------

TEST_CASE("quota: the series are exported at zero, with no group or connection label",
          "[outbound_quota]") {
    yuzu::MetricsRegistry m;
    OutboundQuotaGroups::seed_metrics(m);
    const std::string text = m.serialize();
    for (const char* name :
         {OutboundQuotaGroups::kDeferredMetric, OutboundQuotaGroups::kObservationsMetric,
          OutboundQuotaGroups::kGroupHoldsMetric})
        CHECK(text.find(name) != std::string::npos);
    for (const char c : text)
        CHECK(static_cast<unsigned char>(c) < 0x80);
    for (const char* reason : {"group_held", "budget_exhausted", "learning"})
        CHECK(value(m, OutboundQuotaGroups::kDeferredMetric, {{"reason", reason}}) == 0);
    for (const char* result : {"budget", "none", "unreadable"})
        CHECK(value(m, OutboundQuotaGroups::kObservationsMetric, {{"result", result}}) == 0);
    CHECK(value(m, OutboundQuotaGroups::kGroupHoldsMetric) == 0);
}

// --- properties ------------------------------------------------------------------------------

TEST_CASE("quota: over random schedules a group hold is monotone and holds for its whole time",
          "[outbound_quota][property]") {
    for (std::uint64_t seed = 1; seed <= 300; ++seed) {
        std::mt19937_64 rng{seed};
        OutboundQuotaGroups q;
        Clock::time_point now = t0;
        Clock::time_point expected{}; // the latest end of any hold made so far
        for (int step = 0; step < 60; ++step) {
            now += std::chrono::milliseconds{static_cast<std::int64_t>(rng() % 5000)};
            if (rng() % 3 == 0) {
                const auto dur =
                    std::chrono::seconds{1 + static_cast<std::int64_t>(rng() % 400000)};
                q.hold_group("g", dur, now);
                expected = std::max(expected, now + std::min(dur, kRetryAfterHorizonCap));
            }
            const auto a = q.admit("g", "", false, now);
            INFO("seed " << seed << " step " << step);
            if (expected > now) {
                REQUIRE_FALSE(a.admitted());
                REQUIRE(a.wait == std::chrono::ceil<std::chrono::milliseconds>(expected - now));
            } else {
                REQUIRE(a.admitted());
            }
        }
    }
}

namespace {

// One send that left and has not been answered yet.
struct Pending {
    enum class Kind : std::uint8_t { Answer, Drop };
    QuotaTicket ticket;
    Clock::time_point deliver{};
    Kind kind = Kind::Answer;
    std::int64_t window_end_s = 0;
    std::int64_t remaining = 0;
};

struct Outcome {
    int over_limit = 0; ///< requests the vendor saw beyond its limit, after the engine had read an
                        ///< answer of that window
    int overlap = 0;    ///< sends that went while another was out, in a window with no answer read
    int sent = 0;       ///< sends the engine let go
};

// Runs one seeded schedule of admissions, cancellations, answers (late and out of order), lost
// answers and clock steps against a fake vendor that allows `budget_n` requests in each fixed
// window of `window_s` seconds and counts a request when it is admitted. Until the engine has read
// an answer of a window it knows no budget for it, so it lets one send at a time go and a lost
// answer lets the next one go: those sends can pass the vendor's limit and are not counted as over
// it, but a second send out at the same time is counted as an overlap.
Outcome run_schedule(std::uint64_t seed, bool with_remaining) {
    std::mt19937_64 rng{seed};
    const auto budget_n = 1 + static_cast<std::int64_t>(rng() % 8);
    const auto window_s = 10 + static_cast<std::int64_t>(rng() % 50);
    OutboundQuotaGroups q;
    std::map<std::int64_t, std::int64_t> received;
    std::set<std::int64_t> answered; // the windows of which the engine has read an answer
    std::vector<Pending> pending;
    Clock::time_point now = t0;
    Outcome out;
    auto seconds_of = [&](Clock::time_point t) {
        return std::chrono::duration_cast<std::chrono::seconds>(t - t0).count();
    };
    auto deliver_due = [&] {
        for (std::size_t i = 0; i < pending.size();) {
            if (pending[i].deliver > now) {
                ++i;
                continue;
            }
            Pending p = std::move(pending[i]);
            pending[i] = std::move(pending.back());
            pending.pop_back();
            if (p.kind == Pending::Kind::Answer) {
                BudgetReading r;
                r.reset_in = std::chrono::seconds{
                    std::max<std::int64_t>(0, p.window_end_s - seconds_of(now))};
                if (with_remaining)
                    r.remaining = p.remaining;
                else
                    r.limit = budget_n;
                q.observe(p.ticket, r, true, now);
                answered.insert(p.window_end_s / window_s - 1);
            } // a dropped one is destroyed here without an answer: an ambiguous send
        }
    };
    for (int step = 0; step < 80; ++step) {
        now += std::chrono::seconds{static_cast<std::int64_t>(rng() % 4)};
        deliver_due();
        for (int attempt = 0; attempt < 2; ++attempt) {
            auto a = q.admit("g", "", true, now);
            if (!a.admitted())
                continue;
            const auto roll = rng() % 100;
            if (roll < 8)
                continue; // cancelled before the send: the ticket gives its unit back
            q.mark_sent(a.ticket);
            if (roll < 14) {
                q.observe(a.ticket, std::nullopt, false, now); // the send never left
                continue;
            }
            ++out.sent;
            const std::int64_t window = seconds_of(now) / window_s;
            const bool learned = answered.count(window) != 0;
            if (!learned && !pending.empty())
                ++out.overlap;
            const std::int64_t count = ++received[window];
            if (learned && count > budget_n)
                ++out.over_limit;
            Pending p;
            p.ticket = std::move(a.ticket);
            p.deliver = now + std::chrono::seconds{static_cast<std::int64_t>(rng() % 5)};
            const auto k = rng() % 100;
            p.kind = k < 88 ? Pending::Kind::Answer : Pending::Kind::Drop;
            p.window_end_s = (window + 1) * window_s;
            p.remaining = std::max<std::int64_t>(0, budget_n - count);
            pending.push_back(std::move(p));
        }
    }
    pending.clear();
    return out;
}

} // namespace

TEST_CASE("quota: the vendor's budget is never exceeded, with a remaining count",
          "[outbound_quota][property]") {
    int total = 0;
    for (std::uint64_t seed = 1; seed <= 2000; ++seed) {
        const auto result = run_schedule(seed, true);
        INFO("seed " << seed);
        REQUIRE(result.over_limit == 0);
        REQUIRE(result.overlap == 0);
        total += result.sent;
    }
    CHECK(total > 2000);
}

TEST_CASE("quota: the vendor's budget is never exceeded, with a limit only",
          "[outbound_quota][property]") {
    int total = 0;
    for (std::uint64_t seed = 1; seed <= 2000; ++seed) {
        const auto result = run_schedule(seed, false);
        INFO("seed " << seed);
        REQUIRE(result.over_limit == 0);
        REQUIRE(result.overlap == 0);
        total += result.sent;
    }
    CHECK(total > 2000);
}

// --- threads ---------------------------------------------------------------------------------

TEST_CASE("quota: four threads on one budget never take more than it has",
          "[outbound_quota][threads]") {
    OutboundQuotaGroups q;
    learn(q, budget(1000, 3600s), t0);
    std::atomic<int> admitted{0};
    std::atomic<int> refused{0};
    std::vector<std::thread> workers;
    for (int i = 0; i < 4; ++i) {
        workers.emplace_back([&, i] {
            for (int n = 0; n < 5000; ++n) {
                auto a = q.admit("g", "", true, t0);
                if (a.admitted()) {
                    ++admitted;
                    q.mark_sent(a.ticket);
                    // The ticket is dropped unanswered: an ambiguous send keeps its unit.
                } else {
                    ++refused;
                }
                if (n % 50 == 0)
                    q.hold_group(i % 2 == 0 ? "left" : "right", 5s, t0);
                const auto other = q.admit(i % 2 == 0 ? "left" : "right", "", false, t0);
                (void)other;
            }
        });
    }
    for (auto& w : workers)
        w.join();
    CHECK(admitted.load() == 1000);
    CHECK(refused.load() == 19000);
    CHECK(q.admit("left", "", false, t0).why == QuotaWhy::GroupHeld);
    CHECK(q.admit("right", "", false, t0).why == QuotaWhy::GroupHeld);
    CHECK(q.tracked() == 3);
}
