// The service-token stream allowance: each service-scoped API token is its own principal for the
// per-principal cap, and its creating account has one ceiling across all its tokens. The ceiling
// lives in a second map, so the global and per-surface counts never see a stream twice.

#include <catch2/catch_test_macros.hpp>

#include "../../../server/core/src/live_admission.hpp"
#include "../../../server/core/src/stream_attach.hpp"
#include "../../../server/core/src/stream_budget.hpp"

#include <string>
#include <vector>

using namespace yuzu::server;
using detail::SseSurface;
using detail::StreamBudget;
using Lease = StreamBudget::Lease;

namespace {

auth::Session make_session(const std::string& user, const std::string& token_id,
                           const std::string& scope) {
    auth::Session s;
    s.username = user;
    s.api_token_id = token_id;
    s.token_scope_service = scope;
    return s;
}

} // namespace

TEST_CASE("budget_principal: a service-scoped token is its own key under its creator's ceiling",
          "[stream_budget][service_scope]") {
    const auto plain = stream_attach::budget_principal(make_session("alice", "", ""));
    CHECK(plain.key == "alice");
    CHECK(plain.ceiling.empty());

    // A personal API token (no service scope) is the account's own principal, unchanged.
    const auto personal = stream_attach::budget_principal(make_session("alice", "tok1", ""));
    CHECK(personal.key == "alice");
    CHECK(personal.ceiling.empty());

    const auto t1 = stream_attach::budget_principal(make_session("alice", "tok1", "svc"));
    const auto t2 = stream_attach::budget_principal(make_session("alice", "tok2", "svc"));
    CHECK(t1.key != t2.key);
    CHECK(t1.key != "alice");
    CHECK(t1.ceiling == "alice");
    CHECK(t2.ceiling == "alice");
    // The token key starts with a control character no account name can hold.
    CHECK(t1.key.front() == '\x1f');

    // No token id (not produced in production) falls back to the account name, no ceiling.
    const auto idless = stream_attach::budget_principal(make_session("alice", "", "svc"));
    CHECK(idless.key == "alice");
    CHECK(idless.ceiling.empty());
}

TEST_CASE("StreamBudget: tokens of one creator have their own allowance and share a ceiling",
          "[stream_budget][service_scope]") {
    StreamBudget budget{{.global_cap = 100}};
    constexpr std::size_t kPer = 2;
    constexpr std::size_t kCeil = 3;
    const auto acquire = [&](const std::string& token, const std::string& creator) {
        return budget.try_acquire(SseSurface::kApiEvents, "tok:" + token, kPer,
                                  StreamBudget::Admission::kEnforceCaps, 0, creator, kCeil);
    };

    SECTION("a second token does not share the first token's per-principal allowance") {
        auto a1 = acquire("t1", "alice");
        auto a2 = acquire("t1", "alice");
        REQUIRE(a1.lease);
        REQUIRE(a2.lease);
        auto a3 = acquire("t1", "alice"); // the third for ONE token
        CHECK_FALSE(a3.lease);
        CHECK(std::string(a3.reject_reason) == StreamBudget::kRejectPerPrincipal);
        auto b1 = acquire("t2", "alice"); // another token of the same creator
        CHECK(b1.lease);
    }
    SECTION("the creator's ceiling bounds the tokens together") {
        auto a1 = acquire("t1", "alice");
        auto a2 = acquire("t1", "alice");
        auto b1 = acquire("t2", "alice"); // 3 of 3
        REQUIRE(a1.lease);
        REQUIRE(a2.lease);
        REQUIRE(b1.lease);
        auto b2 = acquire("t2", "alice");
        CHECK_FALSE(b2.lease);
        CHECK(std::string(b2.reject_reason) == StreamBudget::kRejectCreatorCeiling);
        auto c1 = acquire("t3", "alice");
        CHECK_FALSE(c1.lease);
        CHECK(std::string(c1.reject_reason) == StreamBudget::kRejectCreatorCeiling);
        // Another creator is unaffected.
        auto d1 = acquire("t4", "bob");
        CHECK(d1.lease);
    }
    SECTION("each stream is counted once in the total and the surface count") {
        auto a1 = acquire("t1", "alice");
        auto b1 = acquire("t2", "alice");
        REQUIRE(a1.lease);
        REQUIRE(b1.lease);
        CHECK(budget.active() == 2);
        CHECK(budget.active_for_surface(SseSurface::kApiEvents) == 2);
    }
    SECTION("releasing returns both counters and erases both entries") {
        {
            auto a1 = acquire("t1", "alice");
            auto a2 = acquire("t1", "alice");
            auto b1 = acquire("t2", "alice");
            REQUIRE(b1.lease);
            CHECK_FALSE(acquire("t3", "alice").lease); // at the ceiling
        } // all three leases released
        CHECK(budget.active() == 0);
        auto again = acquire("t3", "alice");
        CHECK(again.lease); // the ceiling count went back to zero
    }
    SECTION("an early release frees exactly one slot of each counter") {
        auto a1 = acquire("t1", "alice");
        auto a2 = acquire("t1", "alice");
        auto b1 = acquire("t2", "alice");
        REQUIRE(b1.lease);
        a1.lease.release();
        a1.lease.release(); // idempotent
        auto b2 = acquire("t2", "alice");
        CHECK(b2.lease);
        // t2 is at its own cap of 2, and a third token meets the ceiling (3 of 3 held again):
        // an over-release of the ceiling counter would let this one in.
        CHECK_FALSE(acquire("t2", "alice").lease);
        auto c1 = acquire("t3", "alice");
        CHECK_FALSE(c1.lease);
        CHECK(std::string(c1.reject_reason) == StreamBudget::kRejectCreatorCeiling);
        CHECK(budget.active() == 3);
    }
    SECTION("a moved or move-assigned lease releases the keys it ends up holding") {
        auto a1 = acquire("t1", "alice");
        auto b1 = acquire("t2", "alice");
        REQUIRE(a1.lease);
        REQUIRE(b1.lease);
        Lease held = std::move(a1.lease);
        held = std::move(b1.lease); // the t1 lease it held is released here
        CHECK(budget.active() == 1);
        auto t1_again = acquire("t1", "alice");
        CHECK(t1_again.lease);
        held.release();
        CHECK(budget.active() == 1); // only t1_again remains
    }
    SECTION("a takeover is counted against the ceiling but not refused by it") {
        auto a1 = acquire("t1", "alice");
        auto a2 = acquire("t1", "alice");
        auto b1 = acquire("t2", "alice");
        REQUIRE(b1.lease);
        auto taken = budget.try_acquire(SseSurface::kApiEvents, "tok:t2", kPer,
                                        StreamBudget::Admission::kTakeover, 0, "alice", kCeil);
        CHECK(taken.lease);
        CHECK(budget.active() == 4);
    }
    SECTION("the ceiling is clamped to a quarter of the pool") {
        StreamBudget small{{.global_cap = 8}}; // a quarter is 2, whatever the caller passes
        const auto take = [&](const std::string& token) {
            return small.try_acquire(SseSurface::kApiEvents, "tok:" + token, 16,
                                     StreamBudget::Admission::kEnforceCaps, 0, "alice", 100);
        };
        auto a = take("t1");
        auto b = take("t2");
        auto c = take("t3");
        CHECK(a.lease);
        CHECK(b.lease);
        CHECK_FALSE(c.lease);
        CHECK(std::string(c.reject_reason) == StreamBudget::kRejectCreatorCeiling);
    }
    SECTION("no ceiling given means the old behaviour") {
        std::vector<StreamBudget::AcquireResult> held;
        for (int i = 0; i < 5; ++i)
            held.push_back(budget.try_acquire(SseSurface::kApiEvents, "u" + std::to_string(i), 1));
        for (const auto& h : held)
            CHECK(h.lease);
    }
}

TEST_CASE("admit_live_read: two service tokens of one account", "[stream_budget][service_scope]") {
    StreamBudget budget{{.global_cap = 100}};
    const auto t1 = stream_attach::budget_principal(make_session("alice", "tok1", "svc"));
    const auto t2 = stream_attach::budget_principal(make_session("alice", "tok2", "svc"));
    const auto me = stream_attach::budget_principal(make_session("alice", "", ""));

    auto a1 = live::admit_live_read(&budget, {}, t1);
    auto a2 = live::admit_live_read(&budget, {}, t1);
    REQUIRE_FALSE(a1.refused);
    REQUIRE_FALSE(a2.refused);
    // Token 1 has used its per-principal allowance of two; token 2 has its own.
    auto a3 = live::admit_live_read(&budget, {}, t1);
    REQUIRE(a3.refused);
    CHECK(*a3.refused == live::LiveOutcome::kOverBudgetPrincipal);
    auto b1 = live::admit_live_read(&budget, {}, t2);
    CHECK_FALSE(b1.refused);
    // The account's own sessions are a separate principal from its service tokens.
    auto m1 = live::admit_live_read(&budget, {}, me);
    CHECK_FALSE(m1.refused);
}

TEST_CASE("admit_live_read: the creator ceiling reads as a per-principal refusal",
          "[stream_budget][service_scope]") {
    StreamBudget budget{{.global_cap = 100}};
    const auto t1 = stream_attach::budget_principal(make_session("alice", "tok1", "svc"));
    const auto t2 = stream_attach::budget_principal(make_session("alice", "tok2", "svc"));
    auto a1 = live::admit_live_read(&budget, {}, t1);
    auto a2 = live::admit_live_read(&budget, {}, t1);
    auto b1 = live::admit_live_read(&budget, {}, t2); // 3 of the creator's ceiling of 3
    REQUIRE_FALSE(b1.refused);
    auto b2 = live::admit_live_read(&budget, {}, t2);
    REQUIRE(b2.refused);
    CHECK(*b2.refused == live::LiveOutcome::kOverBudgetPrincipal);
    // Reported under the documented token, so the closed reason set does not grow.
    CHECK(b2.reject_reason == StreamBudget::kRejectPerPrincipal);
    CHECK(live::outcome_for_reject_reason(StreamBudget::kRejectCreatorCeiling) ==
          live::LiveOutcome::kOverBudgetPrincipal);
    // The ceiling stays under the live-read surface cap, so another account can still read.
    auto other = live::admit_live_read(&budget, {}, std::string("bob"));
    CHECK_FALSE(other.refused);
}
