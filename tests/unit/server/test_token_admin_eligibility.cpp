/**
 * test_token_admin_eligibility.cpp - pure decision code for whether an API token
 * may carry its single sign-on owner's administrator authority
 * (token_admin_eligibility.hpp). No database.
 */

#include "token_admin_eligibility.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <limits>
#include <string_view>

using namespace yuzu::server;
using E = TokenAdminEligibility;

namespace {

constexpr std::int64_t kDay = 86400;
constexpr std::int64_t kOrigin = 1'000'000;

struct Token {
    std::string_view kind{"human"};
    std::string_view id{"oidc:https://idp.example#sub"};
    std::string_view scope{};
    std::string_view tier{};
    std::int64_t origin{kOrigin};
    std::int64_t expires{kOrigin + 30 * kDay};
};

E judge(const Token& t, const TokenAdminPolicy& policy = {}) {
    return token_admin_eligibility(t.kind, t.id, t.scope, t.tier, t.origin, t.expires, policy);
}

} // namespace

static_assert(target_class_policy(make_token_admin_policy(-1)).unlimited);
static_assert(target_class_policy(make_token_admin_policy(30)).max_lineage_secs == 30 * 86400);
static_assert(!target_class_policy(make_token_admin_policy(30)).unlimited);
static_assert(target_class_policy(make_token_admin_policy(0)).unlimited);

TEST_CASE("token admin policy: default, days, no limit", "[token][admin][eligibility]") {
    CHECK(TokenAdminPolicy{}.max_lineage_secs == 90 * kDay);
    CHECK_FALSE(TokenAdminPolicy{}.unlimited);

    CHECK(make_token_admin_policy(30).max_lineage_secs == 30 * kDay);
    CHECK_FALSE(make_token_admin_policy(30).unlimited);
    CHECK(make_token_admin_policy(36500).max_lineage_secs == 36500 * kDay);
    CHECK(make_token_admin_policy(0).unlimited);
}

TEST_CASE("token admin policy: the sign-in freshness window is never unbounded",
          "[token][admin][eligibility]") {
    CHECK(make_token_admin_policy(30).fact_freshness_secs() == 30 * kDay);
    CHECK(make_token_admin_policy(365).fact_freshness_secs() == 365 * kDay);
    CHECK(make_token_admin_policy(0).fact_freshness_secs() == 90 * kDay);
}

TEST_CASE("token admin eligibility: a plain bounded SSO token", "[token][admin][eligibility]") {
    CHECK(judge({}) == E::kEligible);
}

TEST_CASE("token admin eligibility: lifetime boundary", "[token][admin][eligibility]") {
    CHECK(judge({.expires = kOrigin + 90 * kDay}) == E::kEligible);
    CHECK(judge({.expires = kOrigin + 90 * kDay + 1}) == E::kLifetimeTooLong);
    CHECK(judge({.expires = kOrigin + 2}, make_token_admin_policy(1)) == E::kEligible);
    CHECK(judge({.expires = kOrigin + kDay + 1}, make_token_admin_policy(1)) ==
          E::kLifetimeTooLong);
}

TEST_CASE("token admin eligibility: never-expiring needs no limit", "[token][admin][eligibility]") {
    CHECK(judge({.expires = 0}) == E::kLifetimeUnbounded);
    CHECK(judge({.expires = 0}, make_token_admin_policy(36500)) == E::kLifetimeUnbounded);
    CHECK(judge({.expires = 0}, make_token_admin_policy(0)) == E::kEligible);
    CHECK(judge({.expires = kOrigin + 40000 * kDay}, make_token_admin_policy(0)) == E::kEligible);
}

TEST_CASE("token admin eligibility: an untrusted lineage is refused under every policy",
          "[token][admin][eligibility]") {
    constexpr auto kMax = std::numeric_limits<std::int64_t>::max();
    for (const auto& policy : {TokenAdminPolicy{}, make_token_admin_policy(0),
                               make_token_admin_policy(36500), TokenAdminPolicy{kMax, false}}) {
        CHECK(judge({.expires = kOrigin}, policy) == E::kLifetimeInvalid);
        CHECK(judge({.expires = kOrigin - 1}, policy) == E::kLifetimeInvalid);
        CHECK(judge({.expires = -1}, policy) == E::kLifetimeInvalid);
        CHECK(judge({.origin = 0}, policy) == E::kLifetimeInvalid);
        CHECK(judge({.origin = -1}, policy) == E::kLifetimeInvalid);
    }
}

TEST_CASE("token admin eligibility: a negative day count admits nothing",
          "[token][admin][eligibility]") {
    const auto policy = make_token_admin_policy(-1);
    CHECK_FALSE(policy.unlimited);
    CHECK(judge({.expires = kOrigin + 1}, policy) == E::kLifetimeTooLong);
    CHECK(judge({.expires = 0}, policy) == E::kLifetimeUnbounded);
    CHECK(policy.fact_freshness_secs() == 0);
}

TEST_CASE("token admin eligibility: only a human principal", "[token][admin][eligibility]") {
    CHECK(judge({.kind = "engine"}) == E::kNotHuman);
    CHECK(judge({.kind = "Human"}) == E::kNotHuman);
    CHECK(judge({.kind = ""}) == E::kNotHuman);
}

TEST_CASE("token admin eligibility: only the exact oidc prefix", "[token][admin][eligibility]") {
    for (const std::string_view id :
         {"OIDC:https://idp.example#sub", "Oidc:x#y", "saml:idp#sub", "engine:x", "alice", "oidc",
          "oidc:", "", " oidc:x#y"}) {
        CAPTURE(id);
        CHECK(judge({.id = id}) == E::kNotSso);
    }
}

TEST_CASE("token admin eligibility: a scoped or tiered token is refused",
          "[token][admin][eligibility]") {
    CHECK(judge({.scope = "payments"}) == E::kServiceScoped);
    for (const std::string_view tier : {"readonly", "operator", "supervised", "unknown"}) {
        CAPTURE(tier);
        CHECK(judge({.tier = tier}) == E::kMcpTier);
    }
    // No lifetime limit does not lift either refusal.
    CHECK(judge({.scope = "payments"}, make_token_admin_policy(0)) == E::kServiceScoped);
    CHECK(judge({.tier = "readonly"}, make_token_admin_policy(0)) == E::kMcpTier);
}
