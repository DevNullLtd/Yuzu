/**
 * test_token_lifetime_policy.cpp - pure decision code for the API-token lineage lifetime
 * (token_lifetime_policy.hpp). No database.
 */

#include "api_token_store.hpp"
#include "token_lifetime_policy.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <limits>

using namespace yuzu::server::token_lifetime;
using Kind = Lineage::Kind;

namespace {
constexpr std::int64_t kDay = 86400;
}

TEST_CASE("lineage_lifetime: bounded, unbounded, invalid", "[token][issuance][lifetime]") {
    auto b = lineage_lifetime(1000, 1000 + 90 * kDay);
    CHECK(b.kind == Kind::kBounded);
    CHECK(b.secs == 90 * kDay);

    CHECK(lineage_lifetime(1000, 0).kind == Kind::kUnbounded);
    CHECK(lineage_lifetime(0, 0).kind == Kind::kUnbounded); // never-expires needs no origin

    CHECK(lineage_lifetime(1000, 1000).kind == Kind::kInvalid);   // not strictly after the origin
    CHECK(lineage_lifetime(1000, 999).kind == Kind::kInvalid);    // before the origin
    CHECK(lineage_lifetime(0, 5000).kind == Kind::kInvalid);      // bounded expiry, no origin
    CHECK(lineage_lifetime(-1, 5000).kind == Kind::kInvalid);
    CHECK(lineage_lifetime(1000, -5).kind == Kind::kInvalid);     // negative expiry
}

TEST_CASE("lineage_lifetime is overflow safe at the int64 extremes", "[token][issuance][lifetime]") {
    constexpr auto kMax = std::numeric_limits<std::int64_t>::max();
    auto b = lineage_lifetime(1, kMax);
    CHECK(b.kind == Kind::kBounded);
    CHECK(b.secs == kMax - 1);
    CHECK(lineage_lifetime(kMax, kMax).kind == Kind::kInvalid);
    CHECK(lineage_lifetime(kMax - 1, kMax).secs == 1);
}

TEST_CASE("lifetime_not_longer: the comparison table", "[token][issuance][lifetime]") {
    const auto d30 = lineage_lifetime(1000, 1000 + 30 * kDay);
    const auto d90 = lineage_lifetime(1000, 1000 + 90 * kDay);
    const auto inf = lineage_lifetime(1000, 0);
    const auto bad = lineage_lifetime(1000, 999);

    CHECK(lifetime_not_longer(d30, d90));
    CHECK(lifetime_not_longer(d30, d30)); // equal passes
    CHECK_FALSE(lifetime_not_longer(d90, d30));
    CHECK(lifetime_not_longer(d90, inf));
    CHECK(lifetime_not_longer(inf, inf));
    CHECK_FALSE(lifetime_not_longer(inf, d90));
    // A corrupt operand is never "not longer", on either side.
    CHECK_FALSE(lifetime_not_longer(bad, d90));
    CHECK_FALSE(lifetime_not_longer(d30, bad));
    CHECK_FALSE(lifetime_not_longer(bad, bad));
    CHECK_FALSE(lifetime_not_longer(bad, inf));
}

TEST_CASE("lifetime_within: only a bounded lineage can be within a limit",
          "[token][issuance][lifetime]") {
    const auto d90 = lineage_lifetime(1000, 1000 + 90 * kDay);
    CHECK(lifetime_within(d90, 90 * kDay)); // equal passes
    CHECK_FALSE(lifetime_within(d90, 90 * kDay - 1));
    CHECK(lifetime_within(d90, 90 * kDay + 1));
    CHECK_FALSE(lifetime_within(d90, 0));
    constexpr auto kMax = std::numeric_limits<std::int64_t>::max();
    CHECK_FALSE(lifetime_within(lineage_lifetime(1000, 0), kMax));   // unbounded
    CHECK_FALSE(lifetime_within(lineage_lifetime(1000, 999), kMax)); // invalid
}

TEST_CASE("ApiToken::lifetime_origin falls back to created_at", "[token][issuance][lifetime]") {
    yuzu::server::ApiToken t;
    t.created_at = 4000;
    CHECK(t.lifetime_origin() == 4000);
    t.lifetime_origin_at = 1000;
    CHECK(t.lifetime_origin() == 1000);
    t.lifetime_origin_at = 0;
    CHECK(t.lifetime_origin() == 4000);
}

TEST_CASE("a 365-day token rotated on day 300 keeps a 365-day lineage; created_at alone would not",
          "[token][issuance][lifetime]") {
    const std::int64_t granted = 1'000'000;
    const std::int64_t expires = granted + 365 * kDay;
    const std::int64_t rotated_at = granted + 300 * kDay; // the successor's created_at
    CHECK(lineage_lifetime(granted, expires).secs == 365 * kDay);
    CHECK(lineage_lifetime(rotated_at, expires).secs == 65 * kDay); // the defect this field closes
}
