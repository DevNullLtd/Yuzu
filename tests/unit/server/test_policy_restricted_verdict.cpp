/**
 * test_policy_restricted_verdict.cpp (#9402): the restricted-row predicate, the fixed check-result
 * token and the authoring decision for a policy check on a Forensics-tier action.
 *
 * Pure: no store, no Postgres. The set is the REAL catalogue-derived one, so the cases move with
 * the catalogue.
 */

#include "policy_restricted_verdict.hpp"
#include "test_forensics_tier_fixture.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <string>

using namespace yuzu::server;
using yuzu::server::test::forensics_plugin_set;
using yuzu::server::test::kForensicsPlugin;
using yuzu::server::test::kOrdinaryPlugin;

TEST_CASE("kRestrictedCheckResult is one JSON object with the single key reason",
          "[policy][restricted_verdict]") {
    const auto j = nlohmann::json::parse(kRestrictedCheckResult);
    REQUIRE(j.is_object());
    REQUIRE(j.size() == 1);
    CHECK(j.at("reason").get<std::string>() == "restricted_answer");
}

TEST_CASE("stored_row_is_restricted: Forensics-tier plugins in any ASCII case",
          "[policy][restricted_verdict]") {
    const auto& set = forensics_plugin_set();
    for (const char* plugin : {"certificates", "Certificates", "interaction", kForensicsPlugin})
        CHECK(stored_row_is_restricted(&set, plugin));
}

TEST_CASE("stored_row_is_restricted: ~unverified provenance and an empty plugin are restricted",
          "[policy][restricted_verdict]") {
    const auto& set = forensics_plugin_set();
    CHECK(stored_row_is_restricted(&set, "~unverified"));
    CHECK(stored_row_is_restricted(&set, ""));
}

TEST_CASE("stored_row_is_restricted: an unwired set restricts every row", "[policy][restricted_verdict]") {
    CHECK(stored_row_is_restricted(nullptr, kOrdinaryPlugin));
    CHECK(stored_row_is_restricted(nullptr, kForensicsPlugin));
}

TEST_CASE("stored_row_is_restricted: an ordinary plugin is not restricted", "[policy][restricted_verdict]") {
    CHECK_FALSE(stored_row_is_restricted(&forensics_plugin_set(), kOrdinaryPlugin));
}
