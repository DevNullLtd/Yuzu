/**
 * test_policy_restricted_verdict.cpp (#9402): the restricted-row predicate, the fixed check-result
 * token and the authoring decision for a policy check on a Forensics-tier action.
 *
 * Pure: no store, no Postgres. The set is the REAL catalogue-derived one, so the cases move with
 * the catalogue.
 */

#include "instruction_authority.hpp"
#include "policy_restricted_verdict.hpp"
#include "test_forensics_tier_fixture.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <expected>
#include <functional>
#include <string>
#include <unordered_set>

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

namespace {

using Resolve = std::function<ForensicsVisibility()>;

/// A resolver that answers `answer` and counts its calls.
Resolve resolver(ForensicsVisibility answer, int& calls) {
    return [answer = std::move(answer), &calls]() -> ForensicsVisibility {
        ++calls;
        return answer;
    };
}

const ForensicsVisibility kGlobal{std::nullopt};
const ForensicsVisibility kDenied{authz::deny_all()};
const ForensicsVisibility kSubset{authz::VisibleSet{std::unordered_set<std::string>{"agentA"}}};

void check_forensics_read_refusal(const std::optional<InstructionAuthority>& r) {
    REQUIRE(r.has_value());
    CHECK_FALSE(r->ok);
    CHECK(r->status == 403);
    CHECK(r->denial_reason == kForensicsReadRequiredReason);
    CHECK(r->plugin.empty());
    CHECK(r->action.empty());
    CHECK(r->message.find("Forensics:Read") != std::string::npos);
}

void check_unavailable_refusal(const std::optional<InstructionAuthority>& r) {
    REQUIRE(r.has_value());
    CHECK_FALSE(r->ok);
    CHECK(r->status == 503);
    CHECK(r->denial_reason.empty());
    CHECK(r->plugin.empty());
    CHECK(r->action.empty());
}

} // namespace

TEST_CASE("restricted_verdict_refusal: an ordinary plugin is allowed and the resolver is never called",
          "[policy][restricted_verdict]") {
    int calls = 0;
    CHECK_FALSE(restricted_verdict_refusal(&forensics_plugin_set(), kOrdinaryPlugin, "run",
                                           resolver(kDenied, calls)));
    CHECK(calls == 0);
}

TEST_CASE("restricted_verdict_refusal: the global grant is allowed on a Forensics-tier plugin",
          "[policy][restricted_verdict]") {
    int calls = 0;
    CHECK_FALSE(restricted_verdict_refusal(&forensics_plugin_set(), "certificates", "discover",
                                           resolver(kGlobal, calls)));
    CHECK(calls == 1);
}

TEST_CASE("restricted_verdict_refusal: any present answer is a 403, there is no scoped tier",
          "[policy][restricted_verdict]") {
    int calls = 0;
    check_forensics_read_refusal(restricted_verdict_refusal(&forensics_plugin_set(), "certificates",
                                                            "discover", resolver(kDenied, calls)));
    check_forensics_read_refusal(restricted_verdict_refusal(&forensics_plugin_set(), "certificates",
                                                            "discover", resolver(kSubset, calls)));
}

TEST_CASE("restricted_verdict_refusal: an unanswered resolver is a 503, never allowed",
          "[policy][restricted_verdict]") {
    int calls = 0;
    for (const auto why : kForensicsUnknownReasons)
        check_unavailable_refusal(restricted_verdict_refusal(
            &forensics_plugin_set(), "certificates", "discover",
            resolver(ForensicsVisibility{std::unexpected(why)}, calls)));
    check_unavailable_refusal(
        restricted_verdict_refusal(&forensics_plugin_set(), "certificates", "discover", Resolve{}));
}

TEST_CASE("restricted_verdict_refusal: an unwired set is a 503", "[policy][restricted_verdict]") {
    int calls = 0;
    check_unavailable_refusal(
        restricted_verdict_refusal(nullptr, kOrdinaryPlugin, "run", resolver(kGlobal, calls)));
    CHECK(calls == 0);
}

TEST_CASE("restricted_binding_refusal: an empty or non-object snapshot is allowed and asks nothing",
          "[policy][restricted_verdict]") {
    int calls = 0;
    for (const char* snapshot : {"", "[]", "not json", "\"text\"", "null"})
        CHECK_FALSE(restricted_binding_refusal(&forensics_plugin_set(), snapshot, resolver(kDenied, calls)));
    CHECK(calls == 0);
}

TEST_CASE("restricted_binding_refusal: ordinary pairs are allowed and ask nothing",
          "[policy][restricted_verdict]") {
    int calls = 0;
    CHECK_FALSE(restricted_binding_refusal(
        &forensics_plugin_set(),
        R"({"a":{"plugin":"shellexec","action":"run"},"b":{"plugin":"echo","action":"status"}})",
        resolver(kDenied, calls)));
    CHECK(calls == 0);
}

TEST_CASE("restricted_binding_refusal: a Forensics-tier pair in any position decides",
          "[policy][restricted_verdict]") {
    int calls = 0;
    // The check, the fix and the post-check are three entries of one snapshot.
    for (const char* position : {"check", "fix", "post"}) {
        nlohmann::json snap = {{"check", {{"plugin", "shellexec"}, {"action", "run"}}},
                               {"fix", {{"plugin", "shellexec"}, {"action", "run"}}},
                               {"post", {{"plugin", "shellexec"}, {"action", "run"}}}};
        snap[position] = {{"plugin", "certificates"}, {"action", "discover"}};
        const auto text = snap.dump();
        check_forensics_read_refusal(
            restricted_binding_refusal(&forensics_plugin_set(), text, resolver(kDenied, calls)));
        CHECK_FALSE(restricted_binding_refusal(&forensics_plugin_set(), text, resolver(kGlobal, calls)));
        check_unavailable_refusal(restricted_binding_refusal(
            &forensics_plugin_set(), text,
            resolver(ForensicsVisibility{std::unexpected(ForensicsUnknown::RbacUnavailable)}, calls)));
    }
}

TEST_CASE("restricted_binding_refusal: an entry with no string plugin counts as restricted",
          "[policy][restricted_verdict]") {
    int calls = 0;
    check_forensics_read_refusal(restricted_binding_refusal(
        &forensics_plugin_set(), R"({"a":{"action":"run"}})", resolver(kDenied, calls)));
    check_forensics_read_refusal(restricted_binding_refusal(
        &forensics_plugin_set(), R"({"a":{"plugin":7,"action":"run"}})", resolver(kDenied, calls)));
}

TEST_CASE("restricted_binding_refusal: an unwired set with a snapshot is a 503",
          "[policy][restricted_verdict]") {
    int calls = 0;
    check_unavailable_refusal(restricted_binding_refusal(
        nullptr, R"({"a":{"plugin":"shellexec","action":"run"}})", resolver(kGlobal, calls)));
}
