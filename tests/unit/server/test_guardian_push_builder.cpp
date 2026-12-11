/**
 * test_guardian_push_builder.cpp — Unit tests for the per-agent Guardian push
 * builder (M4 + M7 / #1209).
 *
 * The push fan-out lambda in server.cpp had zero unit coverage; its rule
 * filtering (OS target + per-agent scope) and the spec_json → proto marshal were
 * exercised only by manual Windows UAT. This pins both via the pure helper the
 * lambda now delegates to, with no live AgentRegistry or gRPC stream.
 */

#include "guardian_push_builder.hpp"
#include "guardian_push_intent.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <nlohmann/json.hpp>

#include <chrono>
#include <functional>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;

namespace {

GuaranteedStateRuleRow row(std::string id, std::string os, std::string scope,
                           bool enabled = true) {
    GuaranteedStateRuleRow r;
    r.rule_id = id;
    r.name = std::move(id);
    r.enabled = enabled;
    r.enforcement_mode = "enforce";
    r.os_target = std::move(os);
    r.scope_expr = std::move(scope);
    r.spec_json =
        R"({"spark":{"type":"registry-change","params":{"hive":"HKLM"}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"value_name":"Start","expected":"4"}},)"
        R"("remediation":{"type":"alert-only"}})";
    return r;
}

std::vector<std::string> rule_ids(const ::yuzu::guardian::v1::GuaranteedStatePush& push) {
    std::vector<std::string> ids;
    for (const auto& r : push.rules())
        ids.push_back(r.rule_id());
    return ids;
}

const auto always_in_scope = [](const std::string&) { return true; };
const auto never_in_scope = [](const std::string&) { return false; };

} // namespace

TEST_CASE("guardian::os_target_matches", "[guardian_push_builder]") {
    CHECK(guardian::os_target_matches("", "windows"));        // empty target = all OSes
    CHECK(guardian::os_target_matches("windows", "windows"));
    CHECK(guardian::os_target_matches("WINDOWS", "windows"));  // case-insensitive
    CHECK_FALSE(guardian::os_target_matches("windows", "linux"));
    // The agent reports kAgentOs "darwin"; rule os_target authors "macos" — they
    // normalize to the same token so a macOS rule reaches a Darwin agent (#1209).
    CHECK(guardian::os_target_matches("macos", "darwin"));
    // Exact-token, NOT substring: a short/ambiguous target must not cross-match
    // (the old substring match made "win" hit "darwin"). #1209 regression guard.
    CHECK_FALSE(guardian::os_target_matches("win", "darwin"));
    CHECK_FALSE(guardian::os_target_matches("linux", "linuxmint"));
    // Unknown agent OS fails OPEN (send it, agent decides) — never silently drop a
    // guard for an agent whose session has no os. Regression guard for #1209/H1-M4.
    CHECK(guardian::os_target_matches("linux", ""));
}

TEST_CASE("build_agent_push: filters by enabled / OS / scope", "[guardian_push_builder]") {
    std::vector<GuaranteedStateRuleRow> rules = {
        row("win-on", "windows", "tag:a"),
        row("lin-on", "linux", "tag:a"),                 // wrong OS for a windows agent
        row("win-off", "windows", "tag:a", /*enabled=*/false),
        row("all-os", "", "tag:a"),                      // os_target "" = all
    };

    auto push = guardian::build_agent_push(rules, "windows", always_in_scope,
                                           /*full_sync=*/true, /*generation=*/7);

    CHECK(push.full_sync());
    CHECK(push.policy_generation() == 7);
    // Only the enabled rules that target this agent's OS survive.
    CHECK(rule_ids(push) == std::vector<std::string>{"win-on", "all-os"});
}

TEST_CASE("build_agent_push: empty scope_expr is fleet-wide, never consults the oracle",
          "[guardian_push_builder]") {
    std::vector<GuaranteedStateRuleRow> rules = {
        row("scoped", "windows", "tag:a"),  // oracle says no
        row("fleet", "windows", ""),        // empty scope → always included
    };
    // never_in_scope rejects every scope_expr; only the empty-scope rule passes.
    auto push = guardian::build_agent_push(rules, "windows", never_in_scope,
                                           /*full_sync=*/false, /*generation=*/1);
    CHECK_FALSE(push.full_sync());
    CHECK(rule_ids(push) == std::vector<std::string>{"fleet"});
}

// #8952 G8-ch-1: the one serialization seam refuses an over-limit push whole.
TEST_CASE("serialize_push_bounded: a push over the limit is refused whole and counted; at the "
          "limit it is the full message",
          "[guardian_push_builder][sg5]") {
    yuzu::MetricsRegistry metrics;
    auto push = guardian::build_agent_push({row("r1", "windows", ""), row("r2", "windows", "")},
                                           "windows", always_in_scope, /*full_sync=*/true, 5);
    REQUIRE(push.rules_size() == 2);
    const std::size_t size = push.ByteSizeLong();
    REQUIRE(size > 0);

    auto at_limit = guardian::serialize_push_bounded(push, size, &metrics);
    REQUIRE(at_limit.has_value());
    CHECK(at_limit->size() == size);
    ::yuzu::guardian::v1::GuaranteedStatePush parsed;
    REQUIRE(parsed.ParseFromString(*at_limit));
    CHECK(parsed.rules_size() == 2);  // every rule, never a truncated list
    CHECK(parsed.full_sync());
    CHECK(metrics.counter("yuzu_guardian_push_refused_total", {{"reason", "too_large"}}).value() ==
          0.0);

    auto over = guardian::serialize_push_bounded(push, size - 1, &metrics);
    CHECK_FALSE(over.has_value());
    CHECK(metrics.counter("yuzu_guardian_push_refused_total", {{"reason", "too_large"}}).value() ==
          1.0);
    // Every call observed the real size, refused or not.
    CHECK(metrics.histogram("yuzu_guardian_push_bytes").snapshot().count == 2);

    // A null registry is allowed and changes nothing about the answer.
    CHECK(guardian::serialize_push_bounded(push, size, nullptr).has_value());
    CHECK_FALSE(guardian::serialize_push_bounded(push, size - 1, nullptr).has_value());
}

TEST_CASE("build_agent_push: spec_json round-trips into typed proto blocks",
          "[guardian_push_builder]") {
    auto push = guardian::build_agent_push({row("r", "windows", "tag:a")}, "windows",
                                           always_in_scope, true, 1);
    REQUIRE(push.rules_size() == 1);
    const auto& pr = push.rules(0);
    CHECK(pr.rule_id() == "r");
    CHECK(pr.enabled());
    CHECK(pr.enforcement_mode() == "enforce");
    CHECK(pr.spark().type() == "registry-change");
    REQUIRE(pr.spark().params().contains("hive"));
    CHECK(pr.spark().params().at("hive") == "HKLM");
    CHECK(pr.assertion().type() == "registry-value-equals");
    CHECK(pr.assertion().params().at("expected") == "4");
    CHECK(pr.remediation().type() == "alert-only");
}

TEST_CASE("build_agent_push: a service guard reaches an agent ONLY via a deployed Baseline",
          "[guardian_push_builder][service][baseline]") {
    // Post-#1281 delivery model: a Guard reaches an agent only as a member of a
    // *deployed* Baseline, and filter_deployed_members is that gate. A standalone
    // service guard pushed with no deployed Baseline silently never armed — caught in
    // Windows UAT, not by the per-type unit tests. This pins a service guard end-to-end
    // through the deployed-member gate AND the spec_json -> proto marshal.
    GuaranteedStateRuleRow svc;
    svc.rule_id = "svc-spooler";
    svc.name = "Spooler running";
    svc.enabled = true;
    svc.enforcement_mode = "enforce";
    svc.os_target = "windows";
    svc.scope_expr = "";
    svc.version = 1;
    svc.spec_json =
        R"({"spark":{"type":"service-status-change","params":{}},)"
        R"("assertion":{"type":"service-running","params":{"service_name":"Spooler"}},)"
        R"("remediation":{"type":"enforce","params":{}}})";
    const std::vector<GuaranteedStateRuleRow> all{svc};

    SECTION("NOT in any deployed Baseline -> full-sync push carries zero rules (disarm)") {
        // Nothing deployed = nothing enforced, but the push is still a *valid*
        // full_sync teardown: the agent must receive full_sync=true + the current
        // generation so it disarms any previously-armed copy of this guard, rather
        // than the header being dropped. The bare empty-filter / empty-input cases
        // are covered by the filter_deployed_members TEST_CASE; what THIS pins is
        // that the push header survives an empty deployed member set.
        auto deployed = guardian::filter_deployed_members(all, /*deployed_rule_ids=*/{});
        CHECK(deployed.empty());
        auto push = guardian::build_agent_push(deployed, "windows", always_in_scope,
                                               /*full_sync=*/true, /*generation=*/9);
        CHECK(push.full_sync());
        CHECK(push.policy_generation() == 9);
        CHECK(push.rules_size() == 0);
    }
    SECTION("member of a deployed Baseline -> included, service spark/assertion intact") {
        auto deployed = guardian::filter_deployed_members(all, {"svc-spooler"});
        REQUIRE(deployed.size() == 1);
        auto push = guardian::build_agent_push(deployed, "windows", always_in_scope, true, 1);
        REQUIRE(push.rules_size() == 1);
        const auto& pr = push.rules(0);
        CHECK(pr.rule_id() == "svc-spooler");
        CHECK(pr.spark().type() == "service-status-change");
        CHECK(pr.assertion().type() == "service-running");
        REQUIRE(pr.assertion().params().contains("service_name"));
        CHECK(pr.assertion().params().at("service_name") == "Spooler");
        CHECK(pr.remediation().type() == "enforce");
        CHECK(pr.enforcement_mode() == "enforce");
    }
    SECTION("member with malformed spec_json -> header-only, never silently dropped") {
        // A truncated/corrupt spec_json (partial write, hand-authored JSON typo) must
        // not make the rule vanish from the push: the agent still needs rule_id +
        // enforcement_mode to reconcile, and an unparseable spec yields a no-op
        // header-only guard the operator can still SEE, rather than a silent
        // disappearance. parse(allow_exceptions=false) returns a discarded value, so
        // !is_object() short-circuits AFTER the header is set — same posture as the
        // empty-spec legacy row. (dangerous_enforce_in_spec also no-ops on malformed
        // JSON, so the enforce mode is NOT spuriously downgraded.)
        GuaranteedStateRuleRow bad = svc;
        bad.spec_json = R"({"spark":{"type":"service-status-change")";  // truncated mid-object
        auto deployed = guardian::filter_deployed_members({bad}, {"svc-spooler"});
        REQUIRE(deployed.size() == 1);
        auto push = guardian::build_agent_push(deployed, "windows", always_in_scope, true, 1);
        REQUIRE(push.rules_size() == 1);
        const auto& pr = push.rules(0);
        CHECK(pr.rule_id() == "svc-spooler");
        CHECK(pr.enforcement_mode() == "enforce");   // header intact, not dropped
        CHECK(pr.spark().type().empty());            // malformed spec → no typed blocks
        CHECK(pr.assertion().type().empty());
    }
    SECTION("well-formed object with a non-string block 'type' -> no throw, inert type (#1946)") {
        // Distinct from the truncated case above: this spec_json PARSES as an object
        // (so fill_block runs) but carries a non-string "type". derive_rule_spec
        // type-checks spark.type/assertion.type before persistence but NOT
        // remediation.type, so a rule authored via REST create with
        // remediation.type as a number/array/object persists and reaches here. A
        // present-non-string type used to throw json::type_error.302 out of
        // fill_block -> escape build_agent_push -> HTTP 500 on every push fan-out
        // (fleet-wide guardian-convergence DoS). It must now marshal to an inert
        // empty type, header intact, never throw.
        GuaranteedStateRuleRow poisoned = svc;
        poisoned.spec_json =
            R"({"spark":{"type":"service-status-change","params":{}},)"
            R"("assertion":{"type":"service-running","params":{"service_name":"Spooler"}},)"
            R"("remediation":{"type":5,"params":{}}})";
        auto deployed = guardian::filter_deployed_members({poisoned}, {"svc-spooler"});
        REQUIRE(deployed.size() == 1);
        // The load-bearing assertion is simply that this call returns without
        // throwing — pre-fix it aborted with type_error.302.
        auto push = guardian::build_agent_push(deployed, "windows", always_in_scope, true, 1);
        REQUIRE(push.rules_size() == 1);
        const auto& pr = push.rules(0);
        CHECK(pr.rule_id() == "svc-spooler");
        CHECK(pr.enforcement_mode() == "enforce");            // header intact
        CHECK(pr.spark().type() == "service-status-change");  // well-typed blocks still marshal
        CHECK(pr.assertion().type() == "service-running");
        CHECK(pr.remediation().type().empty());               // non-string type → inert empty
    }
}

TEST_CASE("build_agent_push: legacy rule with empty spec_json is header-only",
          "[guardian_push_builder]") {
    GuaranteedStateRuleRow legacy;
    legacy.rule_id = "leg";
    legacy.name = "leg";
    legacy.enabled = true;
    legacy.enforcement_mode = "audit";
    legacy.os_target = "";
    legacy.scope_expr = "";
    legacy.spec_json = "";  // pre-migration row — not agent-enforceable

    auto push = guardian::build_agent_push({legacy}, "windows", always_in_scope, true, 1);
    REQUIRE(push.rules_size() == 1);
    CHECK(push.rules(0).rule_id() == "leg");
    CHECK(push.rules(0).enforcement_mode() == "audit");
    CHECK(push.rules(0).spark().type().empty());        // no spec blocks filled
    CHECK(push.rules(0).assertion().type().empty());
}

TEST_CASE("guardian::filter_deployed_members — the Baseline gate", "[guardian_push_builder]") {
    const std::vector<GuaranteedStateRuleRow> rules{
        row("a", "windows", ""), row("b", "windows", ""), row("c", "linux", "")};

    SECTION("keeps only rules whose id is a deployed-baseline member, order preserved") {
        auto out = guardian::filter_deployed_members(rules, {"c", "a"});
        REQUIRE(out.size() == 2);
        CHECK(out[0].rule_id == "a");   // input order, not set order
        CHECK(out[1].rule_id == "c");
    }
    SECTION("empty deployed set yields nothing — nothing deployed = nothing enforced") {
        CHECK(guardian::filter_deployed_members(rules, {}).empty());
    }
    SECTION("ids with no matching rule are ignored") {
        auto out = guardian::filter_deployed_members(rules, {"a", "ghost"});
        REQUIRE(out.size() == 1);
        CHECK(out[0].rule_id == "a");
    }
}

TEST_CASE("build_agent_push: enforce on a denylisted key is downgraded to audit (H1 backstop)",
          "[guardian_push_builder][denylist][h1]") {
    // A rule can reach enforce mode via the dashboard toggle / metadata-only
    // update without re-running the create-time validator; the push boundary is
    // the chokepoint that must neutralise a denylisted enforce-write regardless of
    // how it got into the store. Downgrade-to-audit preserves detection.
    GuaranteedStateRuleRow danger;
    danger.rule_id = "danger";
    danger.name = "danger";
    danger.enabled = true;
    danger.enforcement_mode = "enforce";
    danger.spec_json =
        R"({"spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM",)"
        R"("key":"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",)"
        R"("value_name":"Evil","value_type":"REG_SZ","expected":"C:\\x.exe"}},)"
        R"("remediation":{"type":"enforce"}})";

    GuaranteedStateRuleRow safe;
    safe.rule_id = "safe";
    safe.name = "safe";
    safe.enabled = true;
    safe.enforcement_mode = "enforce";
    safe.spec_json =
        R"({"spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM",)"
        R"("key":"SOFTWARE\\YuzuTest\\Flag","value_name":"X","value_type":"REG_SZ","expected":"1"}},)"
        R"("remediation":{"type":"enforce"}})";

    auto push = guardian::build_agent_push({danger, safe}, "windows", always_in_scope, true, 1);
    std::string danger_mode, safe_mode;
    for (const auto& r : push.rules()) {
        if (r.rule_id() == "danger")
            danger_mode = r.enforcement_mode();
        if (r.rule_id() == "safe")
            safe_mode = r.enforcement_mode();
    }
    CHECK(danger_mode == "audit");  // downgraded — guard still detects, never writes
    CHECK(safe_mode == "enforce");  // benign key keeps enforce
    // The assertion is still marshalled (detection preserved), just not enforced.
    for (const auto& r : push.rules())
        if (r.rule_id() == "danger")
            CHECK(r.assertion().type() == "registry-value-equals");
}

// json-dump-depth-guard fix: build_agent_push is the SOLE function both
// server.cpp:5224 (heartbeat reconcile) and server.cpp:17635 (baseline
// deploy/toggle push fan-out) delegate to for the rule-filtering + spec_json
// -> proto marshal (that split is exactly M7's point, see the file header) -
// neither call site does any further per-rule processing on the result, so
// pinning behaviour here covers both consumer paths with no live server/DB.
// NOTE: this TEST_CASE originates the literal rule_id "poisoned", also
// reused by the later "a repeated attempt against the same poisoned row..."
// TEST_CASE in this file - harmless today since neither asserts on log
// cadence for it, but a future test asserting should_log()/log-line
// behavior for either must pick a distinct rule_id or account for the
// shared g_exclusion_sampler.
TEST_CASE("build_agent_push: a rule nested past the depth guard is excluded; "
          "other rules in the same batch still push normally",
          "[guardian_push_builder][security][depth]") {
    // A raw string, never materialised as a live nlohmann::json object at this
    // depth. kMcpMaxJsonDepth is 32; the 40-deep array below is comfortably
    // past it and still trivially safe to construct/dump directly in this test
    // process, orders of magnitude short of the ~100,000-level depth that
    // actually SIGSEGVs the real fill_block() dump() call this guard exists to
    // prevent.
    GuaranteedStateRuleRow poisoned = row("poisoned", "windows", "");
    poisoned.spec_json =
        R"({"spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM","nested":)" +
        std::string(40, '[') + std::string(40, ']') +
        R"(}},"remediation":{"type":"alert-only"}})";

    GuaranteedStateRuleRow healthy = row("healthy", "windows", "");

    auto push = guardian::build_agent_push({poisoned, healthy}, "windows", always_in_scope,
                                           /*full_sync=*/true, /*generation=*/3);

    // The poisoned rule is excluded ENTIRELY (not even a header-only entry)
    // while the healthy rule still gets its full push treatment.
    CHECK(rule_ids(push) == std::vector<std::string>{"healthy"});
    REQUIRE(push.rules_size() == 1);
    const auto& pr = push.rules(0);
    CHECK(pr.rule_id() == "healthy");
    CHECK(pr.spark().type() == "registry-change");
    CHECK(pr.assertion().type() == "registry-value-equals");
    CHECK(pr.remediation().type() == "alert-only");
}

TEST_CASE("build_agent_push: excluding a poisoned rule increments "
          "yuzu_guardian_push_rule_excluded_total{reason=depth_exceeded}",
          "[guardian_push_builder][security][depth][observability]") {
    // Governance Gate 4/6 finding: a poisoned rule's exclusion previously had
    // no fleet-wide signal beyond an unrated log line - this is the metric
    // that closes that gap. `metrics` is a nullable trailing param
    // (unchanged callers/tests keep compiling) so this test opts in
    // explicitly.
    yuzu::MetricsRegistry metrics;
    GuaranteedStateRuleRow poisoned = row("poisoned2", "windows", "");
    poisoned.spec_json =
        R"({"spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM","nested":)" +
        std::string(40, '[') + std::string(40, ']') +
        R"(}},"remediation":{"type":"alert-only"}})";
    GuaranteedStateRuleRow healthy = row("healthy2", "windows", "");

    CHECK(metrics
              .counter("yuzu_guardian_push_rule_excluded_total", {{"reason", "depth_exceeded"}})
              .value() == 0.0);

    auto push = guardian::build_agent_push({poisoned, healthy}, "windows", always_in_scope,
                                           /*full_sync=*/true, /*generation=*/3, &metrics);

    CHECK(rule_ids(push) == std::vector<std::string>{"healthy2"});
    CHECK(metrics
              .counter("yuzu_guardian_push_rule_excluded_total", {{"reason", "depth_exceeded"}})
              .value() == 1.0);
}

TEST_CASE("build_agent_push: a repeated attempt against the same poisoned row "
          "behaves identically each time, no crash, no growth",
          "[guardian_push_builder][security][depth]") {
    // Models a second (and third) heartbeat/tick reconciling the SAME stored
    // rule: the poisoned row persists in the store (this fix does not heal or
    // rewrite it, see guardian_push_builder.hpp), so every subsequent push
    // must re-derive the same exclusion result and not crash. build_agent_push
    // itself carries no per-call state (its rule filtering/marshal is pure);
    // the only state that survives across calls is the process-wide, bounded
    // (kCapacity-many rule_ids) RuleExclusionSampler used to pace the
    // exclusion log line, which does not affect this test's assertions.
    // NOTE: this TEST_CASE reuses the literal rule_id "poisoned", also used
    // by the earlier "a rule nested past the depth guard is excluded" case in
    // this file - harmless today since neither asserts on log cadence for it,
    // but a future test asserting should_log()/log-line behavior for either
    // must pick a distinct rule_id or account for the shared g_exclusion_sampler.
    GuaranteedStateRuleRow poisoned = row("poisoned", "windows", "");
    poisoned.spec_json =
        R"({"spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM","nested":)" +
        std::string(40, '[') + std::string(40, ']') +
        R"(}},"remediation":{"type":"alert-only"}})";
    GuaranteedStateRuleRow healthy = row("healthy", "windows", "");
    const std::vector<GuaranteedStateRuleRow> rules{poisoned, healthy};

    for (int attempt = 0; attempt < 3; ++attempt) {
        INFO("attempt " << attempt);
        auto push = guardian::build_agent_push(rules, "windows", always_in_scope,
                                               /*full_sync=*/true,
                                               /*generation=*/static_cast<std::uint64_t>(attempt));
        CHECK(rule_ids(push) == std::vector<std::string>{"healthy"});
        REQUIRE(push.rules_size() == 1);
        CHECK(push.rules(0).rule_id() == "healthy");
    }
}

TEST_CASE("guardian_guard_supported_on_platform — type-aware support matrix; unknown is open",
          "[guardian_push_builder][platform]") {
    using guardian::guardian_guard_supported_on_platform;
    // registry-change / file-change: Windows only (RegistryGuard/FileGuard::
    // start() are no-ops on macOS+Linux) — unaffected by #4252's fix.
    CHECK(guardian_guard_supported_on_platform("windows", "registry-change"));
    CHECK(guardian_guard_supported_on_platform("Windows", "registry-change"));  // normalize_os lower-cases
    CHECK_FALSE(guardian_guard_supported_on_platform("darwin", "registry-change"));
    CHECK_FALSE(guardian_guard_supported_on_platform("macos", "registry-change"));  // author/alias token too
    CHECK_FALSE(guardian_guard_supported_on_platform("linux", "registry-change"));
    CHECK(guardian_guard_supported_on_platform("windows", "file-change"));
    CHECK_FALSE(guardian_guard_supported_on_platform("linux", "file-change"));
    CHECK_FALSE(guardian_guard_supported_on_platform("macos", "file-change"));

    // service-status-change: Windows AND Linux (SystemdServiceGuard arms,
    // observe-only) — NOT macOS. This is #4252's fix: Linux was wrongly
    // reported as "not implemented" here before.
    CHECK(guardian_guard_supported_on_platform("windows", "service-status-change"));
    CHECK(guardian_guard_supported_on_platform("linux", "service-status-change"));
    CHECK_FALSE(guardian_guard_supported_on_platform("darwin", "service-status-change"));
    CHECK_FALSE(guardian_guard_supported_on_platform("macos", "service-status-change"));

    // Gate 8 re-review (architect + consistency-auditor): the new schema-catalog
    // CROSS-CHECK test (test_guardian_resilience_schema.cpp) binds
    // guardian::kKnownGuardSparkTypes to the published catalog, but
    // guardian_guard_supported_on_platform's if-chain above is a set of string
    // LITERALS, not a lookup over that array — so the cross-check passing does
    // NOT prove this function has a branch for every entry in it. A 4th type
    // could be added to kKnownGuardSparkTypes (and the schema catalog) with no
    // corresponding branch here, silently falling through to the Windows-only
    // default while the cross-check test stays green. Pin the array itself:
    // every entry must be one of the 3 literals this test already covers above
    // — an unrecognised entry here means a new spark type was added without its
    // platform-support matrix decision (fix: add the CHECK lines above too).
    for (std::string_view t : guardian::kKnownGuardSparkTypes) {
        INFO("kKnownGuardSparkTypes entry not covered by this test's pinned "
             "matrix above: " << t);
        CHECK((t == "registry-change" || t == "file-change" ||
              t == "service-status-change"));
    }

    // Unknown/missing spark_type falls back to the Windows-only rule — never
    // regress a type this function doesn't recognise.
    CHECK(guardian_guard_supported_on_platform("windows", "some-future-type"));
    CHECK_FALSE(guardian_guard_supported_on_platform("linux", "some-future-type"));
    CHECK(guardian_guard_supported_on_platform("windows", ""));
    CHECK_FALSE(guardian_guard_supported_on_platform("linux", ""));
    CHECK_FALSE(guardian_guard_supported_on_platform("macos", ""));

    // Unknown OS (disconnect race / partial registration) must NOT be mislabelled
    // "not implemented" — fail open, same posture as os_target_matches, for
    // every spark_type including Service.
    CHECK(guardian_guard_supported_on_platform("", "registry-change"));
    CHECK(guardian_guard_supported_on_platform("", "service-status-change"));
    CHECK(guardian_guard_supported_on_platform("", ""));
}

TEST_CASE("platform_display_name — raw agent token to operator-facing label",
          "[guardian_push_builder][platform]") {
    using guardian::platform_display_name;
    CHECK(platform_display_name("darwin") == "macOS");  // the case that matters
    CHECK(platform_display_name("windows") == "Windows");
    CHECK(platform_display_name("linux") == "Linux");
    CHECK(platform_display_name("macos") == "macOS");  // alias normalises too
    CHECK(platform_display_name("") == "unknown");
}

// -----------------------------------------------------------------------
// RuleExclusionSampler (#4497/#4499) - per-rule LRU, time-based log pacing
// for the depth-guard exclusion path. These tests construct their OWN
// independently-instantiable sampler with an injectable monotonic clock
// (never the process-wide instance build_agent_push shares, and never a
// real sleep), per the recorded design decision in
// guardian_push_builder.hpp's RuleExclusionSampler doc comment.
// -----------------------------------------------------------------------

TEST_CASE("RuleExclusionSampler: a hot rule cannot mask a distinct rule's own first log",
          "[guardian_push_builder][sampler]") {
    // #4497's cross-rule-masking defect: the OLD single shared sampler could
    // let rule A's ongoing "episode" swallow rule B's first exclusion, so an
    // operator investigating rule B had no guarantee the log ever named it.
    // Per-rule keying fixes this structurally: B's FIRST observation always
    // logs immediately, independent of A's state.
    guardian::RuleExclusionSampler sampler;
    std::chrono::steady_clock::time_point t0{};
    sampler.set_clock_for_test([&t0] { return t0; });

    CHECK(sampler.should_log("rule-a"));        // A's first exclusion: immediate log
    CHECK_FALSE(sampler.should_log("rule-a"));  // A still within its own 60s interval
    CHECK_FALSE(sampler.should_log("rule-a"));
    CHECK(sampler.should_log("rule-b"));        // B's first exclusion: STILL immediate
}

TEST_CASE("RuleExclusionSampler: sustained exclusions on one rule permit once per 60s",
          "[guardian_push_builder][sampler]") {
    guardian::RuleExclusionSampler sampler;
    std::chrono::steady_clock::time_point now{};
    sampler.set_clock_for_test([&now] { return now; });

    CHECK(sampler.should_log("r"));  // initial permit - first observation
    now += std::chrono::seconds(1);
    CHECK_FALSE(sampler.should_log("r"));
    now += std::chrono::seconds(58);  // t=59s since the permitted log: still suppressed
    CHECK_FALSE(sampler.should_log("r"));
    now += std::chrono::seconds(1);   // t=60s: at the boundary, due again
    CHECK(sampler.should_log("r"));
    now += std::chrono::seconds(1);   // right after a fresh permit
    CHECK_FALSE(sampler.should_log("r"));
    now += guardian::RuleExclusionSampler::kRepeatInterval;  // a full interval later
    CHECK(sampler.should_log("r"));
}

TEST_CASE("RuleExclusionSampler: concurrent same-rule calls yield exactly one permit",
          "[guardian_push_builder][sampler][concurrency]") {
    guardian::RuleExclusionSampler sampler;
    std::chrono::steady_clock::time_point now{};
    sampler.set_clock_for_test([&now] { return now; });

    constexpr int kThreads = 16;
    std::atomic<int> permits{0};
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i)
        threads.emplace_back([&] {
            ready.fetch_add(1, std::memory_order_relaxed);
            while (!go.load(std::memory_order_acquire))
                ;  // spin-gate: maximise actual overlap at should_log()
            if (sampler.should_log("hot-rule"))
                permits.fetch_add(1, std::memory_order_relaxed);
        });
    while (ready.load(std::memory_order_relaxed) < kThreads)
        ;  // wait for every thread to reach the gate before releasing them together
    go.store(true, std::memory_order_release);
    for (auto& t : threads)
        t.join();

    // The internal mutex serializes should_log() end-to-end (the decision AND
    // the deadline update happen under the same lock), so exactly one of the
    // 16 racing calls for the SAME rule_id at the SAME injected timestamp can
    // observe "not yet due" turn permitted - never zero, never more than one.
    CHECK(permits.load() == 1);
}

TEST_CASE("RuleExclusionSampler: LRU capacity, eviction, and reappearance (#4497 exception)",
          "[guardian_push_builder][sampler][lru]") {
    guardian::RuleExclusionSampler sampler;
    std::chrono::steady_clock::time_point now{};
    sampler.set_clock_for_test([&now] { return now; });
    constexpr auto kCapacity = guardian::RuleExclusionSampler::kCapacity;

    SECTION("filling to capacity tracks every distinct rule, none evicted yet") {
        for (std::size_t i = 0; i < kCapacity; ++i)
            CHECK(sampler.should_log("rule-" + std::to_string(i)));  // each is a first observation
        CHECK(sampler.tracked_count_for_test() == kCapacity);
    }

    SECTION("a 257th distinct rule evicts the least-recently-observed entry") {
        // Observe kCapacity distinct rules in order 0..255: rule-0 is now the
        // LEAST recently observed (touched first, never touched again).
        for (std::size_t i = 0; i < kCapacity; ++i)
            CHECK(sampler.should_log("rule-" + std::to_string(i)));  // each a first observation
        CHECK(sampler.tracked_count_for_test() == kCapacity);

        // A 257th distinct rule must evict rule-0 to stay within capacity.
        CHECK(sampler.should_log("rule-256"));  // first observation: immediate log
        CHECK(sampler.tracked_count_for_test() == kCapacity);

        // rule-1..rule-255 were never evicted and stay suppressed within
        // their own interval. Checked BEFORE re-touching rule-0 below: an
        // evicted rule_id re-appearing is ITSELF a fresh insertion that would
        // trigger a further eviction (of whatever is then the new
        // least-recently-observed entry) and confound this assertion.
        CHECK_FALSE(sampler.should_log("rule-1"));
        CHECK_FALSE(sampler.should_log("rule-255"));
        CHECK(sampler.tracked_count_for_test() == kCapacity);

        // rule-0 was evicted: encountering it again is a FIRST observation
        // again and logs immediately, even though (had it not been evicted)
        // it would still be well inside its own 60s repeat window. This is
        // the documented, accepted tradeoff (#4497/#4499): an LRU capacity is
        // NOT a global log-rate limit.
        CHECK(sampler.should_log("rule-0"));
        CHECK(sampler.tracked_count_for_test() == kCapacity);
    }

    SECTION("touching an existing rule refreshes its recency, protecting it from eviction") {
        for (std::size_t i = 0; i < kCapacity; ++i)
            CHECK(sampler.should_log("rule-" + std::to_string(i)));  // each a first observation

        // Re-touch rule-0 (a SUPPRESSED call still refreshes LRU recency), so
        // it is no longer the least-recently-observed entry - rule-1 is.
        CHECK_FALSE(sampler.should_log("rule-0"));
        CHECK(sampler.should_log("rule-256"));  // evicts rule-1, not rule-0

        // rule-0 survived (its recency was refreshed above): a further call
        // is still suppressed, not treated as a fresh first-observation.
        CHECK_FALSE(sampler.should_log("rule-0"));
        // rule-1, now the least-recently-observed entry, was evicted instead.
        CHECK(sampler.should_log("rule-1"));
    }
}

TEST_CASE("RuleExclusionSampler: at-capacity paces correctly, kCapacity+1 is a hard "
          "cliff not a gradual leak (#4497/#4499)",
          "[guardian_push_builder][sampler][lru]") {
    // Pins the ACCEPTED LIMITATION's ACTUAL shape (see this class's doc
    // comment and docs/user-manual/guaranteed-state.md): more than kCapacity
    // distinct poisoned rules cycling through the cache in a REPEATING order
    // is not a mild "logs somewhat more often" leak - it is a 0%-suppression
    // cliff at exactly kCapacity+1. Verified directly against this class
    // during governance review before this test was added (257 rule_ids, 5
    // consecutive passes: 257/257 logged on every single pass).
    constexpr auto kCapacity = guardian::RuleExclusionSampler::kCapacity;

    SECTION("at exactly kCapacity, stable-order cycling paces correctly across passes") {
        guardian::RuleExclusionSampler sampler;
        std::chrono::steady_clock::time_point now{};
        sampler.set_clock_for_test([&now] { return now; });

        std::vector<std::string> rules;
        for (std::size_t i = 0; i < kCapacity; ++i)
            rules.push_back("cap-rule-" + std::to_string(i));

        for (auto& r : rules)
            CHECK(sampler.should_log(r));  // pass 0: every rule is a first observation

        for (int pass = 0; pass < 3; ++pass) {
            std::size_t logged = 0;
            for (auto& r : rules)
                if (sampler.should_log(r))
                    ++logged;
            INFO("pass " << pass);
            // None evicted at exactly kCapacity, so every rule stays cached
            // and within its own 60s window: nothing re-logs.
            CHECK(logged == 0);
        }
    }

    SECTION("at kCapacity+1, stable-order cycling is a 0%-suppression cliff") {
        guardian::RuleExclusionSampler sampler;
        std::chrono::steady_clock::time_point now{};
        sampler.set_clock_for_test([&now] { return now; });

        std::vector<std::string> rules;
        for (std::size_t i = 0; i < kCapacity + 1; ++i)
            rules.push_back("cliff-rule-" + std::to_string(i));

        for (int pass = 0; pass < 5; ++pass) {
            std::size_t logged = 0;
            for (auto& r : rules)
                if (sampler.should_log(r))
                    ++logged;
            INFO("pass " << pass);
            // Inserting rule K evicts the slot belonging to the rule visited
            // NEXT in this pass (not a "predecessor"), so that rule is
            // already evicted by the time its own turn comes up - EVERY rule
            // logs on EVERY pass, not "somewhat more often than 60s".
            CHECK(logged == rules.size());
        }
    }
}

TEST_CASE("build_agent_push: excluding the same poisoned rule repeatedly increments the "
          "metric on every call regardless of whether the log line was suppressed",
          "[guardian_push_builder][security][depth][observability][sampler]") {
    // #4497/#4499: the log line is now paced PER RULE via RuleExclusionSampler
    // and will be suppressed on the 2nd/3rd call below (well within its 60s
    // repeat interval, since this test runs in well under 60 real seconds) -
    // the counter increment MUST NOT be coupled to that decision, staying
    // unconditional on every exclusion. Uses a rule_id no other TEST_CASE in
    // this binary touches, since build_agent_push shares ONE process-wide
    // RuleExclusionSampler across the whole test run.
    yuzu::MetricsRegistry metrics;
    GuaranteedStateRuleRow poisoned = row("poisoned-metric-unconditional", "windows", "");
    poisoned.spec_json =
        R"({"spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM","nested":)" +
        std::string(40, '[') + std::string(40, ']') +
        R"(}},"remediation":{"type":"alert-only"}})";

    for (int attempt = 1; attempt <= 3; ++attempt) {
        INFO("attempt " << attempt);
        auto push = guardian::build_agent_push({poisoned}, "windows", always_in_scope,
                                               /*full_sync=*/true,
                                               /*generation=*/static_cast<std::uint64_t>(attempt),
                                               &metrics);
        CHECK(push.rules_size() == 0);  // excluded every time
        CHECK(metrics
                  .counter("yuzu_guardian_push_rule_excluded_total",
                          {{"reason", "depth_exceeded"}})
                  .value() == static_cast<double>(attempt));
    }
}

// #4665 Phase-3 governance (architect/security-guardian/sre/compliance-officer/
// enterprise-readiness/unhappy-path all independently found this gap): before
// this fix, a legacy rule_id violating the post-#4665 charset/length contract
// (creatable only pre-#4665, when creation enforced no such bound) reached
// every agent in its push unfiltered, and the upgraded agent's whole-push-reject
// in apply_rules() then refused the ENTIRE push -- wedging delivery to every
// OTHER rule in scope too, with no server-side signal. Mirrors the depth-guard
// TEST_CASE above: the bad row is excluded entirely, siblings are unaffected.
TEST_CASE("build_agent_push: a rule with a non-conforming rule_id is excluded; "
          "other rules in the same batch still push normally",
          "[guardian_push_builder][security][rule_id]") {
    GuaranteedStateRuleRow legacy_bad = row("legacy bad\nid", "windows", "");
    GuaranteedStateRuleRow healthy = row("healthy2", "windows", "");

    auto push = guardian::build_agent_push({legacy_bad, healthy}, "windows", always_in_scope,
                                           /*full_sync=*/true, /*generation=*/3);

    CHECK(rule_ids(push) == std::vector<std::string>{"healthy2"});
}

TEST_CASE("build_agent_push: excluding a non-conforming rule_id increments its own "
          "metric reason, distinct from depth_exceeded",
          "[guardian_push_builder][security][rule_id][observability]") {
    yuzu::MetricsRegistry metrics;
    GuaranteedStateRuleRow legacy_bad = row("legacy bad id metric", "windows", "");

    auto push = guardian::build_agent_push({legacy_bad}, "windows", always_in_scope,
                                           /*full_sync=*/true, /*generation=*/1, &metrics);

    CHECK(push.rules_size() == 0);
    CHECK(metrics
              .counter("yuzu_guardian_push_rule_excluded_total",
                      {{"reason", "invalid_rule_id"}})
              .value() == 1.0);
    // Never counted under the unrelated depth_exceeded reason.
    CHECK(metrics
              .counter("yuzu_guardian_push_rule_excluded_total",
                      {{"reason", "depth_exceeded"}})
              .value() == 0.0);
}

TEST_CASE("build_agent_push: an over-long rule_id (>256 bytes, charset-clean) is "
          "excluded too -- length-only violations, not just charset ones",
          "[guardian_push_builder][security][rule_id]") {
    GuaranteedStateRuleRow too_long = row(std::string(300, 'a'), "windows", "");
    GuaranteedStateRuleRow healthy = row("healthy3", "windows", "");

    auto push = guardian::build_agent_push({too_long, healthy}, "windows", always_in_scope,
                                           /*full_sync=*/true, /*generation=*/1);

    CHECK(rule_ids(push) == std::vector<std::string>{"healthy3"});
}

// Mirrors the depth_exceeded repeated-call TEST_CASE above (#4665 Phase-3
// governance sre re-verification): the invalid_rule_id counter must increment
// unconditionally on every exclusion, uncoupled from the sampler's log-line
// suppression decision, exactly like its depth_exceeded sibling — a future
// refactor that accidentally couples the two reason branches differently
// would otherwise go uncaught.
TEST_CASE("build_agent_push: excluding the same non-conforming rule_id repeatedly "
          "increments the metric on every call regardless of whether the log line "
          "was suppressed",
          "[guardian_push_builder][security][rule_id][observability][sampler]") {
    yuzu::MetricsRegistry metrics;
    GuaranteedStateRuleRow legacy_bad = row("legacy bad\nid repeated", "windows", "");

    for (int attempt = 1; attempt <= 3; ++attempt) {
        INFO("attempt " << attempt);
        auto push = guardian::build_agent_push({legacy_bad}, "windows", always_in_scope,
                                               /*full_sync=*/true,
                                               /*generation=*/static_cast<std::uint64_t>(attempt),
                                               &metrics);
        CHECK(push.rules_size() == 0);  // excluded every time
        CHECK(metrics
                  .counter("yuzu_guardian_push_rule_excluded_total",
                          {{"reason", "invalid_rule_id"}})
                  .value() == static_cast<double>(attempt));
    }
}

// ---- #5718: the operator-only emit_verdicts flag ------------------------------------------
//
// build_operator_push is build_agent_push plus ONE wire field, with the flag a required
// parameter. Every assertion below serialises the push and parses the bytes back, so it
// observes what the agent would receive, not a builder-side bool.

namespace {

::yuzu::guardian::v1::GuaranteedStatePush round_trip(
    const ::yuzu::guardian::v1::GuaranteedStatePush& push) {
    std::string bytes;
    REQUIRE(push.SerializeToString(&bytes));
    ::yuzu::guardian::v1::GuaranteedStatePush parsed;
    REQUIRE(parsed.ParseFromString(bytes));
    return parsed;
}

} // namespace

TEST_CASE("build_operator_push: emit_verdicts and full_sync both reach the wire, in either "
          "combination",
          "[guardian_push_builder][5718]") {
    const std::vector<GuaranteedStateRuleRow> rules = {row("win-on", "windows", "tag:a")};

    // Asymmetric pairs, so a swap of the two adjacent bool arguments cannot pass.
    {
        const auto parsed = round_trip(guardian::build_operator_push(
            rules, "windows", always_in_scope, /*full_sync=*/false, /*generation=*/9,
            /*emit_verdicts=*/true, nullptr));
        CHECK_FALSE(parsed.full_sync());
        CHECK(parsed.emit_verdicts());
        CHECK(parsed.policy_generation() == 9);
        CHECK(rule_ids(parsed) == std::vector<std::string>{"win-on"});
    }
    {
        const auto parsed = round_trip(guardian::build_operator_push(
            rules, "windows", always_in_scope, /*full_sync=*/true, /*generation=*/9,
            /*emit_verdicts=*/false, nullptr));
        CHECK(parsed.full_sync());
        CHECK_FALSE(parsed.emit_verdicts());
    }
    {
        const auto parsed = round_trip(guardian::build_operator_push(
            rules, "windows", always_in_scope, /*full_sync=*/true, /*generation=*/9,
            /*emit_verdicts=*/true, nullptr));
        CHECK(parsed.full_sync());
        CHECK(parsed.emit_verdicts());
    }
    {
        const auto parsed = round_trip(guardian::build_operator_push(
            rules, "windows", always_in_scope, /*full_sync=*/false, /*generation=*/9,
            /*emit_verdicts=*/false, nullptr));
        CHECK_FALSE(parsed.full_sync());
        CHECK_FALSE(parsed.emit_verdicts());
    }
}

TEST_CASE("build_operator_push: the rule filtering is exactly build_agent_push's",
          "[guardian_push_builder][5718]") {
    const std::vector<GuaranteedStateRuleRow> rules = {
        row("win-on", "windows", "tag:a"),
        row("lin-on", "linux", "tag:a"),
        row("win-off", "windows", "tag:a", /*enabled=*/false),
        row("all-os", "", "tag:a"),
    };
    const auto base = guardian::build_agent_push(rules, "windows", always_in_scope, true, 7);
    const auto op = guardian::build_operator_push(rules, "windows", always_in_scope, true, 7,
                                                  /*emit_verdicts=*/true, nullptr);
    CHECK(rule_ids(op) == rule_ids(base));
    CHECK(rule_ids(op) == std::vector<std::string>{"win-on", "all-os"});
}

TEST_CASE("build_agent_push: never sets emit_verdicts, for either full_sync value",
          "[guardian_push_builder][5718]") {
    const std::vector<GuaranteedStateRuleRow> rules = {row("win-on", "windows", "tag:a")};
    for (const bool full_sync : {true, false}) {
        INFO("full_sync " << full_sync);
        const auto parsed = round_trip(
            guardian::build_agent_push(rules, "windows", always_in_scope, full_sync, 3));
        CHECK_FALSE(parsed.emit_verdicts());
        CHECK(parsed.full_sync() == full_sync);
    }
}

TEST_CASE("push_dispatch_reason: two labels, all within the closed three-entry set",
          "[guardian_push_builder][5718][observability]") {
    const std::string resync = guardian::push_dispatch_reason(true);
    const std::string change = guardian::push_dispatch_reason(false);
    CHECK(resync == "census_resync");
    CHECK(change == "policy_change");

    std::unordered_set<std::string> set;
    for (const char* r : guardian::kGuardianPushDispatchReasons)
        set.insert(r);
    CHECK(guardian::kGuardianPushDispatchReasons.size() == 3);
    CHECK(set.size() == 3);  // three DISTINCT entries
    CHECK(set.count(resync) == 1);
    CHECK(set.count(change) == 1);
    CHECK(set.count("reconcile") == 1);  // the heartbeat reconcile's label (guardian_reconcile_flow.hpp)
}

// ---- #5718 (G8-CO-B): the push id and the target digest of the attempted audit row ------------

TEST_CASE("mint_push_id: push- plus 32 lowercase hex characters, never repeated",
          "[guardian_push_builder][5718][push_id]") {
    std::unordered_set<std::string> seen;
    for (int i = 0; i < 2000; ++i) {
        const auto id = guardian::mint_push_id();
        REQUIRE(id.has_value());
        CHECK(id->size() == 5 + 32);
        CHECK(id->rfind("push-", 0) == 0);
        CHECK(id->find_first_not_of("0123456789abcdef", 5) == std::string::npos);
        seen.insert(*id);
    }
    CHECK(seen.size() == 2000); // 128 random bits: a repeat means the id is not random
}

// The expected values below were produced by `sha256sum` on the exact byte strings named in each
// comment, never by calling the helper under test.
TEST_CASE("push_targets_digest: SHA-256 over the sorted ids, each followed by one newline",
          "[guardian_push_builder][5718][push_id]") {
    SECTION("the empty set digests the empty string") {
        // printf '' | sha256sum
        CHECK(guardian::push_targets_digest({}) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    SECTION("one id") {
        // printf 'agent-a\n' | sha256sum
        CHECK(guardian::push_targets_digest({"agent-a"}) ==
              "007f1e3f44e70c179c02aac79ead917659ea4d8bd41347f8bfeaebb6ba3ebcb6");
    }
    SECTION("three ids, in any input order") {
        // printf 'agent-a\nagent-b\nagent-c\n' | sha256sum
        const char* expected = "c87a51148622a8731975c2a8aec2e4c0df5991d3653430087ea2ed99d72aa4d2";
        std::vector<std::string> ids = {"agent-a", "agent-b", "agent-c"};
        std::sort(ids.begin(), ids.end());
        do {
            INFO(ids[0] << ' ' << ids[1] << ' ' << ids[2]);
            CHECK(guardian::push_targets_digest(ids) == expected);
        } while (std::next_permutation(ids.begin(), ids.end()));
    }
    SECTION("the terminator is part of the digest, so a different split of the same bytes differs") {
        CHECK(guardian::push_targets_digest({"ab"}) != guardian::push_targets_digest({"a", "b"}));
    }
    SECTION("the order is bytewise ascending, with bytes above 0x7f sorting after ASCII") {
        // printf 'z\n\xc3\xa9\n' | sha256sum  (0x7a sorts before 0xc3 as an unsigned byte)
        CHECK(guardian::push_targets_digest({"\xc3\xa9", "z"}) ==
              "683a25098a9c22087afadc4c0e35f65b447423b038160cea5bee842f109d6094");
    }
}

TEST_CASE("push_targets_digest: takes the list by value and scales as N log N",
          "[guardian_push_builder][5718][push_id]") {
    std::vector<std::string> ids;
    for (int i = 0; i < 100000; ++i)
        ids.push_back("agent-" + std::to_string(99999 - i)); // descending: the sort has work to do
    const auto before = ids;
    const auto start = std::chrono::steady_clock::now();
    const auto digest = guardian::push_targets_digest(ids);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    REQUIRE(digest.has_value());
    CHECK(digest->size() == 64);
    CHECK(ids == before); // the caller's order (the send order) is untouched
    // A generous bound: 100,000 ids digest in well under a second even on a loaded runner.
    CHECK(elapsed < std::chrono::seconds(5));
}

// #5718 (UP-10): the route-level guard reads the set the fan-out sends through the same
// filter_deployed_members and counts it with the builder's own row-global decision
// (push_row_is_deliverable). The per-agent OS-target and scope filters, and the separate reads,
// are not shared.
namespace {
guardian::RuleRowsSource rules_source(std::vector<GuaranteedStateRuleRow> rows) {
    return [rows = std::move(rows)] {
        return std::expected<std::vector<GuaranteedStateRuleRow>, std::string>{rows};
    };
}
guardian::DeployedIdsSource deployed_source(std::unordered_set<std::string> ids) {
    return [ids = std::move(ids)] {
        return std::expected<std::unordered_set<std::string>, std::string>{ids};
    };
}
} // namespace

TEST_CASE("read_push_effective_set: only ENABLED rules that are members of a deployed Baseline "
          "count, and every state that sends nothing is empty",
          "[guardian_push_builder][5718][effective_set]") {
    const auto read = [](std::vector<GuaranteedStateRuleRow> rows,
                         std::unordered_set<std::string> deployed) {
        return guardian::read_push_effective_set(rules_source(std::move(rows)),
                                                 deployed_source(std::move(deployed)));
    };
    SECTION("nothing stored") {
        const auto set = read({}, {});
        REQUIRE(set.has_value());
        CHECK(set->rules == 0);
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("rules but no deployed member ids (nothing deployed, or an empty or malformed snapshot)") {
        const auto set = read({row("r1", "windows", "")}, {});
        REQUIRE(set.has_value());
        CHECK(set->rules == 1);
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("a rule that is not a member of any deployed Baseline") {
        const auto set = read({row("r1", "windows", "")}, {"some-other-rule"});
        REQUIRE(set.has_value());
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("a member that is disabled does not count") {
        const auto set = read({row("r1", "windows", "", /*enabled=*/false)}, {"r1"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 1);
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("one enabled member among disabled ones is enough") {
        const auto set = read({row("r1", "windows", "", false), row("r2", "linux", ""),
                               row("r3", "windows", "")},
                              {"r1", "r2"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 3);
        CHECK(set->effective_rules == 1);
        CHECK_FALSE(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("the per-agent OS target is not applied: a rule for one OS counts") {
        const auto set = read({row("r1", "macos", "")}, {"r1"});
        REQUIRE(set.has_value());
        CHECK(set->effective_rules == 1);
    }
}

namespace {
// A stored row whose spec_json nests past the push depth cap; the builder drops it from every push.
GuaranteedStateRuleRow deep_row(std::string id) {
    GuaranteedStateRuleRow r = row(std::move(id), "windows", "");
    r.spec_json = R"({"spark":{"type":"registry-change","params":{}},)"
                  R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM","nested":)" +
                  std::string(40, '[') + std::string(40, ']') +
                  R"(}},"remediation":{"type":"alert-only"}})";
    return r;
}
// A legacy row whose rule_id fails the charset check (a newline); the builder drops it too.
GuaranteedStateRuleRow bad_id_row(std::string id = "legacy bad\nid") {
    return row(std::move(id), "windows", "");
}
} // namespace

// #5718 (unhappy-path round 5, F1): the guard counts with the builder's own row-global decision, so a
// member the builder then drops (a rule_id that fails the charset check, a spec_json nested past the
// depth cap) is not counted. Without this a push whose only enabled members are such rows passes the
// guard unacknowledged and converges every agent to zero guards.
TEST_CASE("read_push_effective_set: an enabled member the builder drops for its rule_id or its "
          "nesting depth is not counted",
          "[guardian_push_builder][5718][effective_set]") {
    const auto read = [](std::vector<GuaranteedStateRuleRow> rows,
                         std::unordered_set<std::string> deployed) {
        return guardian::read_push_effective_set(rules_source(std::move(rows)),
                                                 deployed_source(std::move(deployed)));
    };
    SECTION("a sole enabled member with an invalid rule_id") {
        const auto set = read({bad_id_row()}, {"legacy bad\nid"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 1);
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("a sole enabled member whose rule_id is past the 256-byte bound") {
        const std::string long_id(300, 'a');
        const auto set = read({bad_id_row(long_id)}, {long_id});
        REQUIRE(set.has_value());
        CHECK(set->effective_rules == 0);
    }
    SECTION("a sole enabled member with a deep spec_json") {
        const auto set = read({deep_row("deep")}, {"deep"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 1);
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("a valid member beside an invalid one: only the valid one counts") {
        const auto set = read({bad_id_row(), row("ok", "windows", "")}, {"legacy bad\nid", "ok"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 2);
        CHECK(set->effective_rules == 1);
        CHECK_FALSE(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("a valid member beside a deep one: only the valid one counts") {
        const auto set = read({deep_row("deep"), row("ok", "windows", "")}, {"deep", "ok"});
        REQUIRE(set.has_value());
        CHECK(set->effective_rules == 1);
    }
    SECTION("an invalid or deep row that is not a deployed member is not counted either way") {
        const auto set = read({bad_id_row(), deep_row("deep"), row("ok", "windows", "")}, {"ok"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 3);
        CHECK(set->effective_rules == 1);
    }
    SECTION("an empty or non-object spec_json is sent header-only but arms nothing, so it does not "
            "count") {
        GuaranteedStateRuleRow empty_spec = row("empty-spec", "windows", "");
        empty_spec.spec_json.clear();
        GuaranteedStateRuleRow array_spec = row("array-spec", "windows", "");
        array_spec.spec_json = "[1,2,3]";
        GuaranteedStateRuleRow broken_spec = row("broken-spec", "windows", "");
        broken_spec.spec_json = "{not json";
        const auto set = read({empty_spec, array_spec, broken_spec},
                              {"empty-spec", "array-spec", "broken-spec"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 3);
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("a member whose spark type the agent does not know arms nothing, so it does not "
            "count") {
        GuaranteedStateRuleRow bogus = row("bogus", "windows", "");
        bogus.spec_json =
            R"({"spark":{"type":"bogus"},"assertion":{"type":"registry-value-equals"}})";
        GuaranteedStateRuleRow cased = row("cased", "windows", "");
        cased.spec_json =
            R"({"spark":{"type":"Registry-Change"},"assertion":{"type":"registry-value-equals"}})";
        const auto set = read({bogus, cased}, {"bogus", "cased"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 2);
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("a member whose assertion type the server does not publish arms nothing, so it does "
            "not count") {
        GuaranteedStateRuleRow typo = row("typo", "windows", "");
        typo.spec_json =
            R"({"spark":{"type":"registry-change"},"assertion":{"type":"registry-value-equal"}})";
        GuaranteedStateRuleRow cased = row("cased", "windows", "");
        cased.spec_json =
            R"({"spark":{"type":"registry-change"},"assertion":{"type":"File-Exists"}})";
        const auto set = read({typo, cased}, {"typo", "cased"});
        REQUIRE(set.has_value());
        CHECK(set->rules == 2);
        CHECK(set->members == 2);
        CHECK(set->effective_rules == 0);
        CHECK(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("a member with an unknown assertion type beside an armable one: only the armable one "
            "counts") {
        GuaranteedStateRuleRow typo = row("typo", "windows", "");
        typo.spec_json =
            R"({"spark":{"type":"registry-change"},"assertion":{"type":"registry-value-equal"}})";
        const auto set = read({typo, row("ok", "windows", "")}, {"typo", "ok"});
        REQUIRE(set.has_value());
        CHECK(set->members == 2);
        CHECK(set->effective_rules == 1);
    }
    SECTION("a member with an unknown spark type beside an armable one: only the armable one "
            "counts") {
        GuaranteedStateRuleRow bogus = row("bogus", "windows", "");
        bogus.spec_json =
            R"({"spark":{"type":"bogus"},"assertion":{"type":"registry-value-equals"}})";
        const auto set = read({bogus, row("ok", "windows", "")}, {"bogus", "ok"});
        REQUIRE(set.has_value());
        CHECK(set->effective_rules == 1);
    }
    SECTION("a header-only member beside an armable one: only the armable one counts") {
        GuaranteedStateRuleRow empty_spec = row("empty-spec", "windows", "");
        empty_spec.spec_json.clear();
        const auto set = read({empty_spec, row("ok", "windows", "")}, {"empty-spec", "ok"});
        REQUIRE(set.has_value());
        CHECK(set->effective_rules == 1);
        CHECK_FALSE(guardian::push_effective_set_is_empty(*set));
    }
}

// #5718 (sre S7-1): `members` is the number of deployed, deliverable members counted BEFORE the
// armable-spec test, so an operator can tell "nothing deployed" (members=0) from "deployed rules that
// arm nothing" (members>0, effective_rules=0) in the refusal's detail.
TEST_CASE("read_push_effective_set: members counts the deployed deliverable members before the "
          "armable-spec test",
          "[guardian_push_builder][5718][effective_set][members]") {
    const auto read = [](std::vector<GuaranteedStateRuleRow> rows,
                         std::unordered_set<std::string> deployed) {
        return guardian::read_push_effective_set(rules_source(std::move(rows)),
                                                 deployed_source(std::move(deployed)));
    };
    GuaranteedStateRuleRow header_only = row("meta", "windows", "");
    header_only.spec_json.clear();
    GuaranteedStateRuleRow bogus = row("bogus", "windows", "");
    bogus.spec_json = R"({"spark":{"type":"bogus"},"assertion":{"type":"registry-value-equals"}})";
    GuaranteedStateRuleRow typo_assertion = row("typo", "windows", "");
    typo_assertion.spec_json =
        R"({"spark":{"type":"registry-change"},"assertion":{"type":"registry-value-equal"}})";

    GuaranteedStateRuleRow cross_pair = row("cross", "windows", "");
    cross_pair.spec_json =
        R"({"spark":{"type":"file-change"},"assertion":{"type":"service-running"}})";

    SECTION("nothing stored or deployed: members=0") {
        const auto set = read({}, {});
        REQUIRE(set.has_value());
        CHECK(set->members == 0);
        CHECK(set->effective_rules == 0);
    }
    SECTION("rules stored but none deployed: members=0") {
        const auto set = read({row("r1", "windows", "")}, {});
        REQUIRE(set.has_value());
        CHECK(set->rules == 1);
        CHECK(set->members == 0);
    }
    SECTION("a deployed disabled member: members=0") {
        const auto set = read({row("r1", "windows", "", /*enabled=*/false)}, {"r1"});
        REQUIRE(set.has_value());
        CHECK(set->members == 0);
        CHECK(set->effective_rules == 0);
    }
    SECTION("members the builder drops (rule_id, depth) are not members") {
        const auto set = read({bad_id_row(), deep_row("deep")}, {"legacy bad\nid", "deep"});
        REQUIRE(set.has_value());
        CHECK(set->members == 0);
        CHECK(set->effective_rules == 0);
    }
    SECTION("a header-only member: members=1, effective_rules=0") {
        const auto set = read({header_only}, {"meta"});
        REQUIRE(set.has_value());
        CHECK(set->members == 1);
        CHECK(set->effective_rules == 0);
    }
    SECTION("an unrecognised spark type: members=1, effective_rules=0") {
        const auto set = read({bogus}, {"bogus"});
        REQUIRE(set.has_value());
        CHECK(set->members == 1);
        CHECK(set->effective_rules == 0);
    }
    SECTION("an unrecognised assertion type: members=1, effective_rules=0") {
        const auto set = read({typo_assertion}, {"typo"});
        REQUIRE(set.has_value());
        CHECK(set->members == 1);
        CHECK(set->effective_rules == 0);
    }
    SECTION("a spark and assertion that do not fit: members=1, effective_rules=0") {
        const auto set = read({cross_pair}, {"cross"});
        REQUIRE(set.has_value());
        CHECK(set->members == 1);
        CHECK(set->effective_rules == 0);
    }
    SECTION("a spark and assertion that do not fit beside an armable member: members counts it") {
        const auto set = read({cross_pair, row("ok", "windows", "")}, {"cross", "ok"});
        REQUIRE(set.has_value());
        CHECK(set->members == 2);
        CHECK(set->effective_rules == 1);
        CHECK_FALSE(guardian::push_effective_set_is_empty(*set));
    }
    SECTION("an armable member counts in both") {
        const auto set = read({header_only, bogus, typo_assertion, cross_pair, row("ok", "windows", "")},
                              {"meta", "bogus", "typo", "cross", "ok"});
        REQUIRE(set.has_value());
        CHECK(set->members == 5);
        CHECK(set->effective_rules == 1);
    }
}

TEST_CASE("push_empty_rule_set_denied_detail: members is appended after effective_rules",
          "[guardian_push_builder][5718][effective_set][members]") {
    CHECK(guardian::push_empty_rule_set_denied_detail(4, 0, 2) ==
          "empty rule set not acknowledged; rules=4; effective_rules=0; members=2");
}

TEST_CASE("push_row_has_armable_spec: a structured spark and assertion, each with a typed block",
          "[guardian_push_builder][5718][effective_set]") {
    const auto with_spec = [](std::string spec) {
        GuaranteedStateRuleRow r = row("r", "windows", "");
        r.spec_json = std::move(spec);
        return r;
    };
    CHECK(guardian::push_row_has_armable_spec(row("ok", "windows", "")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(with_spec("")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(with_spec("[1,2,3]")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(with_spec("{not json")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(with_spec("{}")));
    // One block missing, an empty type, a non-string type and a non-object block each fail.
    CHECK_FALSE(guardian::push_row_has_armable_spec(
        with_spec(R"({"spark":{"type":"registry-change"}})")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(
        with_spec(R"({"assertion":{"type":"registry-value-equals"}})")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(
        with_spec(R"({"spark":{"type":""},"assertion":{"type":"registry-value-equals"}})")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(
        with_spec(R"({"spark":{"type":7},"assertion":{"type":"registry-value-equals"}})")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(
        with_spec(R"({"spark":"registry-change","assertion":{"type":"registry-value-equals"}})")));
    CHECK(guardian::push_row_has_armable_spec(with_spec(
        R"({"spark":{"type":"registry-change"},"assertion":{"type":"registry-value-equals"}})")));
    // The spark and assertion types are each checked against what the server publishes, then
    // against the pairing table (kKnownGuardPairs): exact match for all. `typed` builds a row with
    // the two types given.
    const auto typed = [&](const char* spark_type, const char* assertion_type) {
        return with_spec(std::string(R"({"spark":{"type":")") + spark_type +
                         R"("},"assertion":{"type":")" + assertion_type + R"("}})");
    };
    // A typo, a different case and a type with a stray space arm nothing, on either side.
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("bogus", "registry-value-equals")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("Registry-Change", "registry-value-equals")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("registry-change ", "registry-value-equals")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("file-changed", "file-exists")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("registry-change", "not-a-known-assertion")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("registry-change", "Registry-Value-Equals")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("registry-change", "registry-value-equals ")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("registry-change", "registry-value-equal")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("service-status-change", "service-paused")));
    // Every pair in the table passes ...
    for (const auto& pair : guardian::kKnownGuardPairs) {
        INFO(pair.spark_type << " + " << pair.assertion_type);
        CHECK(guardian::push_row_has_armable_spec(
            typed(std::string(pair.spark_type).c_str(), std::string(pair.assertion_type).c_str())));
    }
    // ... and every other combination of a published spark type with a published assertion type
    // fails: the two are each recognised but do not fit, so an agent arms nothing.
    std::size_t cross_pairs = 0;
    for (const auto spark : guardian::kKnownGuardSparkTypes) {
        for (const auto assertion : guardian::kKnownGuardAssertionTypes) {
            if (guardian::guard_spark_assertion_fit(spark, assertion))
                continue;
            ++cross_pairs;
            INFO(spark << " + " << assertion);
            CHECK_FALSE(guardian::push_row_has_armable_spec(
                typed(std::string(spark).c_str(), std::string(assertion).c_str())));
        }
    }
    CHECK(cross_pairs == 10);  // 3 spark types x 5 assertion types, less the 5 valid pairs
    // The named mismatches the owner ruling calls out.
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("file-change", "service-running")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("file-change", "registry-value-equals")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("registry-change", "file-exists")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("registry-change", "service-stopped")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("service-status-change", "file-hash-equals")));
    CHECK_FALSE(guardian::push_row_has_armable_spec(typed("service-status-change", "registry-value-equals")));
    // A nesting past the depth cap is refused by this function itself, not only by its caller.
    {
        std::string deep = R"({"spark":{"type":"registry-change"},)"
                           R"("assertion":{"type":"registry-value-equals"},"d":)";
        for (int i = 0; i < 600; ++i)
            deep += "[";
        for (int i = 0; i < 600; ++i)
            deep += "]";
        deep += "}";
        CHECK_FALSE(guardian::push_row_has_armable_spec(with_spec(deep)));
    }
    // Deliverability is independent: an armable spec on a disabled row is still not deliverable.
    CHECK_FALSE(guardian::push_row_is_deliverable(row("off", "windows", "", /*enabled=*/false)));
}

TEST_CASE("push_row_is_deliverable: the row-global decision, with no OS or scope test",
          "[guardian_push_builder][5718][effective_set]") {
    CHECK(guardian::push_row_is_deliverable(row("ok", "windows", "")));
    CHECK_FALSE(guardian::push_row_is_deliverable(row("off", "windows", "", /*enabled=*/false)));
    CHECK_FALSE(guardian::push_row_is_deliverable(bad_id_row()));
    CHECK_FALSE(guardian::push_row_is_deliverable(deep_row("deep")));
    // An OS target or a scope the caller may not match is a per-agent filter, not a row-global one.
    CHECK(guardian::push_row_is_deliverable(row("os", "macos", "tag:never == \"x\"")));
}

// The guard and the builder agree on the row-global exclusions: with no OS filter (an empty agent
// OS passes every target) and no scope oracle (a null in_scope passes every scope), the number of
// rules build_agent_push emits that carry a spark and an assertion type equals effective_rules. A
// header-only member is emitted (the builder's output is unchanged) but carries no type, so it is
// the one place the two counts differ by design: the guard does not count a rule that arms nothing.
// The per-agent OS and scope filters are the part they do not share, and are exercised separately.
// The unrecognised-spark-type, unrecognised-assertion-type and mismatched-pair rows are
// deliberately NOT in this
// table: the builder still emits such a rule WITH a type (it does not validate the type), so the
// emitted-typed count and effective_rules would compare different things; the predicate test and the
// route sections pin those cases.
TEST_CASE("read_push_effective_set: effective_rules equals the rule count build_agent_push emits "
          "when no per-agent filter applies",
          "[guardian_push_builder][5718][effective_set]") {
    GuaranteedStateRuleRow empty_spec = row("empty-spec", "linux", "tag:a");
    empty_spec.spec_json.clear();
    GuaranteedStateRuleRow array_spec = row("array-spec", "linux", "tag:a");
    array_spec.spec_json = "[1,2,3]";
    GuaranteedStateRuleRow broken_spec = row("broken-spec", "linux", "tag:a");
    broken_spec.spec_json = "{not json";
    GuaranteedStateRuleRow no_assertion = row("no-assertion", "linux", "tag:a");
    no_assertion.spec_json = R"({"spark":{"type":"registry-change"}})";
    const struct {
        const char* name;
        std::vector<GuaranteedStateRuleRow> rows;
        std::unordered_set<std::string> deployed;
    } states[] = {
        {"nothing stored", {}, {}},
        {"not deployed", {row("r1", "windows", "")}, {}},
        {"all disabled", {row("r1", "windows", "", false)}, {"r1"}},
        {"sole invalid rule_id", {bad_id_row()}, {"legacy bad\nid"}},
        {"sole deep spec", {deep_row("deep")}, {"deep"}},
        {"valid among invalid and deep",
         {row("ok", "linux", "tag:a"), bad_id_row(), deep_row("deep"), row("off", "", "", false)},
         {"ok", "legacy bad\nid", "deep", "off"}},
        {"header-only member", {empty_spec}, {"empty-spec"}},
        {"array spec_json", {array_spec}, {"array-spec"}},
        {"malformed spec_json", {broken_spec}, {"broken-spec"}},
        {"spec without an assertion", {no_assertion}, {"no-assertion"}},
        {"os and scope set on every row",
         {row("a", "windows", "tag:a"), row("b", "macos", "tag:b"), row("c", "linux", "tag:c")},
         {"a", "b", "c"}},
    };
    for (const auto& st : states) {
        INFO(st.name);
        const auto set = guardian::read_push_effective_set(rules_source(st.rows),
                                                           deployed_source(st.deployed));
        REQUIRE(set.has_value());
        const auto filtered = guardian::filter_deployed_members(st.rows, st.deployed);
        const auto push = guardian::build_agent_push(filtered, /*agent_os=*/"", /*in_scope=*/nullptr,
                                                     /*full_sync=*/true, /*generation=*/0, nullptr);
        std::size_t armable = 0;
        for (const auto& r : push.rules())
            if (!r.spark().type().empty() && !r.assertion().type().empty())
                ++armable;
        CHECK(armable == set->effective_rules);
        if (std::string_view(st.name) == "header-only member") {
            CHECK(push.rules_size() == 1); // still sent
            CHECK(set->effective_rules == 0); // but not counted
        }
    }
}

TEST_CASE("read_push_effective_set: a failed read is an error naming its source, never an empty "
          "set, and the deployed read is not attempted after a failed rule read",
          "[guardian_push_builder][5718][effective_set]") {
    int deployed_calls = 0;
    SECTION("the rule rows cannot be read") {
        const auto set = guardian::read_push_effective_set(
            [] {
                return std::expected<std::vector<GuaranteedStateRuleRow>, std::string>{
                    std::unexpected(std::string("rules down"))};
            },
            [&] {
                ++deployed_calls;
                return std::expected<std::unordered_set<std::string>, std::string>{
                    std::unordered_set<std::string>{}};
            });
        REQUIRE_FALSE(set.has_value());
        CHECK(set.error().source == guardian::BundleLoadError::Source::rules);
        CHECK(set.error().detail == "rules down");
        CHECK(deployed_calls == 0);
    }
    SECTION("the deployed member ids cannot be read") {
        const auto set = guardian::read_push_effective_set(
            rules_source({row("r1", "windows", "")}), [] {
                return std::expected<std::unordered_set<std::string>, std::string>{
                    std::unexpected(std::string("baselines down"))};
            });
        REQUIRE_FALSE(set.has_value());
        CHECK(set.error().source == guardian::BundleLoadError::Source::deployed);
        CHECK(set.error().detail == "baselines down");
    }
    SECTION("an unset source is an error, not an empty set") {
        const auto set = guardian::read_push_effective_set(guardian::RuleRowsSource{},
                                                           deployed_source({}));
        REQUIRE_FALSE(set.has_value());
        CHECK(set.error().source == guardian::BundleLoadError::Source::other);
    }
}

TEST_CASE("push_scope_is_fleet_wide: only an empty scope is fleet-wide; an expression that happens "
          "to match every agent is a named scope and is NOT caught (documented limit)",
          "[guardian_push_builder][5718][fleet_wide]") {
    CHECK(guardian::push_scope_is_fleet_wide(""));
    CHECK_FALSE(guardian::push_scope_is_fleet_wide("tag:role == \"printer\""));
    // A tautology matches every agent but is a scope the caller wrote; Guard A stops the accident of
    // omitting the scope, not a caller who writes an all-matching expression.
    CHECK_FALSE(guardian::push_scope_is_fleet_wide("ostype != \"no-such-os\""));
    // Whitespace is not empty here: the scope parser refuses it (see test_scope_engine.cpp), so it
    // never reaches the fan-out as fleet-wide.
    CHECK_FALSE(guardian::push_scope_is_fleet_wide("   "));
}

TEST_CASE("build_agent_push: an enabled rule no agent can arm is delivered and counted",
          "[guardian_push_builder][sg5]") {
    yuzu::MetricsRegistry metrics;
    auto legacy = row("legacy", "windows", "");
    legacy.spec_json.clear();
    auto mismatched = row("mismatch", "windows", "");
    mismatched.spec_json =
        R"({"spark":{"type":"file-change","params":{}},"assertion":{"type":"service-running","params":{}},)"
        R"("remediation":{"type":"alert-only"}})";
    auto push = guardian::build_agent_push({legacy, mismatched, row("fine", "windows", "")},
                                           "windows", always_in_scope, true, 1, &metrics);
    CHECK(push.rules_size() == 3); // delivery is unchanged
    CHECK(metrics.counter("yuzu_guardian_push_rule_unarmable_total",
                          {{"reason", "no_structured_spec"}}).value() == 1.0);
    CHECK(metrics.counter("yuzu_guardian_push_rule_unarmable_total",
                          {{"reason", "unarmable_spec"}}).value() == 1.0);
}

// #8952 G10-up-6: the create-time estimate (`rule_push_cost_bytes`) must not fall below the real
// serialized size, or the size gate at create would admit a set the send-time check withholds.
// Checked over rules of different shapes, from a bare spec to a many-parameter one.
TEST_CASE("rule_push_cost_bytes: the estimate is at least the serialized size of the push it "
          "describes",
          "[guardian_push_builder][sg5]") {
    for (const int params : {0, 1, 8, 64, 512}) {
        std::vector<GuaranteedStateRuleRow> rules;
        for (int i = 0; i < 6; ++i) {
            auto r = row("rule-" + std::to_string(i), "", i % 2 ? "tag:a" : "");
            nlohmann::json spec = nlohmann::json::parse(r.spec_json);
            for (int p = 0; p < params; ++p)
                spec["spark"]["params"]["k" + std::to_string(p)] = "v" + std::to_string(p);
            r.spec_json = spec.dump();
            r.name = "a rule name of ordinary length number " + std::to_string(i);
            rules.push_back(std::move(r));
        }
        std::size_t estimate = 0;
        for (const auto& r : rules)
            estimate += rule_push_cost_bytes(r);
        auto push = guardian::build_agent_push(rules, "windows", always_in_scope,
                                               /*full_sync=*/true, /*generation=*/1);
        REQUIRE(push.rules_size() == static_cast<int>(rules.size()));
        INFO("params per rule: " << params);
        CHECK(push.ByteSizeLong() <= estimate);
    }
}
