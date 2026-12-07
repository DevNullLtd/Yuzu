#pragma once

// The Guardian spark-type, assertion-type and pairing tables, split out of guardian_push_builder.hpp
// so the AGENT test suite can bind them to the agent's own parser without pulling in the server's
// store and proto headers. This header is deliberately dependency-light (<array>, <string_view>
// only) and must stay that way: tests/unit/test_guardian_spark_pairs_crosscheck.cpp includes it by
// relative path from the agent test target. guardian_push_builder.hpp includes it, so every
// existing user of these names keeps compiling unchanged.

#include <array>
#include <string_view>

namespace yuzu::server::guardian {

// The 3 guard-type ("spark.type") tokens this matrix explicitly distinguishes.
// Single source shared with guardian_routes.cpp's platform-matrix-stale
// detectability counter's closed Prometheus label set (that counter now
// aliases this array directly — no third copy), and cross-checked against the
// published schema catalog's "spark"-kind entries by
// test_guardian_resilience_schema.cpp's CROSS-CHECK test (governance Gate 4
// finding, #4252 consolidated round) — so the schema catalog and this array
// can no longer drift out of sync silently.
//
// What that cross-check does NOT bind (governance Gate 8 re-review,
// architect + consistency-auditor): guardian_push_builder.hpp's guardian_guard_supported_on_platform
// if-chain is a set of STRING LITERALS, not a lookup over this array —
// adding a 4th entry here and to the schema catalog, with no corresponding
// branch in that function, leaves the cross-check green while the actual
// platform-support decision silently falls through to the Windows-only
// default. test_guardian_push_builder.cpp's platform test pins this array's
// entries against that function's literal branches directly (an
// unrecognised entry there fails loudly); update BOTH tests, and this
// function's branch, when adding a spark type — the schema-registry side is
// guardian_schema_registry.cpp's build_catalog().
inline constexpr std::array<std::string_view, 3> kKnownGuardSparkTypes = {
    "registry-change", "file-change", "service-status-change"};

// The 5 assertion ("assertion.type") tokens the server publishes: the "assertion"-kind entries of
// the schema catalog (guardian_schema_registry.cpp's build_catalog()), the types
// validate_assertion_params (guardian_rule_spec.cpp) gives params checks to. The empty-rule-set
// guard (`push_row_has_armable_spec`) counts a row only when its assertion type is one of these
// AND it fits the row's spark type (`kKnownGuardPairs` below). Authoring (`derive_rule_spec`)
// refuses a spark or assertion type outside these arrays (SG-5), so a typo'd one is a 400 and is
// never stored; a row stored before that change can still carry one, and arms nothing.
// test_guardian_resilience_schema.cpp's CROSS-CHECK test binds this array to the
// catalog's "assertion"-kind entries, and its two `service-<state>` entries to
// supported_service_states(), so a type added to the catalog without an entry here fails that
// test. Update this array, the catalog and validate_assertion_params together when adding an
// assertion type.
inline constexpr std::array<std::string_view, 5> kKnownGuardAssertionTypes = {
    "registry-value-equals", "file-exists", "file-hash-equals", "service-running",
    "service-stopped"};

// One valid (spark type, assertion type) pairing.
struct GuardSparkAssertionPair {
    std::string_view spark_type;
    std::string_view assertion_type;
};

// The spark and assertion types an agent arms TOGETHER. Authoring (`derive_rule_spec`) refuses a
// pair outside this table (SG-5; the schema catalog records no pairing), because an agent arms
// nothing for a mismatched pair; a row stored before that change can still hold one, so the
// empty-rule-set guard (`push_row_has_armable_spec`) also requires the row's pair to be in this
// table (exact, case-sensitive). The table is the
// INTERSECTION of what the agent's two arming backends accept, and today the two agree:
//   - legacy guards, agents/core/src/guardian_engine.cpp `start_guard_for_rule_locked`:
//     file-change takes file-exists or file-hash-equals, service-status-change takes
//     service-running or service-stopped, registry-change takes registry-value-equals;
//   - Spark path, agents/core/src/guardian_spark_bridge.hpp `rule_assertion_from_rule`: the same
//     three sets, keyed on the same three spark tokens (`spark_type_from_token`).
// Each side refuses any other assertion for its spark type, so a pair outside this table arms
// nothing on either backend. test_guardian_resilience_schema.cpp cross-checks the table against
// `kKnownGuardSparkTypes` and `kKnownGuardAssertionTypes`, and the `static_assert`s below check
// the same bindings at compile time. tests/unit/test_guardian_spark_pairs_crosscheck.cpp (the
// agent suite, because `rule_assertion_from_rule` needs agent-core to link) binds the table to the
// agent's Spark-bridge parser: it runs every spark type x assertion type through it and requires
// the agent to accept the pair if and only if it is a row here. That test does NOT
// reach the legacy engine's strings (`start_guard_for_rule_locked` arms real OS guards and is not
// run by it), so the legacy side is bound only through that Spark-bridge test and by reading. Adding a
// spark or assertion type means a row here too.
inline constexpr std::array<GuardSparkAssertionPair, 5> kKnownGuardPairs = {{
    {"registry-change", "registry-value-equals"},
    {"file-change", "file-exists"},
    {"file-change", "file-hash-equals"},
    {"service-status-change", "service-running"},
    {"service-status-change", "service-stopped"},
}};

// True when `assertion_type` is one `spark_type` arms with (exact, case-sensitive match).
[[nodiscard]] constexpr bool guard_spark_assertion_fit(std::string_view spark_type,
                                                       std::string_view assertion_type) noexcept {
    for (const auto& pair : kKnownGuardPairs) {
        if (pair.spark_type == spark_type && pair.assertion_type == assertion_type)
            return true;
    }
    return false;
}

namespace detail_pairs {
[[nodiscard]] constexpr bool pair_types_are_published() noexcept {
    for (const auto& pair : kKnownGuardPairs) {
        bool spark_known = false;
        for (const auto s : kKnownGuardSparkTypes)
            spark_known = spark_known || s == pair.spark_type;
        bool assertion_known = false;
        for (const auto a : kKnownGuardAssertionTypes)
            assertion_known = assertion_known || a == pair.assertion_type;
        if (!spark_known || !assertion_known)
            return false;
    }
    return true;
}
} // namespace detail_pairs
static_assert(detail_pairs::pair_types_are_published(),
              "every kKnownGuardPairs row must name a published spark type and assertion type");
static_assert(guard_spark_assertion_fit("file-change", "file-exists") &&
                  !guard_spark_assertion_fit("file-change", "service-running") &&
                  !guard_spark_assertion_fit("registry-change", "file-exists"),
              "kKnownGuardPairs lookup is exact and does not mix the families");

} // namespace yuzu::server::guardian
