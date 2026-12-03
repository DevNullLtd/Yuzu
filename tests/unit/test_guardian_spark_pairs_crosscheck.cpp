/**
 * test_guardian_spark_pairs_crosscheck.cpp - binds the server's spark x assertion pairing table
 * (guardian::kKnownGuardPairs, server/core/src/guardian_spark_pairs.hpp, the empty-rule-set guard
 * of #5718) to the agent's own Spark-bridge parser (agents/core/src/guardian_spark_bridge.hpp).
 *
 * Agent suite on purpose: see the note in the test case.
 */

// Relative include on purpose: the agent test target has no server include directory, and this one
// header is dependency-free (<array>, <string_view>).
#include "../../server/core/src/guardian_spark_pairs.hpp"

#include "guardian_spark_bridge.hpp"
#include "guaranteed_state.pb.h"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

TEST_CASE("CROSS-CHECK: guardian::kKnownGuardPairs == the pairs the agent's Spark-bridge parser "
          "accepts (#5718 empty-rule-set guard pairing)",
          "[guardian][assertion][crosscheck][spark]") {
    // The table is hand-kept on the server. This binds it to the agent: every spark type x every
    // assertion type the server publishes (3 x 5) is built as a minimal rule and run through the
    // agent's own parser `rule_assertion_from_rule` (agents/core/src/guardian_spark_bridge.hpp,
    // the same function the Spark arming path calls), and the agent must accept the pair if and
    // only if `guard_spark_assertion_fit` says it fits. A pair added to or dropped from the table
    // without the agent, or an agent change without the table, fails here.
    //
    // Why this lives in the agent suite: `rule_assertion_from_rule` calls the non-inline
    // `parse_resilience_params` (agent-core), so only a target that links yuzu_agent_core can run
    // it, and the server test binary does not (it reaches the agent tree for headers only). The
    // server side of the table is reached through guardian_spark_pairs.hpp, a header with no
    // dependencies beyond <array> and <string_view>, included by relative path.
    //
    // Params: `rule_assertion_from_rule` requires no assertion param for a valid pair (the
    // expected hash, max_bytes, the expected value and the value name all have defaults or may be
    // empty), so a rule carrying only spark.type and assertion.type is accepted for a valid pair.
    // `spark_spec_from_rule` is keyed on the spark type alone (it never reads the assertion type),
    // so it is checked with the smallest params its spark type requires (path, service_name,
    // hive) and must accept every fitting pair: it adds no pairing constraint of its own.
    //
    // NOT bound here: the LEGACY arming path (guardian_engine.cpp `start_guard_for_rule_locked`,
    // which keys on the same strings). It arms real OS guards and is private to the engine, so it is
    // not run here: the table is bound to it only through the Spark bridge, which carries the same
    // three sets, and by reading.
    using Rule = ::yuzu::guardian::v1::GuaranteedStateRule;
    namespace guardian = yuzu::server::guardian;
    const auto min_param_for = [](std::string_view spark) -> std::pair<const char*, const char*> {
        if (spark == "file-change")
            return {"path", "/tmp/yuzu_test_pair"};
        if (spark == "service-status-change")
            return {"service_name", "yuzu_test_svc"};
        return {"hive", "HKLM"};
    };
    std::size_t pairs_seen = 0;
    std::size_t accepted = 0;
    for (const auto spark : guardian::kKnownGuardSparkTypes) {
        for (const auto assertion : guardian::kKnownGuardAssertionTypes) {
            ++pairs_seen;
            INFO(spark << " + " << assertion);
            Rule rule;
            rule.set_rule_id("yuzu_test_pairing");
            rule.mutable_spark()->set_type(std::string(spark));
            rule.mutable_assertion()->set_type(std::string(assertion));
            const auto agent_result = yuzu::agent::rule_assertion_from_rule(rule);
            const bool fits = guardian::guard_spark_assertion_fit(spark, assertion);
            CHECK(agent_result.has_value() == fits);
            if (agent_result.has_value())
                ++accepted;
            if (fits) {
                const auto [key, value] = min_param_for(spark);
                (*rule.mutable_assertion()->mutable_params())[key] = value;
                CHECK(yuzu::agent::spark_spec_from_rule(rule).has_value());
            }
        }
    }
    // The product really was 3 x 5, and the agent accepted exactly the table's rows.
    CHECK(pairs_seen == guardian::kKnownGuardSparkTypes.size() * guardian::kKnownGuardAssertionTypes.size());
    CHECK(pairs_seen == 15);
    CHECK(accepted == guardian::kKnownGuardPairs.size());
}
