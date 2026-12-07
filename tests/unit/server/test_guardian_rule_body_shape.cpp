/**
 * test_guardian_rule_body_shape.cpp — the shared Guardian rule type table and value sets
 * (guardian_rule_body_shape.hpp). Pure: no store, no PostgreSQL.
 */

#include "guardian_rule_body_shape.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <string>

using namespace yuzu::server::guardian;
using nlohmann::json;

namespace {

json wrong_value_for(RuleFieldKind k, int variant) {
    // Every JSON kind that is NOT the field's own.
    const json all[] = {json("s"), json(true), json::object(), json(5), json(nullptr), json::array()};
    int seen = 0;
    for (const auto& v : all) {
        if (json_matches_kind(v, k))
            continue;
        if (seen++ == variant)
            return v;
    }
    return json();
}

json right_value_for(RuleFieldKind k) {
    switch (k) {
    case RuleFieldKind::String:
        return "x";
    case RuleFieldKind::Boolean:
        return true;
    case RuleFieldKind::Object:
        return json::object();
    }
    return json();
}

} // namespace

TEST_CASE("Guardian rule body shape: the type table has twelve rows and each wrong kind is named",
          "[guardian][sg5][body_shape]") {
    REQUIRE(kRuleBodyFields.size() == 12);
    for (const auto& f : kRuleBodyFields) {
        INFO(f.name);
        // A right-typed member passes.
        json ok = {{std::string(f.name), right_value_for(f.kind)}};
        CHECK(first_wrong_typed_rule_field(ok) == nullptr);
        // Every wrong kind (null included) is refused with that row's own message.
        for (int variant = 0; variant < 5; ++variant) {
            json bad = {{std::string(f.name), wrong_value_for(f.kind, variant)}};
            INFO(bad.dump());
            const auto* hit = first_wrong_typed_rule_field(bad);
            REQUIRE(hit != nullptr);
            CHECK(hit->name == f.name);
            CHECK(hit->message.find(f.name) == 0); // "<field> must be a JSON ..."
        }
    }
}

TEST_CASE("Guardian rule body shape: the earlier row wins, an absent or unknown key is ignored, a "
          "non-object body is left to the caller",
          "[guardian][sg5][body_shape]") {
    const json two = {{"enabled", "yes"}, {"rule_id", 7}}; // enabled sits LATER in the table
    const auto* hit = first_wrong_typed_rule_field(two);
    REQUIRE(hit != nullptr);
    CHECK(hit->name == "rule_id");

    CHECK(first_wrong_typed_rule_field(json::object()) == nullptr);
    CHECK(first_wrong_typed_rule_field(json{{"unknown_key", 5}}) == nullptr);
    CHECK(first_wrong_typed_rule_field(json{{"version", "not-a-number"}}) == nullptr); // read strictly elsewhere
    CHECK(first_wrong_typed_rule_field(json::array()) == nullptr);
    CHECK(first_wrong_typed_rule_field(json(nullptr)) == nullptr);
}

TEST_CASE("Guardian rule value sets: exact tokens, boundaries in bytes, near-misses refused",
          "[guardian][sg5][body_shape]") {
    for (const char* ok : {"critical", "high", "medium", "low"})
        CHECK(rule_severity_ok(ok));
    for (const char* bad : {"", "Critical", "HIGH", "all", " low", "low ", "info"})
        CHECK_FALSE(rule_severity_ok(bad));

    for (const char* ok : {"", "windows", "linux", "macos"})
        CHECK(rule_os_target_ok(ok));
    for (const char* bad : {"Windows", "darwin", "all", "macOS", "linux ", "win"})
        CHECK_FALSE(rule_os_target_ok(bad));

    CHECK(rule_scope_expr_ok(std::string(2048, 'a')));
    CHECK_FALSE(rule_scope_expr_ok(std::string(2049, 'a')));
    // 1025 two-byte characters = 2050 bytes: over the bound although only 1025 characters.
    std::string two_byte;
    for (int i = 0; i < 1025; ++i)
        two_byte += "\xC3\xA9";
    CHECK_FALSE(rule_scope_expr_ok(two_byte));
    CHECK(rule_scope_expr_ok(""));

    CHECK(kRuleScopeExprText == "scope_expr must be at most 2048 bytes");
    static_assert(kRuleScopeExprMaxBytes == 2048);
}

TEST_CASE("check_rule_body: scope_expr must parse, yaml_source is bounded, on every mode",
          "[guardian][sg5][body_shape]") {
    for (const auto mode : {RuleBodyMode::Create, RuleBodyMode::Update}) {
        // A valid expression, an empty one and an absent one pass.
        CHECK_FALSE(check_rule_body(json{{"scope_expr", "tag:env == \"prod\""}}, mode).has_value());
        CHECK_FALSE(check_rule_body(json{{"scope_expr", ""}}, mode).has_value());
        CHECK_FALSE(check_rule_body(json::object(), mode).has_value());
        // A non-empty one that does not parse is refused with the fixed text, naming the field.
        for (const char* bad : {"((", "tag:", "ostype ==", "AND AND"}) {
            INFO(bad);
            const auto r = check_rule_body(json{{"scope_expr", bad}}, mode);
            REQUIRE(r.has_value());
            CHECK(r->field == "scope_expr");
            CHECK(r->message == kRuleScopeExprInvalidText);
            CHECK(r->audit_detail() == "invalid scope_expr value");
        }
        // yaml_source: the boundary is in bytes.
        CHECK_FALSE(
            check_rule_body(json{{"yaml_source", std::string(kRuleYamlSourceMaxBytes, 'a')}}, mode)
                .has_value());
        const auto big =
            check_rule_body(json{{"yaml_source", std::string(kRuleYamlSourceMaxBytes + 1, 'a')}}, mode);
        REQUIRE(big.has_value());
        CHECK(big->field == "yaml_source");
        CHECK(big->message == kRuleYamlSourceText);
    }
    // On create the `scope` alias is the effective scope when scope_expr is absent, so it parses too.
    const auto alias = check_rule_body(json{{"scope", "(("}}, RuleBodyMode::Create);
    REQUIRE(alias.has_value());
    CHECK(alias->message == kRuleScopeExprInvalidText);
    // The size bound is checked before the parse: an oversize unparseable scope names the bound.
    const auto both = check_rule_body(json{{"scope_expr", std::string(2049, '(')}}, RuleBodyMode::Update);
    REQUIRE(both.has_value());
    CHECK(both->message == kRuleScopeExprText);
}

TEST_CASE("check_rule_body: a scope that parses but names an unresolvable attribute is refused",
          "[guardian][sg5][body_shape]") {
    // `!=` and NOT invert the resolver's empty answer for an unknown attribute into "every agent",
    // so these would arm fleet-wide if accepted.
    for (const char* bad : {"ostyp != \"windows\"", "NOT os == \"windows\"", "os != \"linux\"",
                            "from_result_set:abc", "hostname MATCHES \"(\"",
                            "ostype == \"plan9\""}) {
        INFO(bad);
        const auto r = check_rule_body(json{{"scope_expr", bad}}, RuleBodyMode::Update);
        REQUIRE(r.has_value());
        CHECK(r->message == kRuleScopeExprInvalidText);
    }
    // Real attributes, a tag, a combination and a NOT over a real one pass.
    for (const char* ok : {"ostype == \"windows\"", "tag:env == \"prod\" AND ostype != \"linux\"",
                           "NOT tag:tier == \"x\"", "hostname MATCHES \"^web-\""}) {
        INFO(ok);
        CHECK_FALSE(check_rule_body(json{{"scope_expr", ok}}, RuleBodyMode::Update).has_value());
    }
}

TEST_CASE("check_rule_body: name is bounded in bytes", "[guardian][sg5][body_shape]") {
    CHECK_FALSE(check_rule_body(json{{"name", std::string(kRuleNameMaxBytes, 'n')}},
                                RuleBodyMode::Update)
                    .has_value());
    const auto r =
        check_rule_body(json{{"name", std::string(kRuleNameMaxBytes + 1, 'n')}}, RuleBodyMode::Create);
    REQUIRE(r.has_value());
    CHECK(r->field == "name");
    CHECK(r->message == kRuleNameText);
}
