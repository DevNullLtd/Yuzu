/**
 * test_guardian_rule_body_shape.cpp — the shared Guardian rule type table and value sets
 * (guardian_rule_body_shape.hpp). Pure: no store, no PostgreSQL.
 */

#include "guardian_rule_body_shape.hpp"
#include "scope_engine.hpp" // kMaxRegexPattern

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <string>
#include <utility>
#include <vector>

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

// ── Create mode: the `scope` alias and its precedence (R2-qe-2) ─────────────────────────────
//
// REST create is the only caller that passes RuleBodyMode::Create. The effective scope is
// `scope_expr` when present (even empty), else the `scope` alias; both are held to the same bound
// and the same resolvability rule. Every refusal below has an accepted twin that differs only in
// the bad token, so a parse failure elsewhere cannot pass as the intended refusal.

TEST_CASE("check_rule_body Create: the scope alias is checked when scope_expr is absent",
          "[guardian][sg5][body_shape]") {
    const char* const good = "tag:env == \"prod\"";
    // Accepted twin: a valid alias alone.
    CHECK_FALSE(check_rule_body(json{{"scope", good}}, RuleBodyMode::Create).has_value());
    // The same alias with a bad token is refused with the field named scope_expr.
    const auto bad = check_rule_body(json{{"scope", "(("}}, RuleBodyMode::Create);
    REQUIRE(bad.has_value());
    CHECK(bad->field == "scope_expr");
    CHECK(bad->message == kRuleScopeExprInvalidText);
    CHECK(bad->audit_detail() == "invalid scope_expr value");
    // An unresolvable attribute through the alias is refused the same way.
    const auto unres =
        check_rule_body(json{{"scope", "ostyp != \"windows\""}}, RuleBodyMode::Create);
    REQUIRE(unres.has_value());
    CHECK(unres->message == kRuleScopeExprInvalidText);
    CHECK_FALSE(check_rule_body(json{{"scope", "ostype != \"windows\""}}, RuleBodyMode::Create)
                    .has_value());
    // The alias is bounded in bytes: the bound is the exact edge.
    const std::string edge =
        "tag:env == \"" + std::string(kRuleScopeExprMaxBytes - 13, 'a') + "\"";
    REQUIRE(edge.size() == kRuleScopeExprMaxBytes);
    CHECK_FALSE(check_rule_body(json{{"scope", edge}}, RuleBodyMode::Create).has_value());
    const auto big = check_rule_body(json{{"scope", edge + "a"}}, RuleBodyMode::Create);
    REQUIRE(big.has_value());
    CHECK(big->message == kRuleScopeExprText);
}

TEST_CASE("check_rule_body Create: scope_expr wins over the alias, even when empty",
          "[guardian][sg5][body_shape]") {
    const char* const good = "tag:env == \"prod\"";
    // A valid scope_expr with a broken alias: the alias is never read.
    CHECK_FALSE(check_rule_body(json{{"scope_expr", good}, {"scope", "(("}}, RuleBodyMode::Create)
                    .has_value());
    // A broken scope_expr with a valid alias: the scope_expr is the effective scope, so refused.
    const auto bad =
        check_rule_body(json{{"scope_expr", "(("}, {"scope", good}}, RuleBodyMode::Create);
    REQUIRE(bad.has_value());
    CHECK(bad->message == kRuleScopeExprInvalidText);
    // An EXPLICIT empty scope_expr is the effective scope: the alias is not read, so even a
    // broken one passes. This pins the "present wins" rule so a change to it is deliberate.
    CHECK_FALSE(check_rule_body(json{{"scope_expr", ""}, {"scope", "(("}}, RuleBodyMode::Create)
                    .has_value());
    // A non-string alias is a type refusal on create (the table row applies there), and an unused
    // field refusal on update.
    const auto typed = check_rule_body(json{{"scope", 5}}, RuleBodyMode::Create);
    REQUIRE(typed.has_value());
    CHECK(typed->field == "scope");
    CHECK(typed->audit_detail() == "invalid scope type");
    const auto unused = check_rule_body(json{{"scope", good}}, RuleBodyMode::Update);
    REQUIRE(unused.has_value());
    CHECK(unused->field == "scope");
    CHECK(unused->audit_detail() == "unused scope field");
}

TEST_CASE("check_rule_body: the order is unused scope, type table, id mismatch, then values",
          "[guardian][sg5][body_shape]") {
    // Update: an unused scope beats a wrong-typed member that sits earlier in the table.
    const auto a = check_rule_body(json{{"rule_id", 5}, {"scope", "x"}}, RuleBodyMode::Update);
    REQUIRE(a.has_value());
    CHECK(a->field == "scope");
    // The type table beats a value refusal.
    const auto b = check_rule_body(json{{"name", 5}, {"severity", "nope"}}, RuleBodyMode::Update);
    REQUIRE(b.has_value());
    CHECK(b->field == "name");
    CHECK(b->audit_detail() == "invalid name type");
    // A body rule_id that differs from the URL beats a value refusal; an equal or absent one
    // does not.
    const auto c = check_rule_body(json{{"rule_id", "other"}, {"severity", "nope"}},
                                   RuleBodyMode::Update, "mine");
    REQUIRE(c.has_value());
    CHECK(c->message == kRuleIdMismatchText);
    CHECK(c->audit_detail() == "unused rule_id field");
    const auto d = check_rule_body(json{{"rule_id", "mine"}, {"severity", "nope"}},
                                   RuleBodyMode::Update, "mine");
    REQUIRE(d.has_value());
    CHECK(d->field == "severity");
    // An EMPTY url id (create, MCP) never compares: the id is not a body-versus-URL question.
    CHECK_FALSE(check_rule_body(json{{"rule_id", "anything"}}, RuleBodyMode::Update, {})
                    .has_value());
    CHECK_FALSE(check_rule_body(json{{"rule_id", "anything"}}, RuleBodyMode::Create, "mine")
                    .has_value());
    // An empty object passes in both modes.
    CHECK_FALSE(check_rule_body(json::object(), RuleBodyMode::Create).has_value());
    CHECK_FALSE(check_rule_body(json::object(), RuleBodyMode::Update, "mine").has_value());
}

// ── rule_scope_expr_resolvable, directly (R2-qe-2) ───────────────────────────────────────────

TEST_CASE("rule_scope_expr_resolvable: each refusal class has an accepted twin",
          "[guardian][sg5][body_shape][scope]") {
    CHECK(rule_scope_expr_resolvable(""));

    // An unparseable expression, against a parseable one.
    CHECK_FALSE(rule_scope_expr_resolvable("(("));
    CHECK(rule_scope_expr_resolvable("tag:env == \"prod\""));

    // An unknown attribute under != or NOT (the case that would arm fleet-wide), against the real
    // one.
    CHECK_FALSE(rule_scope_expr_resolvable("ostyp != \"windows\""));
    CHECK(rule_scope_expr_resolvable("ostype != \"windows\""));
    CHECK_FALSE(rule_scope_expr_resolvable("NOT os == \"windows\""));
    CHECK(rule_scope_expr_resolvable("NOT tag:tier == \"x\""));

    // from_result_set is a scope kind a push never resolves.
    CHECK_FALSE(rule_scope_expr_resolvable("from_result_set:abc"));
    CHECK(rule_scope_expr_resolvable("tag:abc == \"x\""));

    // A bad ostype value under ==, != and IN (compared case-insensitively), against a good one.
    CHECK_FALSE(rule_scope_expr_resolvable("ostype == \"plan9\""));
    CHECK(rule_scope_expr_resolvable("ostype == \"Linux\""));
    CHECK_FALSE(rule_scope_expr_resolvable("ostype != \"plan9\""));
    CHECK(rule_scope_expr_resolvable("ostype != \"darwin\""));
    CHECK_FALSE(rule_scope_expr_resolvable("ostype IN (\"windows\", \"plan9\")"));
    CHECK(rule_scope_expr_resolvable("ostype IN (\"windows\", \"linux\")"));

    // A MATCHES pattern that does not compile, against one that does.
    CHECK_FALSE(rule_scope_expr_resolvable("hostname MATCHES \"(\""));
    CHECK(rule_scope_expr_resolvable("hostname MATCHES \"^web-\""));

    // A valid combination.
    CHECK(rule_scope_expr_resolvable("tag:env == \"prod\" AND ostype != \"linux\""));
    // The wrapper the body check calls agrees with the function it wraps.
    CHECK(rule_scope_expr_parses("ostype == \"windows\"") ==
          rule_scope_expr_resolvable("ostype == \"windows\""));
    CHECK(rule_scope_expr_parses("ostyp != \"windows\"") ==
          rule_scope_expr_resolvable("ostyp != \"windows\""));
}

// ── The resolvability residuals (R2-qe-2) ────────────────────────────────────────────────────
//
// rule_scope_expr_resolvable parses, then runs enablement::validate_selector_attributes against the
// durable scope kinds (guardian_rule_scope.cpp). Each refusal below has an accepted twin one step
// away, so a parse failure elsewhere cannot pass as the intended refusal. The bounds are the ones
// in validate_selector_attributes / is_valid_selector_key (enablement_resolver.hpp) and
// compile_matches (scope_engine.cpp).

TEST_CASE("rule_scope_expr_resolvable: a MATCHES pattern is bounded to 256 bytes",
          "[guardian][sg5][body_shape][scope]") {
    static_assert(yuzu::scope::kMaxRegexPattern == 256);
    const auto matches = [](const std::string& pattern) {
        return "hostname MATCHES \"" + pattern + "\"";
    };
    const std::size_t cap = yuzu::scope::kMaxRegexPattern;
    // The same all-literal pattern: at the cap it compiles, one byte over it is refused for length
    // alone (the pattern is a valid regex either way).
    CHECK(rule_scope_expr_resolvable(matches(std::string(cap, 'a'))));
    CHECK_FALSE(rule_scope_expr_resolvable(matches(std::string(cap + 1, 'a'))));
    // The bound counts bytes: 128 two-byte characters are 256 bytes, 129 are 258.
    std::string two_byte_128;
    for (int i = 0; i < 128; ++i)
        two_byte_128 += "\xC3\xA9";
    CHECK(rule_scope_expr_resolvable(matches(two_byte_128)));
    CHECK_FALSE(rule_scope_expr_resolvable(matches(two_byte_128 + "\xC3\xA9")));
    // It applies to MATCHES on any attribute, and inside a combinator.
    CHECK(rule_scope_expr_resolvable("tag:env MATCHES \"" + std::string(cap, 'a') + "\""));
    CHECK_FALSE(rule_scope_expr_resolvable("tag:env MATCHES \"" + std::string(cap + 1, 'a') + "\""));
    CHECK_FALSE(rule_scope_expr_resolvable("ostype == \"linux\" AND " +
                                           matches(std::string(cap + 1, 'a'))));
    // The body check reports it with the fixed invalid-scope text, well under the 2048-byte bound.
    const auto over = check_rule_body(json{{"scope_expr", matches(std::string(cap + 1, 'a'))}},
                                      RuleBodyMode::Update);
    REQUIRE(over.has_value());
    CHECK(over->message == kRuleScopeExprInvalidText);
    CHECK_FALSE(check_rule_body(json{{"scope_expr", matches(std::string(cap, 'a'))}},
                                RuleBodyMode::Update)
                    .has_value());
}

TEST_CASE("rule_scope_expr_resolvable: ostype is windows|linux|darwin, so macos is refused",
          "[guardian][sg5][body_shape][scope]") {
    // The ostype value domain is is_valid_agent_os (plugin_config_parsers.hpp): darwin, not macos.
    CHECK_FALSE(rule_scope_expr_resolvable("ostype == \"macos\""));
    CHECK(rule_scope_expr_resolvable("ostype == \"darwin\""));
    CHECK_FALSE(rule_scope_expr_resolvable("ostype != \"macos\""));
    CHECK(rule_scope_expr_resolvable("ostype != \"darwin\""));
    CHECK_FALSE(rule_scope_expr_resolvable("ostype IN (\"windows\", \"macos\")"));
    CHECK(rule_scope_expr_resolvable("ostype IN (\"windows\", \"darwin\")"));
    // Compared case-insensitively, as the evaluator does.
    CHECK_FALSE(rule_scope_expr_resolvable("ostype == \"MacOS\""));
    CHECK(rule_scope_expr_resolvable("ostype == \"Darwin\""));
    // Nested in a combinator the bad value is still found; the good twin passes.
    CHECK_FALSE(rule_scope_expr_resolvable(
        "tag:a == \"x\" AND (arch == \"x86_64\" OR ostype == \"macos\")"));
    CHECK(rule_scope_expr_resolvable(
        "tag:a == \"x\" AND (arch == \"x86_64\" OR ostype == \"darwin\")"));
    // The body check refuses it with the invalid-scope text; the twin passes.
    const auto r = check_rule_body(json{{"scope_expr", "ostype == \"macos\""}}, RuleBodyMode::Create);
    REQUIRE(r.has_value());
    CHECK(r->message == kRuleScopeExprInvalidText);
    CHECK_FALSE(check_rule_body(json{{"scope_expr", "ostype == \"darwin\""}}, RuleBodyMode::Create)
                    .has_value());
}

TEST_CASE("rule_scope_expr_resolvable: a tag: or props. key is 1-64 bytes of [A-Za-z0-9_.:-] and never *",
          "[guardian][sg5][body_shape][scope]") {
    for (const char* prefix : {"tag:", "props."}) {
        INFO(prefix);
        const auto cond = [&](const std::string& key) {
            return std::string(prefix) + key + " == \"x\"";
        };
        // The 64-byte edge: in at 64, out at 65.
        CHECK(rule_scope_expr_resolvable(cond(std::string(64, 'a'))));
        CHECK_FALSE(rule_scope_expr_resolvable(cond(std::string(65, 'a'))));
        // An empty key names no stored tag or property.
        CHECK_FALSE(rule_scope_expr_resolvable(cond("")));
        CHECK(rule_scope_expr_resolvable(cond("a")));
        // `*` is legal to the tokenizer (an identifier character) but is no stored key.
        CHECK_FALSE(rule_scope_expr_resolvable(cond("a*")));
        CHECK_FALSE(rule_scope_expr_resolvable(cond("*")));
        // Every allowed punctuation character is accepted inside a key, upper case too.
        CHECK(rule_scope_expr_resolvable(cond("A.b-c_d:e9")));
        // The key bounds are decoded through LEN() and STARTSWITH() too: the synthetic form does
        // not bypass them.
        CHECK(rule_scope_expr_resolvable(std::string("LEN(") + prefix + "a) > 3"));
        CHECK_FALSE(rule_scope_expr_resolvable(std::string("LEN(") + prefix + "a*) > 3"));
        CHECK_FALSE(rule_scope_expr_resolvable(std::string("LEN(") + prefix + std::string(65, 'a') +
                                               ") > 3"));
        CHECK(rule_scope_expr_resolvable(std::string("STARTSWITH(") + prefix + "a, \"p\")"));
        CHECK_FALSE(rule_scope_expr_resolvable(std::string("STARTSWITH(") + prefix +
                                               std::string(65, 'a') + ", \"p\")"));
    }
    // The prefix must be the whole prefix: `props` alone, `tag` alone and other near-misses are
    // unknown attributes.
    CHECK_FALSE(rule_scope_expr_resolvable("props == \"x\""));
    CHECK_FALSE(rule_scope_expr_resolvable("props_k == \"x\""));
    CHECK_FALSE(rule_scope_expr_resolvable("tag == \"x\""));
    CHECK_FALSE(rule_scope_expr_resolvable("TAG:a == \"x\""));
}

TEST_CASE("rule_scope_expr_resolvable: LEN, STARTSWITH and the plain attributes are accepted, "
          "their near-misses are not",
          "[guardian][sg5][body_shape][scope]") {
    CHECK(rule_scope_expr_resolvable("LEN(tag:x) > 3"));
    CHECK_FALSE(rule_scope_expr_resolvable("LEN(tag:) > 3"));
    CHECK(rule_scope_expr_resolvable("STARTSWITH(hostname, \"web-\")"));
    CHECK_FALSE(rule_scope_expr_resolvable("STARTSWITH(hostnam, \"web-\")"));
    CHECK(rule_scope_expr_resolvable("LEN(arch) > 3"));
    CHECK_FALSE(rule_scope_expr_resolvable("LEN(ostyp) > 3"));
    // from_result_set is excluded from the durable kinds, also under the synthetic forms.
    CHECK_FALSE(rule_scope_expr_resolvable("LEN(from_result_set:rs_abc) > 0"));
    CHECK_FALSE(rule_scope_expr_resolvable("STARTSWITH(from_result_set:rs_abc, \"t\")"));

    CHECK(rule_scope_expr_resolvable("props.k == \"x\""));
    CHECK_FALSE(rule_scope_expr_resolvable("props-k == \"x\""));
    CHECK(rule_scope_expr_resolvable("arch == \"x86_64\""));
    CHECK_FALSE(rule_scope_expr_resolvable("archs == \"x86_64\""));
    CHECK(rule_scope_expr_resolvable("agent_version == \"0.12.0\""));
    CHECK_FALSE(rule_scope_expr_resolvable("agent-version == \"0.12.0\""));
    CHECK(rule_scope_expr_resolvable("hostname LIKE \"WIN-%\""));
    CHECK_FALSE(rule_scope_expr_resolvable("host_name LIKE \"WIN-%\""));
}

TEST_CASE("Guardian rule body: a NUL byte in a text field is a client error naming the field",
          "[guardian][sg5][body_shape]") {
    // The database refuses a NUL, so without this check a NUL name answered a retryable 503.
    for (const char* key : {"name", "yaml_source", "scope_expr"}) {
        nlohmann::json body = nlohmann::json::object();
        body[key] = std::string("a\0b", 3);
        const auto refusal = check_rule_body(body, RuleBodyMode::Create);
        REQUIRE(refusal);
        CHECK(refusal->field == key);
        CHECK(refusal->kind == RuleBodyRefusalKind::Value);
        CHECK(refusal->message.find("NUL byte") != std::string_view::npos);
    }
    // The `scope` alias is checked on create only (update refuses `scope` outright, earlier).
    nlohmann::json alias = {{"scope", std::string("a\0b", 3)}};
    const auto on_create = check_rule_body(alias, RuleBodyMode::Create);
    REQUIRE(on_create);
    CHECK(on_create->field == "scope");
    // A clean body still passes.
    CHECK_FALSE(check_rule_body(nlohmann::json{{"name", "ok"}}, RuleBodyMode::Create));
}

TEST_CASE("Guardian rule body: a member equal to the stored value skips the value checks only",
          "[guardian][sg5][body_shape]") {
    const std::string long_scope(kRuleScopeExprMaxBytes + 1, 'x');
    const std::string long_yaml(kRuleYamlSourceMaxBytes + 1, 'y');
    const StoredRuleStrings stored{"n", "Critical", "Windows", long_scope, long_yaml};

    // Sent back unchanged, each legacy value passes.
    nlohmann::json echo = {{"severity", "Critical"},
                           {"os_target", "Windows"},
                           {"scope_expr", long_scope},
                           {"yaml_source", long_yaml}};
    CHECK_FALSE(check_rule_body(echo, RuleBodyMode::Update, {}, &stored));

    // The same body without the stored rule is refused (create, or no stored row).
    CHECK(check_rule_body(echo, RuleBodyMode::Update));

    // A different bad value is still refused, field by field.
    for (const auto& [key, bad] : std::vector<std::pair<const char*, std::string>>{
             {"severity", "Urgent"}, {"os_target", "Plan9"}, {"yaml_source", long_yaml + "z"}}) {
        nlohmann::json body = {{key, bad}};
        const auto refusal = check_rule_body(body, RuleBodyMode::Update, {}, &stored);
        REQUIRE(refusal);
        CHECK(refusal->field == key);
    }
    // The type check is never skipped, and neither is the NUL check.
    CHECK(check_rule_body(nlohmann::json{{"severity", 5}}, RuleBodyMode::Update, {}, &stored));
    const std::string nul_name("a\0b", 3); // named, so the stored view below does not dangle
    const StoredRuleStrings nul_stored{nul_name, "", "", "", ""};
    CHECK(check_rule_body(nlohmann::json{{"name", std::string("a\0b", 3)}}, RuleBodyMode::Update,
                          {}, &nul_stored));
}

TEST_CASE("Guardian rule body: the audit target is cut with a marker no rule id can hold",
          "[guardian][sg5][body_shape]") {
    CHECK(capped_audit_target("rule-1") == "rule-1");
    const std::string exact(kRuleAuditTargetMaxBytes, 'a');
    CHECK(capped_audit_target(exact) == exact);
    const std::string over(kRuleAuditTargetMaxBytes + 40, 'a');
    const auto cut = capped_audit_target(over);
    CHECK(cut.size() == kRuleAuditTargetMaxBytes);
    CHECK(cut.back() == '~');
    CHECK(cut != exact);
}

TEST_CASE("Guardian rule body: the REST remediation names the field", "[guardian][sg5][body_shape]") {
    const auto sev = check_rule_body(nlohmann::json{{"severity", "x"}}, RuleBodyMode::Create);
    REQUIRE(sev);
    CHECK(sev->remediation() == "correct severity and re-send");
    const auto scope = check_rule_body(nlohmann::json{{"scope_expr", "nonsense_attr == 1"}},
                                       RuleBodyMode::Create);
    REQUIRE(scope);
    CHECK(scope->remediation().find("discover_scope_kinds") != std::string::npos);
    const auto alias = check_rule_body(nlohmann::json{{"scope", "x"}}, RuleBodyMode::Update);
    REQUIRE(alias);
    CHECK(alias->remediation() == "send scope_expr instead of scope");
}
