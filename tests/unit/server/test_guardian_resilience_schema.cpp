/**
 * test_guardian_resilience_schema.cpp — C3b server-side resilience param
 * validation + the published JSON Schema catalog (guardian_resilience_schema.hpp
 * / guardian_schema_registry.hpp).
 *
 * The DRIFT GUARD that matters: the param-spec table is the single source for
 * BOTH the validator and the schema, and the final TEST_CASE binds that table's
 * key set to the agent's resilience_keys (the contract G9 schema↔handler
 * cross-check). A rename on either side fails here. This file is the only place
 * the server test binary reaches into the agent include tree — header-only
 * constexpr, no link (see tests/meson.build).
 */

#include "guardian_push_builder.hpp" // guardian::kKnownGuardSparkTypes (cross-check)
#include "guardian_resilience_schema.hpp"
#include "guardian_rule_body_shape.hpp"
#include "guardian_rule_spec.hpp" // derive_rule_spec + dangerous-key denylist (H1)
#include "guardian_schema_registry.hpp"

#include <yuzu/agent/guard_registry.hpp>      // registry_support::kHives / kValueTypes (cross-check)
#include <yuzu/agent/guard_service.hpp>       // service_support::kStates (cross-check)
#include <yuzu/agent/resilience_strategy.hpp> // resilience_keys (cross-check)
#include <yuzu/registry_expected.hpp>

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server::guardian;
using nlohmann::json;

namespace {
// Validate a params object built from a JSON literal; return the (mutated)
// params plus whether it was accepted.
struct Outcome {
    bool ok;
    std::string message;
    json params;
};
Outcome run(json params) {
    auto err = validate_and_canonicalize_resilience_params(params);
    return {!err.has_value(), err ? err->message : std::string{}, std::move(params)};
}
} // namespace

TEST_CASE("resilience validate: empty / persist defaults accepted", "[guardian][resilience][validate]") {
    CHECK(run(json::object()).ok);
    CHECK(run(json{{"mode", "persist"}}).ok);
    // mode canonicalised to lowercase token
    auto o = run(json{{"mode", "PERSIST"}});
    CHECK(o.ok);
    CHECK(o.params["mode"] == "persist");
}

TEST_CASE("resilience validate: mode must be a known token", "[guardian][resilience][validate]") {
    CHECK_FALSE(run(json{{"mode", "nonsense"}}).ok);
    CHECK_FALSE(run(json{{"mode", 3}}).ok); // not a string
    auto o = run(json{{"mode", "Backoff"}});
    CHECK(o.ok);
    CHECK(o.params["mode"] == "backoff");
}

TEST_CASE("resilience validate: Bounded max_attempts bounds", "[guardian][resilience][validate][bounded]") {
    // 0 degenerates to never-give-up (== Persist) — rejected (min 1).
    CHECK_FALSE(run(json{{"mode", "bounded"}, {"max_attempts", 0}}).ok);
    // absent → default 5, accepted.
    CHECK(run(json{{"mode", "bounded"}}).ok);
    // present + in range → accepted and canonicalised to a decimal string.
    auto o = run(json{{"mode", "bounded"}, {"max_attempts", 3}});
    CHECK(o.ok);
    CHECK(o.params["max_attempts"] == "3");
    // numeric string accepted equally (lenient-in).
    CHECK(run(json{{"mode", "bounded"}, {"max_attempts", "3"}}).ok);
}

TEST_CASE("resilience validate: quiet_reset_s=0 rejected when relevant",
          "[guardian][resilience][validate][bounded]") {
    // quiet_reset_s=0 → quiet always true → never gives up; min is 1.
    CHECK_FALSE(run(json{{"mode", "bounded"}, {"quiet_reset_s", 0}}).ok);
    CHECK(run(json{{"mode", "bounded"}, {"quiet_reset_s", 30}}).ok);
}

TEST_CASE("resilience validate: resume_after_s=0 and event_debounce_ms=0 are valid",
          "[guardian][resilience][validate]") {
    CHECK(run(json{{"mode", "bounded"}, {"resume_after_s", 0}}).ok); // 0 = stay given up
    CHECK(run(json{{"mode", "persist"}, {"event_debounce_ms", 0}}).ok); // 0 = no debounce
}

TEST_CASE("resilience validate: Backoff initial <= max cross-field",
          "[guardian][resilience][validate][backoff]") {
    CHECK(run(json{{"mode", "backoff"}, {"backoff_initial_ms", 500}, {"backoff_max_ms", 8000}}).ok);
    CHECK_FALSE(
        run(json{{"mode", "backoff"}, {"backoff_initial_ms", 8000}, {"backoff_max_ms", 500}}).ok);
    // initial against the DEFAULT max (60000): 100000 > 60000 → rejected even
    // though max is absent (effective-value cross-check).
    CHECK_FALSE(run(json{{"mode", "backoff"}, {"backoff_initial_ms", 100000}}).ok);
}

TEST_CASE("resilience validate: overflow-bounded seconds", "[guardian][resilience][validate]") {
    // Far beyond the 1-year cap — must reject, not wrap when the agent does *1000.
    CHECK_FALSE(run(json{{"mode", "bounded"}, {"quiet_reset_s", 99999999999ull}}).ok);
}

TEST_CASE("resilience validate: lenient-in passes through mode-irrelevant params",
          "[guardian][resilience][validate][lenient]") {
    // A Persist rule carrying backoff_* is NOT rejected, and the irrelevant value
    // is passed through untouched (even if it would be out of range / garbage for
    // Backoff).
    auto o = run(json{{"mode", "persist"}, {"backoff_initial_ms", 999999999}});
    CHECK(o.ok);
    CHECK(o.params["backoff_initial_ms"] == 999999999); // untouched (still a number)
    CHECK(run(json{{"mode", "persist"}, {"backoff_initial_ms", "fast"}}).ok); // garbage, irrelevant
}

TEST_CASE("resilience validate: load-bearing param must be a non-negative integer",
          "[guardian][resilience][validate]") {
    CHECK_FALSE(run(json{{"mode", "bounded"}, {"max_attempts", "abc"}}).ok);
    CHECK_FALSE(run(json{{"mode", "bounded"}, {"max_attempts", -1}}).ok);
    CHECK_FALSE(run(json{{"mode", "bounded"}, {"max_attempts", 1.5}}).ok);
}

TEST_CASE("resilience schema: shape + bounds", "[guardian][resilience][schema]") {
    auto s = resilience_params_schema();
    REQUIRE(s.is_object());
    CHECK(s["type"] == "object");
    const auto& props = s["properties"];
    REQUIRE(props.contains("mode"));
    CHECK(props["mode"]["enum"] == json::array({"persist", "backoff", "bounded"}));
    REQUIRE(props.contains("max_attempts"));
    CHECK(props["max_attempts"]["minimum"] == 1);
    // mode-relevance is machine-discoverable
    CHECK(props["max_attempts"]["x-applies-to-modes"] == json::array({"bounded"}));
    // other remediation params may coexist in remediation.params
    CHECK(s["additionalProperties"] == true);
}

TEST_CASE("schema catalog: parses, lists Slice-A types, stable content ETag",
          "[guardian][schema][catalog]") {
    const auto& cat = guardian_schema_catalog();
    CHECK_FALSE(cat.etag.empty());
    // built-once cache → identical ETag across calls
    CHECK(guardian_schema_catalog().etag == cat.etag);

    auto j = json::parse(cat.json);
    REQUIRE(j.contains("schemas"));
    REQUIRE(j["schemas"].is_array());
    std::vector<std::string> types;
    for (const auto& e : j["schemas"]) {
        CHECK(e.contains("kind"));
        CHECK(e.contains("type"));
        // G9 shape: {kind, type, json_schema} — the schema is nested and is a
        // WELL-FORMED JSON Schema (type:object), not the discriminator clobbered
        // over the schema's own type keyword.
        REQUIRE(e.contains("json_schema"));
        CHECK(e["json_schema"]["type"] == "object");
        CHECK(e["json_schema"]["properties"].contains("type"));
        types.push_back(e["type"].get<std::string>());
    }
    auto has = [&](const char* t) {
        return std::find(types.begin(), types.end(), t) != types.end();
    };
    CHECK(has("registry-change"));
    CHECK(has("registry-value-equals"));
    CHECK(has("alert-only"));
    CHECK(has("enforce"));
    // Change B file types.
    CHECK(has("file-change"));
    CHECK(has("file-exists"));
    CHECK(has("file-hash-equals"));
    // PR5 service types.
    CHECK(has("service-status-change"));
    CHECK(has("service-running"));
    CHECK(has("service-stopped"));
    // service-disabled (start-type config) is deliberately NOT published until the
    // agent arms it — it is registry-expressible today.
    CHECK_FALSE(has("service-disabled"));

    // The assertion type publishes the registry value-equals params + the
    // discriminated `expected` encoding (decision 3).
    for (const auto& e : j["schemas"]) {
        if (e["type"] == "registry-value-equals") {
            const auto& props = e["json_schema"]["properties"]["params"]["properties"];
            CHECK(props.contains("hive"));
            CHECK(props.contains("value_type"));
            CHECK(props.contains("expected"));
            CHECK(e["json_schema"]["properties"]["params"].contains("allOf")); // discriminators
        }
        if (e["type"] == "file-hash-equals") {
            const auto& props = e["json_schema"]["properties"]["params"]["properties"];
            CHECK(props.contains("path"));
            CHECK(props.contains("expected_hash"));
            // hex-digest format check (the file-type analogue of the registry
            // discriminated subschemas).
            CHECK(props["expected_hash"].contains("pattern"));
        }
        if (e["type"] == "file-exists") {
            const auto& props = e["json_schema"]["properties"]["params"]["properties"];
            CHECK(props.contains("path"));
            CHECK(props["expected"]["enum"] == json::array({"present", "absent"}));
        }
        if (e["type"] == "service-running" || e["type"] == "service-stopped") {
            const auto& props = e["json_schema"]["properties"]["params"]["properties"];
            CHECK(props.contains("service_name"));
            // charset pattern (the service analogue of the registry discriminators).
            CHECK(props["service_name"].contains("pattern"));
        }
    }
}

TEST_CASE("CROSS-CHECK: server param-spec keys == agent resilience_keys (G9 drift guard)",
          "[guardian][resilience][crosscheck]") {
    using namespace yuzu::agent::resilience_keys;
    std::vector<std::string_view> agent_keys = {kMode,
                                                kMaxAttempts,
                                                kQuietResetS,
                                                kResumeAfterS,
                                                kBackoffInitialMs,
                                                kBackoffMaxMs,
                                                kEventDebounceMs};
    std::sort(agent_keys.begin(), agent_keys.end());

    auto server_keys = resilience_param_keys(); // already sorted

    // If this fails, the server schema/validator and the agent parser disagree on
    // a key name — an author following GET /schemas would set a param the agent
    // silently ignores. Re-sync resilience_keys (agent) and the kParams table
    // (server) before merging.
    CHECK(server_keys.size() == agent_keys.size());
    CHECK(std::vector<std::string_view>(server_keys.begin(), server_keys.end()) == agent_keys);
}

namespace {
// Pull the `enum` array of a registry-value-equals param out of the published
// catalog, as sorted std::strings.
std::vector<std::string> schema_registry_enum(const char* param) {
    auto j = json::parse(guardian_schema_catalog().json);
    std::vector<std::string> out;
    for (const auto& e : j["schemas"]) {
        if (e["type"] == "registry-value-equals") {
            const auto& p = e["json_schema"]["properties"]["params"]["properties"][param]["enum"];
            for (const auto& v : p)
                out.push_back(v.get<std::string>());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}
std::vector<std::string> sorted_strings(const std::vector<std::string_view>& in) {
    std::vector<std::string> out;
    for (auto sv : in)
        out.emplace_back(sv);
    std::sort(out.begin(), out.end());
    return out;
}
template <std::size_t N>
std::vector<std::string> sorted_strings(const std::string_view (&in)[N]) {
    std::vector<std::string> out;
    for (auto sv : in)
        out.emplace_back(sv);
    std::sort(out.begin(), out.end());
    return out;
}
} // namespace

TEST_CASE("CROSS-CHECK: registry hive/value_type schema == server set == agent set (H2 drift guard)",
          "[guardian][registry][crosscheck]") {
    using namespace yuzu::agent;

    // If any of these fail, the menu we publish (and the dashboard form, and the
    // derive_rule_spec validator — all driven from the server accessors) offers a
    // registry hive or value type the agent's RegistryGuard can't read/write. A
    // guard authored against it reports perpetual false drift (audit) or perpetual
    // remediation.failed (enforce). Re-sync registry_support::kHives / kValueTypes
    // (agent) and kRegistryHives / kRegistryValueTypes (server) before merging.
    SECTION("hives") {
        auto schema = schema_registry_enum("hive");
        auto server = sorted_strings(supported_registry_hives());
        auto agent = sorted_strings(registry_support::kHives);
        CHECK(schema == server);
        CHECK(server == agent);
        // The unsupported hive that previously leaked through must be gone.
        CHECK(std::find(agent.begin(), agent.end(), "HKCC") == agent.end());
    }
    SECTION("value types") {
        auto schema = schema_registry_enum("value_type");
        auto server = sorted_strings(supported_registry_value_types());
        auto agent = sorted_strings(registry_support::kValueTypes);
        CHECK(schema == server);
        CHECK(server == agent);
        CHECK(std::find(agent.begin(), agent.end(), "REG_BINARY") == agent.end());
        CHECK(std::find(agent.begin(), agent.end(), "REG_MULTI_SZ") == agent.end());
    }
}

TEST_CASE("CROSS-CHECK: spark-kind schema catalog == guardian::kKnownGuardSparkTypes "
          "(#4252 consolidated-round drift guard)",
          "[guardian][spark][crosscheck]") {
    // Governance Gate 4 (consistency-auditor) finding on the #4252 double-count fix:
    // the new platform-support-stale counter's closed label set was a THIRD
    // independent enumeration of Guardian spark types, alongside the published
    // schema catalog (build_catalog(), guardian_schema_registry.cpp) and
    // guardian::kKnownGuardSparkTypes (guardian_push_builder.hpp) — with nothing
    // binding them, unlike this file's existing G9/H2 cross-checks for the same
    // class of drift. guardian_routes.cpp's counter now aliases
    // kKnownGuardSparkTypes instead of keeping its own list, so this test binds
    // the REMAINING two: the schema catalog's "spark"-kind entries must be
    // exactly kKnownGuardSparkTypes.
    //
    // This does NOT bind guardian_guard_supported_on_platform's actual if-chain
    // (governance Gate 8 re-review, architect + consistency-auditor) — that
    // function matches string LITERALS, not this array, so a 4th entry added
    // here and to the catalog with no corresponding branch there would pass
    // THIS test while the platform-support matrix silently defaults the new
    // type to Windows-only. test_guardian_push_builder.cpp's platform test
    // pins the array against those literal branches directly; both tests must
    // be updated when a spark type is added, not just this one.
    auto j = json::parse(guardian_schema_catalog().json);
    std::vector<std::string> published;
    for (const auto& e : j["schemas"])
        if (e["kind"] == "spark")
            published.push_back(e["type"].get<std::string>());
    std::sort(published.begin(), published.end());

    std::vector<std::string> matrix;
    for (std::string_view t : yuzu::server::guardian::kKnownGuardSparkTypes)
        matrix.emplace_back(t);
    std::sort(matrix.begin(), matrix.end());

    CHECK(published == matrix);
}

TEST_CASE("CROSS-CHECK: assertion-kind schema catalog == guardian::kKnownGuardAssertionTypes "
          "(#5718 empty-rule-set guard drift guard)",
          "[guardian][assertion][crosscheck]") {
    // The empty-rule-set guard (guardian_push_builder.cpp push_row_has_armable_spec) counts a row
    // only when its assertion type is in kKnownGuardAssertionTypes. Authoring (derive_rule_spec) now
    // refuses a type outside this array, so the array is the authoring gate too: it must be
    // exactly the catalog's "assertion"-kind entries, or a published type would be refused as a
    // typo (a false refusal) or a retired one counted as armable.
    auto j = json::parse(guardian_schema_catalog().json);
    std::vector<std::string> published;
    for (const auto& e : j["schemas"])
        if (e["kind"] == "assertion")
            published.push_back(e["type"].get<std::string>());
    std::sort(published.begin(), published.end());

    std::vector<std::string> guard;
    for (std::string_view t : yuzu::server::guardian::kKnownGuardAssertionTypes)
        guard.emplace_back(t);
    std::sort(guard.begin(), guard.end());

    CHECK(published == guard);

    // The service-<state> entries are derived from supported_service_states() (the set
    // derive_rule_spec gates on), so they are bound to it too, not only to the catalog.
    std::vector<std::string> service_in_guard;
    for (const auto& t : guard)
        if (t.rfind("service-", 0) == 0)
            service_in_guard.push_back(t);
    std::vector<std::string> service_from_states;
    for (std::string_view state : supported_service_states())
        service_from_states.push_back("service-" + std::string(state));
    std::sort(service_from_states.begin(), service_from_states.end());
    CHECK(service_in_guard == service_from_states);
}

TEST_CASE("CROSS-CHECK: guardian::kKnownGuardPairs is bound to the published spark and assertion "
          "types (#5718 empty-rule-set guard pairing)",
          "[guardian][assertion][crosscheck]") {
    // The empty-rule-set guard counts a row only when its spark and assertion types are a pair in
    // kKnownGuardPairs. The catalog records no pairing, so the table is bound to the two published
    // lists instead: every pair names a published spark type and a published assertion type, every
    // assertion type is in at least one pair (or the guard would refuse a published type), and
    // every spark type has at least one pair (or no row of that type could ever count).
    namespace guardian = yuzu::server::guardian;
    auto j = json::parse(guardian_schema_catalog().json);
    std::vector<std::string> published_spark;
    std::vector<std::string> published_assertion;
    for (const auto& e : j["schemas"]) {
        if (e["kind"] == "spark")
            published_spark.push_back(e["type"].get<std::string>());
        else if (e["kind"] == "assertion")
            published_assertion.push_back(e["type"].get<std::string>());
    }
    const auto has = [](const std::vector<std::string>& v, std::string_view t) {
        return std::find(v.begin(), v.end(), t) != v.end();
    };
    for (const auto& pair : guardian::kKnownGuardPairs) {
        INFO(pair.spark_type << " + " << pair.assertion_type);
        CHECK(has(published_spark, pair.spark_type));
        CHECK(has(published_assertion, pair.assertion_type));
        CHECK(std::find(guardian::kKnownGuardSparkTypes.begin(), guardian::kKnownGuardSparkTypes.end(),
                        pair.spark_type) != guardian::kKnownGuardSparkTypes.end());
        CHECK(std::find(guardian::kKnownGuardAssertionTypes.begin(),
                        guardian::kKnownGuardAssertionTypes.end(),
                        pair.assertion_type) != guardian::kKnownGuardAssertionTypes.end());
    }
    for (const auto& assertion : published_assertion) {
        INFO("assertion type " << assertion);
        CHECK(std::any_of(guardian::kKnownGuardPairs.begin(), guardian::kKnownGuardPairs.end(),
                          [&](const auto& p) { return p.assertion_type == assertion; }));
    }
    for (const auto& spark : published_spark) {
        INFO("spark type " << spark);
        CHECK(std::any_of(guardian::kKnownGuardPairs.begin(), guardian::kKnownGuardPairs.end(),
                          [&](const auto& p) { return p.spark_type == spark; }));
    }
    // No pair appears twice, and the service pairs are exactly the service family.
    for (std::size_t i = 0; i < guardian::kKnownGuardPairs.size(); ++i)
        for (std::size_t k = i + 1; k < guardian::kKnownGuardPairs.size(); ++k)
            CHECK_FALSE((guardian::kKnownGuardPairs[i].spark_type == guardian::kKnownGuardPairs[k].spark_type &&
                         guardian::kKnownGuardPairs[i].assertion_type ==
                             guardian::kKnownGuardPairs[k].assertion_type));
    for (const auto& pair : guardian::kKnownGuardPairs)
        CHECK((pair.spark_type == "service-status-change") ==
              (pair.assertion_type.rfind("service-", 0) == 0));
}

TEST_CASE("CROSS-CHECK: service-state schema == server set == agent set (H2 drift guard)",
          "[guardian][service][crosscheck]") {
    using namespace yuzu::agent;

    // The agent arms exactly the run-state assertions in service_support::kStates;
    // the server publishes a service-<state> assertion + a supported_service_states()
    // accessor that derive_rule_spec gates on. If these drift, an author following
    // GET /schemas could create a service guard the agent never arms (silent G11
    // errored) — the confidently-wrong-guard failure the registry cross-check closes.
    // Re-sync service_support::kStates (agent) and kServiceStates (server) on merge.
    auto server = sorted_strings(supported_service_states());
    auto agent = sorted_strings(service_support::kStates);
    CHECK(server == agent);

    // Every supported state has a published service-<state> assertion, and the
    // published service-* assertion set is EXACTLY that set — no service-disabled.
    auto j = json::parse(guardian_schema_catalog().json);
    std::vector<std::string> published;
    for (const auto& e : j["schemas"]) {
        const std::string t = e["type"].get<std::string>();
        if (e["kind"] == "assertion" && t.rfind("service-", 0) == 0)
            published.push_back(t.substr(std::string_view("service-").size()));
    }
    std::sort(published.begin(), published.end());
    CHECK(published == server);
    CHECK(std::find(published.begin(), published.end(), "disabled") == published.end());
}

namespace {
// Build a registry-value-equals rule body for derive_rule_spec.
json reg_rule_body(const std::string& key, const std::string& remediation_type) {
    return json{
        {"spark", {{"type", "registry-change"}, {"params", json::object()}}},
        {"assertion",
         {{"type", "registry-value-equals"},
          {"params",
           {{"hive", "HKLM"}, {"key", key}, {"value_name", "Flag"}, {"value_type", "REG_SZ"},
            {"expected", "1"}}}}},
        {"remediation", {{"type", remediation_type}, {"params", json::object()}}},
    };
}

// Build a service run-state rule body for derive_rule_spec.
json service_rule_body(const std::string& assertion_type, const std::string& service_name,
                       const std::string& remediation_type) {
    return json{
        {"spark", {{"type", "service-status-change"}, {"params", json::object()}}},
        {"assertion", {{"type", assertion_type}, {"params", {{"service_name", service_name}}}}},
        {"remediation", {{"type", remediation_type}, {"params", json::object()}}},
    };
}

// Build a file-hash-equals rule body for derive_rule_spec. `max_bytes_str`, if
// non-null, is authored as a JSON STRING (the dashboard form's wire shape,
// test_guardian_form_render.cpp); the #2233 item 6 ceiling check fires
// regardless of wire encoding (see guardian_rule_spec.cpp's
// validate_assertion_params) — `max_bytes_str` only selects which of that
// function's two branches (string vs numeric) a given test case exercises.
json file_hash_rule_body(const char* max_bytes_str) {
    json params = {{"path", "/etc/hosts"}};
    if (max_bytes_str)
        params["max_bytes"] = max_bytes_str;
    return json{
        {"spark", {{"type", "file-change"}, {"params", {{"path", "/etc/hosts"}}}}},
        {"assertion", {{"type", "file-hash-equals"}, {"params", params}}},
        {"remediation", {{"type", "alert-only"}, {"params", json::object()}}},
    };
}
} // namespace

TEST_CASE("#2233 item 6: file-hash-equals max_bytes above the 1 GiB ceiling is "
          "rejected at authoring time (string form)",
          "[guardian][file][derive][max_bytes]") {
    // Exactly at the ceiling: accepted.
    auto at = derive_rule_spec(file_hash_rule_body("1073741824"), "fh", 1, true, "audit");
    CHECK_FALSE(at.error.has_value());
    CHECK(at.structured);

    // One byte over: rejected, naming the ceiling.
    auto over = derive_rule_spec(file_hash_rule_body("1073741825"), "fh", 1, true, "audit");
    REQUIRE(over.error.has_value());
    CHECK(over.error->message.find("1 GiB") != std::string::npos);

    // Absent: accepted (agent default applies).
    CHECK_FALSE(derive_rule_spec(file_hash_rule_body(nullptr), "fh", 1, true, "audit")
                    .error.has_value());

    // Zero: still rejected by the pre-existing check, not this new one.
    auto zero = derive_rule_spec(file_hash_rule_body("0"), "fh", 1, true, "audit");
    REQUIRE(zero.error.has_value());
    CHECK(zero.error->message.find("positive integer") != std::string::npos);

    // A JSON-integer (unsigned) max_bytes is checked against the ceiling too, so
    // the two wire forms can't drift apart on enforcement (its zero-check stays
    // deferred to the agent, matching this file's pre-existing design for that
    // form — only the new ceiling closes for both).
    json int_over = file_hash_rule_body(nullptr);
    int_over["assertion"]["params"]["max_bytes"] = 5ull * 1024 * 1024 * 1024; // 5 GiB, as int
    REQUIRE(derive_rule_spec(int_over, "fh", 1, true, "audit").error.has_value());

    json int_at = file_hash_rule_body(nullptr);
    int_at["assertion"]["params"]["max_bytes"] = 1073741824ull; // exactly at ceiling, as int
    CHECK_FALSE(derive_rule_spec(int_at, "fh", 1, true, "audit").error.has_value());

    // One over the ceiling, as an int: rejected, same message shape as the string form.
    json int_over_by_one = file_hash_rule_body(nullptr);
    int_over_by_one["assertion"]["params"]["max_bytes"] = 1073741825ull;
    auto int_over_res = derive_rule_spec(int_over_by_one, "fh", 1, true, "audit");
    REQUIRE(int_over_res.error.has_value());
    CHECK(int_over_res.error->message.find("1 GiB") != std::string::npos);
}

TEST_CASE("#2233 item 6 / Gate 8: a JSON float or negative max_bytes is rejected as "
          "malformed, not silently substituted with the default (unhappy-path UP8-1)",
          "[guardian][file][derive][max_bytes]") {
    // A float, even one comfortably under the ceiling, was previously accepted and
    // then silently discarded (server AND agent both fell through to the 64 MiB
    // default) with no signal anywhere - reject it outright instead.
    json flt = file_hash_rule_body(nullptr);
    flt["assertion"]["params"]["max_bytes"] = 10000000.0; // 10 MB, as a JSON float
    auto flt_res = derive_rule_spec(flt, "fh", 1, true, "audit");
    REQUIRE(flt_res.error.has_value());
    CHECK(flt_res.error->message.find("positive integer") != std::string::npos);

    // Negative: same rejection, not a silent fallback either.
    json neg = file_hash_rule_body(nullptr);
    neg["assertion"]["params"]["max_bytes"] = -1;
    auto neg_res = derive_rule_spec(neg, "fh", 1, true, "audit");
    REQUIRE(neg_res.error.has_value());
    CHECK(neg_res.error->message.find("positive integer") != std::string::npos);

    // A literal that overflows uint64_t: nlohmann parses this as number_float (no
    // C++ literal can construct it directly - std::numeric_limits<uint64_t>::max()
    // is 18446744073709551615, one less), so it hits the same !is_number_unsigned()
    // shape reject as the float/negative cases above, not the ceiling check.
    json overflow = json::parse(R"({"assertion":{"params":{"max_bytes":18446744073709551616}}})");
    json over_body = file_hash_rule_body(nullptr);
    over_body["assertion"]["params"]["max_bytes"] = overflow["assertion"]["params"]["max_bytes"];
    REQUIRE(over_body["assertion"]["params"]["max_bytes"].is_number_float());
    auto over_res = derive_rule_spec(over_body, "fh", 1, true, "audit");
    REQUIRE(over_res.error.has_value());
    CHECK(over_res.error->message.find("positive integer") != std::string::npos);
}

TEST_CASE("PR5: service-running/stopped with a valid service_name authors a structured spec",
          "[guardian][service][derive]") {
    for (const char* atype : {"service-running", "service-stopped"}) {
        auto r = derive_rule_spec(service_rule_body(atype, "Spooler", "alert-only"), "svc", 1, true,
                                  "audit");
        CHECK_FALSE(r.error.has_value());
        CHECK(r.structured);
        auto spec = json::parse(r.spec_json);
        CHECK(spec["assertion"]["type"] == atype);
        CHECK(spec["assertion"]["params"]["service_name"] == "Spooler");
    }
}

TEST_CASE("PR5: service-disabled is rejected until the agent arms it",
          "[guardian][service][derive]") {
    auto r = derive_rule_spec(service_rule_body("service-disabled", "Spooler", "alert-only"), "svc",
                              1, true, "audit");
    REQUIRE(r.error.has_value());
    CHECK_FALSE(r.structured);
}

TEST_CASE("PR5: service assertion requires a valid service_name", "[guardian][service][derive]") {
    // empty service_name
    CHECK(derive_rule_spec(service_rule_body("service-running", "", "alert-only"), "svc", 1, true,
                           "audit")
              .error.has_value());
    // shell metacharacters / out-of-charset name
    CHECK(derive_rule_spec(service_rule_body("service-running", "Spooler; rm -rf /", "alert-only"),
                           "svc", 1, true, "audit")
              .error.has_value());
    // a name using the full allowed charset passes
    CHECK_FALSE(derive_rule_spec(service_rule_body("service-running", "My_Svc.1-2@x", "alert-only"),
                                 "svc", 1, true, "audit")
                    .error.has_value());
}

TEST_CASE("H1: enforce-mode write to a denylisted key is rejected (contract §6)",
          "[guardian][denylist][h1]") {
    // Every named §6 class is refused when the rule is in enforce mode.
    const std::vector<std::string> denied = {
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe",
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        "SYSTEM\\CurrentControlSet\\Services\\YuzuFake",
        "SOFTWARE\\Policies\\Microsoft\\Windows\\System",
    };
    for (const auto& key : denied) {
        INFO("denied key=" << key);
        auto r = derive_rule_spec(reg_rule_body(key, "enforce"), "g", 1, true, "enforce");
        CHECK(r.error.has_value());
    }
    // The SAME key is permitted in AUDIT mode — detection must still observe it.
    auto audit = derive_rule_spec(
        reg_rule_body("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "alert-only"), "g", 1,
        true, "audit");
    CHECK_FALSE(audit.error.has_value());
    CHECK(audit.structured);
    // A benign key in enforce mode is allowed.
    auto benign =
        derive_rule_spec(reg_rule_body("SOFTWARE\\YuzuTest\\Flag", "enforce"), "g", 1, true, "enforce");
    CHECK_FALSE(benign.error.has_value());
}

TEST_CASE("H1: denylist normalisation resists separator/case evasion",
          "[guardian][denylist][h1]") {
    // doubled backslash, forward slashes, leading separator, mixed case all canonicalise.
    CHECK_FALSE(dangerous_enforce_registry_key(
                    "software\\microsoft\\windows\\currentversion\\\\run")
                    .empty());
    CHECK_FALSE(dangerous_enforce_registry_key("SOFTWARE/Microsoft/Windows/CurrentVersion/Run")
                    .empty());
    CHECK_FALSE(
        dangerous_enforce_registry_key("\\SYSTEM\\CurrentControlSet\\Services\\Foo").empty());
    CHECK_FALSE(dangerous_enforce_registry_key("system\\currentcontrolset\\services\\bar").empty());
    // benign keys are not over-matched: 'run' as a non-autorun substring is fine.
    CHECK(dangerous_enforce_registry_key("software\\acme\\running_total").empty());
    CHECK(dangerous_enforce_registry_key("software\\acme\\services_list").empty());
    CHECK(dangerous_enforce_registry_key("software\\yuzutest\\flag").empty());
}

TEST_CASE("H1: dangerous_enforce_in_spec inspects the stored spec_json",
          "[guardian][denylist][h1]") {
    // The audit→enforce bypass guard relies on detecting a denylisted key in a
    // stored (already-created, audit-mode) spec.
    auto clean = derive_rule_spec(reg_rule_body("SOFTWARE\\YuzuTest\\Flag", "alert-only"), "g", 1,
                                  true, "audit");
    REQUIRE(clean.structured);
    CHECK(dangerous_enforce_in_spec(clean.spec_json).empty());

    auto stored = derive_rule_spec(
        reg_rule_body("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "alert-only"), "g", 1,
        true, "audit");
    REQUIRE(stored.structured);
    CHECK_FALSE(dangerous_enforce_in_spec(stored.spec_json).empty());

    // Robust to junk.
    CHECK(dangerous_enforce_in_spec("").empty());
    CHECK(dangerous_enforce_in_spec("not json").empty());
    CHECK(dangerous_enforce_in_spec("{}").empty());

    // #1946: a present-but-non-string assertion.type used to throw
    // json::type_error.302 out of the gate (nlohmann value() only defaults on an
    // ABSENT key). The gate runs unguarded at the push chokepoint on stored rows,
    // so it must treat this shape as not-dangerous junk, never throw.
    CHECK(dangerous_enforce_in_spec(R"({"assertion":{"type":5}})").empty());
    CHECK(dangerous_enforce_in_spec(R"({"assertion":{"type":null}})").empty());
    CHECK(dangerous_enforce_in_spec(R"({"assertion":{"type":true}})").empty());
    CHECK(dangerous_enforce_in_spec(R"({"assertion":{"type":["service-stopped"]}})").empty());
    CHECK(dangerous_enforce_in_spec(
              R"({"assertion":{"type":{},"params":{"key":"currentversion\\run"}}})")
              .empty());
}

TEST_CASE("PR5: enforce service-stopped on a security service is denied at every promote path",
          "[guardian][service][denylist]") {
    // Enforce-STOPPING Defender / the agent's own service would disable a security
    // control / self-destruct — the service-control mirror of the H1 registry gate.
    // enforce service-RUNNING is protective and must stay allowed.
    SECTION("raw denylist: security services + self, case-insensitive; others allowed") {
        CHECK_FALSE(dangerous_enforce_service_stop("WinDefend").empty());
        CHECK_FALSE(dangerous_enforce_service_stop("windefend").empty()); // case-insensitive
        CHECK_FALSE(dangerous_enforce_service_stop("Sense").empty());
        CHECK_FALSE(dangerous_enforce_service_stop("wscsvc").empty());
        CHECK_FALSE(dangerous_enforce_service_stop("WdFilter").empty());   // #1285 Defender minifilter
        CHECK_FALSE(dangerous_enforce_service_stop("wdfilter").empty());   // case-insensitive
        CHECK_FALSE(dangerous_enforce_service_stop("BFE").empty());        // #1285 firewall WFP engine
        CHECK_FALSE(dangerous_enforce_service_stop("RpcSs").empty());      // critical infra
        CHECK_FALSE(dangerous_enforce_service_stop("dcomlaunch").empty()); // critical infra
        CHECK_FALSE(dangerous_enforce_service_stop("YuzuAgent").empty()); // self-destruct
        CHECK(dangerous_enforce_service_stop("Spooler").empty());         // ordinary service
        CHECK(dangerous_enforce_service_stop("").empty());
    }
    SECTION("create path: enforce service-stopped on WinDefend rejected") {
        auto r = derive_rule_spec(service_rule_body("service-stopped", "WinDefend", "enforce"),
                                  "svc", 1, true, "enforce");
        CHECK(r.error.has_value());
    }
    SECTION("create path: enforce service-stopped on WdFilter / BFE rejected (#1285)") {
        // The #1285 additions (Defender minifilter, firewall WFP engine) must be
        // refused on the operator-facing author path, not only the raw helper.
        for (const char* svc : {"WdFilter", "BFE"}) {
            INFO("service=" << svc);
            auto r = derive_rule_spec(service_rule_body("service-stopped", svc, "enforce"), "svc", 1,
                                      true, "enforce");
            CHECK(r.error.has_value());
        }
    }
    SECTION("create path: enforce service-RUNNING on WinDefend allowed (protective)") {
        auto r = derive_rule_spec(service_rule_body("service-running", "WinDefend", "enforce"),
                                  "svc", 1, true, "enforce");
        CHECK_FALSE(r.error.has_value());
    }
    SECTION("audit path: service-stopped on WinDefend allowed (observation only)") {
        auto r = derive_rule_spec(service_rule_body("service-stopped", "WinDefend", "alert-only"),
                                  "svc", 1, true, "audit");
        CHECK_FALSE(r.error.has_value());
    }
    SECTION("toggle/push/update backstop: stored spec detected via dangerous_enforce_in_spec") {
        auto stored = derive_rule_spec(
            service_rule_body("service-stopped", "WinDefend", "alert-only"), "svc", 1, true,
            "audit");
        REQUIRE(stored.structured);
        CHECK_FALSE(dangerous_enforce_in_spec(stored.spec_json).empty());
    }
}

// ── SG-5 commit 12: the nested typed fields of a structured rule ─────────────────────────────────
//
// The twenty-row inventory of docs: each row is a wrong JSON type that was thrown out of the handler,
// read as "", replaced by `{}`, or stored as sent. All four rule writers (REST create and update, MCP
// create and update) call derive_rule_spec, so one pure test covers them. Rows 14 and 19 were already
// strict and must stay so in their string and integer forms.

namespace {

using nlohmann::json;
using yuzu::server::guardian::derive_rule_spec;

// A structured body that derive_rule_spec accepts, one assertion type at a time.
json good_body(const std::string& assertion_type) {
    json a;
    a["type"] = assertion_type;
    if (assertion_type == "registry-value-equals")
        a["params"] = {{"hive", "HKLM"}, {"key", "SOFTWARE\\Acme"}, {"value_type", "REG_DWORD"},
                       {"value_name", "v"}, {"expected", "1"}};
    else if (assertion_type == "file-exists")
        a["params"] = {{"path", "/etc/x"}, {"expected", "present"}};
    else if (assertion_type == "file-hash-equals")
        a["params"] = {{"path", "/etc/x"}, {"expected_hash", std::string(64, 'a')},
                       {"max_bytes", 1024u}, {"settle_ms", 5}};
    else
        a["params"] = {{"service_name", "Spooler"}};
    const char* spark = assertion_type == "registry-value-equals" ? "registry-change"
                        : assertion_type.rfind("service-", 0) == 0 ? "service-status-change"
                                                                    : "file-change";
    return {{"spark", {{"type", spark}, {"params", json::object()}}},
            {"assertion", a},
            {"remediation", {{"type", "alert-only"}, {"params", json::object()}}}};
}

std::string derive_error(const json& body, const std::string& mode = "audit") {
    auto spec = derive_rule_spec(body, "n", 1, true, mode);
    return spec.error ? spec.error->message : std::string{};
}

const json kWrongForString[] = {json(5), json(nullptr), json(true), json::array({"x"}),
                                json::object({{"a", 1}})};

} // namespace

TEST_CASE("derive_rule_spec: the good bodies this suite mutates are accepted",
          "[guardian][sg5][nested]") {
    for (const char* t : {"registry-value-equals", "file-exists", "file-hash-equals",
                          "service-running", "service-stopped"}) {
        INFO(t);
        CHECK(derive_error(good_body(t)) == "");
    }
}

TEST_CASE("derive_rule_spec: a non-string spark/assertion/remediation type is refused, never thrown",
          "[guardian][sg5][nested]") {
    for (const char* block : {"spark", "assertion", "remediation"}) {
        for (const auto& bad : kWrongForString) {
            INFO(block << "=" << bad.dump());
            auto body = good_body("file-exists");
            body[block]["type"] = bad;
            CHECK(derive_error(body) == std::string(block) + ".type must be a JSON string");
        }
    }
}

TEST_CASE("derive_rule_spec: a non-object spark/assertion/remediation params is refused",
          "[guardian][sg5][nested]") {
    for (const char* block : {"spark", "assertion", "remediation"}) {
        for (const json& bad : {json(5), json(nullptr), json(true), json::array({"x"}), json("s")}) {
            INFO(block << ".params=" << bad.dump());
            auto body = good_body("file-exists");
            body[block]["params"] = bad;
            CHECK(derive_error(body) == std::string(block) + ".params must be a JSON object");
        }
    }
}

TEST_CASE("derive_rule_spec: a non-string assertion param is refused under the type that declares it",
          "[guardian][sg5][nested]") {
    const std::vector<std::pair<const char*, const char*>> rows = {
        {"registry-value-equals", "hive"},      {"registry-value-equals", "key"},
        {"registry-value-equals", "value_name"}, {"registry-value-equals", "value_type"},
        {"registry-value-equals", "expected"},  {"file-exists", "path"},
        {"file-exists", "expected"},            {"file-hash-equals", "path"},
        {"file-hash-equals", "expected_hash"},  {"service-running", "service_name"},
        {"service-stopped", "service_name"},
    };
    for (const auto& [type, key] : rows) {
        for (const auto& bad : kWrongForString) {
            INFO(type << " " << key << "=" << bad.dump());
            auto body = good_body(type);
            body["assertion"]["params"][key] = bad;
            CHECK(derive_error(body) ==
                  std::string("assertion.params.") + key + " must be a JSON string");
        }
    }
    // An UNKNOWN assertion type is refused before its params are looked at (SG-5).
    auto unknown = good_body("file-exists");
    unknown["assertion"]["type"] = "some-future-assertion";
    unknown["assertion"]["params"]["path"] = 5;
    CHECK(derive_error(unknown) == "unsupported assertion type");
}

TEST_CASE("derive_rule_spec: file-hash-equals settle_ms is a non-negative integer or a numeric "
          "string; max_bytes keeps its existing rules",
          "[guardian][sg5][nested]") {
    for (const json& bad : {json(true), json(nullptr), json::object(), json::array({1}), json(-1),
                            json(1.5)}) {
        INFO("settle_ms=" << bad.dump());
        auto body = good_body("file-hash-equals");
        body["assertion"]["params"]["settle_ms"] = bad;
        CHECK(derive_error(body) == "settle_ms must be a non-negative integer");
    }
    for (const json& ok : {json(0), json(250), json("250"), json("0")}) {
        INFO("settle_ms=" << ok.dump());
        auto body = good_body("file-hash-equals");
        body["assertion"]["params"]["settle_ms"] = ok;
        CHECK(derive_error(body) == "");
    }
    {
        auto body = good_body("file-hash-equals");
        body["assertion"]["params"]["settle_ms"] = "abc"; // the string form keeps its check
        CHECK(derive_error(body) == "settle_ms must be a non-negative integer");
    }
    // max_bytes: UNCHANGED (strict already).
    for (const json& bad : {json(-1), json(1.5), json("0"), json("abc"), json(true)}) {
        auto body = good_body("file-hash-equals");
        body["assertion"]["params"]["max_bytes"] = bad;
        CHECK(derive_error(body) == "max_bytes must be a positive integer");
    }
    for (const json& ok : {json(1u), json(1024u), json("1024")}) {
        auto body = good_body("file-hash-equals");
        body["assertion"]["params"]["max_bytes"] = ok;
        CHECK(derive_error(body) == "");
    }
}

TEST_CASE("derive_rule_spec: a resilience numeric key that is neither a number nor a string is "
          "refused in EVERY mode; mode keeps refusing a non-string",
          "[guardian][sg5][nested]") {
    for (const char* key : {"max_attempts", "quiet_reset_s", "resume_after_s", "backoff_initial_ms",
                            "backoff_max_ms", "event_debounce_ms"}) {
        for (const char* mode : {"persist", "backoff", "bounded"}) {
            for (const json& bad : {json(true), json::array({1}), json::object({{"a", 1}}),
                                    json(nullptr)}) {
                INFO(key << " in " << mode << " = " << bad.dump());
                auto body = good_body("file-exists");
                body["remediation"]["params"] = {{"mode", mode}, {key, bad}};
                const auto err = derive_error(body);
                CHECK_FALSE(err.empty());
                CHECK(err.find(key) != std::string::npos);
            }
        }
    }
    // A number or a numeric string in a mode that does not use the key still passes through.
    auto body = good_body("file-exists");
    body["remediation"]["params"] = {{"mode", "persist"}, {"max_attempts", 3}, {"backoff_max_ms", "5000"}};
    CHECK(derive_error(body) == "");
    // mode: already strict.
    auto bad_mode = good_body("file-exists");
    bad_mode["remediation"]["params"] = {{"mode", 5}};
    CHECK(derive_error(bad_mode).find("'mode' must be a string") != std::string::npos);
}

TEST_CASE("derive_rule_spec: a metadata-only body (no structured block) is untouched",
          "[guardian][sg5][nested]") {
    auto spec = derive_rule_spec(json{{"name", "x"}, {"severity", "low"}}, "x", 1, true, "enforce");
    CHECK_FALSE(spec.error.has_value());
    CHECK_FALSE(spec.structured);
}

TEST_CASE("derive_rule_spec: an assertion type the server does not publish is refused",
          "[guardian][sg5][nested]") {
    auto body = good_body("file-exists");
    body["assertion"]["type"] = "file-existz";
    CHECK(derive_error(body) == "unsupported assertion type");
    body["assertion"]["type"] = "FILE-EXISTS";
    CHECK(derive_error(body) == "unsupported assertion type");
    // The spark type is held to its published set the same way.
    auto spark = good_body("file-exists");
    spark["spark"]["type"] = "registry-changed";
    CHECK(derive_error(spark) == "unsupported spark type");
    // Every published assertion type still derives (good_body pairs each with the spark the agent
    // arms it with, so this covers the pairing too).
    for (const auto t : kKnownGuardAssertionTypes)
        CHECK(derive_error(good_body(std::string(t))) == "");
}

TEST_CASE("derive_rule_spec: the generated yaml_source is bounded too",
          "[guardian][sg5][nested]") {
    // Deeply nested params: the compact spec_json is smaller than the two-space indented
    // rendering, so a spec can sit under kRuleSpecMaxBytes and render over
    // kRuleYamlSourceMaxBytes. Grow a flat pad until the first refusal: every accepted result
    // must carry a yaml_source within its bound, and the refusal must come BEFORE the compact
    // spec reaches its own bound (so the rendering check, not the spec check, refused it).
    nlohmann::json nest = "leaf";
    for (int i = 0; i < 30; ++i)
        nest = nlohmann::json::array({std::move(nest)});
    constexpr std::size_t kStep = 100;
    std::size_t last_accepted_spec = 0;
    bool refused = false;
    for (std::size_t pad = kRuleSpecMaxBytes - 6000; pad < kRuleSpecMaxBytes + kStep; pad += kStep) {
        auto body = good_body("file-exists");
        body["spark"]["params"] = {{"note", nest}, {"pad", std::string(pad, 'a')}};
        auto spec = derive_rule_spec(body, "n", 1, true, "audit");
        if (spec.error) {
            CHECK(spec.error->message.find("may each be at most 65536 bytes") != std::string::npos);
            refused = true;
            break;
        }
        CHECK(spec.yaml_source.size() <= kRuleYamlSourceMaxBytes);
        last_accepted_spec = spec.spec_json.size();
    }
    REQUIRE(refused);
    REQUIRE(last_accepted_spec > 0);
    // The next step's compact spec was still within its own bound: the rendering refused it.
    CHECK(last_accepted_spec + kStep < kRuleSpecMaxBytes);
}

TEST_CASE("derive_rule_spec: a generated yaml_source of exactly the bound is accepted, one byte "
          "over is refused",
          "[guardian][sg5][nested]") {
    const auto derive_with_pad = [](std::size_t pad) {
        auto body = good_body("file-exists");
        body["spark"]["params"] = {{"pad", std::string(pad, 'a')}};
        return derive_rule_spec(body, "n", 1, true, "audit");
    };
    // The rendering grows by one byte per pad byte, so one probe gives the pad that lands exactly
    // on the bound.
    const auto probe = derive_with_pad(1000);
    REQUIRE_FALSE(probe.error);
    REQUIRE(probe.yaml_source.size() < kRuleYamlSourceMaxBytes);
    const std::size_t exact_pad = 1000 + (kRuleYamlSourceMaxBytes - probe.yaml_source.size());
    const auto at_bound = derive_with_pad(exact_pad);
    REQUIRE_FALSE(at_bound.error);
    CHECK(at_bound.yaml_source.size() == kRuleYamlSourceMaxBytes);
    const auto over = derive_with_pad(exact_pad + 1);
    REQUIRE(over.error);
    CHECK(over.error->message.find("may each be at most 65536 bytes") != std::string::npos);
}

TEST_CASE("derive_rule_spec: the derived structured spec is bounded",
          "[guardian][sg5][nested]") {
    auto body = good_body("file-exists");
    // One long-but-individually-legal string param pushes the whole spec over the bound.
    body["spark"]["params"] = {{"note", std::string(kRuleSpecMaxBytes, 'a')}};
    const auto msg = derive_error(body);
    CHECK(msg.find("may each be at most 65536 bytes") != std::string::npos);
    // The good body is nowhere near it.
    CHECK(derive_error(good_body("file-exists")) == "");
}

TEST_CASE("derive_rule_spec: a published spark with an assertion it does not arm with is refused",
          "[guardian][sg5][nested]") {
    auto body = good_body("file-exists");
    body["spark"]["type"] = "registry-change";
    CHECK(derive_error(body) == "this spark type and assertion type cannot be armed together");
    body["spark"]["type"] = "service-status-change";
    CHECK(derive_error(body) == "this spark type and assertion type cannot be armed together");
    // Every published pair is accepted.
    for (const auto& pair : kKnownGuardPairs) {
        auto ok = good_body(std::string(pair.assertion_type));
        ok["spark"]["type"] = std::string(pair.spark_type);
        INFO(pair.spark_type << " + " << pair.assertion_type);
        CHECK(derive_error(ok) == "");
    }
}

// #10159: a REG_DWORD / REG_QWORD rule whose `expected` the agent cannot write is refused at
// authoring time, in both enforcement modes, by the same parse the agent uses.
namespace {
json reg_numeric_body(const std::string& value_type, json expected) {
    json b = reg_rule_body("SOFTWARE\\YuzuTest", "alert-only");
    b["assertion"]["params"]["value_type"] = value_type;
    if (expected.is_null())
        b["assertion"]["params"].erase("expected");
    else
        b["assertion"]["params"]["expected"] = std::move(expected);
    return b;
}
} // namespace

TEST_CASE("#10159: REG_DWORD/REG_QWORD expected must be a writable plain unsigned decimal",
          "[guardian][registry][derive][expected][10159]") {
    const std::vector<std::string> bad_dword = {
        "0x10", "-1", "+5", " 5", "5 ", "", "007", "00", "1.0", "abc", "4294967296",
        std::string("5\0", 2), "\t5", "5\n", std::string(30, '9'), "99999999999999999999"};
    for (const char* mode : {"enforce", "audit"}) {
        for (const auto& e : bad_dword) {
            INFO(mode << " REG_DWORD '" << e << "'");
            auto r = derive_rule_spec(reg_numeric_body("REG_DWORD", e), "r", 1, true, mode);
            REQUIRE(r.error.has_value());
            CHECK(r.error->message.find("assertion.params.expected") != std::string::npos);
            CHECK(r.error->message.find("REG_DWORD") != std::string::npos);
            CHECK(r.error->remediation.find("4294967295") != std::string::npos);
            CHECK(r.error->remediation.find("for example 16 for 0x10") != std::string::npos);
            CHECK_FALSE(r.structured);
        }
        const std::vector<std::string> bad_qword = {
            "0x10", "-1", " 5", "", "007", "18446744073709551616", "+5", "5 ",
            std::string("5\0", 2), "\t5", "5\n", std::string(30, '9'), "99999999999999999999"};
        for (const auto& e : bad_qword) {
            INFO(mode << " REG_QWORD '" << e << "'");
            auto r = derive_rule_spec(reg_numeric_body("REG_QWORD", e), "r", 1, true, mode);
            REQUIRE(r.error.has_value());
            CHECK(r.error->message.find("REG_QWORD") != std::string::npos);
            CHECK(r.error->remediation.find("18446744073709551615") != std::string::npos);
            CHECK(r.error->remediation.find("for example 16 for 0x10") != std::string::npos);
        }
        // An absent `expected` is the same as the empty string for a numeric type.
        CHECK(derive_rule_spec(reg_numeric_body("REG_DWORD", json(nullptr)), "r", 1, true, mode)
                  .error.has_value());
        CHECK(derive_rule_spec(reg_numeric_body("REG_QWORD", json(nullptr)), "r", 1, true, mode)
                  .error.has_value());
        {
            auto missing = reg_numeric_body("REG_QWORD", "5");
            missing["assertion"]["params"].erase("expected");
            CHECK(derive_rule_spec(missing, "r", 1, true, mode).error.has_value());
            missing["assertion"]["params"]["expected"] = nullptr;
            CHECK(derive_rule_spec(missing, "r", 1, true, mode).error.has_value());
        }
        // A non-string `expected` keeps its own, earlier refusal.
        auto num = derive_rule_spec(reg_numeric_body("REG_DWORD", 1), "r", 1, true, mode);
        REQUIRE(num.error.has_value());
        CHECK(num.error->message == "assertion.params.expected must be a JSON string");
    }
    for (const char* mode : {"enforce", "audit"}) {
        for (const char* e : {"0", "5", "4294967295"})
            CHECK_FALSE(derive_rule_spec(reg_numeric_body("REG_DWORD", e), "r", 1, true, mode)
                            .error.has_value());
        for (const char* e : {"0", "18446744073709551615"})
            CHECK_FALSE(derive_rule_spec(reg_numeric_body("REG_QWORD", e), "r", 1, true, mode)
                            .error.has_value());
        for (const char* t : {"REG_SZ", "REG_EXPAND_SZ"})
            for (const char* e : {"anything at all", "0x10", "", "-1", " 7 "})
                CHECK_FALSE(derive_rule_spec(reg_numeric_body(t, e), "r", 1, true, mode)
                                .error.has_value());
    }
}

// The server and the agent call ONE function (the agent's name is a using-declaration of the
// shared one), so this is not parity evidence: it pins that the server's validator routes
// through the shared predicate and that the two names stay the same entity.
TEST_CASE("#10159: the server routes through the shared `expected` predicate",
          "[guardian][registry][derive][expected][10159]") {
    CHECK(&yuzu::agent::registry_support::expected_is_writable ==
          &yuzu::registry_expected::expected_is_writable);
    for (const char* t : {"REG_DWORD", "REG_QWORD", "REG_SZ", "REG_EXPAND_SZ"})
        for (const char* e : {"", "0", "7", "007", "0x1", "-3", "+3", " 3", "3 ", "4294967295",
                              "4294967296", "18446744073709551615", "18446744073709551616", "x"}) {
            INFO(t << " '" << e << "'");
            const bool server_accepts =
                !derive_rule_spec(reg_numeric_body(t, e), "r", 1, true, "audit").error.has_value();
            CHECK(server_accepts == yuzu::registry_expected::expected_is_writable(t, e));
        }
}
