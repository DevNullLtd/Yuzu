/**
 * test_openapi_spec_completeness.cpp - #3991 (F1), the in-process unit-test
 * half of ADR-0031 INV-31-4's missing contract test (docs/adr/
 * 0031-presentation-core-engine-decomposition.md: "a contract test ...
 * does not exist today. It is a deliverable of migration step 3.") and the
 * unit-test half of #842.
 *
 * Registers `RestApiV1::register_routes()` against an in-process
 * `TestRouteSink` (PR #438's TSan-safe harness - see test_route_sink.hpp's
 * header comment for its two invariants: declare the sink AFTER the route
 * owner, and pass content-type explicitly on form POSTs; neither applies
 * here since this file never dispatches a request), enumerates the
 * registered (method, pattern) pairs, parses `openapi_spec_json()`'s JSON,
 * and asserts every registered route has a matching `paths` entry - plus a
 * whole-document `$ref` validity check.
 *
 * SCOPE - READ BEFORE TRUSTING THIS FILE AS EXHAUSTIVE. Every store/engine
 * dependency below is passed as `nullptr`/`{}`, so any route registration
 * gated behind `if (<store>)` inside `RestApiV1::register_routes()` never
 * fires - this file sees a SUBSET of the full v1 route table (102 of 173
 * at #3991-time, measured; see the route-count floor below), not all of it. It also
 * covers `RestApiV1` alone, not the several other route-owner files that
 * also register `/api/v1` routes (ca_routes.cpp, auth_routes.cpp,
 * viz_routes.cpp, etc. - `scripts/ci/check-api-parity.py --dump-json` shows
 * the full list). The EXHAUSTIVE, whole-tree gate is
 * `scripts/ci/check-api-parity.py`, run as a CI preflight step: it lexically
 * extracts routes from every source file under server/core/src, not just the ones
 * a `nullptr`-heavy in-process harness can construct. This file exists so
 * the specific, common regression class (a route added to `register_routes`
 * with no matching OpenAPI entry) fails fast in a unit-test loop, not only
 * on the next CI preflight run.
 *
 * ALLOWLIST - kept intentionally small and hand-verified against
 * `scripts/ci/api-parity`'s `ALLOWLIST_OPENAPI_MISSING` (the Python script's
 * list is authoritative and larger - 40 entries as of #3991 - because it
 * sees routes gated behind non-null stores too; this file's list is the
 * subset of those 40 that RestApiV1 registers even with every store
 * `nullptr`, i.e. unconditionally).
 */

#include "body_cap_policy.hpp" // the request-size row the score-policy text restates
#include "content_etag.hpp"
#include "crypto_library_model.hpp"
#include "device_removals_page_model.hpp" // the epoch message constants the 400 text mirrors
#include "device_token_store.hpp"
#include "dex_read_model.hpp" // the scope tokens and the basis/coverage the builder can emit
#include "dex_score_policy_json.hpp" // the serializer the DexScorePolicyDocument schema mirrors
#include "dex_score_policy_writer.hpp" // dex_score_policy_in_force_json: the data envelope's keys
#include "file_search_job_api.hpp"      // the refusal table and the id-list bound the file search job text restates
#include "guaranteed_state_store.hpp" // kUnrepresentedPendingIdCap: the cap the maxItems literals mirror
#include "hardware_list_model.hpp" // hardware_ci_scalars_json, hardware_ci_json: the bodies the schemas describe
#include "guardian_backend_fleet_tags.hpp" // #2240: the closed backend token table the device enum mirrors
#include "license_store.hpp"
#include "openapi_body_check.hpp"
#include "openapi_spec_access.hpp"
#include "outbound_pack_admin.hpp"   // the import refusals: each closed reason the path names
#include "outbound_request.hpp"      // kMaxTtl: the lifetime bound the batch path states
#include "outbound_submit_batch.hpp" // the limits, result words and reasons the batch path states
#include "rest_api_v1.hpp"
#include "result_set_model.hpp"
#include "settings_model.hpp"
#include "software_catalog_rules.hpp" // kEcosystemFamilies: the published ecosystem vocabulary
#include "software_deployment_store.hpp"
#include "software_list_model.hpp" // component_row_json: the serialiser the components row schema mirrors
#include "pg/pg_pool.hpp" // an unparseable-conninfo pool backs the unopened stand-in stores
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <map>
#include <optional>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;

namespace {

/// Mirrors (independently - this file does not share code with the Python
/// script, so a bug in one is unlikely to be masked by the same bug in the
/// other) `canonicalize()` in scripts/ci/check-api-parity.py: collapses a
/// regex capture group (`([^/]+)`, `(\d+)`, ...) or an OpenAPI `{param}`
/// segment into a single `{param}` token, splitting on '/' ONLY outside any
/// `(...)` run so a capture group's own internal '/' (`([^/]+)` is the
/// majority pattern in this codebase) never produces a spurious extra
/// segment.
std::string mask_paren_groups(const std::string& s) {
    std::string out;
    int depth = 0;
    for (char c : s) {
        if (c == '(') {
            if (depth == 0)
                out.push_back('\0');
            ++depth;
        } else if (c == ')') {
            if (depth > 0)
                --depth;
        } else if (depth == 0) {
            out.push_back(c);
        }
    }
    return out;
}

std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == delim) {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

bool has_metachar(const std::string& seg) {
    return seg.find('\0') != std::string::npos ||
           seg.find_first_of("[]*+?|\\") != std::string::npos;
}

bool is_brace_param(const std::string& seg) {
    static const std::regex kBrace(R"(\{[^{}]*\})");
    return !seg.empty() && std::regex_match(seg, kBrace);
}

std::string canonicalize(const std::string& path) {
    auto segs = split(mask_paren_groups(path), '/');
    std::string out;
    for (std::size_t i = 0; i < segs.size(); ++i) {
        if (i)
            out.push_back('/');
        const auto& seg = segs[i];
        if (seg.empty())
            continue;
        if (is_brace_param(seg) || has_metachar(seg))
            out += "{param}";
        else
            out += seg;
    }
    return out;
}

/// Small, hand-verified subset of check-api-parity.py's
/// ALLOWLIST_OPENAPI_MISSING - see file header comment. Cross-check against
/// the Python script's list before adding here. The ten F2-backlog entries
/// this set used to carry (statistics, topology, inventory/evaluate,
/// elevation-eligibility, execution-statistics, sessions, echo purge) were
/// backfilled into openapi_spec() by #3992 (merged 2026-09-06) and pruned
/// here in lockstep with the Python side's own reconciliation
/// (commit 3871688f6) - do not let the two allowlists drift again.
const std::set<std::pair<std::string, std::string>>& allowlisted_missing() {
    static const std::set<std::pair<std::string, std::string>> kAllowlist = {
        // Blanket CORS preflight - every /api/v1/* path answers OPTIONS the
        // same way; not a discrete documentable capability.
        {"OPTIONS", "/api/v1/{param}"},
    };
    return kAllowlist;
}

/// Walks the ENTIRE OpenAPI document collecting every string value that
/// starts with "#/" - not only values under a literal "$ref" key. The
/// `discriminator.mapping` values (rest_api_v1.cpp:713-717) are refs too,
/// and a "$ref"-key-only walk misses them.
void collect_ref_targets(const json& node, std::vector<std::string>& out) {
    if (node.is_object()) {
        for (const auto& [key, value] : node.items()) {
            if (value.is_string() && value.get<std::string>().starts_with("#/")) {
                out.push_back(value.get<std::string>());
            } else {
                collect_ref_targets(value, out);
            }
        }
    } else if (node.is_array()) {
        for (const auto& v : node)
            collect_ref_targets(v, out);
    }
}

/// The node a "#/a/b/c" ref points at, or nullptr when a part is missing.
const json* resolve_ref(const json& spec, const std::string& ref) {
    // ref is "#/a/b/c" -> walk spec["a"]["b"]["c"].
    std::string path = ref.substr(1); // drop leading '#'
    const json* node = &spec;
    for (const auto& part : split(path, '/')) {
        if (part.empty())
            continue;
        if (!node->is_object() || !node->contains(part))
            return nullptr;
        node = &(*node)[part];
    }
    return node;
}

bool ref_resolves(const json& spec, const std::string& ref) {
    return resolve_ref(spec, ref) != nullptr;
}

json param(const json& op, const char* name) {
    // value(), not operator[]: on a const json a missing key asserts (undefined behaviour in an
    // NDEBUG build) instead of failing the test.
    for (const auto& p : op.value("parameters", json::array()))
        if (p.value("name", "") == name)
            return p;
    return json();
}

/// One `ecosystem` parameter found in a document: where it sits and its resolved schema.
struct EcosystemParam {
    std::string where;
    json schema;
};

/// Every parameter named `ecosystem` under every path item and operation (path-level
/// `parameters` included). A Parameter Object or a schema that is a `$ref` is resolved BEFORE the
/// name check, since a referenced parameter carries no `name` of its own.
std::vector<EcosystemParam> ecosystem_parameter_schemas(const json& spec) {
    std::vector<EcosystemParam> found;
    const auto collect = [&](const json& params, const std::string& where) {
        if (!params.is_array())
            return;
        for (const auto& p : params) {
            INFO(where);
            const json* node = &p;
            if (p.contains("$ref")) {
                node = resolve_ref(spec, p["$ref"].get<std::string>());
                REQUIRE(node != nullptr);
            }
            if (node->value("name", "") != "ecosystem")
                continue;
            json schema = node->value("schema", json::object());
            if (schema.contains("$ref")) {
                const json* target = resolve_ref(spec, schema["$ref"].get<std::string>());
                REQUIRE(target != nullptr);
                schema = *target;
            }
            found.push_back({where, schema});
        }
    };
    for (const auto& [path, item] : spec["paths"].items()) {
        if (!item.is_object())
            continue;
        for (const auto& [key, node] : item.items()) {
            if (key == "parameters")
                collect(node, path);
            else if (node.is_object() && node.contains("parameters"))
                collect(node["parameters"], key + " " + path);
        }
    }
    return found;
}

} // namespace

TEST_CASE("canonicalize: capture group with internal '/' collapses to one {param}",
          "[openapi][canonicalize]") {
    REQUIRE(canonicalize("/api/v1/policies/([^/]+)") == "/api/v1/policies/{param}");
    REQUIRE(canonicalize("/api/v1/plugin-config/([^/]+)/([^/]+)/secret") ==
            "/api/v1/plugin-config/{param}/{param}/secret");
}

TEST_CASE("canonicalize: OpenAPI {id}-style param matches the same shape",
          "[openapi][canonicalize]") {
    REQUIRE(canonicalize("/api/v1/management-groups/{id}") ==
            canonicalize("/api/v1/management-groups/([a-f0-9]+)"));
}

TEST_CASE("RestApiV1::register_routes vs openapi_spec_json(): every registered "
          "/api/v1 route has a matching OpenAPI paths entry",
          "[openapi][completeness]") {
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink;

    RestApiV1::AuthFn auth_fn = [](const httplib::Request&,
                                   httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "tester";
        s.role = auth::Role::admin;
        return s;
    };
    RestApiV1::PermFn perm_fn = [](const httplib::Request&, httplib::Response&,
                                   const std::string&, const std::string&) { return true; };
    RestApiV1::AuditFn audit_fn = [](const httplib::Request&, const std::string&,
                                     const std::string&, const std::string&,
                                     const std::string&, const std::string&) { return true; };

    // Every store/engine dependency nullptr/{} - see file header SCOPE note.
    // This is the shortest legal call: everything from `tag_push_fn`
    // onward in rest_api_v1.hpp's sink-based register_routes overload is
    // trailing-optional.
    api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                        /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr,
                        /*token_store=*/nullptr, /*quarantine_store=*/nullptr,
                        /*response_store=*/nullptr, /*instruction_store=*/nullptr,
                        /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr,
                        /*approval_manager=*/nullptr, /*tag_store=*/nullptr,
                        /*audit_store=*/nullptr);

    // Floor, not an exact count: a nullptr-heavy harness registers a real
    // subset (102 of the 173 v1 routes at #3991-time, measured) of the full
    // table - the unconditional registrations plus a few default-true store
    // checks. This floor guards against a wholesale registration collapse
    // going unnoticed (e.g. an exception thrown mid-register_routes silently
    // short-circuiting everything after it) with margin below the measured
    // value so it doesn't flake on an unrelated route addition/removal.
    REQUIRE(sink.route_count() >= 90);

    const auto& spec_json = yuzu::server::openapi_spec_json();
    json spec = json::parse(spec_json, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec.contains("paths"));
    REQUIRE(spec["paths"].is_object());

    std::set<std::pair<std::string, std::string>> openapi_routes;
    static const std::vector<std::pair<std::string, std::string>> kMethods = {
        {"get", "GET"}, {"post", "POST"}, {"put", "PUT"},
        {"delete", "DELETE"}, {"patch", "PATCH"}, {"options", "OPTIONS"},
    };
    for (const auto& [path, ops] : spec["paths"].items()) {
        if (!ops.is_object())
            continue;
        for (const auto& [lower, upper] : kMethods) {
            if (ops.contains(lower))
                openapi_routes.emplace(upper, canonicalize("/api/v1" + path));
        }
    }

    std::vector<std::pair<std::string, std::string>> missing;
    for (const auto& [method, pattern] : sink.registered_routes()) {
        if (!pattern.starts_with("/api/v1"))
            continue;
        auto key = std::make_pair(method, canonicalize(pattern));
        if (openapi_routes.contains(key))
            continue;
        if (allowlisted_missing().contains(key))
            continue;
        missing.push_back(key);
    }

    // Build ONE joined string rather than one INFO() per loop iteration -
    // each INFO() is a scoped RAII guard that goes out of scope at the end
    // of its own (brace-less) loop body, so per-iteration INFO calls are
    // gone by the time the REQUIRE below runs and would silently print
    // nothing on failure.
    std::string missing_list;
    for (const auto& [m, p] : missing)
        missing_list += "  " + m + " " + p + "\n";
    INFO("Registered /api/v1 routes with no OpenAPI paths entry and not in "
         "the allowlist (cross-check against scripts/ci/check-api-parity.py's "
         "ALLOWLIST_OPENAPI_MISSING before adding here):\n"
         << missing_list);
    REQUIRE(missing.empty());
}

TEST_CASE("openapi_spec_json(): info.description states the cookie-session same-site rule",
          "[openapi]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec.contains("info"));
    REQUIRE(spec["info"].contains("description"));
    const std::string description = spec["info"]["description"].get<std::string>();
    CHECK(description.find("authorised by the session cookie must carry an Origin or Referer "
                           "header naming this site") != std::string::npos);
    CHECK(description.find("--csrf-trusted-origin") != std::string::npos);
    CHECK(description.find("cross-site request refused") != std::string::npos);
    CHECK(description.find("Token callers are not affected, except routes "
                           "that keep their own check") != std::string::npos);
    CHECK(description.find("Cookie-session reads that dispatch work, persist state or refresh "
                           "server state") != std::string::npos);
}

// #7730: the collation gate's client-visible rules are in the spec, not only the manual. Kills a
// description edit that drops the restart-the-walk rule, the refused confirm read, or the
// `details.write_paused` of the paused-decommission 500.
TEST_CASE("openapi_spec_json(): GET /hardware-ci and DELETE /sle/agents state the collation gate rules",
          "[openapi]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& get = spec["paths"]["/hardware-ci"]["get"];
    const std::string d = get["description"].get<std::string>();
    CHECK(d.find("RESTART the walk from the first page once the read is served again") !=
          std::string::npos);
    CHECK(d.find("do not resume the old cursor") != std::string::npos);
    CHECK(d.find("the ?agent_id=<id> confirm read too") != std::string::npos);
    const std::string r503 = get["responses"]["503"]["description"].get<std::string>();
    CHECK(r503.find("restart the walk from the first page") != std::string::npos);
    CHECK(r503.find("confirm read is refused with this same 503") != std::string::npos);

    const std::string r500 =
        spec["paths"]["/sle/agents/{agent_id}"]["delete"]["responses"]["500"]["description"]
            .get<std::string>();
    CHECK(r500.find("error.details.write_paused") != std::string::npos);
    CHECK(r500.find("retry_after_ms is 60000") != std::string::npos);
}

// The live read's omission reasons, its dns_cache wording and its 403 ceiling refusal: the
// literal is split at the responses object (segment ceiling), so an edit that drops a reason here
// would otherwise only show in the document.
TEST_CASE("openapi_spec_json(): POST /dex/devices/{id}/live names every connections omission reason and "
          "the ceiling refusal",
          "[openapi][live]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& op = spec["paths"]["/dex/devices/{id}/live"]["post"];
    const std::string d = op["description"].get<std::string>();
    for (const char* reason : {"store_degraded", "shutting_down", "invalid_scope", "no_pid_attribution"})
        CHECK(d.find(reason) != std::string::npos);
    // One host was observed (systemd 259); an older systemd is by the agent's code only.
    CHECK(d.find("an older systemd that still has the cache verb was not observed") !=
          std::string::npos);
    CHECK(d.find("an older systemd can still return") == std::string::npos);
    const std::string r403 = op["responses"]["403"]["description"].get<std::string>();
    CHECK(r403.find("ITServiceOwner ceiling lacks a pair the kind dispatches (reason dispatch_denied") !=
          std::string::npos);
    const std::string reason_desc =
        spec["components"]["schemas"]["DexLiveResult"]["properties"]["connections_omitted_reason"]
            ["description"].get<std::string>();
    for (const char* reason : {"store_degraded", "shutting_down", "invalid_scope"})
        CHECK(reason_desc.find(reason) != std::string::npos);
}

// #3844: that a write reported failed may be stored, where to check, and that the live stream
// is not ordered are stated in the spec itself, not only in the manual.
TEST_CASE("openapi_spec_json(): execution cancel, rerun and events state the unconfirmed write and "
          "the delivery limits",
          "[openapi]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto response = [&spec](const char* path, const char* code) {
        return spec["paths"][path]["post"]["responses"][code]["description"].get<std::string>();
    };
    const auto has = [](const std::string& text, const char* part) {
        return text.find(part) != std::string::npos;
    };

    const std::string cancel = response("/executions/{id}/cancel", "503");
    CHECK(has(cancel, "is stored if only the database commit acknowledgement was lost"));
    CHECK(has(cancel, "read the execution before retrying"));
    CHECK(has(cancel, "error.remediation names this check"));

    const std::string rerun = response("/executions/{id}/rerun", "503");
    CHECK(has(rerun, "stored if only the database commit acknowledgement was lost"));
    CHECK(has(rerun, "list GET /api/v1/executions/{id}/children on the original before retrying"));
    CHECK(has(rerun, "error.remediation names this check"));
    CHECK(has(response("/executions/{id}/rerun", "500"),
              "list GET /api/v1/executions/{id}/children on the original before another request"));

    const std::string events = spec["paths"]["/events"]["get"]["description"].get<std::string>();
    CHECK(has(events, "neither exactly once nor guaranteed to be in order"));
    CHECK(has(events, "including after execution-completed"));
}

TEST_CASE("openapi_spec_json(): POST /guaranteed-state/push documents emit_verdicts in the request "
          "and both flags in the 202 body",
          "[openapi][5718]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& op = spec["paths"]["/guaranteed-state/push"]["post"];

    const json& req_props =
        op["requestBody"]["content"]["application/json"]["schema"]["properties"];
    REQUIRE(req_props.contains("emit_verdicts"));
    CHECK(req_props["emit_verdicts"]["type"] == "boolean");
    CHECK(req_props["emit_verdicts"]["default"] == false);
    const std::string desc = req_props["emit_verdicts"]["description"].get<std::string>();
    // The cost, the never-automatic rule and the verification read are the operator-facing
    // parts: a description that drops them reads as a free retry button.
    CHECK(desc.find("one event per healthy rule per agent") != std::string::npos);
    CHECK(desc.find("never sent automatically") != std::string::npos);
    CHECK(desc.find("GET /guaranteed-state/rules/{rule_id}/status") != std::string::npos);
    CHECK(desc.find("refused with 400") != std::string::npos);
    // The Spark-only caveat travels with the property: a reader of the OpenAPI document alone
    // must not take "written again" as a promise any released agent keeps.
    CHECK(desc.find("Effective only on agents that run the Spark detection path, which no "
                    "released agent does today; other agents ignore it.") != std::string::npos);
    // Pacing is the absence of a mechanism, stated as such, never a promise of one.
    CHECK(desc.find("The server does not pace the burst; send about 1,000 agents per push (an "
                    "estimate; scope by tag) and watch the ingest signals in the Guaranteed State "
                    "manual, section Cost and pacing.") != std::string::npos);
    // The read it names exists in the same document.
    CHECK(spec["paths"].contains("/guaranteed-state/rules/{rule_id}/status"));

    // #5718 (UP-103, UP-10): the two acknowledgements are named, optional booleans that default to
    // false, the property that triggers the empty-set refusal says so, and the 400 text names both
    // refusals. A rename, a type change or a dropped sentence must fail here.
    for (const char* ack : {"acknowledge_fleet_wide", "acknowledge_empty_rule_set"}) {
        INFO(ack);
        REQUIRE(req_props.contains(ack));
        CHECK(req_props[ack]["type"] == "boolean");
        CHECK(req_props[ack]["default"] == false);
        CHECK(req_props[ack]["description"].get<std::string>().find("refused with 400") !=
              std::string::npos);
    }
    const json& req_schema = op["requestBody"]["content"]["application/json"]["schema"];
    CHECK_FALSE(req_schema.contains("required")); // both are optional
    CHECK(req_props["full_sync"]["description"].get<std::string>().find(
              "acknowledge_empty_rule_set") != std::string::npos);
    // The condition counts members with a structured spec only (a header-only member arms
    // nothing), in the property text and the 400 text.
    CHECK(req_props["full_sync"]["description"].get<std::string>().find("structured spec") !=
          std::string::npos);
    CHECK(req_props["acknowledge_empty_rule_set"]["description"].get<std::string>().find(
              "structured spec") != std::string::npos);
    // #5718: the causes include the members the push SENDS but an agent cannot arm, so the text
    // must not describe every cause as a member the push drops.
    {
        const std::string ack_text =
            req_props["acknowledge_empty_rule_set"]["description"].get<std::string>();
        for (const char* cause : {"no rule row", "no deployed Baseline", "malformed Baseline snapshot",
                                  "every member disabled", "nested too deeply",
                                  "unrecognised spark or assertion type",
                                  "a spark and assertion that do not fit", "arms nothing on an agent",
                                  "members"}) {
            INFO(cause);
            CHECK(ack_text.find(cause) != std::string::npos);
        }
        CHECK(ack_text.find("only members the push drops") == std::string::npos);
    }
    const std::string r400 = op["responses"]["400"]["description"].get<std::string>();
    CHECK(r400.find("acknowledge_fleet_wide") != std::string::npos);
    CHECK(r400.find("acknowledge_empty_rule_set") != std::string::npos);
    CHECK(r400.find("member of a deployed Baseline") != std::string::npos);
    CHECK(r400.find("structured spec") != std::string::npos);
    CHECK(r400.find("recognised spark and assertion types that fit") != std::string::npos);

    const json& data =
        op["responses"]["202"]["content"]["application/json"]["schema"]["properties"]["data"];
    // `agents` counts dispatches: neither a delivery receipt nor a count of honoured requests.
    CHECK(data["properties"]["agents"]["description"].get<std::string>() ==
          "Agents the push was dispatched to, not a delivery receipt and not a count of agents "
          "that honoured the request; 0 when nothing was dispatched.");
    CHECK(data["properties"]["agents"]["description"].get<std::string>().find("delivered to") ==
          std::string::npos);
    for (const char* field : {"full_sync", "emit_verdicts"}) {
        INFO(field);
        REQUIRE(data["properties"].contains(field));
        CHECK(data["properties"][field]["type"] == "boolean");
        const auto& required = data["required"];
        CHECK(std::find(required.begin(), required.end(), json(field)) != required.end());
    }
    CHECK(op["responses"]["400"]["description"].get<std::string>().find("emit_verdicts") !=
          std::string::npos);
    // The 503 names BOTH refusals: a degraded store and an unavailable audit log (the latter
    // sends nothing and carries Sec-Audit-Failed), so a client can tell them apart.
    const std::string r503 = op["responses"]["503"]["description"].get<std::string>();
    CHECK(r503.find("nothing dispatched") != std::string::npos);
    CHECK(r503.find("degraded") != std::string::npos);
    CHECK(r503.find("audit log unavailable; the change was not made") != std::string::npos);
    CHECK(r503.find("Sec-Audit-Failed: true") != std::string::npos);

    // The additive `note` (present in the 202 body only when emit_verdicts was true) is
    // documented, and is OPTIONAL: listing it in `required` would make the schema lie for every
    // unflagged push.
    REQUIRE(data["properties"].contains("note"));
    CHECK(data["properties"]["note"]["type"] == "string");
    const auto& required_fields = data["required"];
    CHECK(std::find(required_fields.begin(), required_fields.end(), json("note")) ==
          required_fields.end());
    const std::string note_desc = data["properties"]["note"]["description"].get<std::string>();
    CHECK(note_desc.find("emit_verdicts") != std::string::npos);
    CHECK(note_desc.find("Spark") != std::string::npos);
}

TEST_CASE("openapi_spec_json(): POST /guaranteed-state/push documents push_id in the 202 body "
          "with the intent-not-receipt wording",
          "[openapi][5718]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& op = spec["paths"]["/guaranteed-state/push"]["post"];
    const json& data =
        op["responses"]["202"]["content"]["application/json"]["schema"]["properties"]["data"];

    REQUIRE(data["properties"].contains("push_id"));
    CHECK(data["properties"]["push_id"]["type"] == "string");
    // Always present (minted before the fan-out), so it is required, unlike the optional `note`.
    const auto& required = data["required"];
    CHECK(std::find(required.begin(), required.end(), json("push_id")) != required.end());

    const std::string desc = data["properties"]["push_id"]["description"].get<std::string>();
    // The audit keys the id correlates, so a reader of the schema alone can find the rows.
    CHECK(desc.find("push_id=") != std::string::npos);
    CHECK(desc.find("targets=") != std::string::npos);
    CHECK(desc.find("targets_sha256=") != std::string::npos);
    CHECK(desc.find("reached=") != std::string::npos);
    // INTENT, not receipt: the digest names no agent, and neither value proves delivery.
    CHECK(desc.find("intended target set") != std::string::npos);
    CHECK(desc.find("no agent is named") != std::string::npos);
    CHECK(desc.find("Neither the digest nor reached is a delivery receipt.") != std::string::npos);
    // The recovery rule for an attempted row with no closing row.
    CHECK(desc.find("attempted row with no closing row for the same push_id") !=
          std::string::npos);
    CHECK(desc.find("possibly reached") != std::string::npos);
    CHECK(desc.find("an agent that already holds the pushed rule set is left in the same state, "
                    "but a push with emit_verdicts sends a fresh verdict burst every time") !=
          std::string::npos);

    // The 503 also names the new id/digest refusal, with nothing dispatched.
    const std::string r503 = op["responses"]["503"]["description"].get<std::string>();
    CHECK(r503.find("push id or the target digest could not be produced") != std::string::npos);
}

// The `changed_since` delta pull is in the spec, not only the manual: the query parameter, the
// per-row `changed_at` (required on every row), the first-response-only `next_changed_since` (NOT
// required: the key is absent on cursor pages and agent_id reads), the terminal 400 for a
// scope-confined caller and the recipe. Kills a spec edit that drops the parameter, makes the row
// field optional, makes the watermark required again (a generated client would then fail every
// cursor page), or loses the refusal.
TEST_CASE("openapi_spec_json(): GET /hardware-ci documents changed_since, changed_at and next_changed_since",
          "[openapi][changed_since]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& get = spec["paths"]["/hardware-ci"]["get"];
    const json* param = nullptr;
    for (const auto& p : get["parameters"])
        if (p["name"] == "changed_since")
            param = &p;
    REQUIRE(param != nullptr);
    CHECK((*param)["in"] == "query");
    CHECK((*param)["required"] == false);
    CHECK((*param)["schema"]["type"] == "integer");
    CHECK((*param)["schema"]["minimum"] == 0);

    const std::string d = get["description"].get<std::string>();
    for (const char* needle : {"changed_since", "next_changed_since", "FIRST response", "at-least-once",
                               "upsert by agent_id", "removal signal", "GET /inventory/removals", "full walk",
                               "never derive it from max(changed_at), a later page or your own clock",
                               "never resume a saved cursor across days",
                               "do NOT send changed_since on a confirm read",
                               "If a delta page answers the statement-timeout 503 (no retry_after_ms, no Retry-After and no Sec-Audit-Failed header; the message says the read exceeded the server's statement time limit), do not repeat it: drop changed_since and run ONE full walk, at most once per walk and not on every scheduled run",
                               "The generic 503 with retry_after_ms 5000 stays retryable and is not a reason to fall back",
                               "honour every other hint (5000, 2000, 60000, or an audit failure) and do not fall back for them",
                               "If a full-walk page also answers the statement-timeout 503, or the fallback recurs, stop and alert: the delta plan is slow, raise it with the operator",
                               "Run the first full walk under the SAME global credential that will run the deltas",
                               "first-page next_changed_since is NOT valid for a later global delta",
                               "a replica whose clock is behind the database clock can refuse a value the server issued",
                               "fleet-wide Inventory:Read grant"}) {
        INFO(needle);
        CHECK(d.find(needle) != std::string::npos);
    }
    const std::string r400 = get["responses"]["400"]["description"].get<std::string>();
    CHECK(r400.find("changed_since was sent by a caller whose read is confined to a scope") !=
          std::string::npos);
    CHECK(r400.find("terminal") != std::string::npos);
    CHECK(r400.find("invalid changed_since (expected epoch seconds as a non-negative integer)") !=
          std::string::npos);
    CHECK(r400.find("invalid changed_since (it is in the future, or this server's clock is behind the "
                    "database clock)") != std::string::npos);

    const auto& schemas = spec["components"]["schemas"];
    const json& row = schemas["HardwareCiPageRow"];
    CHECK(row["properties"]["changed_at"]["type"] == "integer");
    CHECK(std::find(row["required"].begin(), row["required"].end(), "changed_at") != row["required"].end());
    const json& data = schemas["HardwareCiPageResponse"]["properties"]["data"];
    CHECK(data["properties"]["next_changed_since"]["type"] == "integer");
    CHECK(std::find(data["required"].begin(), data["required"].end(), "next_changed_since") ==
          data["required"].end()); // first response only: never required
    CHECK(data["required"] == json::array({"devices", "next_cursor"}));
    CHECK(data["properties"]["next_changed_since"]["description"].get<std::string>().find("ABSENT on cursor pages") !=
          std::string::npos);
}

// The device removals feed is in the spec, not only the manual: the REQUIRED removed_since, the
// first-response-only next_removed_since (NOT required: absent on cursor pages), the always-present
// complete_since, the terminal 400s and the consumer recipe. Kills a spec edit that makes
// removed_since optional, makes the watermark required (a generated client would then fail every
// cursor page), or loses the too-old refusal or the confined-caller refusal.
TEST_CASE("openapi_spec_json(): GET /inventory/removals documents the removals feed",
          "[openapi][removals]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/inventory/removals"));
    const json& get = spec["paths"]["/inventory/removals"]["get"];
    CHECK(get["operationId"] == "getInventoryRemovals");
    const json* since = nullptr;
    for (const auto& p : get["parameters"])
        if (p["name"] == "removed_since")
            since = &p;
    REQUIRE(since != nullptr);
    CHECK((*since)["in"] == "query");
    CHECK((*since)["required"] == true);
    CHECK((*since)["schema"]["type"] == "integer");
    CHECK((*since)["schema"]["minimum"] == 0);

    const std::string d = get["description"].get<std::string>();
    for (const char* needle :
         {"fleet-wide Inventory:Read grant", "next_removed_since", "FIRST response", "at-least-once",
          "erase the hardware CI and the installed software you hold", "UNLESS the device registered again after removed_at",
          "AT OR AFTER removed_at, compared with >=, so a same-second registration keeps the row", "a gap under 300 seconds means keep it and verify on the next full walk", "make the erase idempotent", "complete_since", "full walk", "never derive it from max(removed_at)",
          "never resume a saved cursor across runs", "inventory.devices.removals", "no-store",
          "does not block re-ingest"}) {
        INFO(needle);
        CHECK(d.find(needle) != std::string::npos);
    }
    CHECK(d.find("newer than removed_at") == std::string::npos); // the keep-test is >=, never strict
    const std::string r400 = get["responses"]["400"]["description"].get<std::string>();
    CHECK(r400.find("removed_since is older than this server's removal history (complete_since=<epoch>): "
                    "keep next_removed_since from a first page requested with removed_since set to the "
                    "current time, then run a full walk of GET /api/v1/hardware-ci and of the "
                    "installed-software inventory, reconcile, and continue from the kept value") !=
          std::string::npos);
    // The confined 400 writes a `denied` audit row, so the 400 text must not claim "no audit row".
    CHECK(r400.find("A 400 writes no audit row") == std::string::npos);
    CHECK(d.find("Every response this route produces carries Cache-Control: no-store") !=
          std::string::npos);
    CHECK(r400.find("confined to a scope") != std::string::npos);
    // The claim is a stored value, and a first page's watermark is the clock term, never below it: a
    // first page that would be (the claim was repaired to the clock a moment ago) is a retryable 503.
    CHECK(d.find("STORED epoch second") != std::string::npos);
    CHECK(d.find("never moves backward") == std::string::npos);
    CHECK(d.find("is the database clock minus 300 seconds and is never below it") != std::string::npos);
    CHECK(d.find("is a retryable 503 with Retry-After") != std::string::npos);
    // REST service-scoped split: 403 when RBAC is off or the ceiling lacks Inventory:Read, terminal 400
    // when RBAC is on and the ceiling admits it.
    CHECK(d.find("a service-scoped token is refused with a 403 instead when RBAC enforcement is off or its "
                 "ceiling lacks Inventory:Read") != std::string::npos);
    const std::string r403 = get["responses"]["403"]["description"].get<std::string>();
    CHECK(r403.find("service-scoped token while RBAC enforcement is off") != std::string::npos);
    CHECK(r403.find("ITServiceOwner ceiling lacks Inventory:Read") != std::string::npos);
    CHECK(r400.find("terminal") != std::string::npos);

    const auto& schemas = spec["components"]["schemas"];
    const json& row = schemas["DeviceRemovalRow"];
    CHECK(row["required"] == json::array({"agent_id", "removed_at"}));
    CHECK(row["properties"].size() == 2); // a tombstone holds nothing else
    const json& data = schemas["DeviceRemovalsPageResponse"]["properties"]["data"];
    CHECK(data["required"] == json::array({"removals", "next_cursor", "complete_since", "epoch"}));
    CHECK(data["properties"]["next_removed_since"]["type"] == "integer");
    CHECK(data["properties"]["next_removed_since"]["description"].get<std::string>().find(
              "ABSENT on cursor pages") != std::string::npos);
    CHECK(data["properties"]["next_cursor"]["nullable"] == true);
}

// The restore / failover detector is in the spec: the optional `epoch` query parameter, the `epoch`
// property of every 200 (required: every page names it), the exact shared mismatch text in the 400 and
// the honest limits of detection. Kills a spec edit that drops the parameter, makes the response
// property optional, or lets the 400 text drift from the constant the routes and tools answer with.
TEST_CASE("openapi_spec_json(): GET /inventory/removals documents the database epoch",
          "[openapi][removals][epoch]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& get = spec["paths"]["/inventory/removals"]["get"];
    const json* epoch = nullptr;
    for (const auto& p : get["parameters"])
        if (p["name"] == "epoch")
            epoch = &p;
    REQUIRE(epoch != nullptr);
    CHECK((*epoch)["in"] == "query");
    CHECK((*epoch)["required"] == false); // optional: a consumer that omits it is unprotected
    CHECK((*epoch)["schema"]["type"] == "string");
    CHECK((*epoch)["schema"]["pattern"] == "^e1:[0-9a-f]{16}$");

    const json& data = spec["components"]["schemas"]["DeviceRemovalsPageResponse"]["properties"]["data"];
    REQUIRE(data["properties"].contains("epoch"));
    CHECK(data["properties"]["epoch"]["type"] == "string");
    CHECK(data["properties"]["epoch"]["pattern"] == "^e1:[0-9a-f]{16}$");
    // It is required: every 200 names it, cursor pages included.
    CHECK(std::ranges::find(data["required"], "epoch") != data["required"].end());

    const std::string r400 = get["responses"]["400"]["description"].get<std::string>();
    CHECK(r400.find(std::string(yuzu::server::device_removals_page::kEpochMismatchMessage)) !=
          std::string::npos);
    CHECK(r400.find(std::string(yuzu::server::device_removals_page::kEpochInvalidMessage)) !=
          std::string::npos);
    CHECK(r400.find("write no audit row") != std::string::npos);

    const std::string d = get["description"].get<std::string>();
    for (const char* needle :
         {"every 200 carries data.epoch", "store it together with next_removed_since",
          "on every pull, cursor pages included", "a cursor also carries the epoch",
          "Without the parameter a restore is NOT detected", "false positive",
          "A filesystem or VM snapshot reverted under a stopped primary",
          "a base backup restored without recovery", "a data-only restore into the same table"}) {
        INFO(needle);
        CHECK(d.find(needle) != std::string::npos);
    }
    // The 503 names the epoch read.
    CHECK(get["responses"]["503"]["description"].get<std::string>().find("the epoch read of every request") !=
          std::string::npos);
}

// The operator epoch bump is in the spec, not only the manual: the closed one-boolean request, the
// typed result, and the gate, the audit order and the not-idempotent warning an operator reads first.
TEST_CASE("openapi_spec_json(): POST /inventory/removals/epoch-bump documents the operator epoch bump",
          "[openapi][removals][epoch-bump]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/inventory/removals/epoch-bump"));
    const json& post = spec["paths"]["/inventory/removals/epoch-bump"]["post"];
    CHECK(post["operationId"] == "postInventoryRemovalsEpochBump");
    CHECK(post["tags"] == json::array({"Inventory"}));

    const json& body = post["requestBody"]["content"]["application/json"]["schema"];
    CHECK(body["required"] == json::array({"acknowledge_consumers_rebaseline"}));
    CHECK(body["additionalProperties"] == false);
    CHECK(body["properties"]["acknowledge_consumers_rebaseline"]["enum"] == json::array({true}));

    const json& r200 = post["responses"]["200"]["content"]["application/json"]["schema"];
    CHECK(r200["$ref"] == "#/components/schemas/DeviceRemovalsEpochBumpResult");
    const json& result =
        spec["components"]["schemas"]["DeviceRemovalsEpochBumpResult"]["properties"]["data"];
    CHECK(result["required"] == json::array({"epoch", "previous_epoch"}));
    CHECK(result["properties"]["epoch"]["pattern"] == "^e1:[0-9a-f]{16}$");
    CHECK(result["properties"]["audit_persisted"]["enum"] == json::array({false}));

    std::set<std::string> statuses;
    for (const auto& [code, _] : post["responses"].items())
        statuses.insert(code);
    CHECK(statuses == std::set<std::string>{"200", "400", "401", "403", "411", "413", "503"});

    const std::string d = post["description"].get<std::string>();
    for (const char* needle :
         {"not idempotent", "acknowledge_consumers_rebaseline=true", "durable Administrator role held directly",
          "a role granted through a group", "MFA step-up", "Origin or Referer",
          "inventory.devices.removals.epoch_bump", "audit_persisted false",
          "bump_device_removals_epoch"}) {
        INFO(needle);
        CHECK(d.find(needle) != std::string::npos);
    }
    // The feed's own text names the route, not hand-run SQL.
    const std::string feed = spec["paths"]["/inventory/removals"]["get"]["description"].get<std::string>();
    CHECK(feed.find("POST /inventory/removals/epoch-bump") != std::string::npos);
    CHECK(feed.find("SQL statement the DBA runs") == std::string::npos);
}

TEST_CASE("openapi_spec_json(): the strict instruction create requests are closed schemas",
          "[openapi]") {
    // The routes refuse an unknown key (build_*_from_*_body), so a schema that omits
    // additionalProperties:false would tell a generated client the opposite.
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto& schemas = spec["components"]["schemas"];
    for (const char* name : {"InstructionsDefinitionCreateRequest", "InstructionSetCreateRequest"}) {
        INFO(name);
        REQUIRE(schemas.contains(name));
        REQUIRE(schemas[name].contains("additionalProperties"));
        CHECK(schemas[name]["additionalProperties"] == false);
    }
}

TEST_CASE("openapi_spec_json(): the app-usage Forensics path is documented (Wave 7 PR7.2)",
          "[openapi][app_usage]") {
    const auto& spec_json = yuzu::server::openapi_spec_json();
    json spec = json::parse(spec_json, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec.contains("paths"));

    const auto& paths = spec["paths"];
    REQUIRE(paths.contains("/forensics/agents/{agent_id}/app-usage"));
    const auto& path_obj = paths["/forensics/agents/{agent_id}/app-usage"];
    REQUIRE(path_obj.contains("get"));
    const auto& get_op = path_obj["get"];

    REQUIRE(get_op.contains("tags"));
    CHECK(get_op["tags"][0] == "Forensics");

    REQUIRE(get_op.contains("responses"));
    const auto& responses = get_op["responses"];
    CHECK(responses.contains("200"));
    CHECK(responses.contains("401"));
    CHECK(responses.contains("403"));
    CHECK(responses.contains("503"));
    // The 503 leg must carry the Sec-Audit-Failed header — the fail-closed
    // audit-tier contract every behavioural-data route in this file shares.
    REQUIRE(responses["503"].contains("headers"));
    CHECK(responses["503"]["headers"].contains("Sec-Audit-Failed"));

    // Retained-window honesty (adjudication P3): first_seen/last_seen must
    // never be described as all-time.
    const std::string description = get_op.value("description", "");
    CHECK(description.find("retained") != std::string::npos);
    CHECK(description.find("all-time") == std::string::npos);
}

TEST_CASE("openapi_spec_json(): the /crypto reads pin the family enum and the bounds to the model",
          "[openapi][crypto]") {
    namespace cl = yuzu::server::crypto_library;
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    json ids = json::array();
    for (const auto& f : cl::families())
        ids.push_back(std::string(f.id));

    const auto& summary = spec["paths"]["/crypto/libraries"]["get"];
    const auto& devices = spec["paths"]["/crypto/libraries/devices"]["get"];
    const auto& cbom = spec["paths"]["/crypto/cbom"]["get"];
    CHECK(param(summary, "family")["schema"]["enum"] == ids);
    CHECK(param(cbom, "family")["schema"]["enum"] == ids);
    CHECK(param(cbom, "ecosystem")["schema"]["maxLength"] == cl::kEcosystemMaxBytes);
    CHECK(param(devices, "family")["schema"]["enum"] == ids);
    CHECK(param(summary, "ecosystem")["schema"]["maxLength"] == cl::kEcosystemMaxBytes);
    CHECK(param(devices, "ecosystem")["schema"]["maxLength"] == cl::kEcosystemMaxBytes);
    // The CBOM's Vary header documents what the route actually sets, and its description opens
    // with what the document IS (library components only).
    CHECK(cbom["responses"]["200"]["headers"]["Vary"]["schema"]["enum"][0] ==
          "Authorization, Cookie, X-Yuzu-Token");
    CHECK(cbom["description"].get<std::string>().find(
              "Vary: Authorization, Cookie, X-Yuzu-Token") != std::string::npos);
    CHECK(cbom["description"].get<std::string>().find("cryptographic LIBRARY packages") !=
          std::string::npos);
    // The 8-name cap and the every-family store-ceiling flag are stated, not silent.
    CHECK(summary["description"].get<std::string>().find("package_names_truncated") !=
          std::string::npos);
    CHECK(summary["responses"]["200"]["description"].get<std::string>().find(
              "package_names_truncated") != std::string::npos);
    CHECK(param(devices, "version")["schema"]["maxLength"] == cl::kVersionMaxBytes);
    CHECK(param(devices, "cursor")["schema"]["maxLength"] == cl::kCursorMaxBytes);
    CHECK(param(devices, "limit")["schema"]["maximum"] == cl::kPageMax);
    CHECK(param(devices, "limit")["schema"]["default"] == cl::kDefaultLimit);
    // table_version is documented on both answers; a refused cross-version cursor on the drill.
    CHECK(summary["responses"]["200"]["description"].get<std::string>().find("table_version") !=
          std::string::npos);
    CHECK(devices["responses"]["200"]["description"].get<std::string>().find("table_version") !=
          std::string::npos);
    CHECK(devices["responses"]["400"]["description"].get<std::string>().find("table_version") !=
          std::string::npos);
    // The filter params are EXACT when present (even empty): none says "no filter" for empty.
    for (const json* op : {&summary, &devices}) {
        const auto eco = param(*op, "ecosystem")["description"].get<std::string>();
        CHECK(eco.find("no filter") == std::string::npos);
        CHECK(eco.find("present") != std::string::npos);
    }
    CHECK(param(devices, "version")["description"].get<std::string>().find("present") !=
          std::string::npos);
    // The drill echoes the ecosystem filter the way it echoes version; 503 names the admission bound.
    CHECK(devices["responses"]["200"]["description"].get<std::string>().find("ecosystem|null") !=
          std::string::npos);
    for (const json* op : {&summary, &devices}) {
        // Both 503 causes are named, each with its message; the not-built 503 is gone.
        const auto d503 = (*op)["responses"]["503"]["description"].get<std::string>();
        CHECK(d503.find("capacity in use") != std::string::npos);
        CHECK(d503.find("crypto library read degraded") != std::string::npos);
        CHECK(d503.find("not built") == std::string::npos);
        // The names' source is documented on the 200 body and in the description.
        CHECK((*op)["responses"]["200"]["description"].get<std::string>().find("names_source") !=
              std::string::npos);
        CHECK((*op)["description"].get<std::string>().find("names_source") != std::string::npos);
        CHECK((*op)["description"].get<std::string>().find("live") != std::string::npos);
    }
}

TEST_CASE("openapi_spec_json(): the RBAC role reads document 403/404/503 and the retry semantics",
          "[openapi][rbac]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto& paths = spec["paths"];

    auto response_keys = [](const json& op) {
        std::set<std::string> keys;
        for (auto it = op["responses"].begin(); it != op["responses"].end(); ++it)
            keys.insert(it.key());
        return keys;
    };

    REQUIRE(paths.contains("/rbac/roles"));
    const auto& roles = paths["/rbac/roles"]["get"];
    CHECK(response_keys(roles) == std::set<std::string>{"200", "403", "503"});
    CHECK(roles.value("description", "").find("retry_after_ms") != std::string::npos);

    REQUIRE(paths.contains("/rbac/roles/{role}/permissions"));
    const auto& perms = paths["/rbac/roles/{role}/permissions"]["get"];
    CHECK(response_keys(perms) == std::set<std::string>{"200", "403", "404", "503"});
    CHECK(perms.value("description", "").find("retry_after_ms") != std::string::npos);
}

TEST_CASE("openapi_spec_json(): POST /instructions/{id}/execute documents the audit header, the "
          "unreadable pending count, the misconfigured arm and the dispatch_exception fields",
          "[openapi][instruction_execute]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/instructions/{id}/execute"));
    const auto& op = spec["paths"]["/instructions/{id}/execute"]["post"];
    const auto& rsp = op["responses"];
    // Sec-Audit-Failed is a typed response header on every status that can carry a lost
    // best-effort row, not prose alone.
    for (const char* code : {"200", "202", "400"}) {
        INFO(code);
        REQUIRE(rsp.contains(code));
        REQUIRE(rsp[code].contains("headers"));
        REQUIRE(rsp[code]["headers"].contains("Sec-Audit-Failed"));
        CHECK(rsp[code]["headers"]["Sec-Audit-Failed"]["schema"]["enum"] == json::array({"true"}));
    }
    REQUIRE(rsp.contains("503"));
    REQUIRE(rsp.contains("500"));
    REQUIRE(rsp.contains("429"));
    const std::string d503 = rsp["503"].value("description", "");
    CHECK(d503.find("pending-approval count unreadable") != std::string::npos);
    CHECK(d503.find("retry_after_ms 5000") != std::string::npos);
    // The permission-class refusals (#7110, #7114) answer 403, so the 403 text names them and the
    // 503 text (fleet-state facts) does not.
    REQUIRE(rsp.contains("403"));
    const std::string d403 = rsp["403"].value("description", "");
    CHECK(d403.find("permission_revoked") != std::string::npos);
    CHECK(d403.find("dispatch_denied") != std::string::npos);
    // Every chokepoint token the route maps to 403, and the approval-mode arm of permission_revoked.
    CHECK(d403.find("anonymous_operator") != std::string::npos);
    CHECK(d403.find("role-gated") != std::string::npos);
    CHECK(d503.find("permission_revoked") == std::string::npos);
    CHECK(d503.find("dispatch_denied") == std::string::npos);
    const std::string d500 = rsp["500"].value("description", "");
    CHECK(d500.find("dispatch_unconfigured") != std::string::npos);
    CHECK(d500.find("dispatch_exception") != std::string::npos);
    CHECK(d500.find("error.execution_id") != std::string::npos);
    CHECK(d500.find("error.agents_sent") != std::string::npos);
    // The cap is a soft bound everywhere the manual says so.
    const std::string desc = op.value("description", "");
    CHECK(desc.find("about 25 pending approvals") != std::string::npos);
    CHECK(desc.find("soft bound") != std::string::npos);
    CHECK(rsp["429"].value("description", "").find("about 25 pending approvals") !=
          std::string::npos);
    CHECK(rsp["400"].value("description", "").find("invalid_definition_id") != std::string::npos);
    // The id refusal names invalid UTF-8 beside the control character, in the 400 text and in the
    // "Order:" prose (both were once control-character-only).
    CHECK(rsp["400"].value("description", "").find("invalid UTF-8") != std::string::npos);
    const auto order_at = desc.find("Order: body depth and JSON parse, the definition id");
    REQUIRE(order_at != std::string::npos);
    CHECK(desc.find("invalid_definition_id for a control byte (below 0x20 or 0x7F) or invalid UTF-8", order_at) !=
          std::string::npos);
    // The gateway caveat on the lower-bound count.
    CHECK(desc.find("counts once queued for forwarding, which can still fail") != std::string::npos);
}

// The command twin's 500 carries the same typed fields as the instruction twin's (docs-writer p4-1):
// the sent count is a lower bound recorded as the targeted count only when the write succeeds.
TEST_CASE("openapi_spec_json(): POST /commands documents the dispatch_exception fields and the "
          "lower-bound, write-dependent targeted count",
          "[openapi][command_v1]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/commands"));
    const auto& rsp = spec["paths"]["/commands"]["post"]["responses"];
    REQUIRE(rsp.contains("500"));
    const std::string d500 = rsp["500"].value("description", "");
    CHECK(d500.find("dispatch_exception") != std::string::npos);
    CHECK(d500.find("error.execution_id") != std::string::npos);
    CHECK(d500.find("error.agents_sent") != std::string::npos);
    CHECK(d500.find("lower bound") != std::string::npos);
    CHECK(d500.find("only when the write succeeds") != std::string::npos);
    CHECK(d500.find("cancel_execution") != std::string::npos);
    // The 403 text names the two post-row refusals the top description states (#7110, #7114).
    REQUIRE(rsp.contains("403"));
    const std::string d403 = rsp["403"].value("description", "");
    CHECK(d403.find("permission_revoked") != std::string::npos);
    CHECK(d403.find("dispatch_denied") != std::string::npos);
}

TEST_CASE("openapi_spec_json(): POST /hardware/sync documents the fan-out request and every refusal",
          "[openapi][hardware][sync_fanout]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto& paths = spec["paths"];

    // The collection route is its own path, distinct from the per-device one.
    REQUIRE(paths.contains("/hardware/sync"));
    REQUIRE(paths.contains("/hardware/{id}/sync"));
    REQUIRE(paths["/hardware/sync"].contains("post"));
    CHECK_FALSE(paths["/hardware/sync"].contains("get"));
    const auto& op = paths["/hardware/sync"]["post"];

    REQUIRE(op.contains("tags"));
    CHECK(op["tags"][0] == "Hardware");
    const std::string description = op.value("description", "");
    CHECK(description.find("Execution:Execute") != std::string::npos);
    // The paced run, its confirmation and the fleet-administrator rule are part of the contract.
    CHECK(description.find("There is no limit on the number of devices") != std::string::npos);
    CHECK(description.find("confirm: true") != std::string::npos);
    CHECK(description.find("ManagementGroup:Write") != std::string::npos);
    CHECK(description.find("estimates") != std::string::npos);
    CHECK(description.find("software_estate.sync.fleet_wide") != std::string::npos);

    // Request body: required, JSON, with the five documented properties.
    REQUIRE(op.contains("requestBody"));
    CHECK(op["requestBody"]["required"] == true);
    REQUIRE(op["requestBody"]["content"].contains("application/json"));
    const auto& props = op["requestBody"]["content"]["application/json"]["schema"]["properties"];
    REQUIRE(props.contains("scope"));
    REQUIRE(props.contains("scope_expression"));
    REQUIRE(props.contains("source"));
    CHECK(props["scope"]["type"] == "string");
    CHECK(props["scope_expression"]["type"] == "string");
    CHECK(props["scope_expression"]["maxLength"] == 1024);
    CHECK(props["source"]["enum"] == json::array({"installed_software"}));
    REQUIRE(props.contains("confirm"));
    REQUIRE(props.contains("last_synced_before"));
    CHECK(props["confirm"]["type"] == "boolean");
    CHECK(props["last_synced_before"]["type"] == "integer");
    CHECK(props["last_synced_before"]["minimum"] == 0);
    CHECK(props.size() == 5);
    // Machine-readable bounds and the exactly-one-selector rule, not prose alone.
    CHECK(props["scope"]["minLength"] == 1);
    CHECK(props["scope"]["maxLength"] == 256);
    CHECK(props["scope_expression"]["minLength"] == 1);
    const auto& req_schema = op["requestBody"]["content"]["application/json"]["schema"];
    CHECK(req_schema["oneOf"] ==
          json::array({json{{"required", json::array({"scope"})}},
                       json{{"required", json::array({"scope_expression"})}}}));

    // Every status the route can answer, no more and no fewer.
    REQUIRE(op.contains("responses"));
    std::set<std::string> keys;
    for (auto it = op["responses"].begin(); it != op["responses"].end(); ++it)
        keys.insert(it.key());
    CHECK(keys == std::set<std::string>{"202", "400", "401", "403", "409", "413", "429", "500", "503"});
    // The 202 shape names the counts and the paced-run fields and carries no per-device list.
    const std::string accepted = op["responses"]["202"].value("description", "");
    for (const char* field : {"requested", "agents_reached", "skipped_offline", "skipped_version", "skipped_fresh",
                              "command_id", "execution_id", "delay_max_s", "estimated_completion_at", "joined"})
        CHECK(accepted.find(field) != std::string::npos);
    // skipped_offline is defined as "not reached by this server process", not "disconnected", and
    // the counts are said not to be a census of the fleet (in the 202 text and the description).
    CHECK(accepted.find("this server process did not reach") != std::string::npos);
    CHECK(accepted.find("not the fleet") != std::string::npos);
    CHECK(description.find("not a census of the fleet") != std::string::npos);
    CHECK(description.find("the send was refused by the live stream") != std::string::npos);
    // The 429 leg names its Retry-After and the 413 leg the longest spread it can ask for.
    CHECK(op["responses"]["429"].value("description", "").find("Retry-After") != std::string::npos);
    CHECK(op["responses"]["413"].value("description", "").find("86400") != std::string::npos);
    CHECK(op["responses"]["400"].value("description", "").find("confirm: true") != std::string::npos);
    // The 429 carries a typed integer Retry-After header; the 202 is a typed envelope; every
    // refusal body is the A4 error envelope.
    REQUIRE(op["responses"]["429"].contains("headers"));
    REQUIRE(op["responses"]["429"]["headers"].contains("Retry-After"));
    CHECK(op["responses"]["429"]["headers"]["Retry-After"]["schema"]["type"] == "integer");
    REQUIRE(op["responses"]["202"].contains("content"));
    const auto& accepted_schema =
        op["responses"]["202"]["content"]["application/json"]["schema"];
    REQUIRE(accepted_schema.contains("properties"));
    REQUIRE(accepted_schema["properties"].contains("data"));
    CHECK(accepted_schema["required"] == json::array({"data", "meta"}));
    for (const char* field : {"requested", "agents_reached", "skipped_offline", "skipped_version", "skipped_fresh",
                              "command_id", "source", "requested_at", "execution_id", "delay_max_s",
                              "estimated_completion_at", "joined"})
        CHECK(accepted_schema["properties"]["data"]["properties"].contains(field));
    for (const char* code : {"400", "403", "409", "413", "429", "500", "503"}) {
        REQUIRE(op["responses"][code].contains("content"));
        CHECK(op["responses"][code]["content"]["application/json"]["schema"]["$ref"] ==
              "#/components/schemas/A4ErrorEnvelope");
    }
}

TEST_CASE("openapi_spec_json(): the file search job operations are typed, closed and bounded",
          "[openapi][file_search_job]") {
    namespace fsja = yuzu::server::file_search_job_api;
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto& paths = spec["paths"];

    // The three paths and methods exist, with their operationIds, and nothing else under them.
    REQUIRE(paths.contains("/file-search/jobs"));
    REQUIRE(paths.contains("/file-search/jobs/{id}"));
    REQUIRE(paths.contains("/file-search/jobs/{id}/cancel"));
    REQUIRE(paths.contains("/file-search/jobs/{id}/results"));
    CHECK(paths["/file-search/jobs"].size() == 1);
    CHECK(paths["/file-search/jobs/{id}"].size() == 1);
    CHECK(paths["/file-search/jobs/{id}/cancel"].size() == 1);
    CHECK(paths["/file-search/jobs/{id}/results"].size() == 1);
    REQUIRE(paths["/file-search/jobs"].contains("post"));
    REQUIRE(paths["/file-search/jobs/{id}"].contains("get"));
    REQUIRE(paths["/file-search/jobs/{id}/cancel"].contains("post"));
    REQUIRE(paths["/file-search/jobs/{id}/results"].contains("get"));
    const auto& create = paths["/file-search/jobs"]["post"];
    const auto& status = paths["/file-search/jobs/{id}"]["get"];
    const auto& cancel = paths["/file-search/jobs/{id}/cancel"]["post"];
    const auto& results = paths["/file-search/jobs/{id}/results"]["get"];
    CHECK(create["operationId"] == "postFileSearchJobs");
    CHECK(status["operationId"] == "getFileSearchJobsById");
    CHECK(cancel["operationId"] == "postFileSearchJobsByIdCancel");
    CHECK(results["operationId"] == "getFileSearchJobsByIdResults");

    // The create request is closed and bounded, in the schema and not in prose alone.
    const auto& body = create["requestBody"]["content"]["application/json"]["schema"];
    CHECK(create["requestBody"]["required"] == true);
    CHECK(body["additionalProperties"] == false);
    CHECK(body["required"] == json::array({"root", "pattern", "agent_ids"}));
    const auto& props = body["properties"];
    CHECK(props.size() == 6);
    CHECK(props["root"]["maxLength"] == 4096);
    CHECK(props["pattern"]["maxLength"] == 128);
    CHECK(props["kinds"]["enum"] == json::array({"files", "directories", "both"}));
    CHECK(props["agent_ids"]["type"] == "array");
    CHECK(props["agent_ids"]["maxItems"] == fsja::kMaxJobTargets);
    CHECK(props["agent_ids"]["items"]["maxLength"] == 256);
    CHECK(props["confirm"]["type"] == "boolean");
    CHECK(props["approval_id"]["minLength"] == 1);
    CHECK(props["approval_id"]["maxLength"] == 128);

    // Each operation's status set is pinned as a literal, no more and no fewer; 411, 413 and 415
    // are the pre-routing body-cap stage's answers, so they are listed wherever it can give them.
    const auto statuses = [](const json& op) {
        std::set<std::string> keys;
        for (auto it = op["responses"].begin(); it != op["responses"].end(); ++it)
            keys.insert(it.key());
        return keys;
    };
    CHECK(statuses(create) ==
          std::set<std::string>{"202", "400", "401", "403", "411", "413", "415", "429", "500", "503"});
    CHECK(statuses(status) ==
          std::set<std::string>{"200", "401", "403", "404", "411", "413", "415", "500", "503"});
    CHECK(statuses(cancel) ==
          std::set<std::string>{"200", "401", "403", "404", "411", "413", "415", "500", "503"});
    CHECK(statuses(results) == std::set<std::string>{"200", "400", "401", "403", "404", "411", "413",
                                                     "415", "500", "503"});

    // The success answers are typed, and every error status is the A4 envelope.
    for (const json* op : {&create, &status, &cancel, &results}) {
        for (auto it = (*op)["responses"].begin(); it != (*op)["responses"].end(); ++it) {
            INFO((*op)["operationId"] << " " << it.key());
            REQUIRE(it.value().contains("content"));
            const auto& schema = it.value()["content"]["application/json"]["schema"];
            if (it.key()[0] == '2')
                CHECK(schema["required"] == json::array({"data", "meta"}));
            else
                CHECK(schema["$ref"] == "#/components/schemas/A4ErrorEnvelope");
        }
    }
    const auto& accepted = create["responses"]["202"]["content"]["application/json"]["schema"];
    CHECK(accepted["properties"]["data"]["properties"]["status"]["enum"] ==
          json::array({"started", "joined", "pending_approval"}));
    CHECK(accepted["properties"]["data"]["properties"].contains("job_id"));
    CHECK(accepted["properties"]["data"]["properties"].contains("approval_id"));
    const auto& job = status["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["data"];
    for (const char* field : {"job_id", "status", "reason", "root", "pattern", "kinds", "total",
                              "created_at_ms", "deadline_at_ms", "completed_at_ms", "devices"})
        CHECK(job["properties"].contains(field));
    CHECK(job["properties"]["devices"]["properties"].size() == 6);
    CHECK(job["properties"]["completed_at_ms"]["type"] == json::array({"integer", "null"}));

    // A 503 declares its Retry-After; the create 429 names its reason and declares none.
    for (const json* op : {&create, &status, &cancel, &results}) {
        REQUIRE((*op)["responses"]["503"].contains("headers"));
        CHECK((*op)["responses"]["503"]["headers"]["Retry-After"]["schema"]["type"] == "integer");
    }
    CHECK(create["responses"]["429"].value("description", "").find("approval_cap_reached") != std::string::npos);
    CHECK_FALSE(create["responses"]["429"].contains("headers"));
    CHECK(create["responses"]["503"]["headers"].contains("Sec-Audit-Failed"));
    CHECK(cancel["responses"]["503"]["headers"].contains("Sec-Audit-Failed"));
    CHECK(results["responses"]["503"]["headers"].contains("Sec-Audit-Failed"));
    CHECK_FALSE(status["responses"]["503"]["headers"].contains("Sec-Audit-Failed"));

    // The descriptions carry every reason token the table answers, and the sentences a client acts on.
    const std::string create_text = create.value("description", "");
    const std::string status_text = status.value("description", "");
    const std::string cancel_text = cancel.value("description", "");
    const std::string results_text = results.value("description", "");
    const std::string all_text = create_text + status_text + cancel_text + results_text;
    for (const auto& refusal : fsja::kRefusals)
        CHECK(all_text.find(std::string(refusal.token)) != std::string::npos);
    CHECK(all_text.find("invalid_request") != std::string::npos);
    CHECK(all_text.find("principal_changed") != std::string::npos);
    for (const char* sentence :
         {"Execution:Execute, checked as a GLOBAL grant", "STORED role",
          "a temporary elevation does not count", "A request without an approval_id is not idempotent",
          "joined with the same job_id", "soft bound of about 25", "concurrent requests from one account can exceed it",
          "a different person must approve it", "More than 100 distinct devices need confirm: true"})
        CHECK(create_text.find(sentence) != std::string::npos);
    for (const char* sentence :
         {"STORED role", "complete means every device settled", "not that every device answered",
          "decide on status and never on the counts", "no device pending or in flight",
          "checks no other permission", "writes no audit row"})
        CHECK(status_text.find(sentence) != std::string::npos);
    for (const char* sentence : {"Stops new claims", "may still be sent", "job_cancelled", "needs Content-Length",
                                 "STORED role", "changed false"})
        CHECK(cancel_text.find(sentence) != std::string::npos);
    for (const char* sentence :
         {"and Response:Read", "Response:Read device scope", "never an empty page", "STORED role",
          "the same 404", "not_found", "unavailable", "audit_unavailable", "at most 4 MiB",
          "appears on both pages", "next_cursor", "gate on each device's state and coverage"})
        CHECK(results_text.find(sentence) != std::string::npos);
    // The two query parameters are declared, bounded and typed.
    std::map<std::string, json> query;
    for (const auto& p : results["parameters"])
        if (p["in"] == "query")
            query.emplace(p["name"].get<std::string>(), p);
    REQUIRE(query.size() == 2);
    CHECK(query.at("limit")["schema"]["minimum"] == 1);
    CHECK(query.at("limit")["schema"]["maximum"] == 1000);
    CHECK(query.at("limit")["schema"]["default"] == 200);
    CHECK(query.at("cursor")["schema"]["maxLength"] == 2048);
    // No text says the per-account bound is a hard limit.
    for (const auto* text : {&create_text, &status_text, &cancel_text}) {
        CHECK(text->find("hard limit") == std::string::npos);
        CHECK(text->find("never exceed") == std::string::npos);
    }
}

TEST_CASE("openapi_spec_json(): GET /hardware/sync/{execution_id} documents the run status and its visibility",
          "[openapi][hardware][sync_fanout]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto& paths = spec["paths"];
    REQUIRE(paths.contains("/hardware/sync/{execution_id}"));
    CHECK(paths["/hardware/sync/{execution_id}"].size() == 1); // GET only
    REQUIRE(paths["/hardware/sync/{execution_id}"].contains("get"));
    const auto& op = paths["/hardware/sync/{execution_id}"]["get"];
    CHECK(op["operationId"] == "getHardwareSyncByExecutionId");
    CHECK(op["tags"][0] == "Hardware");
    const std::string description = op.value("description", "");
    CHECK(description.find("Execution:Execute") != std::string::npos);
    CHECK(description.find("the same 404") != std::string::npos);
    CHECK(description.find("not reports received") != std::string::npos);
    // The id is a path parameter; every status the route answers is documented.
    REQUIRE(op.contains("parameters"));
    CHECK(op["parameters"][0]["name"] == "execution_id");
    CHECK(op["parameters"][0]["in"] == "path");
    CHECK(op["parameters"][0]["required"] == true);
    std::set<std::string> keys;
    for (auto it = op["responses"].begin(); it != op["responses"].end(); ++it)
        keys.insert(it.key());
    CHECK(keys == std::set<std::string>{"200", "401", "403", "404", "500", "503"});
    // A typed success body with the documented fields.
    const auto& data = op["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["data"];
    for (const char* field : {"execution_id", "state", "targeted", "acknowledged", "failed", "dispatched_at",
                              "delay_max_s", "estimated_completion_at"})
        CHECK(data["properties"].contains(field));
    for (const char* code : {"404", "500", "503"})
        CHECK(op["responses"][code]["content"]["application/json"]["schema"]["$ref"] ==
              "#/components/schemas/A4ErrorEnvelope");
}

TEST_CASE("openapi_spec_json(): the kill-switch routes document the per-OS query parameter and "
          "response shape (#5294)",
          "[openapi][plugin_config][5294]") {
    const auto& spec_json = yuzu::server::openapi_spec_json();
    json spec = json::parse(spec_json, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/plugin-config/{plugin}/kill-switch"));
    const auto& path_obj = spec["paths"]["/plugin-config/{plugin}/kill-switch"];

    for (const char* method : {"get", "put"}) {
        INFO("method: " << method);
        REQUIRE(path_obj.contains(method));
        const auto& op = path_obj[method];

        const json* os_param = nullptr;
        for (const auto& p : op["parameters"])
            if (p.value("name", "") == "os")
                os_param = &p;
        REQUIRE(os_param != nullptr);
        CHECK((*os_param)["in"] == "query");
        CHECK((*os_param)["required"] == false);
        CHECK((*os_param)["schema"]["enum"] == json::array({"windows", "linux", "darwin"}));

        const std::string ok = op["responses"]["200"].value("description", "");
        CHECK(ok.find("os") != std::string::npos);
        CHECK(ok.find("source") != std::string::npos);

        // The protective-set caveat is part of the published contract.
        const std::string desc = op.value("description", "");
        CHECK(desc.find("__guard__.push_rules") != std::string::npos);
        CHECK(desc.find("quarantine_allow") != std::string::npos);
        CHECK(desc.find(std::string(method) == "get" ? "dispatch still proceeds"
                                                      : "no dispatch effect") !=
              std::string::npos);

        // ...and so are the parameter-level caveats: GET's `os` description and PUT's
        // `enabled` property.
        if (std::string(method) == "get") {
            const std::string os_desc = (*os_param).value("description", "");
            CHECK(os_desc.find("never gates dispatch") != std::string::npos);
        } else {
            const auto& enabled =
                op["requestBody"]["content"]["application/json"]["schema"]["properties"]["enabled"];
            const std::string enabled_desc = enabled.value("description", "");
            CHECK(enabled_desc.find("no dispatch effect") != std::string::npos);
        }
    }
}

TEST_CASE("openapi_spec_json(): /dex/apps documents the platform scope parameter and coverage",
          "[openapi][dex]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/dex/apps"));
    const auto& op = spec["paths"]["/dex/apps"]["get"];

    REQUIRE(op.contains("parameters")); // const operator[] on a missing key asserts
    const json* platform = nullptr;
    for (const auto& p : op["parameters"])
        if (p.value("name", "") == "platform")
            platform = &p;
    REQUIRE(platform != nullptr);
    CHECK((*platform)["in"] == "query");
    CHECK((*platform)["required"] == false);
    CHECK((*platform)["schema"]["enum"] == json::array({"all", "windows", "macos", "linux"}));
    CHECK((*platform)["schema"]["default"] == "all");

    CHECK(op["responses"]["200"].value("description", "").find("crash_source_coverage") !=
          std::string::npos);
    CHECK(op["responses"]["400"].value("description", "").find("invalid platform") !=
          std::string::npos);
}

// A lookup by JSON pointer that yields null for a missing node: a regression that deletes part
// of a schema fails an assertion instead of aborting the whole test binary.
namespace {
json schema_at(const json& node, const std::string& ptr) {
    return node.value(json::json_pointer(ptr), json());
}

bool array_contains(const json& array, const json& v) {
    return std::find(array.begin(), array.end(), v) != array.end();
}

// Sorted key names of an object (empty for a non-object), so key sets compare regardless of order.
std::set<std::string> object_keys(const json& obj) {
    std::set<std::string> keys;
    if (obj.is_object())
        for (const auto& [k, v] : obj.items())
            keys.insert(k);
    return keys;
}
} // namespace

TEST_CASE("openapi_spec_json(): /dex/apps/usage documents its six parameters and its audit, floor and "
          "sustained-timeout posture",
          "[openapi][dex]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/dex/apps/usage"));
    const auto& op = spec["paths"]["/dex/apps/usage"]["get"];
    CHECK(op["operationId"] == "getDexAppsUsage");
    REQUIRE(op.contains("parameters"));

    std::map<std::string, const json*> params;
    for (const auto& p : op["parameters"])
        params[p.value("name", "")] = &p;
    REQUIRE(params.size() == 6);
    for (const char* name : {"window", "platform", "slice", "group", "tag_key", "floor"}) {
        INFO("parameter: " << name);
        REQUIRE(params.contains(name));
        CHECK((*params[name])["in"] == "query");
        CHECK((*params[name])["required"] == false);
    }
    const auto schema = [&](const char* name) { return (*params.at(name))["schema"]; };
    CHECK(schema("window")["enum"] == json::array({"24h", "7d", "30d", "all"}));
    CHECK(schema("window")["default"] == "7d");
    CHECK(schema("platform")["enum"] == json::array({"all", "windows", "macos", "linux"}));
    CHECK(schema("platform")["default"] == "all");
    CHECK(schema("slice")["enum"] == json::array({"fleet", "platform", "group", "tag"}));
    CHECK(schema("slice")["default"] == "fleet");
    CHECK(schema("group")["maxLength"] == 256);
    CHECK(schema("tag_key")["maxLength"] == 64);
    CHECK(schema("floor")["minimum"] == 1);
    CHECK(schema("floor")["maximum"] == 10000);
    CHECK(schema("floor")["default"] == 1);

    const std::string desc = op.value("description", "");
    for (const char* needle : {"Forensics:Read", "GuaranteedState:Read", "dex.apps.usage.view",
                               "THE FLOOR APPLIES PER TABLE", "fleet_too_large", "freshness_window_hours",
                               "unknown group", "RAW, not capped per device"}) {
        INFO("description names: " << needle);
        CHECK(desc.find(needle) != std::string::npos);
    }
    CHECK(op["responses"].contains("400"));
    CHECK(op["responses"].contains("403"));
    CHECK(op["responses"]["503"]["headers"].contains("Sec-Audit-Failed"));

    // The schema is a closed vocabulary the serializer keeps: the cell kinds and the states.
    REQUIRE(spec["components"]["schemas"].contains("DexAppsUsage"));
    const auto& usage = spec["components"]["schemas"]["DexAppsUsage"];
    CHECK(schema_at(usage, "/properties/apps/items/properties/state/enum") ==
          json::array({"matched", "no_usage", "ambiguous_name"}));
    CHECK(schema_at(usage, "/properties/apps/items/properties/cells/items/properties/kind/enum") ==
          json::array({"named", "untagged", "other"}));
    // An ambiguous name withholds its device count as null, so the schema says devices can be null.
    CHECK(schema_at(usage, "/properties/apps/items/properties/devices/nullable") == true);
}

TEST_CASE("openapi_spec_json(): DexAppsList covers every population basis and the coverage the "
          "/dex/apps builder can emit",
          "[openapi][dex]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["components"]["schemas"].contains("DexAppsList"));
    const auto& list = spec["components"]["schemas"]["DexAppsList"];
    const auto at = [&list](const std::string& ptr) { return schema_at(list, ptr); };

    // The published population vocabulary is exactly the four values, and every `<scope>_online`
    // the builder can publish is inside it.
    const json basis_enum = at("/properties/population_basis/enum");
    CHECK(basis_enum ==
          json::array({"all_online", "windows_online", "macos_online", "linux_online"}));
    for (const char* scope : {yuzu::server::kDexAppsScopeAll, yuzu::server::kDexAppsScopeWindows,
                              yuzu::server::kDexAppsScopeMacos, yuzu::server::kDexAppsScopeLinux})
        CHECK(array_contains(basis_enum, json(yuzu::server::dex_apps_population_basis(scope))));

    // crash_source_coverage is always emitted, so it is a declared and required property, and its
    // schema is a closed object: the three platform keys, each exactly complete|partial.
    CHECK(array_contains(at("/required"), json("crash_source_coverage")));
    const std::string cov = "/properties/crash_source_coverage";
    const json coverage = at(cov);
    REQUIRE(coverage.is_object());
    CHECK(coverage.value("type", "") == "object");
    CHECK(coverage.value("additionalProperties", true) == false); // absent must fail, not assert
    CHECK(at(cov + "/properties").size() == 3);
    for (const char* os : {"windows", "macos", "linux"})
        CHECK(at(cov + "/properties/" + os + "/enum") == json::array({"complete", "partial"}));
    // ... and it covers what the builder can publish under `all`.
    for (const auto& [os, value] :
         yuzu::server::dex_apps_crash_source_coverage(yuzu::server::kDexAppsScopeAll))
        CHECK(array_contains(at(cov + "/properties/" + os + "/enum"), json(value)));

    // The figures are no longer called Windows-only: each description the scope changed names the
    // platform scope and none says Windows (the default scope is every platform).
    const auto scoped = [&at](const std::string& node) {
        const json d = at(node + "/description");
        if (!d.is_string())
            return false;
        const auto text = d.get<std::string>();
        return text.find("scope") != std::string::npos && text.find("Windows") == std::string::npos;
    };
    CHECK(scoped(""));
    CHECK(scoped("/properties/population"));
    CHECK(scoped("/properties/apps_total"));
    CHECK(scoped("/properties/population_basis"));
    const std::string app = "/properties/apps/items/properties/";
    for (const char* key : {"crashes", "hangs", "distinct_devices"}) {
        CHECK(scoped(app + key));
        CHECK(scoped(app + "versions/items/properties/" + key));
    }
}

TEST_CASE("openapi_spec_json(): DexScorePolicyDocument types the stored shape and its model "
          "bounds against the serializer",
          "[openapi][dex][score_policy]") {
    using namespace yuzu::server;
    json spec = json::parse(openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& schemas = spec["components"]["schemas"];
    REQUIRE(schemas.contains("DexScorePolicyDocument"));
    REQUIRE(schemas.contains("DexScorePolicyData"));
    REQUIRE(spec["paths"].contains("/dex/score-policy"));
    const std::string ref = "#/components/schemas/DexScorePolicyDocument";
    const auto doc = [&schemas](const std::string& ptr) {
        return schema_at(schemas["DexScorePolicyDocument"], ptr);
    };

    // Both the answer and the request body point at the one typed component.
    CHECK(schema_at(schemas["DexScorePolicyData"],
                    "/properties/data/properties/document/allOf/0/$ref") == ref);
    CHECK(schema_at(spec, "/paths/~1dex~1score-policy/put/requestBody/content/application~1json/"
                          "schema/allOf/0/$ref") == ref);
    CHECK(doc("/properties/version/type") == "integer");
    CHECK(doc("/properties/version/default") == kDexScorePolicyBaseVersion);
    CHECK(doc("/properties/version/enum") ==
          json::array({kDexScorePolicyBaseVersion, kDexScorePolicyVersion}));

    // The model key sets are exactly what the serializer emits.
    DexScorePolicy p;
    p.model.per_device_event_cap = 6;
    DexScoreOverride o;
    o.image = "a.exe";
    o.per_device_event_cap = 2;
    o.regression_start_ratio = 1.5;
    o.regression_full_ratio = 4.0;
    // Every partial override key set, so the override tiers and weights are compared whole.
    o.excellent = 95.0;
    o.good = 80.0;
    o.fair = 60.0;
    o.names = {"A", "B", "C", "D"};
    o.breadth = 1.0;
    o.crashes = 2.0;
    o.hangs = 3.0;
    o.regression = 4.0;
    p.overrides.push_back(o);
    const json emitted = dex_score_policy_to_json(p);
    REQUIRE(emitted.contains("model"));
    REQUIRE(emitted.contains("tiers"));
    REQUIRE(emitted.contains("weights"));
    REQUIRE(emitted.contains("overrides"));
    REQUIRE(emitted["overrides"].size() == 1);
    const json& eov = emitted["overrides"][0];
    REQUIRE(eov.contains("model"));
    REQUIRE(eov.contains("tiers"));
    REQUIRE(eov.contains("weights"));
    CHECK(object_keys(doc("/properties/model/properties")) == object_keys(emitted["model"]));
    const auto override_keys =
        object_keys(doc("/properties/overrides/items/properties/model/properties"));
    CHECK(override_keys == object_keys(eov["model"]));
    CHECK_FALSE(override_keys.contains("interval_confidence"));
    CHECK(doc("/properties/model/additionalProperties") == false);
    CHECK(doc("/properties/overrides/items/properties/model/additionalProperties") == false);
    CHECK(doc("/properties/overrides/maxItems") == kDexPolicyMaxOverrides);

    // An override is read-required on `image` alone (always emitted); no other object has a
    // required key, and every object the parser closes (`unknown_key`) is closed here too.
    const std::string ov = "/properties/overrides/items";
    CHECK(doc(ov + "/required") == json::array({"image"}));
    const std::vector<std::string> closed = {
        "",
        "/properties/tiers",
        "/properties/tiers/properties/edges",
        "/properties/tiers/properties/names",
        "/properties/weights",
        "/properties/model",
        ov,
        ov + "/properties/tiers",
        ov + "/properties/tiers/properties/edges",
        ov + "/properties/tiers/properties/names",
        ov + "/properties/weights",
        ov + "/properties/model"};
    for (const auto& base : closed) {
        INFO("object: " << base);
        CHECK(doc(base + "/additionalProperties") == false);
        if (base != ov)
            CHECK(doc(base + "/required").is_null());
    }

    // The key sets are the serializer's, for the global document and for a fully-set override.
    CHECK(object_keys(doc("/properties")) == object_keys(emitted));
    CHECK(object_keys(doc(ov + "/properties")) == object_keys(eov));
    for (const std::string& base : {std::string(""), ov}) {
        const json& src = base.empty() ? emitted : eov;
        INFO("object: " << base);
        CHECK(object_keys(doc(base + "/properties/tiers/properties")) ==
              object_keys(src["tiers"]));
        CHECK(object_keys(doc(base + "/properties/tiers/properties/edges/properties")) ==
              object_keys(src["tiers"]["edges"]));
        CHECK(object_keys(doc(base + "/properties/tiers/properties/names/properties")) ==
              object_keys(src["tiers"]["names"]));
        CHECK(object_keys(doc(base + "/properties/weights/properties")) ==
              object_keys(src["weights"]));
        // The name length and the non-negative weight bound are the validator's.
        for (const auto& [k, v] : src["tiers"]["names"].items())
            CHECK(doc(base + "/properties/tiers/properties/names/properties/" + k +
                      "/maxLength") == kDexPolicyMaxNameBytes);
        for (const auto& [k, v] : src["weights"].items())
            CHECK(doc(base + "/properties/weights/properties/" + k + "/minimum") == 0);
    }
    CHECK(doc(ov + "/properties/image/maxLength") == kDexPolicyMaxKeyBytes);

    // Type, bounds and defaults are the serializer's and the core constants'. The type comes from
    // what the serializer emits (a whole-number parameter is an integer, a ratio a number).
    const auto bound = [&doc](const std::string& base, const std::string& key, const json& sample,
                              const json& lo, const json& hi, const json* def) {
        INFO("parameter: " << base << key);
        const std::string at = base + key;
        CHECK(doc(at + "/type") == (sample.is_number_integer() ? "integer" : "number"));
        CHECK(doc(at + "/minimum") == lo);
        CHECK(doc(at + "/maximum") == hi);
        CHECK(doc(at + "/default") == (def ? *def : json()));
        // nlohmann compares 5 equal to 5.0, so pin the kind of the default separately.
        if (def) {
            CHECK(doc(at + "/default").is_number_integer() == sample.is_number_integer());
            CHECK(doc(at + "/default").is_number_float() == sample.is_number_float());
        }
    };
    const std::string gm = "/properties/model/properties/";
    const std::string om = "/properties/overrides/items/properties/model/properties/";
    const json& em = emitted["model"];
    const json& eo = eov["model"];
    const json cap_def = kStabilityModel.per_device_event_cap;
    const json start_def = kStabilityModel.regression_start_ratio;
    const json full_def = kStabilityModel.regression_full_ratio;
    const json conf_def = kDexStatsConfidence;
    bound(gm, "per_device_event_cap", em["per_device_event_cap"], 1,
          kStabilityMaxPerDeviceEventCap, &cap_def);
    bound(gm, "regression_start_ratio", em["regression_start_ratio"], 1.0,
          kStabilityMaxRegressionRatio, &start_def);
    bound(gm, "regression_full_ratio", em["regression_full_ratio"], 1.0,
          kStabilityMaxRegressionRatio, &full_def);
    bound(gm, "interval_confidence", em["interval_confidence"], kDexStatsConfidenceMin,
          kDexStatsConfidenceMax, &conf_def);
    bound(om, "per_device_event_cap", eo["per_device_event_cap"], 1,
          kStabilityMaxPerDeviceEventCap, nullptr);
    bound(om, "regression_start_ratio", eo["regression_start_ratio"], 1.0,
          kStabilityMaxRegressionRatio, nullptr);
    bound(om, "regression_full_ratio", eo["regression_full_ratio"], 1.0,
          kStabilityMaxRegressionRatio, nullptr);

    // The data envelope: its required keys are the ones the serializer always emits, and
    // `source` is exactly the two values the store can report.
    const json& data = schemas["DexScorePolicyData"];
    const json required = schema_at(data, "/properties/data/required");
    std::set<std::string> required_keys;
    for (const auto& k : required)
        required_keys.insert(k.get<std::string>());
    CHECK(required_keys == object_keys(dex_score_policy_in_force_json(DexPolicyInForce{})));
    CHECK(schema_at(data, "/properties/data/properties/source/enum") ==
          json::array({"custom", "default"}));

    const std::string put_desc =
        spec["paths"]["/dex/score-policy"]["put"].value("description", "");
    CHECK(put_desc.find("rolling upgrade") != std::string::npos);

    // The GET text and the component agree on when `model` is present.
    const std::string get_desc =
        spec["paths"]["/dex/score-policy"]["get"].value("description", "");
    CHECK(get_desc.find("model only when a parameter is in use") != std::string::npos);
    const json model_desc = doc("/properties/model/description");
    REQUIRE(model_desc.is_string());
    CHECK(model_desc.get<std::string>().find("A parameter is in use when") != std::string::npos);
}

TEST_CASE("openapi_spec_json(): the execution-statistics reads document their degraded-read 503 "
          "(A4 envelope, retry_after_ms 2000)",
          "[openapi][execution_statistics]") {
    const auto& spec_json = yuzu::server::openapi_spec_json();
    json spec = json::parse(spec_json, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec.contains("paths"));

    for (const char* path : {"/execution-statistics", "/execution-statistics/agents",
                             "/execution-statistics/definitions", "/statistics"}) {
        INFO("path: " << path);
        REQUIRE(spec["paths"].contains(path));
        const auto& get_op = spec["paths"][path]["get"];
        REQUIRE(get_op.contains("responses"));
        REQUIRE(get_op["responses"].contains("503"));
        const auto& r503 = get_op["responses"]["503"];
        const std::string desc = r503.value("description", "");
        CHECK(desc.find("retry_after_ms 2000") != std::string::npos);
        REQUIRE(r503.contains("content"));
        CHECK(r503["content"]["application/json"]["schema"]["$ref"] ==
              "#/components/schemas/A4ErrorEnvelope");
    }
}

TEST_CASE("openapi_spec_json(): the stored-response reads document the unresolved-Forensics-authority 503 "
          "(#4990), and only the ones that write a forensics audit row name that audit failure",
          "[openapi][forensics_tier]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto desc503 = [&](const char* path) {
        REQUIRE(spec["paths"].contains(path));
        const auto& r = spec["paths"][path]["get"]["responses"];
        REQUIRE(r.contains("503"));
        CHECK(r["503"]["content"]["application/json"]["schema"]["$ref"] ==
              "#/components/schemas/A4ErrorEnvelope");
        return r["503"].value("description", "");
    };
    constexpr std::string_view kAuthority = "Forensics authority could not be determined (retryable)";
    constexpr std::string_view kForensicsAudit = "response.forensics.read audit row could not persist";
    for (const char* path : {"/responses/{id}", "/responses/{id}/export"}) {
        INFO("path: " << path);
        const auto d = desc503(path);
        CHECK(d.find(kAuthority) != std::string::npos);
        CHECK(d.find(kForensicsAudit) != std::string::npos);
    }
    {
        // The aggregate returns only counts and writes no response.forensics.read row, so it names
        // the unresolved authority but not that audit failure.
        const auto d = desc503("/responses/{id}/aggregate");
        CHECK(d.find(kAuthority) != std::string::npos);
        CHECK(d.find(kForensicsAudit) == std::string::npos);
        CHECK(d.find("response.read audit row could not persist") != std::string::npos);
    }
}

TEST_CASE("openapi_spec_json(): every $ref (including discriminator.mapping "
          "values) resolves to an existing component",
          "[openapi][refs]") {
    const auto& spec_json = yuzu::server::openapi_spec_json();
    json spec = json::parse(spec_json, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());

    std::vector<std::string> refs;
    collect_ref_targets(spec, refs);
    REQUIRE_FALSE(refs.empty()); // sanity: the spec does use $ref somewhere

    std::vector<std::string> unresolved;
    for (const auto& ref : refs) {
        if (!ref_resolves(spec, ref))
            unresolved.push_back(ref);
    }
    std::string unresolved_list;
    for (const auto& r : unresolved)
        unresolved_list += "  " + r + "\n";
    INFO("Unresolved $ref targets:\n" << unresolved_list);
    REQUIRE(unresolved.empty());
}

TEST_CASE("openapi_spec_json(): every ecosystem parameter and the pipe-list are generated from "
          "kEcosystemFamilies",
          "[openapi][software][ecosystem]") {
    const std::string raw = yuzu::server::openapi_spec_json();
    json spec = json::parse(raw, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());

    json table = json::array();
    std::string pipes;
    for (const auto& e : yuzu::server::software_catalog::kEcosystemFamilies) {
        table.push_back(std::string(e.ecosystem));
        if (!pipes.empty())
            pipes += '|';
        pipes += e.ecosystem;
    }
    REQUIRE(table.size() > 0);
    json with_empty = json::array({""});
    with_empty.insert(with_empty.end(), table.begin(), table.end());

    for (const char* path : {"/inventory/software", "/inventory/software/catalogue",
                             "/inventory/software/catalogue/versions"}) {
        INFO(path);
        CHECK(param(spec["paths"][path]["get"], "ecosystem")["schema"]["enum"] == table);
    }
    for (const char* path : {"/crypto/libraries", "/crypto/libraries/devices", "/crypto/cbom"}) {
        INFO(path);
        CHECK(param(spec["paths"][path]["get"], "ecosystem")["schema"]["enum"] == with_empty);
    }
    // The six pins above fix WHICH routes serve the with-empty form (those where a present-empty
    // value selects rows with no ecosystem: the /crypto reads); this sweep covers EVERY served
    // `ecosystem` parameter, so a route added later with a stale or divergent enum fails here. A
    // table-equal hand-typed array serves the same values and passes: that provenance is
    // test_software_vocabulary_consistency.py's to catch, in the unexpanded source.
    const auto params = ecosystem_parameter_schemas(spec);
    for (const auto& ep : params) {
        INFO(ep.where);
        REQUIRE(ep.schema.contains("enum"));
        CHECK((ep.schema["enum"] == table || ep.schema["enum"] == with_empty));
    }
    REQUIRE(params.size() >= 6);
    CHECK(spec["paths"]["/inventory/software"]["get"]["description"].get<std::string>().find(
              "ecosystem (" + pipes + ")") != std::string::npos);
    CHECK(raw.find("@@") == std::string::npos);
    // The route handler and discover_routes bind this by reference: it must be one stable object.
    CHECK(&yuzu::server::openapi_spec_json() == &yuzu::server::openapi_spec_json());
    // openapi_spec_json() is the lean copy openapi_strip_guides() builds once and trims with
    // shrink_to_fit(). The standard makes that call a non-binding request, so these two pins
    // are deliberately coarse and detect only a large excess: the check fails only if the
    // capacity is at least 1.5x the size, so it detects a missed trim only when the growth
    // overshot that far, and says nothing about a smaller excess. libstdc++ and libc++ trim
    // to the byte; an STL that rounds
    // up (MSVC's allocation granularity) must still pass, so the bound is half the size, not a
    // byte count. The exact bound lives on the synthetic expand test below.
    CHECK(yuzu::server::openapi_spec_json().capacity() - raw.size() < raw.size() / 2);
    // The guides-included document is the expansion's own string, served as built, so its capacity
    // pins the reserve of the very expand_ecosystem_tokens() that builds the document (the
    // function the test below exercises on a synthetic template, where the exact bound holds).
    const auto& built = yuzu::server::openapi_spec_with_guides_json();
    CHECK(built.capacity() - built.size() < built.size() / 2);
}

TEST_CASE("openapi_spec_json(): the components lookup row is typed and its keys are exactly component_row_json's",
          "[openapi][software]") {
    const json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/inventory/software/components"));
    const auto& data = spec["paths"]["/inventory/software/components"]["get"]["responses"]["200"]
                           ["content"]["application/json"]["schema"]["properties"]["data"];
    const auto& item = data["properties"]["components"]["items"];
    REQUIRE(item.contains("properties")); // an untyped {"type":"object"} row would fail here
    std::set<std::string> documented;
    for (const auto& [k, v] : item["properties"].items())
        documented.insert(k);
    std::set<std::string> required;
    for (const auto& k : item["required"])
        required.insert(k.get<std::string>());
    std::set<std::string> served;
    // Bound to a local: a range-for over .items() of a temporary dangles before C++23 (P2718R0).
    const json served_row = yuzu::server::software_list::component_row_json(
        yuzu::server::SoftwareComponentRow{}, {});
    for (const auto& [k, v] : served_row.items())
        served.insert(k);
    CHECK(documented == served);
    CHECK(required == served); // the serialiser emits every key on every row
    CHECK(item["properties"]["status"]["enum"] == json::array({"current", "unconfirmed", "disabled"}));
    CHECK(item["properties"]["hostname"]["nullable"] == true);
    CHECK(item["properties"]["last_seen"]["nullable"] == true);
}

TEST_CASE("expand_ecosystem_tokens(): the output is allocated once at its final size",
          "[openapi][software][ecosystem]") {
    // The function rest_api_v1.cpp builds the spec with (it uses this one through a
    // using-declaration, not a copy): reserve(peak) on an empty string, then in-place replaces. A
    // grown table that made the replaces reallocate would show as a capacity well above the size.
    // The template is long enough that reserve() is not satisfied by the small-string buffer.
    const std::string tmpl = std::string(200, 'x') + R"( "@@ECOSYSTEM_ENUM@@" "@@ECOSYSTEM_ENUM_OR_EMPTY@@" )" +
                             "@@ECOSYSTEM_LIST@@ " + std::string(200, 'y');
    const std::string out = yuzu::server::software_catalog::expand_ecosystem_tokens(tmpl);
    CHECK(out.find("@@") == std::string::npos);
    CHECK(out.size() > tmpl.size());
    CHECK(out.capacity() - out.size() < 64);
}

TEST_CASE("ecosystem_parameter_schemas(): resolves referenced parameters and schemas and "
          "path-level parameters",
          "[openapi][software][ecosystem]") {
    const json spec = json::parse(R"json({
      "components": {
        "parameters": {"Eco": {"name": "ecosystem", "in": "query", "schema": {"enum": ["a"]}}},
        "schemas": {"EcoS": {"enum": ["b"]}}
      },
      "paths": {"/x": {
        "parameters": [{"name": "ecosystem", "schema": {"enum": ["c"]}}],
        "get": {"parameters": [{"$ref": "#/components/parameters/Eco"}]},
        "post": {"parameters": [
          {"name": "other"},
          {"name": "ecosystem", "schema": {"$ref": "#/components/schemas/EcoS"}}]}
      }}
    })json");
    const auto found = ecosystem_parameter_schemas(spec);
    // A name-first filter would skip the referenced parameter and return 2.
    REQUIRE(found.size() == 3);
    std::map<std::string, json> by_where;
    for (const auto& ep : found)
        by_where[ep.where] = ep.schema.at("enum");
    CHECK(by_where["/x"] == json::array({"c"}));
    CHECK(by_where["get /x"] == json::array({"a"}));
    CHECK(by_where["post /x"] == json::array({"b"}));
}

// ── Structural invariants over the whole document ───────────────────────────────────────────────

namespace {

struct SpecOp {
    std::string method; // lower case, as in the document
    std::string path;
    json op;
    std::string where() const { return method + " " + path; }
};

std::vector<SpecOp> all_operations(const json& spec) {
    static const std::set<std::string> kVerbs = {"get", "put", "post", "delete", "options",
                                                 "head", "patch", "trace"};
    std::vector<SpecOp> ops;
    for (const auto& [path, item] : spec.at("paths").items()) {
        for (const auto& [key, op] : item.items()) {
            if (kVerbs.contains(key))
                ops.push_back({key, path, op});
        }
    }
    return ops;
}

std::string upper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return s;
}

std::string first_tag(const json& op) {
    if (op.contains("tags") && op["tags"].is_array() && !op["tags"].empty())
        return op["tags"][0].get<std::string>();
    return {};
}

RestApiV1::AuthFn admin_auth_fn() {
    return [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "tester";
        s.role = auth::Role::admin;
        return s;
    };
}

RestApiV1::AuditFn ok_audit_fn() {
    return [](const httplib::Request&, const std::string&, const std::string&,
              const std::string&, const std::string&, const std::string&) { return true; };
}

/// Three stores that never opened: real objects built over a pool whose connection string does
/// not parse, so nothing connects (`PgPool::valid()` is false and every acquire returns an empty
/// lease). `register_routes` only tests these pointers for non-null and captures them for the
/// handlers, so an unopened store stands in for a PG-backed one without any cast.
struct UnopenedStores {
    yuzu::server::pg::PgPool pool{{.conninfo = "=quohth4eeQu5 garbage =", .size = 1}};
    SoftwareDeploymentStore sw{pool};
    DeviceTokenStore dt{pool};
    LicenseStore lic{pool};
};

/// The routes `register_routes` registers when every store is null except the three whose routes
/// are documented as unavailable, which are `wired` or null as asked.
std::set<std::pair<std::string, std::string>> registered_routes(bool wire_unavailable_stores) {
    std::optional<UnopenedStores> stores;
    if (wire_unavailable_stores)
        stores.emplace();
    auto* sw = stores ? &stores->sw : nullptr;
    auto* dt = stores ? &stores->dt : nullptr;
    auto* lic = stores ? &stores->lic : nullptr;

    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink;
    RestApiV1::PermFn perm_fn = [](const httplib::Request&, httplib::Response&,
                                   const std::string&, const std::string&) { return true; };
    api.register_routes(sink, admin_auth_fn(), perm_fn, ok_audit_fn(),
                        /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr,
                        /*token_store=*/nullptr, /*quarantine_store=*/nullptr,
                        /*response_store=*/nullptr, /*instruction_store=*/nullptr,
                        /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr,
                        /*approval_manager=*/nullptr, /*tag_store=*/nullptr,
                        /*audit_store=*/nullptr, /*tag_push_fn=*/{},
                        /*inventory_store=*/nullptr, /*product_pack_store=*/nullptr, sw, dt, lic);
    std::set<std::pair<std::string, std::string>> out;
    for (const auto& [method, pattern] : sink.registered_routes()) {
        if (pattern.starts_with("/api/v1"))
            out.emplace(method, canonicalize(pattern));
    }
    return out;
}

} // namespace

TEST_CASE("openapi_spec_json(): x-yuzu-unavailable marks exactly the operations that wiring "
          "a store adds",
          "[openapi][structure][unavailable]") {
    const json spec = json::parse(yuzu::server::openapi_spec_json());
    const auto ops = all_operations(spec);

    // The groups whose routes exist only when their store is wired, and which production does not
    // wire. A group joining or leaving this set is a decision to make here, on purpose. That
    // production passes a null for each of these stores is not observable from this file;
    // tests/test_unavailable_store_wiring.py reads the call in server.cpp and ties it to the markers.
    const std::set<std::string> kUnavailableGroups = {"License Management", "Device Tokens",
                                                      "Software Deployment"};

    const auto without = registered_routes(/*wire_unavailable_stores=*/false);
    const auto with = registered_routes(/*wire_unavailable_stores=*/true);
    // Wiring a store only adds routes.
    REQUIRE(std::includes(with.begin(), with.end(), without.begin(), without.end()));
    std::set<std::pair<std::string, std::string>> gained;
    std::set_difference(with.begin(), with.end(), without.begin(), without.end(),
                        std::inserter(gained, gained.end()));
    REQUIRE_FALSE(gained.empty()); // the three stores really do gate routes

    std::set<std::string> marked_groups;
    std::size_t marked = 0;
    for (const auto& o : ops) {
        INFO(o.where());
        const auto key = std::make_pair(upper(o.method), canonicalize("/api/v1" + o.path));
        const bool is_marked = o.op.contains("x-yuzu-unavailable");
        const bool only_with_store = gained.contains(key);
        if (is_marked) {
            ++marked;
            marked_groups.insert(first_tag(o.op));
            CHECK(kUnavailableGroups.contains(first_tag(o.op)));
            CHECK(o.op["x-yuzu-unavailable"].is_string());
            CHECK_FALSE(o.op["x-yuzu-unavailable"].get<std::string>().empty());
            // Documented unavailable: it must not be served when the store is null...
            CHECK_FALSE(without.contains(key));
            // ...and it must exist as a route at all, or the marker documents nothing.
            CHECK(only_with_store);
        } else {
            // An unmarked operation is not one that only a wired store would add.
            CHECK_FALSE(only_with_store);
        }
    }
    CHECK(marked_groups == kUnavailableGroups);

    // Every route a wired store adds is documented, and documented as unavailable.
    for (const auto& g : gained) {
        INFO(g.first << " " << g.second);
        bool found = false;
        for (const auto& o : ops) {
            if (upper(o.method) == g.first && canonicalize("/api/v1" + o.path) == g.second) {
                found = true;
                CHECK(o.op.contains("x-yuzu-unavailable"));
            }
        }
        // allowlisted_missing() routes are the exception: they are deliberately undocumented.
        CHECK((found || allowlisted_missing().contains(g)));
    }
}

TEST_CASE("openapi_spec_json(): the operations that override the top-level security are exactly "
          "the ones that do not take an operator token (#6508)",
          "[openapi][structure][security]") {
    const json spec = json::parse(yuzu::server::openapi_spec_json());

    // The default: any one of the three operator credentials.
    REQUIRE(spec.contains("security"));
    CHECK(spec["security"] ==
          json::parse(R"([{"bearerAuth":[]},{"apiKeyHeader":[]},{"cookieAuth":[]}])"));

    // Every scheme a requirement names is defined, and each scheme has the transport the handler
    // reads: the upload credentials are headers, the session is a cookie.
    const auto& schemes = spec.at("components").at("securitySchemes");
    CHECK(schemes.size() == 5);
    CHECK(schemes.at("bearerAuth").at("type") == "http");
    CHECK(schemes.at("bearerAuth").at("scheme") == "bearer");
    CHECK(schemes.at("apiKeyHeader").at("type") == "apiKey");
    CHECK(schemes.at("apiKeyHeader").at("in") == "header");
    CHECK(schemes.at("apiKeyHeader").at("name") == "X-Yuzu-Token");
    CHECK(schemes.at("cookieAuth").at("type") == "apiKey");
    CHECK(schemes.at("cookieAuth").at("in") == "cookie");
    CHECK(schemes.at("cookieAuth").at("name") == "yuzu_session");
    CHECK(schemes.at("uploadGrantAuth").at("type") == "apiKey");
    CHECK(schemes.at("uploadGrantAuth").at("in") == "header");
    CHECK(schemes.at("uploadGrantAuth").at("name") == "X-Yuzu-Upload-Grant");
    CHECK(schemes.at("uploadSessionAuth").at("type") == "apiKey");
    CHECK(schemes.at("uploadSessionAuth").at("in") == "header");
    CHECK(schemes.at("uploadSessionAuth").at("name") == "X-Yuzu-Upload-Session");

    // The override set. An operation joining or leaving it is a decision to make here, on purpose:
    // each of these refuses or ignores the credential the default tells a client to send.
    //  - the CA root and CRL are public;
    //  - the elevation and password routes act on the caller's own browser session, so a token is
    //    refused (auth_routes.cpp elevate and revoke read the cookie directly);
    //  - the five upload routes authenticate by a grant or session credential in a header and never
    //    consult an operator credential (file_retrieval_routes.cpp).
    const std::map<std::string, json> kOverrides = {
        {"get /ca/root", json::array()},
        {"get /ca/crl", json::array()},
        {"post /elevate", json::parse(R"([{"cookieAuth":[]}])")},
        {"post /elevate/revoke", json::parse(R"([{"cookieAuth":[]}])")},
        {"post /users/me/password", json::parse(R"([{"cookieAuth":[]}])")},
        {"post /users/{username}/password", json::parse(R"([{"cookieAuth":[]}])")},
        {"post /uploads", json::parse(R"([{"uploadGrantAuth":[]}])")},
        {"put /uploads/{upload_id}/chunk", json::parse(R"([{"uploadSessionAuth":[]}])")},
        {"get /uploads/{upload_id}", json::parse(R"([{"uploadSessionAuth":[]}])")},
        {"delete /uploads/{upload_id}", json::parse(R"([{"uploadSessionAuth":[]}])")},
        {"post /uploads/{upload_id}/commit", json::parse(R"([{"uploadSessionAuth":[]}])")},
    };

    std::map<std::string, json> found;
    for (const auto& o : all_operations(spec)) {
        if (!o.op.contains("security"))
            continue;
        found[o.where()] = o.op["security"];
        // A requirement may name only a defined scheme.
        for (const auto& alt : o.op["security"]) {
            for (const auto& [name, scopes] : alt.items()) {
                INFO(o.where() << " names " << name);
                CHECK(schemes.contains(name));
            }
        }
    }
    CHECK(found == kOverrides);

    // The info text names every exemption, so a reader of it is not told to send a token to a route
    // that refuses one.
    const std::string info = spec.at("info").at("description").get<std::string>();
    for (const char* needle :
         {"GET /ca/root", "GET /ca/crl", "POST /elevate,", "POST /elevate/revoke",
          "POST /users/me/password", "POST /users/{username}/password", "X-Yuzu-Upload-Grant",
          "X-Yuzu-Upload-Session", "with three exceptions"}) {
        INFO(needle);
        CHECK(info.find(needle) != std::string::npos);
    }
}

TEST_CASE("GET /api/v1/openapi.json: gated on Infrastructure:Read for every form of the document",
          "[openapi][security]") {
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink;
    std::vector<std::pair<std::string, std::string>> asked;
    bool admit = false;
    RestApiV1::PermFn perm_fn = [&](const httplib::Request&, httplib::Response& res,
                                    const std::string& securable, const std::string& op) {
        asked.emplace_back(securable, op);
        if (admit)
            return true;
        res.status = 403;
        res.set_content(R"({"error":{"code":403,"message":"denied"}})", "application/json");
        return false;
    };
    api.register_routes(sink, admin_auth_fn(), perm_fn, ok_audit_fn(),
                        /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr,
                        /*token_store=*/nullptr, /*quarantine_store=*/nullptr,
                        /*response_store=*/nullptr, /*instruction_store=*/nullptr,
                        /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr,
                        /*approval_manager=*/nullptr, /*tag_store=*/nullptr,
                        /*audit_store=*/nullptr);

    for (const char* path :
         {"/api/v1/openapi.json", "/api/v1/openapi.json?guides=true",
          "/api/v1/openapi.json?guides=1", "/api/v1/openapi.json?guides=no"}) {
        INFO(path);
        asked.clear();
        admit = false;
        auto denied = sink.Get(path);
        REQUIRE(denied);
        CHECK(denied->status == 403);
        // The refusal is the gate's, and the document is not in it.
        CHECK(denied->body.find("\"openapi\"") == std::string::npos);
        CHECK(denied->body.find("x-yuzu-guide") == std::string::npos);
        REQUIRE(asked.size() == 1);
        CHECK(asked[0] == std::make_pair(std::string("Infrastructure"), std::string("Read")));

        admit = true;
        auto allowed = sink.Get(path);
        REQUIRE(allowed);
        CHECK(allowed->status == 200);
        CHECK_FALSE(allowed->body.empty());
    }
}

TEST_CASE("if_none_match_matches: RFC 9110 lists and weak comparison and * alone and any malformed "
          "header matches nothing",
          "[openapi][etag]") {
    // Called directly so whitespace at the ends of the value, which the route test cannot send
    // (httplib drops a field value that starts or ends with a space), is covered.
    using yuzu::server::if_none_match_matches;
    const std::string e = "\"abc\"";
    struct Case {
        const char* header;
        bool matches;
    };
    const Case cases[] = {
        {"\"abc\"", true},          {"W/\"abc\"", true},        {"\"x\", \"abc\"", true},
        {"\"abc\" ,\t\"x\"", true}, {"\"a,b\", \"abc\"", true}, {",,\"abc\",,", true},
        {"\"abc\" ,", true},        {" \"abc\" ", true},        {"*", true},
        {" * ", true},              {"\t*\t", true},            {"", false},
        {" ", false},               {",", false},               {"\"abd\"", false},
        {"W/", false},              {"W/\"", false},             {"\"abc", false},
        {"abc\"", false},            {"garbage", false},         {"*x", false},
        {"* ,\"x\"", false},         {"\"x\", *", false},        {"*, \"abc\"", false},
        {"\"x\" \"abc\"", false},   {"\"abc\"x", false},        {"\"abc\"\"x\"", false},
        {"w/\"abc\"", false},       {"W/ \"abc\"", false},      {"W/W/\"abc\"", false},
        {"\"x\"W/\"abc\"", false},  {"\"x\" , ", false},
        {"\"a,\"abc\"", false},      {"x\"abc\"", false},        {"*,", false},
        {"*,\"abc\"", false},
        // Inside a tag only etagc bytes are legal (RFC 9110 section 8.8.3): no space, control byte
        // or DEL, so one such tag makes the whole header invalid even beside the right tag. Bytes
        // from 0x80 up (obs-text) and punctuation are fine.
        {"\"bad space\", \"abc\"", false},  {"\"abc\", \"bad space\"", false},
        {"\"a\tb\", \"abc\"", false},      {"\"a\x7f\", \"abc\"", false},
        {"\"a\x01\", \"abc\"", false},     {"\"\xc3\xa9\", \"abc\"", true},
        {"\"a!#~\", \"abc\"", true},        {"\"\"", false},
    };
    for (const auto& c : cases) {
        INFO("If-None-Match: [" << c.header << "]");
        CHECK(if_none_match_matches(c.header, e) == c.matches);
    }
    // A NUL byte inside a tag is not an etagc byte: it neither truncates the tag nor matches, and
    // a tag holding one makes the whole header invalid, beside the right tag or not.
    CHECK_FALSE(if_none_match_matches(std::string("\"a\0bc\"", 6), e));
    CHECK_FALSE(if_none_match_matches(std::string("\"a\0bc\", \"abc\"", 13), e));
    const std::string nul_tag("\"a\0bc\"", 6);
    CHECK_FALSE(if_none_match_matches(nul_tag, nul_tag));
    CHECK_FALSE(if_none_match_matches("W/" + nul_tag, nul_tag));
    // A very long list is linear work and answers correctly at both ends.
    std::string big;
    for (int i = 0; i < 4000; ++i)
        big += "\"x\",";
    CHECK_FALSE(if_none_match_matches(big, e));
    CHECK(if_none_match_matches(big + e, e));
}

TEST_CASE("GET /api/v1/openapi.json: a strong ETag per form and 304 on a matching If-None-Match",
          "[openapi][etag]") {
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink;
    bool admit = true;
    RestApiV1::PermFn perm_fn = [&](const httplib::Request&, httplib::Response& res,
                                    const std::string&, const std::string&) {
        if (admit)
            return true;
        res.status = 403;
        res.set_content(R"({"error":{"code":403,"message":"denied"}})", "application/json");
        return false;
    };
    api.register_routes(sink, admin_auth_fn(), perm_fn, ok_audit_fn(),
                        /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr,
                        /*token_store=*/nullptr, /*quarantine_store=*/nullptr,
                        /*response_store=*/nullptr, /*instruction_store=*/nullptr,
                        /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr,
                        /*approval_manager=*/nullptr, /*tag_store=*/nullptr,
                        /*audit_store=*/nullptr);

    const std::string lean_path = "/api/v1/openapi.json";
    const std::string full_path = "/api/v1/openapi.json?guides=true";

    auto lean = sink.Get(lean_path);
    auto full = sink.Get(full_path);
    REQUIRE(lean);
    REQUIRE(full);
    REQUIRE(lean->status == 200);
    REQUIRE(full->status == 200);

    // A strong (not W/) quoted validator, derived from the exact bytes served, no-cache so every
    // use revalidates through the gate.
    const std::string lean_etag = lean->get_header_value("ETag");
    const std::string full_etag = full->get_header_value("ETag");
    CHECK(lean_etag.size() > 2);
    CHECK(lean_etag.front() == '"');
    CHECK(lean_etag.back() == '"');
    CHECK(lean_etag == yuzu::server::content_etag(lean->body));
    CHECK(full_etag == yuzu::server::content_etag(full->body));
    CHECK(lean_etag == yuzu::server::openapi_spec_etag());
    CHECK(full_etag == yuzu::server::openapi_spec_with_guides_etag());
    CHECK(lean->get_header_value("Cache-Control") == "no-cache, private");
    CHECK(full->get_header_value("Cache-Control") == "no-cache, private");
    // The two forms are different bytes, so they must not share a validator.
    CHECK(lean_etag != full_etag);

    SECTION("a matching If-None-Match is 304 with no body, for the form it names") {
        auto hit = sink.Get(lean_path, {{"If-None-Match", lean_etag}});
        REQUIRE(hit);
        CHECK(hit->status == 304);
        CHECK(hit->body.empty());
        CHECK(hit->get_header_value("ETag") == lean_etag);
        CHECK(hit->get_header_value("Cache-Control") == "no-cache, private");

        auto full_hit = sink.Get(full_path, {{"If-None-Match", full_etag}});
        REQUIRE(full_hit);
        CHECK(full_hit->status == 304);
        CHECK(full_hit->body.empty());
    }

    SECTION("a weak validator, a list and * revalidate too (RFC 9110 weak comparison)") {
        const std::string stale = "\"0000000000000000\"";
        for (const std::string& header :
             {"W/" + lean_etag, stale + ", " + lean_etag, lean_etag + " ,\t" + stale,
              std::string("\"a,b\", ") + lean_etag, "," + lean_etag + ",", std::string("*")}) {
            INFO(header);
            auto hit = sink.Get(lean_path, {{"If-None-Match", header}});
            REQUIRE(hit);
            CHECK(hit->status == 304);
            CHECK(hit->body.empty());
            CHECK(hit->get_header_value("ETag") == lean_etag);
            CHECK(hit->get_header_value("Cache-Control") == "no-cache, private");
        }
    }

    SECTION("a header that is not a valid If-None-Match is a full 200, never a wrong 304") {
        // Each case holds a complete copy of the right tag, or a `*`, so a substring search or a
        // lenient parser would answer 304. A valid header is `*` alone or a comma-separated list
        // of quoted tags; anything else matches nothing.
        const std::string stale = "\"0000000000000000\"";
        for (const std::string& header :
             {std::string("garbage"), lean_etag.substr(0, lean_etag.size() - 1),
              std::string("W/"), std::string("\"unterminated"), full_etag + "x",
              "\"x" + lean_etag, lean_etag + "x", lean_etag + lean_etag, stale + " " + lean_etag,
              "w/" + lean_etag, "W/ " + lean_etag, std::string("*x"), std::string("* ,") + stale,
              stale + ", *", "*, " + lean_etag, std::string(), "\"bad space\", " + lean_etag,
              lean_etag + ", \"bad space\""}) {
            INFO(header);
            auto miss = sink.Get(lean_path, {{"If-None-Match", header}});
            REQUIRE(miss);
            CHECK(miss->status == 200);
            CHECK(miss->body == lean->body);
            CHECK(miss->get_header_value("ETag") == lean_etag);
        }
    }

    SECTION("a field sent on several lines is read as one comma-joined list (RFC 9110 5.3)") {
        // The occurrences are added in wire order (httplib keeps them in an insertion-ordered
        // multimap), so each case gives the same answer whichever line is read first.
        const std::string stale = "\"0000000000000000\"";
        struct Case {
            std::string first;
            std::string second;
            int status;
        };
        const Case cases[] = {
            {stale, lean_etag, 304},
            {"W/" + lean_etag, stale, 304},
            {stale, full_etag, 200},
            {lean_etag, "garbage", 200},
            {lean_etag, "\"bad space\"", 200},
            {"*", stale, 200},
        };
        for (const auto& c : cases) {
            INFO(c.first << " | " << c.second);
            sink.repeated_headers = {{"If-None-Match", c.first}, {"If-None-Match", c.second}};
            auto r = sink.Get(lean_path);
            sink.repeated_headers.clear();
            REQUIRE(r);
            CHECK(r->status == c.status);
            CHECK(r->body.empty() == (c.status == 304));
        }
    }

    SECTION("another form's validator, or a stale one, is a full 200") {
        auto crossed = sink.Get(lean_path, {{"If-None-Match", full_etag}});
        REQUIRE(crossed);
        CHECK(crossed->status == 200);
        CHECK(crossed->body == lean->body);

        auto stale = sink.Get(full_path, {{"If-None-Match", "\"0000000000000000\""}});
        REQUIRE(stale);
        CHECK(stale->status == 200);
        CHECK(stale->body == full->body);
    }

    SECTION("the permission gate runs before the validator is looked at") {
        admit = false;
        for (const std::string& header : {lean_etag, "W/" + lean_etag, "\"x\", " + lean_etag,
                                          std::string("*")}) {
            INFO(header);
            auto denied = sink.Get(lean_path, {{"If-None-Match", header}});
            REQUIRE(denied);
            CHECK(denied->status == 403);
            CHECK(denied->get_header_value("ETag").empty());
            CHECK(denied->body.find("\"openapi\"") == std::string::npos);
        }
    }

    SECTION("an unauthenticated caller is refused before the validator, even with the right one") {
        // Production's perm_fn answers 401 for a request with no session; the gate must run
        // first, so the right ETag never becomes a 304 that confirms what the document is.
        RestApiV1 api2;
        yuzu::server::test::TestRouteSink sink2;
        RestApiV1::PermFn no_session = [](const httplib::Request&, httplib::Response& res,
                                          const std::string&, const std::string&) {
            res.status = 401;
            res.set_content(R"({"error":{"code":401,"message":"unauthorized"}})", "application/json");
            return false;
        };
        api2.register_routes(sink2, admin_auth_fn(), no_session, ok_audit_fn(),
                             /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr,
                             /*token_store=*/nullptr, /*quarantine_store=*/nullptr,
                             /*response_store=*/nullptr, /*instruction_store=*/nullptr,
                             /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr,
                             /*approval_manager=*/nullptr, /*tag_store=*/nullptr,
                             /*audit_store=*/nullptr);
        auto r = sink2.Get(lean_path, {{"If-None-Match", lean_etag}});
        REQUIRE(r);
        CHECK(r->status == 401);
        CHECK(r->get_header_value("ETag").empty());
        CHECK(r->body.find("\"openapi\"") == std::string::npos);
    }

    SECTION("guides is read as exactly true or 1, and the first value wins") {
        // Anything else, in any case or spelling, is the default (lean) form with a 200: the
        // server does not say which form it chose beyond the ETag and the body.
        for (const char* q : {"true", "1"}) {
            INFO("guides=" << q);
            auto r = sink.Get(std::string(lean_path) + "?guides=" + q);
            REQUIRE(r);
            CHECK(r->body == full->body);
            CHECK(r->get_header_value("ETag") == full_etag);
        }
        for (const char* q : {"TRUE", "True", "yes", "on", "false", "0", ""}) {
            INFO("guides=" << q);
            auto r = sink.Get(std::string(lean_path) + "?guides=" + q);
            REQUIRE(r);
            CHECK(r->status == 200);
            CHECK(r->body == lean->body);
            CHECK(r->get_header_value("ETag") == lean_etag);
        }
        auto first_true = sink.Get(lean_path + "?guides=true&guides=no");
        REQUIRE(first_true);
        CHECK(first_true->body == full->body);
        auto first_no = sink.Get(lean_path + "?guides=no&guides=true");
        REQUIRE(first_no);
        CHECK(first_no->body == lean->body);
    }
}

TEST_CASE("content_etag(): known vectors", "[openapi][etag]") {
    // FNV-1a 64 over the bytes, with the offset constant 1469598103934665603. That constant is
    // the standard offset basis (14695981039346656037) with its last digit dropped, a
    // transcription slip carried by every copy of this function. It is kept on purpose:
    // correcting it would change every ETag the server has handed out, once. These vectors pin
    // the value so the slip is neither "fixed" nor changed by accident, and so the shared
    // implementation and the production handlers cannot drift together unnoticed.
    CHECK(yuzu::server::content_etag("") == "\"14650fb0739d0383\"");
    CHECK(yuzu::server::content_etag("a") == "\"44bd8ad473cd9906\"");
    CHECK(yuzu::server::content_etag("yuzu") == "\"ea31ac803c5388dc\"");
    // A leading zero is kept: the digest is always sixteen hex digits.
    CHECK(yuzu::server::content_etag(R"({"openapi":"3.0.3"})") == "\"0aecba309589115d\"");
    // All 256 byte values: a byte above 0x7f is folded in unsigned, not sign-extended.
    std::string all_bytes;
    for (int c = 0; c < 256; ++c)
        all_bytes.push_back(static_cast<char>(c));
    CHECK(yuzu::server::content_etag(all_bytes) == "\"16d173bdfcdae583\"");
}

TEST_CASE("openapi_strip_guides(): removes the guides and keeps everything else",
          "[openapi][guides]") {
    const std::string full = yuzu::server::openapi_spec_with_guides_json();
    const auto stripped = yuzu::server::openapi_strip_guides(full);
    CHECK_FALSE(stripped.fell_back);
    const std::string& lean = stripped.json;

    json full_doc = json::parse(full);
    const json lean_doc = json::parse(lean);
    REQUIRE(full_doc["tags"].is_array());
    std::size_t with_guide = 0;
    for (auto& tag : full_doc["tags"]) {
        if (tag.contains("x-yuzu-guide"))
            ++with_guide;
        tag.erase("x-yuzu-guide");
    }
    CHECK(with_guide > 0); // the literal does carry guides, or this test proves nothing
    CHECK(lean_doc == full_doc);
    for (const auto& tag : lean_doc["tags"])
        CHECK_FALSE(tag.contains("x-yuzu-guide"));
    CHECK(lean.size() < full.size());
    // The accessor serves exactly this derivation.
    CHECK(lean == yuzu::server::openapi_spec_json());
}

TEST_CASE("openapi_strip_guides(): input it cannot use is returned unchanged and reported",
          "[openapi][guides]") {
    for (const std::string input : {std::string("{not json"), std::string(),
                                    std::string(R"({"openapi":"3.0.3","paths":{}})"),
                                    std::string(R"({"tags":"not-an-array"})")}) {
        INFO("input: " << input);
        const auto stripped = yuzu::server::openapi_strip_guides(input);
        CHECK(stripped.json == input);
        CHECK(stripped.fell_back);
    }
}

namespace {

/// Starts spinning threads behind one flag. The destructor opens the flag and joins every thread,
/// so an exception while the threads are being created cannot leave the earlier ones spinning or
/// reach std::terminate on a joinable thread. std::jthread would do the same, but Apple Clang's
/// libc++ does not provide it.
struct SpinGate {
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    SpinGate() = default;
    SpinGate(const SpinGate&) = delete;
    SpinGate& operator=(const SpinGate&) = delete;
    ~SpinGate() {
        go.store(true, std::memory_order_release);
        for (auto& t : threads) {
            if (t.joinable())
                t.join();
        }
    }
    void wait_for_go() const {
        while (!go.load(std::memory_order_acquire))
            std::this_thread::yield();
    }
};

} // namespace

TEST_CASE("openapi_spec_json(): callers on many threads all get the same object",
          "[openapi][guides][concurrency]") {
    // What this asserts: every thread is handed the one stable string, never a per-call copy.
    // What it does NOT assert: the first-call initialisation race. Earlier cases in this binary
    // have already initialised the function-local static, so no thread here runs the initialiser;
    // that race is covered by the language guarantee for a function-local static (initialised
    // exactly once, concurrent first callers block until it finishes), not by this test.
    constexpr int kThreads = 8;
    std::vector<const std::string*> seen(kThreads, nullptr);
    {
        SpinGate gate;
        gate.threads.reserve(kThreads);
        for (int i = 0; i < kThreads; ++i) {
            gate.threads.emplace_back([&gate, &seen, i] {
                gate.wait_for_go();
                seen[static_cast<std::size_t>(i)] = &yuzu::server::openapi_spec_json();
            });
        }
        // Every thread exists; open the flag, then the gate's destructor joins them.
        gate.go.store(true, std::memory_order_release);
    }
    for (const auto* p : seen) {
        REQUIRE(p != nullptr);
        CHECK(p == &yuzu::server::openapi_spec_json());
    }
}

// ── Both forms of the document, table-driven ────────────────────────────────────────────────────

namespace {

const std::string& document_text(bool with_guides) {
    return with_guides ? yuzu::server::openapi_spec_with_guides_json()
                       : yuzu::server::openapi_spec_json();
}

const char* form_name(bool with_guides) { return with_guides ? "with guides" : "default"; }

/// The member names of a JSON object.
std::set<std::string> keys_of(const json& obj) {
    std::set<std::string> out;
    for (auto it = obj.begin(); it != obj.end(); ++it)
        out.insert(it.key());
    return out;
}

/// The elements of a JSON array of strings.
std::set<std::string> set_of(const json& arr) {
    std::set<std::string> out;
    for (const auto& k : arr)
        out.insert(k.get<std::string>());
    return out;
}

/// The node at the end of a chain of object keys, or nullptr when any step is missing or its
/// parent is not an object. Lets a pin report a missing node with CHECK and move on to the next
/// row, where a chain of `.at()` would throw and abandon the rest of the test case.
const json* find_at(const json& root, std::initializer_list<const char*> keys) {
    const json* node = &root;
    for (const char* key : keys) {
        if (!node->is_object())
            return nullptr;
        const auto it = node->find(key);
        if (it == node->end())
            return nullptr;
        node = &*it;
    }
    return node;
}

/// The node a `$ref` names, or the node itself when it is not a reference.
json resolve_ref(const json& spec, const json& node) {
    if (!node.is_object() || !node.contains("$ref"))
        return node;
    static const std::string kPrefix = "#/components/schemas/";
    const auto ref = node["$ref"].get<std::string>();
    REQUIRE(ref.starts_with(kPrefix));
    return spec.at("components").at("schemas").at(ref.substr(kPrefix.size()));
}

/// True when a 2xx response declares a schema under any media type: the test the /swagger page's
/// "Typed response" filter applies.
bool has_typed_success(const json& op) {
    if (!op.contains("responses"))
        return false;
    for (const auto& [code, resp] : op["responses"].items()) {
        if (code.empty() || code[0] != '2' || !resp.contains("content"))
            continue;
        for (const auto& [media, body] : resp["content"].items()) {
            if (body.contains("schema"))
                return true;
        }
    }
    return false;
}

std::set<std::string> key_set(const json& obj) {
    std::set<std::string> out;
    for (const auto& [k, v] : obj.items())
        out.insert(k);
    return out;
}

} // namespace

TEST_CASE("openapi documents: every operation has a unique, well-formed and pinned operationId in "
          "both forms",
          "[openapi][structure]") {
    // The operationId is the method name an OpenAPI client generator derives (upgrading.md says
    // so), so renaming one is a breaking change for every generated client. The checksum below
    // fails on ANY change to the id-to-operation pairs: a rename, an addition, a removal, or
    // two operations exchanging their ids (which a hash of the ids alone cannot see).
    //
    // To update it after an intended change: run this test, copy the checksum the failure
    // prints into kOperationIdChecksum, and state the rename in the operationId note of
    // docs/user-manual/upgrading.md and in the change's changelog fragment. The count is
    // derived from the document (it is the number of operations); the one hand-kept number
    // for it lives in the typed-response test's exclusion list, not here.
    static const std::string kOperationIdChecksum = "\"82d4d1f0e665cbe9\"";
    static const std::regex kShape("^[a-z][A-Za-z0-9]*$");
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        const auto ops = all_operations(spec);
        REQUIRE(ops.size() > 100);
        std::map<std::string, std::string> seen; // operationId -> first operation using it
        for (const auto& o : ops) {
            INFO(o.where());
            REQUIRE(o.op.contains("operationId"));
            REQUIRE(o.op["operationId"].is_string());
            const auto id = o.op["operationId"].get<std::string>();
            INFO("operationId " << id);
            CHECK(std::regex_match(id, kShape));
            const auto [it, fresh] = seen.emplace(id, o.where());
            if (!fresh)
                FAIL_CHECK("operationId " << id << " is also used by " << it->second);
        }
        CHECK(seen.size() == ops.size());
        // std::map iterates in key order, so the joined text is the sorted "id method path" lines.
        std::string joined;
        for (const auto& [id, where] : seen) {
            joined += id;
            joined += ' ';
            joined += where;
            joined += '\n';
        }
        INFO("sorted operationId pairs hash to " << yuzu::server::content_etag(joined)
             << " (update kOperationIdChecksum, and see the comment above it)");
        CHECK(yuzu::server::content_etag(joined) == kOperationIdChecksum);
    }
}

TEST_CASE("openapi documents: no text cites an issue, an ADR, a build wave or the review process",
          "[openapi][structure]") {
    // The document is read by operators and by agentic workers integrating with the API, on
    // /swagger and in generated clients. It states behaviour; it does not cite the issue, ADR
    // decision, design section, build wave, SOC 2 control, review gate or C++ symbol that shaped
    // it. Every string value in the document is checked, in both forms (keys are not text).
    // "governance status" (and the governance_status field and its operationId) is the product
    // field, not the review process.
    static const std::regex kInternal(
        R"((^|[^A-Za-z0-9])#[0-9]+\b|\bADR-?[0-9]{4}|\bSOC ?2\b|\b[Ii]ssues? [0-9]|\b[Pp]ull request [0-9]|github\.com|\bmanifest_by_name\b|\bCC-?[0-9]|\bPhase [0-9]|\bWave [0-9]|)"
        R"(\bPRs? ?[0-9]|\bWS-[A-Z][0-9]|\bA2-R[0-9]|\bINV-[0-9]|\bUP-[0-9]+|\bCDX-|[Gg]overnance(?!_status| status|Status)|)"
        R"(\bGate [0-9]|fix round|re-review|[Aa]pi-parity|API-parity|\bBatch [A-Z]\b|\bsprint\b|§|)"
        R"(decision log|docs/adr/|\badr/[0-9]{4}|[A-Za-z_]+::[A-Za-z_]|\.(hpp|cpp)\b|\b[a-z]+_fn\b|)"
        R"(\bk[A-Z][a-z]+[A-Z]\w*|\(new\)|\([A-B][0-9]\)|\bA4 (error )?envelope|\bB[12]\b|)"
        R"(\b[a-z][a-z_]+\(\)|routed-concerns|parity ledger|\bHermes\b|\bAstra\b|\b(SOLE|sole) (gate|authorization)|)"
        R"([a-z0-9]_fn\b|_(row|detail)_json\b|\bagent_ids_json\b|\bspec_json\b|)"
        R"(\brequire_(fleet_read|scoped_permission)\b|\bis_rbac_administrator\b|\bdispatch_confined|)"
        R"((^|[^/A-Za-z0-9])A[1-5]([^A-Za-z0-9]|$)|A4Error|)"
        R"(\b(ExecutionTracker|WorkflowEngine|SessionStore|TagStore|AuthFn|ExecutionEventBus|MachineNode|ClientValidation)\b|)"
        R"(\(M[0-9]\b|capability [0-9]+\.[0-9]|UAT non-functional|tracked open|\b(shared|same|one|row)( [A-Za-z_]+)? builder\b|)"
        R"(authorization-topology floor|\b(ledger|ladder)\b|docs/[a-z-]*(ladder|invariants)\.md|)"
        R"(\bBRD\b|\bF[0-9]+[a-z]\b|\bSprint\b|\bADR [0-9]|\bGH-[0-9]|\b[Tt]icket [0-9]|\bJira\b|\bEpic [0-9]|\bslice [0-9])");
    // The line an operator reads first is held to more: no control number, gate word or label.
    static const std::regex kSummary(R"(SOC ?2|\bCC-?[0-9]|\bGate\b|\bADR\b|\([A-B][0-9]\)|(^|[^A-Za-z0-9])#[0-9]|\bA[1-5]\b|capability [0-9])");
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        std::size_t strings = 0;
        const std::function<void(const json&, const std::string&)> walk =
            [&](const json& node, const std::string& where) {
                if (node.is_string()) {
                    ++strings;
                    INFO(where);
                    const std::string text = node.get<std::string>();
                    // The one retained schema reference names A4ErrorEnvelope (renaming it would
                    // change generated clients); no prose may.
                    if (text != "#/components/schemas/A4ErrorEnvelope") {
                        std::smatch hit;
                        const bool internal = std::regex_search(text, hit, kInternal);
                        INFO("matched: " << hit.str());
                        CHECK_FALSE(internal);
                    }
                } else if (node.is_array()) {
                    for (std::size_t i = 0; i < node.size(); ++i)
                        walk(node[i], where + "/" + std::to_string(i));
                } else if (node.is_object()) {
                    for (const auto& [key, value] : node.items())
                        walk(value, where + "/" + key);
                }
            };
        walk(spec, "");
        CHECK(strings > 1000); // the walk really reached the text
        for (const auto& o : all_operations(spec)) {
            INFO(o.where());
            CHECK_FALSE(std::regex_search(o.op.value("summary", std::string()), kSummary));
        }
    }
}

TEST_CASE("openapi documents: x-yuzu-unavailable marks exactly the pinned operations",
          "[openapi][structure][unavailable]") {
    // method and path as they appear in the document, without the /api/v1 base.
    const std::set<std::string> kExpected = {
        "get /license",
        "post /license",
        "delete /license/{id}",
        "get /license/alerts",
        "get /device-tokens",
        "post /device-tokens",
        "delete /device-tokens/{token_id}",
        "get /software-packages",
        "post /software-packages",
        "get /software-deployments",
        "post /software-deployments",
        "post /software-deployments/{id}/start",
        "post /software-deployments/{id}/rollback",
        "post /software-deployments/{id}/cancel",
    };
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        std::set<std::string> marked;
        for (const auto& o : all_operations(spec)) {
            if (o.op.contains("x-yuzu-unavailable"))
                marked.insert(o.where());
        }
        CHECK(marked == kExpected);
    }
}

TEST_CASE("openapi documents: x-yuzu-guide is on every tag in the guides form only",
          "[openapi][structure][guides]") {
    const json lean = json::parse(document_text(false));
    const json full = json::parse(document_text(true));
    REQUIRE(lean["tags"].is_array());
    REQUIRE(full["tags"].is_array());
    CHECK(lean["tags"].size() == full["tags"].size());
    CHECK(full["tags"].size() > 0);
    for (const auto& tag : lean["tags"]) {
        INFO("default form tag: " << tag.value("name", ""));
        CHECK_FALSE(tag.contains("x-yuzu-guide"));
    }
    for (const auto& tag : full["tags"]) {
        INFO("guides form tag: " << tag.value("name", ""));
        REQUIRE(tag.contains("x-yuzu-guide"));
        CHECK(tag["x-yuzu-guide"].is_object());
        CHECK_FALSE(tag["x-yuzu-guide"].empty());
    }
}

TEST_CASE("openapi documents: the Approvals guide describes the read tier and owner admission and "
          "no longer claims a bare gate or a 404/empty answer on a store failure (#4654 C3)",
          "[openapi][structure][guides][approvals]") {
    const json full = json::parse(document_text(true));
    const json* guide = nullptr;
    for (const auto& tag : full["tags"]) {
        if (tag.value("name", "") == "Approvals")
            guide = &tag["x-yuzu-guide"];
    }
    REQUIRE(guide != nullptr);
    const std::string whole = guide->dump();
    CHECK(whole.find("Approval:Read admits all three routes") != std::string::npos);
    CHECK(whole.find("reduced row") != std::string::npos);
    CHECK(whole.find("request_digest and target_count") != std::string::npos);
    CHECK(whole.find("owner admission") != std::string::npos);
    CHECK(whole.find("a signed-in session or an ordinary user API or MCP token; a service-scoped "
                     "or engine token is refused") != std::string::npos);
    CHECK(whole.find("ordinary signed-in sessions only") == std::string::npos);
    CHECK(whole.find("top-level admission field with the value owner") != std::string::npos);
    CHECK(whole.find("status=<status> tier=<full|reduced>") != std::string::npos);
    // The three routes declare the optional owner marker (#4654 arch-1).
    const auto declares_marker = [](const json& schema) {
        return schema.contains("properties") && schema["properties"].contains("admission") &&
               schema["properties"]["admission"]["enum"] == json::array({"owner"});
    };
    const auto& paths = full["paths"];
    CHECK(declares_marker(paths["/approvals"]["get"]["responses"]["200"]["content"]
                               ["application/json"]["schema"]));
    CHECK(declares_marker(paths["/approvals/{id}"]["get"]["responses"]["200"]["content"]
                               ["application/json"]["schema"]));
    CHECK(declares_marker(full["components"]["schemas"]["ApprovalPendingCountResponse"]));
    // The stale claims.
    CHECK(whole.find("gates all three routes") == std::string::npos);
    CHECK(whole.find("anyone holding it sees the whole") == std::string::npos);
    CHECK(whole.find("A failed read answers 404") == std::string::npos);
    CHECK(whole.find("answer with an empty list or a zero when the store fails") ==
          std::string::npos);
}

TEST_CASE("openapi documents: every tag an operation uses is declared in the tag list",
          "[openapi][structure][guides]") {
    // An undeclared tag renders in a viewer with no description and, in the guides form, no
    // guide. The Commands tag was used for a release's worth of review before anyone noticed.
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        std::set<std::string> declared;
        for (const auto& tag : spec["tags"])
            declared.insert(tag.at("name").get<std::string>());
        std::set<std::string> used;
        for (const auto& o : all_operations(spec)) {
            for (const auto& t : o.op.value("tags", json::array()))
                used.insert(t.get<std::string>());
        }
        std::set<std::string> undeclared;
        for (const auto& t : used) {
            if (!declared.contains(t))
                undeclared.insert(t);
        }
        CHECK(undeclared == std::set<std::string>{});
        CHECK(declared.size() == 50);
    }
}

TEST_CASE("openapi documents: all but two operations declare a typed success response",
          "[openapi][structure][typed]") {
    // These two answer 204 with no body, so there is nothing to type. A third name here is a
    // regression to a prose-only response, not a quiet addition.
    const std::set<std::string> kUntyped = {"delete /upload-grants/{grant_id}",
                                            "delete /uploads/{upload_id}"};
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        std::set<std::string> untyped;
        for (const auto& o : all_operations(spec)) {
            if (!has_typed_success(o.op))
                untyped.insert(o.where());
        }
        // Every operation outside the exclusion list is typed: an equal set says exactly that.
        CHECK(untyped == kUntyped);
    }
}

namespace {

/// What one handler emits, read from the handler in rest_api_v1.cpp, for a route whose response
/// schema was corrected to the handler's real envelope.
struct ResponsePin {
    const char* path;
    /// Top-level keys of the response body: ok_json gives data and meta, list_json adds pagination.
    std::set<std::string> envelope;
    bool data_is_array;
    /// Keys the handler writes for each element (an array route) or for data (an object route).
    std::set<std::string> data_keys;
    /// true: the schema's readable properties are exactly data_keys. false: the schema may carry
    /// more (a field only some callers get), but must carry all of data_keys.
    bool exact;
    /// Set when data holds a nested array of objects that the handler writes with these keys.
    const char* nested_array;
    std::set<std::string> nested_keys;
};

} // namespace

TEST_CASE("openapi documents: the corrected success schemas match their handlers",
          "[openapi][structure][envelope]") {
    const std::set<std::string> kList = {"data", "pagination", "meta"};
    const std::set<std::string> kOne = {"data", "meta"};
    // Not in this table: the plugin-config value, secret, kill-switch and DELETE responses (pinned
    // by the plugin-config test case further down), GET /plugin-config (a list, not pinned by
    // either), and the upload agent routes, whose 200 bodies are bare objects with no envelope.
    // Each key list was read from the named handler, not from the schema:
    //  inventory/tables: JObj of plugin, agent_count, last_collected, through list_json.
    //  rules list: rule_to_jobj (14 fields) through list_json.
    //  rule get: rule_to_jobj through ok_json.
    //  rule status: agent_id, state, updated_at per row, through list_json.
    //  events: 15 fields per row, through list_json.
    //  agents/{id}/rules: agent_id, guards[rule_id, name, state, updated_at], total_guards, ok_json.
    //  status: total_rules, compliant_rules, drifted_rules, errored_rules, note, through ok_json;
    //          the per-agent route adds agent_id.
    //  device-compliance: baseline, deployed, assessable, agent_id, total_guards, snapshot_total,
    //          compliant, drifted, errored, pending, last_updated, guards[], through ok_json.
    const std::vector<ResponsePin> pins = {
        {"/inventory/tables", kList, true, {"plugin", "agent_count", "last_collected"}, true, "", {}},
        {"/guaranteed-state/rules",
         kList,
         true,
         {"rule_id", "name", "yaml_source", "spec_json", "version", "enabled", "enforcement_mode",
          "severity", "os_target", "scope_expr", "created_at", "updated_at", "created_by",
          "updated_by"},
         true,
         "",
         {}},
        {"/guaranteed-state/rules/{rule_id}",
         kOne,
         false,
         {"rule_id", "name", "yaml_source", "spec_json", "version", "enabled", "enforcement_mode",
          "severity", "os_target", "scope_expr", "created_at", "updated_at", "created_by",
          "updated_by"},
         true,
         "",
         {}},
        // baseline_summary_json (15 fields) through the list envelope; the pagination object
        // carries `truncated` as well as total, start and page_size.
        {"/guaranteed-state/baselines",
         kList,
         true,
         {"baseline_id", "name", "description", "lifecycle", "deployed_by", "created_by",
          "updated_by", "deployed_at", "created_at", "updated_at", "member_count", "drifted",
          "snapshot_state", "include_group_count", "exclude_group_count"},
         true,
         "",
         {}},
        {"/guaranteed-state/rules/{rule_id}/status",
         kList,
         true,
         {"agent_id", "state", "updated_at", "order_uncertain", "projection_pending"},
         true,
         "",
         {}},
        {"/guaranteed-state/events",
         kList,
         true,
         {"event_id", "rule_id", "agent_id", "event_type", "severity", "guard_type",
          "guard_category", "detected_value", "expected_value", "detail_json",
          "remediation_action", "remediation_success", "detection_latency_us",
          "remediation_latency_us", "timestamp"},
         true,
         "",
         {}},
        {"/guaranteed-state/agents/{agent_id}/rules",
         kOne,
         false,
         {"agent_id", "guards", "total_guards", "unrepresented_pending_guards",
          "unrepresented_pending_rule_ids", "ordering"},
         true,
         "guards",
         {"rule_id", "name", "state", "updated_at", "order_uncertain", "projection_pending"}},
        {"/guaranteed-state/status",
         kOne,
         false,
         {"total_rules", "compliant_rules", "drifted_rules", "errored_rules",
          "offline_errored_rules", "uncertain_rules", "unordered_agents", "unordered_agent_ids",
          "note"},
         false,
         "",
         {}},
        {"/guaranteed-state/status/{agent_id}",
         kOne,
         false,
         {"agent_id", "total_rules", "compliant_rules", "drifted_rules", "errored_rules",
          "uncertain_rules", "agent_online", "note"},
         false,
         "",
         {}},
        {"/guaranteed-state/device-compliance",
         kOne,
         false,
         {"baseline", "deployed", "assessable", "agent_id", "total_guards", "snapshot_total",
          "compliant", "drifted", "errored", "pending", "uncertain_guards",
          "unrepresented_pending_guards", "unrepresented_pending_rule_ids", "last_updated",
          "guards"},
         true,
         "guards",
         {"rule_id", "name", "status", "updated_at", "order_uncertain", "projection_pending"}},
        // dex_apps_usage_json (dex_usage_json.cpp) through ok_json: the model's top-level keys, and
        // per application the keys below.
        {"/dex/apps/usage",
         kOne,
         false,
         {"window", "platform_scope", "slice", "as_of", "basis", "freshness_window_hours", "floor",
          "floor_scope", "population", "reporting_devices", "stale_devices", "apps"},
         true,
         "apps",
         {"subject", "state", "devices", "run_seconds_30d", "launches_30d", "cells", "exposure_rate",
          "rate_withheld"}},
    };

    // The properties a response can carry: writeOnly ones are input-only and never in a response.
    const auto readable = [](const json& schema) {
        std::set<std::string> out;
        if (!schema.contains("properties"))
            return out;
        for (const auto& [k, v] : schema["properties"].items()) {
            if (!v.value("writeOnly", false))
                out.insert(k);
        }
        return out;
    };

    for (const bool with_guides : {false, true}) {
        const json spec = json::parse(document_text(with_guides));
        for (const auto& pin : pins) {
            INFO("form: " << form_name(with_guides) << ", route: GET " << pin.path);
            REQUIRE(spec["paths"].contains(pin.path));
            const json& get = spec["paths"][pin.path].at("get");
            const json& schema = get.at("responses")
                                     .at("200")
                                     .at("content")
                                     .at("application/json")
                                     .at("schema");

            // The envelope is the response body itself, with exactly these keys, all required.
            REQUIRE(schema.contains("properties"));
            CHECK(key_set(schema["properties"]) == pin.envelope);
            REQUIRE(schema.contains("required"));
            CHECK(std::set<std::string>(schema["required"].begin(), schema["required"].end()) ==
                  pin.envelope);

            const json data = resolve_ref(spec, schema["properties"].at("data"));
            std::set<std::string> have;
            json element = data;
            if (pin.data_is_array) {
                CHECK(data.value("type", "") == "array");
                REQUIRE(data.contains("items"));
                element = resolve_ref(spec, data["items"]);
            } else {
                CHECK(data.value("type", "") == "object");
            }
            have = readable(element);
            if (pin.exact) {
                CHECK(have == pin.data_keys);
            } else {
                for (const auto& k : pin.data_keys) {
                    INFO("data key: " << k);
                    CHECK(have.contains(k));
                }
            }

            if (std::string(pin.nested_array) != "") {
                REQUIRE(element["properties"].contains(pin.nested_array));
                const json nested = resolve_ref(spec, element["properties"][pin.nested_array]);
                CHECK(nested.value("type", "") == "array");
                REQUIRE(nested.contains("items"));
                CHECK(readable(resolve_ref(spec, nested["items"])) == pin.nested_keys);
            }
        }
    }
}

// #7217: the per-device reads declare the unrepresented-pending summary with its bounds and the two
// per-guard flags. Neither schema declares a `required` list for its data object (the pin above
// checks the key sets), so what is pinned here is each new property's type and bounds.
TEST_CASE("openapi_spec_json(): the #7217 per-device summary properties are typed and bounded",
          "[openapi][guardian][ordering]") {
    for (const bool with_guides : {false, true}) {
        const json spec = json::parse(document_text(with_guides));
        INFO("form: " << form_name(with_guides));

        const auto check_summary = [&](const json& data) {
            REQUIRE(data.contains("properties"));
            const json& props = data["properties"];
            REQUIRE(props.contains("unrepresented_pending_guards"));
            CHECK(props["unrepresented_pending_guards"].value("type", "") == "integer");
            CHECK(props["unrepresented_pending_guards"].value("minimum", -1) == 0);
            REQUIRE(props.contains("unrepresented_pending_rule_ids"));
            const json& ids = props["unrepresented_pending_rule_ids"];
            CHECK(ids.value("type", "") == "array");
            // The served literal is bound to the store's cap: a change to one without the other fails here.
            CHECK(ids.value("maxItems", std::size_t{0}) == yuzu::server::kUnrepresentedPendingIdCap);
            CHECK(ids.value("uniqueItems", false));
            REQUIRE(ids.contains("items"));
            CHECK(ids["items"].value("type", "") == "string");
        };
        const auto check_flags = [&](const json& guard_items) {
            REQUIRE(guard_items.contains("properties"));
            for (const char* k : {"order_uncertain", "projection_pending"}) {
                INFO("guard flag: " << k);
                REQUIRE(guard_items["properties"].contains(k));
                CHECK(guard_items["properties"][k].value("type", "") == "boolean");
            }
        };

        // device-compliance: the shared component.
        const json& cget = spec["paths"].at("/guaranteed-state/device-compliance").at("get");
        const json cdata = resolve_ref(spec, cget.at("responses")
                                                 .at("200")
                                                 .at("content")
                                                 .at("application/json")
                                                 .at("schema")["properties"]
                                                 .at("data"));
        check_summary(cdata);
        REQUIRE(cdata["properties"].contains("uncertain_guards"));
        CHECK(cdata["properties"]["uncertain_guards"].value("type", "") == "integer");
        CHECK(cdata["properties"]["uncertain_guards"].value("minimum", -1) == 0);
        check_flags(cdata["properties"].at("guards").at("items"));
        // The old caveat that disclaimed these fields is gone from the route text.
        const std::string cdesc = cget.value("description", "");
        CHECK(cdesc.find("do not report ordering uncertainty") == std::string::npos);
        CHECK(cdesc.find("unrepresented_pending_guards") != std::string::npos);
        // A5 machine metadata (#7217 gate 8, CA-7): the consumer rule lives on the `assessable`
        // property, and the per-agent status route points at the per-device reads.
        CHECK(cdata["properties"].at("assessable").value("description", "").find(
                  "Never render a clean state") != std::string::npos);
        CHECK(cdata["properties"].at("assessable").value("description", "").find(
                  "unrepresented_pending_guards") != std::string::npos);
        const std::string sdesc =
            spec["paths"].at("/guaranteed-state/status/{agent_id}").at("get").value("description", "");
        CHECK(sdesc.find("reads all-zero here") != std::string::npos);
        CHECK(sdesc.find("unrepresented_pending_guards") != std::string::npos);
        const std::string fdesc =
            spec["paths"].at("/guaranteed-state/status").at("get").value("description", "");
        CHECK(fdesc.find("counts only pairs that have a census row") != std::string::npos);
        CHECK(fdesc.find("/api/v1/guaranteed-state/agents/{agent_id}/rules") != std::string::npos);
        CHECK(fdesc.find("/api/v1/guaranteed-state/device-compliance") != std::string::npos);

        // all-guards: the inline schema.
        const json& gget = spec["paths"].at("/guaranteed-state/agents/{agent_id}/rules").at("get");
        const json gdata = resolve_ref(spec, gget.at("responses")
                                                 .at("200")
                                                 .at("content")
                                                 .at("application/json")
                                                 .at("schema")["properties"]
                                                 .at("data"));
        check_summary(gdata);
        check_flags(gdata["properties"].at("guards").at("items"));
        CHECK(gget.value("description", "").find("unrepresented_pending_guards") !=
              std::string::npos);
        // The 200 description names the new keys, not only the old three.
        const std::string g200 = gget.at("responses").at("200").value("description", "");
        CHECK(g200.find("unrepresented_pending_guards") != std::string::npos);
        CHECK(g200.find("unrepresented_pending_rule_ids") != std::string::npos);
        // The pending-evidence statement timeout is documented as NOT retryable on both routes, with
        // the metric that counts it; the ordinary degrade keeps its retryable text.
        for (const json* route : {&cget, &gget}) {
            const std::string r503 = route->at("responses").at("503").value("description", "");
            INFO(r503);
            CHECK(r503.find("NOT") != std::string::npos);
            CHECK(r503.find("retry_after_ms is null") != std::string::npos);
            CHECK(r503.find("guardian_census_device") != std::string::npos);
            CHECK(r503.find("statement_timeout") != std::string::npos);
            CHECK(route->value("description", "").find("ascending byte order") !=
                  std::string::npos);
        }
    }
}

// UP-14 server PR A5a: the stored per-agent ordering state. The key sets are pinned above; this
// pins each new property's type, nullability and bound, and that the description says the server
// orders a census verdict by the pair (the pre-B "not yet compared" wording is gone).
TEST_CASE("openapi_spec_json(): the per-agent ordering properties are typed, bounded and described",
          "[openapi][guardian][ordering][pair]") {
    for (const bool with_guides : {false, true}) {
        const json spec = json::parse(document_text(with_guides));
        INFO("form: " << form_name(with_guides));

        // Fleet rollup.
        const json& sget = spec["paths"].at("/guaranteed-state/status").at("get");
        const json sdata = resolve_ref(spec, sget.at("responses")
                                                 .at("200")
                                                 .at("content")
                                                 .at("application/json")
                                                 .at("schema")["properties"]
                                                 .at("data"));
        const json& sprops = sdata.at("properties");
        REQUIRE(sprops.contains("unordered_agents"));
        CHECK(sprops["unordered_agents"].value("type", "") == "integer");
        CHECK(sprops["unordered_agents"].value("minimum", -1) == 0);
        REQUIRE(sprops.contains("unordered_agent_ids"));
        const json& ids = sprops["unordered_agent_ids"];
        CHECK(ids.value("type", "") == "array");
        // The served literal is bound to the store's cap: a change to one without the other fails here.
        CHECK(ids.value("maxItems", std::size_t{0}) == yuzu::server::kUnorderedAgentIdCap);
        CHECK(ids.value("uniqueItems", false));
        REQUIRE(ids.contains("items"));
        CHECK(ids["items"].value("type", "") == "string");
        const std::string sdesc = sget.value("description", "");
        CHECK(sdesc.find("unordered_agents") != std::string::npos);
        CHECK(sdesc.find("orders a census verdict by the emit-order pair") != std::string::npos);
        CHECK(sdesc.find("not yet compared") == std::string::npos); // the pre-B wording is gone

        // Per-device all-guards read.
        const json& gget = spec["paths"].at("/guaranteed-state/agents/{agent_id}/rules").at("get");
        const json gdata = resolve_ref(spec, gget.at("responses")
                                                 .at("200")
                                                 .at("content")
                                                 .at("application/json")
                                                 .at("schema")["properties"]
                                                 .at("data"));
        REQUIRE(gdata["properties"].contains("ordering"));
        const json ord = resolve_ref(spec, gdata["properties"]["ordering"]);
        CHECK(ord.value("nullable", false)); // null when the agent has no order row
        CHECK(ord.value("type", "") == "object");
        REQUIRE(ord.contains("properties"));
        const std::set<std::string> expect{"epoch",          "emit_seq_hwm",    "epoch_recv_ns",
                                           "retired_epoch",  "unpaired_recv_ns", "currently_unordered",
                                           "unpaired_events", "unpaired_held",   "pair_regressions",
                                           "pair_stragglers", "pair_recoveries", "pair_duplicates",
                                           "retired_events"};
        CHECK(key_set(ord["properties"]) == expect);
        REQUIRE(ord.contains("required"));
        CHECK(std::set<std::string>(ord["required"].begin(), ord["required"].end()) == expect);
        const json& p = ord["properties"];
        CHECK(p["currently_unordered"].value("type", "") == "boolean");
        for (const char* k : {"epoch", "emit_seq_hwm", "epoch_recv_ns", "retired_epoch",
                              "unpaired_recv_ns"}) {
            INFO("nullable column: " << k);
            CHECK(p[k].value("type", "") == "integer");
            CHECK(p[k].value("nullable", false));
        }
        for (const char* k : {"unpaired_events", "unpaired_held", "pair_regressions",
                              "pair_stragglers", "pair_recoveries", "pair_duplicates",
                              "retired_events"}) {
            INFO("counter: " << k);
            CHECK(p[k].value("type", "") == "integer");
            CHECK(p[k].value("minimum", -1) == 0);
            CHECK_FALSE(p[k].value("nullable", false));
        }
        const std::string gdesc = gget.value("description", "");
        CHECK(gdesc.find("ordering") != std::string::npos);
        CHECK(gdesc.find("classify each census-bearing first delivery") != std::string::npos);
        CHECK(gdesc.find("not yet compared") == std::string::npos); // the pre-B wording is gone
        CHECK(p["pair_duplicates"].value("description", "").find("Equal pairs refused") !=
              std::string::npos);
        const std::string g200 = gget.at("responses").at("200").value("description", "");
        CHECK(g200.find("ordering") != std::string::npos);
    }
}

TEST_CASE("openapi_spec_json(): the SettingsDataRetention schema matches the response builder",
          "[openapi][retention][echo]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& schema = spec.at("components").at("schemas").at("SettingsDataRetention");

    Config cfg;
    const json real = yuzu::server::settings_model::build_data_retention_settings(cfg);
    REQUIRE(real.contains("echo"));
    REQUIRE(real.contains("enforced"));
    REQUIRE(real["echo"].is_object());
    REQUIRE(real["echo"].contains("tick_seconds"));
    REQUIRE(real["echo"].contains("tiers"));
    REQUIRE_FALSE(real["echo"]["tiers"].empty());

    // The JSON type a value has, as the OpenAPI `type` keyword spells it.
    const auto type_of = [](const json& v) -> std::string {
        if (v.is_number_integer())
            return "integer";
        if (v.is_string())
            return "string";
        if (v.is_boolean())
            return "boolean";
        if (v.is_object())
            return "object";
        if (v.is_array())
            return "array";
        return "other";
    };

    // Every key the builder emits is declared; every key declared is emitted.
    const json& props = schema.at("properties");
    CHECK(schema.value("type", "") == type_of(real));
    CHECK_FALSE(schema.value("nullable", false));
    CHECK(keys_of(props) == keys_of(real));
    for (const char* k : {"response_retention_days", "audit_retention_days",
                          "guardian_event_retention_days"}) {
        CHECK(props.at(k).value("type", "") == type_of(real.at(k)));
        CHECK_FALSE(props.at(k).value("nullable", false));
    }

    // `required` is the builder's keys minus `echo`: a server older than this release omits `echo`,
    // and the manual tells clients to treat absent like null.
    auto expected_required = keys_of(real);
    expected_required.erase("echo");
    CHECK(set_of(schema.at("required")) == expected_required);

    // `enforced`: the same three keys, each a nullable integer, all required.
    // With the default (all null) `enforced` the builder emits no integer, so the type is read
    // from a second build whose three windows are set.
    const json& enforced = props.at("enforced");
    const json real_set = yuzu::server::settings_model::build_data_retention_settings(
        cfg, yuzu::server::settings_model::RetentionEnforced{1, 2, 3});
    REQUIRE(real_set.contains("enforced"));
    CHECK(enforced.value("type", "") == type_of(real["enforced"]));
    CHECK_FALSE(enforced.value("nullable", false));
    CHECK(keys_of(enforced.at("properties")) == keys_of(real["enforced"]));
    CHECK(set_of(enforced.at("required")) == keys_of(real["enforced"]));
    for (const auto& k : keys_of(real["enforced"])) {
        INFO("enforced key: " << k);
        CHECK(real["enforced"].at(k).is_null());
        CHECK(enforced.at("properties").at(k).value("type", "") ==
              type_of(real_set["enforced"].at(k)));
        CHECK(enforced.at("properties").at(k).value("nullable", false));
    }

    const json& echo = props.at("echo");
    CHECK(echo.value("type", "") == type_of(real["echo"]));
    CHECK(echo.value("nullable", false));
    CHECK(keys_of(echo.at("properties")) == keys_of(real["echo"]));
    CHECK(set_of(echo.at("required")) == keys_of(real["echo"]));
    CHECK(echo.at("properties").at("tick_seconds").value("type", "") ==
          type_of(real["echo"]["tick_seconds"]));
    CHECK_FALSE(echo.at("properties").at("tick_seconds").value("nullable", false));
    // The byte budget is published once at the echo level, as the agent's default.
    REQUIRE(real["echo"].contains("db_budget_bytes"));
    CHECK(echo.at("properties").at("db_budget_bytes").value("type", "") ==
          type_of(real["echo"]["db_budget_bytes"]));
    CHECK_FALSE(echo.at("properties").at("db_budget_bytes").value("nullable", false));

    // Every real tier: the declared keys, the declared types, and a null depth exactly on rows
    // tiers (so `nullable` is needed and is not decoration).
    const json& tiers = echo.at("properties").at("tiers");
    const json& item = tiers.at("items");
    CHECK(tiers.value("type", "") == type_of(real["echo"]["tiers"]));
    CHECK(item.value("type", "") == type_of(real["echo"]["tiers"][0]));
    CHECK_FALSE(tiers.value("nullable", false));
    CHECK_FALSE(item.value("nullable", false));
    // `tier` and `limit_kind` are open vocabularies: a closed `enum` would make a generated
    // client reject a new value the manual says it must tolerate.
    const json& tier_prop = item.at("properties").at("tier");
    CHECK_FALSE(tier_prop.contains("enum"));
    CHECK_FALSE(item.at("properties").at("limit_kind").contains("enum"));
    CHECK(keys_of(item.at("properties")) == keys_of(real["echo"]["tiers"][0]));
    CHECK(set_of(item.at("required")) == keys_of(real["echo"]["tiers"][0]));
    bool saw_rows = false;
    bool saw_seconds = false;
    for (const auto& tier : real["echo"]["tiers"]) {
        INFO("tier: " << tier.dump());
        CHECK(keys_of(tier) == keys_of(item.at("properties")));
        // The `tier` description lists every tier name the table really uses.
        CHECK(tier_prop.value("description", "").find(tier.at("tier").get<std::string>()) !=
              std::string::npos);
        for (auto it = tier.begin(); it != tier.end(); ++it) {
            if (it.key() == "guaranteed_depth_seconds")
                continue;
            INFO("key: " << it.key());
            CHECK(item.at("properties").at(it.key()).value("type", "") == type_of(it.value()));
            CHECK_FALSE(item.at("properties").at(it.key()).value("nullable", false));
        }
        const std::string kind = tier.at("limit_kind").get<std::string>();
        if (kind == "rows") {
            saw_rows = true;
            CHECK(tier.at("guaranteed_depth_seconds").is_null());
        } else {
            saw_seconds = true;
            CHECK(tier.at("guaranteed_depth_seconds").is_number_integer());
        }
    }
    CHECK(saw_rows);
    CHECK(saw_seconds);
    // Every row says whether the byte budget can shorten it.
    const json& budget_dep = item.at("properties").at("budget_dependent");
    CHECK(budget_dep.value("type", "") == "boolean");
    CHECK_FALSE(budget_dep.value("nullable", false));
    const json& depth = item.at("properties").at("guaranteed_depth_seconds");
    CHECK(depth.value("type", "") == "integer");
    CHECK(depth.value("nullable", false));

    // The builder's `echo: null` branch (no table available) is the case `nullable` exists for.
    const json no_table =
        yuzu::server::settings_model::build_data_retention_settings(cfg, {}, nullptr);
    REQUIRE(no_table.contains("echo"));
    CHECK(no_table["echo"].is_null());
}

TEST_CASE("openapi_spec_json(): the data-retention operation documents the Echo tiers",
          "[openapi][retention][echo]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec.contains("paths"));
    REQUIRE(spec["paths"].contains("/settings/data-retention"));
    const auto& get_op = spec["paths"]["/settings/data-retention"]["get"];

    const std::string description = get_op.value("description", "");
    for (const char* needle :
         {"tick_seconds", "guaranteed_depth_seconds", "not per-device readings",
          "paused or errored source is never pruned", "outlive their limit",
          "per-pass delete cap", "catch-up window", "not on coverage",
          "null for rows tiers", "tolerate unknown"})
        CHECK(description.find(needle) != std::string::npos);

    const std::string ok = get_op["responses"]["200"].value("description", "");
    CHECK(ok.find("echo: {tick_seconds, tiers") != std::string::npos);
}

TEST_CASE("openapi_spec_json(): the ResultSet schema declares what result_set_json emits",
          "[openapi][result_set][agents_failed]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& schema = spec.at("components").at("schemas").at("ResultSet");
    const json real = yuzu::server::result_set_json(yuzu::server::ResultSet{});

    std::set<std::string> emitted;
    for (auto it = real.begin(); it != real.end(); ++it)
        emitted.insert(it.key());
    std::set<std::string> declared;
    for (auto it = schema.at("properties").begin(); it != schema.at("properties").end(); ++it)
        declared.insert(it.key());
    std::set<std::string> required;
    for (const auto& k : schema.at("required"))
        required.insert(k.get<std::string>());
    CHECK(declared == emitted);
    CHECK(required == emitted);

    // The failure signal: a count and a flag derived from it.
    CHECK(schema.at("properties").at("agents_failed").value("type", "") == "integer");
    CHECK(schema.at("properties").at("partial").value("type", "") == "boolean");
    CHECK(real.at("agents_failed").get<long long>() == 0);
    CHECK_FALSE(real.at("partial").get<bool>());
    yuzu::server::ResultSet failed;
    failed.agents_failed = 2;
    const json partial = yuzu::server::result_set_json(failed);
    CHECK(partial.at("agents_failed").get<long long>() == 2);
    CHECK(partial.at("partial").get<bool>());
}

TEST_CASE("result_set_json: partial reads both counters and agents_unanswered is emitted",
          "[result_set][agents_unanswered]") {
    using yuzu::server::result_set_json;
    using yuzu::server::ResultSet;

    SECTION("complete: both counters zero") {
        const json j = result_set_json(ResultSet{});
        CHECK(j.at("agents_failed").get<long long>() == 0);
        CHECK(j.at("agents_unanswered").get<long long>() == 0);
        CHECK_FALSE(j.at("partial").get<bool>());
    }
    SECTION("failed only") {
        ResultSet r;
        r.agents_failed = 2;
        const json j = result_set_json(r);
        CHECK(j.at("agents_failed").get<long long>() == 2);
        CHECK(j.at("agents_unanswered").get<long long>() == 0);
        CHECK(j.at("partial").get<bool>());
    }
    SECTION("unanswered only") {
        ResultSet r;
        r.agents_unanswered = 3;
        const json j = result_set_json(r);
        CHECK(j.at("agents_failed").get<long long>() == 0);
        CHECK(j.at("agents_unanswered").get<long long>() == 3);
        CHECK(j.at("partial").get<bool>());
    }
    SECTION("both") {
        ResultSet r;
        r.agents_failed = 1;
        r.agents_unanswered = 1;
        CHECK(result_set_json(r).at("partial").get<bool>());
    }
}

TEST_CASE("openapi_spec_json(): the re-eval and from-echo-query routes document the stale-source refusal",
          "[openapi][result_set][stale_source]") {
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    for (const char* path : {"/result-sets/{id}/re-eval", "/result-sets/from-echo-query"}) {
        INFO(path);
        const json& bad = spec.at("paths").at(path).at("post").at("responses").at("400");
        CHECK(bad.at("description").get<std::string>().find("RESULT_SET_REEVAL_STALE_SOURCE") !=
              std::string::npos);
    }
}

TEST_CASE("openapi documents: the response status set of the hand-checked operations matches "
          "what their handlers return",
          "[openapi][structure][responses]") {
    // Pins WHICH statuses the document declares per route, not their wording. Each expected set
    // below was written from the handler (symbol and file named per row), not from the document.
    //
    struct Row {
        const char* path;
        const char* method;
        std::set<std::string> statuses;
    };
    const std::vector<Row> rows = {
        // HardwareRoutes sink.Post("/api/v1/inventory/removals/epoch-bump") (hardware_routes.cpp): 200
        // (also with audit_persisted false); 400 (invalid JSON, not an object, unknown field,
        // acknowledgement missing or not true); 401 (auth_fn, step-up); 403 (administrator decision,
        // cross-site cookie write); 411 (a body with no declared length, refused pre-routing because the
        // table row requires a measurable body); 413 (a body over 1 KiB, `eb::kBodyMaxBytes`, which the
        // handler publishes itself); 503 (decision cannot be confirmed, epoch unreadable, attempted
        // audit row, store failure).
        {"/inventory/removals/epoch-bump", "post", {"200", "400", "401", "403", "411", "413", "503"}},
        // FileSearchJob routes (file_search_job_routes.cpp, sink.Post("/api/v1/file-search/jobs")):
        // 202 (started, joined, pending_approval); 400 (a body the parse refuses, or a refusal of the
        // runner's shape and targets checks); 401 (auth_fn, a changed principal); 403 (service-scoped
        // token, engine session, Execution:Execute, a cross-site cookie write, FileRetrieval:Read, an
        // approval that cannot be used); 411 and 413 (the pre-routing body cap of a class that requires a
        // measurable body); 415 (a Content-Encoding the same stage refuses); 429 (the per-account bound
        // on pending approvals); 500 (the approval could not be created, an unknown token); 503 (a
        // store, the audit log, the approval queue).
        {"/file-search/jobs", "post", {"202", "400", "401", "403", "411", "413", "415", "429", "500", "503"}},
        // sink.Get(.../jobs/([A-Za-z0-9_-]{1,128})): 200; 401; 403; 404 (an unknown id and a foreign id,
        // one answer); 411, 413 and 415 (the pre-routing stage answers a GET that frames a body, or
        // carries a Content-Encoding, under the same class); 500 (an unknown token); 503 (a store
        // fault, never zero counts). A GET has no 400 and no 429.
        {"/file-search/jobs/{id}", "get", {"200", "401", "403", "404", "411", "413", "415", "500", "503"}},
        // sink.Post(.../jobs/([A-Za-z0-9_-]{1,128})/cancel): 200 (changed or not); 401; 403; 404; 411
        // (a POST with no Content-Length), 413 and 415 (the same stage); 500 (an unknown token); 503.
        {"/file-search/jobs/{id}/cancel", "post", {"200", "401", "403", "404", "411", "413", "415", "500", "503"}},
        // sink.Get(.../jobs/([A-Za-z0-9_-]{1,128})/results): as the status route, plus 400 (a limit
        // outside 1..1000, a malformed cursor, an unknown or repeated query parameter); 403 also covers
        // a missing Response:Read; 503 also covers an audit row that is not stored (nothing is served).
        {"/file-search/jobs/{id}/results", "get", {"200", "400", "401", "403", "404", "411", "413", "415", "500", "503"}},
        // register_routes(): sink.Post("/api/v1/quarantine"): 201; 400 (body, whitelist, dispatch
        // check cannot classify); 401 (auth_fn); 403 (scoped gate, dispatch check); 500 (gate or
        // authorizer not wired); 503 (store not open, store fault, attempt audit unavailable).
        {"/quarantine", "post", {"201", "400", "401", "403", "500", "503"}},
        // register_routes(): sink.Delete(R"(/api/v1/quarantine/(.+))"): 200 (the device confirmed
        // the release, or a forced end); 202 (the release is sent and unconfirmed: the record
        // reads releasing); the same refusals.
        {"/quarantine/{agent_id}", "delete", {"200", "202", "400", "401", "403", "500", "503"}},
        // register_routes(): sink.Delete(R"(/api/v1/engine-principals/([^/]+))"): 200; 401 and
        // 403 (step-up, perm_fn, engine session); 404 (no such principal); 503 (six causes). It
        // has no input-validation 400.
        {"/engine-principals/{id}", "delete", {"200", "401", "403", "404", "503"}},
        // register_routes(): the .../credentials/rotate handler: 200; 400 (body, overlap_secs,
        // engine_store_error_status ClientValidation); 401; 403; 409 (conflict class); 503.
        {"/engine-principals/{id}/credentials/rotate", "post", {"200", "400", "401", "403", "409", "503"}},
        // register_routes(): the .../credentials/confirm handler: 200; 400 (token_id or secret
        // missing, validation class); 401; 403 (also a wrong secret); 409; 503.
        {"/engine-principals/{id}/credentials/confirm", "post", {"200", "400", "401", "403", "409", "503"}},
        // AuthRoutes elevate handler (auth_routes.cpp, sink.Post("/api/v1/elevate")): 200; 400
        // (justification, duration); 401 (session, dead window, step-up); 403 (eligibility,
        // identity source, amr, MFA); 500 (grant audit unrecordable); 503 (auth store).
        {"/elevate", "post", {"200", "400", "401", "403", "500", "503"}},
        // register_routes(): sink.Delete("/api/v1/sessions"): 200; 400 (username missing or
        // malformed); 401 (step-up); 403 (perm_fn); 500 (empty session username); 503
        // (session_revoke_fn not wired).
        {"/sessions", "delete", {"200", "400", "401", "403", "500", "503"}},
        // register_routes(): sink.Delete("/api/v1/sessions/me"): 200; 403 (MCP-tier or
        // service-scoped token); 401 (auth_fn, unauthenticated); 500 (empty session username);
        // 503 (session_revoke_fn not wired).
        {"/sessions/me", "delete", {"200", "401", "403", "500", "503"}},
        // file_retrieval_routes.cpp register_mint(): 201; 400 (invalid JSON body, ttl_secs,
        // expected_sha256, and a MintError that is not kUnavailable); 401 (auth_fn); 403
        // (require_permission UploadGrant:Write); 503 (store or entropy).
        {"/upload-grants", "post", {"201", "400", "401", "403", "503"}},
        // SettingsRoutes sink.Get("/api/v2/agent/plugin-policy") (settings_routes.cpp): 200; 401
        // and 403 (perm_fn_ PluginSigning:Read); 500 (bundle on disk unreadable); 503 (audit
        // unavailable, runtime config store unavailable, bundle changed while serving).
        {"/v2/agent/plugin-policy", "get", {"200", "401", "403", "500", "503"}},
        // plugin_config_routes.cpp, sink.Put(.../([^/]+)/([^/]+)): 200; 400 (JSON body, missing
        // value, parse_plugin_key, value and actor grammar); 413 (parse_json_object_body over
        // kMaxBodyBytes); 500 (set_config WriteFailed); 503 (store not open, Unavailable, attempt
        // audit unavailable). 401 (auth_fn) and 403 (perm_fn) are the auth layer, which the
        // plugin-config rows leave undeclared.
        {"/plugin-config/{plugin}/{key}", "put", {"200", "400", "413", "500", "503"}},
        // plugin_config_routes.cpp, sink.Put(.../([^/]+)/([^/]+)/secret): the same shape as the
        // plain PUT; 503 also covers SecretUnavailable (encrypt failed).
        {"/plugin-config/{plugin}/{key}/secret", "put", {"200", "400", "413", "500", "503"}},
        // plugin_config_routes.cpp, sink.Delete(.../([^/]+)/([^/]+)): 200; 400 (the existence
        // pre-check get_config answers InvalidInput for a bad plugin/key); 404 (pre-check
        // NotFound, or a concurrent delete); 500 (delete_config WriteFailed); 503 (store not
        // open, Unavailable, attempt audit unavailable). 403 (perm_fn) is left undeclared.
        {"/plugin-config/{plugin}/{key}", "delete", {"200", "400", "404", "500", "503"}},
        // plugin_config_routes.cpp, sink.Delete(.../([^/]+)/([^/]+)/secret): 200; 400
        // (parse_plugin_key); 404 (delete_secret NotFound, after the attempted audit row); 500
        // (delete_secret WriteFailed); 503 (store not open, Unavailable, attempt audit
        // unavailable). 403 (perm_fn) is left undeclared.
        {"/plugin-config/{plugin}/{key}/secret", "delete", {"200", "400", "404", "500", "503"}},
        // file_retrieval_routes.cpp register_chunk(): 200; 400 (Content-Range, body length, and
        // the TLS gate, require_tls kTlsRequired); 401 (session_unknown); 409
        // (offset_mismatch, session_terminal); 410 (expired); 413 (chunk_too_large,
        // size_exceeded); 500 (open or write failed); 503 (store null or unavailable,
        // advance_offset error).
        {"/uploads/{upload_id}/chunk",
         "put",
         {"200", "400", "401", "409", "410", "413", "500", "503"}},
        // plugin_config_routes.cpp, sink.Get("/api/v1/plugin-config"): 200; 400 (list_config
        // InvalidInput for a plugin filter that is not a valid identifier); 403 (list_read_fn
        // admitted a management-group-confined grant, refused by design, so it is declared); 503
        // (list_read_fn unwired or degraded, store not open, Unavailable). A 401 from the gate is
        // left undeclared.
        {"/plugin-config", "get", {"200", "400", "403", "503"}},
        // plugin_config_routes.cpp, sink.Get(.../([^/]+)/kill-switch): 200; 400 (get_kill_switch
        // InvalidInput, and a present-but-empty os); 503 (store not open, Unavailable). A missing
        // row reads as enabled=true, so there is no 404. 401 and 403 (perm_fn) are left
        // undeclared.
        {"/plugin-config/{plugin}/kill-switch", "get", {"200", "400", "503"}},
        // plugin_config_routes.cpp, sink.Put(.../([^/]+)/kill-switch): 200; 400 (JSON body,
        // enabled, reason, scope and actor grammar); 413 (parse_json_object_body over
        // kMaxBodyBytes); 500 (set_kill_switch WriteFailed); 503 (store not open, Unavailable,
        // attempt audit unavailable). 401 and 403 are left undeclared.
        {"/plugin-config/{plugin}/kill-switch", "put", {"200", "400", "413", "500", "503"}},
        // file_retrieval_routes.cpp register_status(): 200 (open or terminal session); 400 (TLS
        // gate); 401 (session_unknown); 410 (expired); 503 (store null or unavailable). A
        // terminal session answers 200, so there is no 409.
        {"/uploads/{upload_id}", "get", {"200", "400", "401", "410", "503"}},
        // file_retrieval_routes.cpp register_cancel(): 204; 400 (TLS gate); 401; 409
        // (session_terminal, including a lost cancel race); 410 (expired); 503 (store null or
        // unavailable, cancel_session error).
        {"/uploads/{upload_id}", "delete", {"204", "400", "401", "409", "410", "503"}},
        // file_retrieval_routes.cpp register_commit(): 200; 400 (TLS gate, sha256 missing); 401;
        // 409 (session_terminal); 410 (expired); 422 (hash_mismatch); 500 (blob cannot be read
        // back to verify); 503 (store null or unavailable, cancel_session or commit_session
        // error).
        {"/uploads/{upload_id}/commit",
         "post",
         {"200", "400", "401", "409", "410", "422", "500", "503"}},
        // register_routes(): sink.Put("/api/v1/dex/score-policy") through score_policy_write:
        // 200; 400 (apply_dex_score_policy Invalid, IfMatchMalformed); 401 (authenticate_for_
        // session_audit); 403 (perm_fn, cross-site cookie write); 409 (Stale); 428
        // (IfMatchMissing); 503 (WriterBusy, StoreUnavailable, OutcomeUnknown,
        // AuditUnavailable). 411, 413 and 415 come from the pre-routing cap (kBodyCapTable,
        // dex_score_policy: 320 KiB, requires_measurable, any method): 411 for a request that
        // cannot be sized in advance, 413 over the cap, 415 for a Content-Encoding other than
        // identity (evaluate_body_cap answers it first, on every class). 429 comes from two
        // pre-routing gates with no per-path exemption, so it is server-wide: the per-source-IP
        // rate limiter (api_rate_limiter_, write_rate_limited_response) and, for an engine
        // principal, the per-principal quota gate (apply_engine_quota_gate in server.cpp's
        // pre-routing handler).
        {"/dex/score-policy",
         "put",
         {"200", "400", "401", "403", "409", "411", "413", "415", "428", "429", "503"}},
        // sink.Delete("/api/v1/dex/score-policy"): the same handler and gates; the body is
        // ignored, but the any-method cap row still applies, so 411, 413 and 415 are reachable,
        // and the quota gate is the same.
        {"/dex/score-policy",
         "delete",
         {"200", "400", "401", "403", "409", "411", "413", "415", "428", "429", "503"}},
        // config_routes.cpp, sink.Get("/api/v1/config"): 200; 401 and 403 (perm_fn, which also
        // refuses a service-scoped token); 503 (build_config_view ViewFault).
        {"/config", "get", {"200", "401", "403", "503"}},
        // config_routes.cpp handle_put(v1): 200; 400 (RouteOwned key, body depth, JSON, missing
        // or non-scalar value, validate_value, unknown key, a Rejected write); 401 (perm_fn,
        // auth_fn, step-up challenge); 403 (perm_fn including the service-scoped refusal,
        // cross-site write, write_refusal Denied, step-up SAML or engine); 413 (kBodyCapTable
        // "config", 16 KiB; requires_measurable is off, so there is no 411); 503 (store not
        // ready, StoreFault, attempted audit row, step-up store).
        {"/config/{key}", "put", {"200", "400", "401", "403", "413", "503"}},
    };
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        for (const auto& row : rows) {
            INFO(row.method << " " << row.path);
            // CHECK, not REQUIRE: a missing route must report itself and let the remaining rows
            // and the second document form still run.
            const bool has_path = spec.at("paths").contains(row.path);
            CHECK(has_path);
            if (!has_path)
                continue;
            const bool has_method = spec.at("paths").at(row.path).contains(row.method);
            CHECK(has_method);
            if (!has_method)
                continue;
            const json* responses = find_at(spec, {"paths", row.path, row.method, "responses"});
            CHECK(responses != nullptr);
            if (responses == nullptr)
                continue;
            CHECK(responses->is_object());
            if (!responses->is_object())
                continue;
            std::set<std::string> declared;
            for (const auto& [code, response] : responses->items())
                declared.insert(code);
            CHECK(declared == row.statuses);
        }
    }
}

TEST_CASE("openapi documents: the /config and /dex/score-policy error responses are typed and the "
          "audit header is declared where the handler sets it",
          "[openapi][structure][responses]") {
    const std::string kEnvelope = "#/components/schemas/A4ErrorEnvelope";
    struct Op {
        const char* path;
        const char* method;
    };
    const std::vector<Op> ops = {{"/config", "get"},
                                 {"/config/{key}", "put"},
                                 {"/dex/score-policy", "get"},
                                 {"/dex/score-policy", "put"},
                                 {"/dex/score-policy", "delete"}};
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        for (const auto& o : ops) {
            INFO(o.method << " " << o.path);
            const json* responses = find_at(spec, {"paths", o.path, o.method, "responses"});
            REQUIRE(responses != nullptr);
            for (const auto& [code, response] : responses->items()) {
                INFO("status " << code);
                if (code[0] != '4' && code[0] != '5')
                    continue;
                const json* ref = find_at(response, {"content", "application/json", "schema", "$ref"});
                REQUIRE(ref != nullptr);
                CHECK(*ref == kEnvelope);
            }
        }
        // config_routes.cpp handle_put: emit_behavioral_audit sets Sec-Audit-Failed on the
        // attempted row (the 503) and on the outcome row (the 200, with audit_persisted false).
        for (const char* code : {"200", "503"}) {
            INFO("PUT /config/{key} " << code);
            const json* header = find_at(spec, {"paths", "/config/{key}", "put", "responses", code,
                                                "headers", "Sec-Audit-Failed", "schema", "enum"});
            REQUIRE(header != nullptr);
            CHECK(*header == json::array({"true"}));
        }
        // handle_put refuses a service-scoped token on every key: the description says so, not
        // only under the administrator-only keys.
        const json* desc = find_at(spec, {"paths", "/config/{key}", "put", "description"});
        REQUIRE(desc != nullptr);
        CHECK(desc->get<std::string>().find("refused with a 403 on every key") != std::string::npos);
        // The step-up wording: mfa_step_up_required is false on the SAML and engine 403s, and the
        // envelope description says every step-up refusal carries a remediation bar two defensive
        // fault paths.
        CHECK(desc->get<std::string>().find(
                  "adds mfa_step_up_required to meta (false on the 403)") != std::string::npos);
        const json* envelope_desc =
            find_at(spec, {"components", "schemas", "A4ErrorEnvelope", "description"});
        REQUIRE(envelope_desc != nullptr);
        CHECK(envelope_desc->get<std::string>().find("with a remediation, but never "
                                                     "retry_after_ms (two defensive fault paths "
                                                     "differ") != std::string::npos);

        // The score-policy PUT and DELETE word the retry rule, the audit refusal (5000), the busy
        // writer (2000) and the replay of an applied write in their own responses; the behaviour
        // is pinned at the writer and route level, and these phrases pin that the served text
        // keeps saying it, each in the response that carries it.
        const auto response_text = [&](const char* method, const char* code) {
            const json* d = find_at(spec, {"paths", "/dex/score-policy", method, "responses", code,
                                           "description"});
            REQUIRE(d != nullptr);
            return d->get<std::string>();
        };
        for (const char* method : {"put", "delete"}) {
            INFO("score-policy " << method << " response wording");
            CHECK(response_text(method, "409")
                      .find("is answered here too, unless the stored policy is again at the "
                            "revision you sent") != std::string::npos);
            CHECK(response_text(method, "415").find("Content-Encoding other than identity") !=
                  std::string::npos);
            CHECK(response_text(method, "429").find("Server-wide, not specific to this route") !=
                  std::string::npos);
            CHECK(response_text(method, "429").find("per-principal quota") != std::string::npos);
            CHECK(response_text(method, "429").find("refused before routing, so nothing was "
                                                    "changed") != std::string::npos);
            CHECK(response_text(method, "429").find("a suggested wait before retrying") !=
                  std::string::npos);
            const json* retry_after = find_at(spec, {"paths", "/dex/score-policy", method,
                                                     "responses", "429", "headers", "Retry-After",
                                                     "schema", "type"});
            REQUIRE(retry_after != nullptr);
            CHECK(*retry_after == "integer");
            const std::string r503 = response_text(method, "503");
            CHECK(r503.find("another score policy write in this process is still running "
                            "(retry_after_ms 2000)") != std::string::npos);
            CHECK(r503.find("the audit store refused the row so nothing was changed "
                            "(retry_after_ms 5000, Sec-Audit-Failed: true)") != std::string::npos);
            CHECK(r503.find("retry with the old If-Match answers 409") != std::string::npos);
        }
        // The writer's audit hook sets Sec-Audit-Failed on the 200 (outcome row missing) and the
        // 503 (attempted row refused) of the PUT and the DELETE; the read declares none.
        for (const char* method : {"put", "delete"}) {
            for (const char* code : {"200", "503"}) {
                INFO("score-policy " << method << " " << code << " header");
                const json* header = find_at(spec, {"paths", "/dex/score-policy", method,
                                                    "responses", code, "headers",
                                                    "Sec-Audit-Failed", "schema", "enum"});
                REQUIRE(header != nullptr);
                CHECK(*header == json::array({"true"}));
            }
        }
        // The read declares its ETag header and no Sec-Audit-Failed (it writes no audit row).
        REQUIRE(find_at(spec, {"paths", "/dex/score-policy", "get", "responses", "200", "headers",
                               "ETag"}) != nullptr);
        CHECK(find_at(spec, {"paths", "/dex/score-policy", "get", "responses", "200", "headers",
                             "Sec-Audit-Failed"}) == nullptr);
        // The denied row is best effort: said once, in the PUT description.
        const json* put_desc = find_at(spec, {"paths", "/dex/score-policy", "put", "description"});
        REQUIRE(put_desc != nullptr);
        CHECK(put_desc->get<std::string>().find("so a denied row is best effort") !=
              std::string::npos);
    }
}

TEST_CASE("openapi_spec_json(): DevicesListRow carries a nullable guardian_backend pinned to the token table",
          "[openapi][devices][guardian_backend]") {
    // #2240. OpenAPI 3.0.3 has no `type: [string, null]`: a nullable enum needs BOTH
    // `nullable: true` and `null` among the enum values. The enum is compared against the
    // server's own closed token table, so a fifth token is a red test here, not a client that
    // silently rejects it.
    json spec = json::parse(yuzu::server::openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto& row = spec["components"]["schemas"]["DevicesListRow"];
    REQUIRE(row["properties"].contains("guardian_backend"));
    const auto& prop = row["properties"]["guardian_backend"];
    CHECK(prop["type"] == "string");
    CHECK(prop["nullable"] == true);

    json expected = json::array();
    for (const char* t : yuzu::server::detail::kGuardianBackendTokens)
        expected.push_back(t);
    expected.push_back(nullptr);
    CHECK(prop["enum"] == expected);

    // The key is always present in the response, so it is a required property.
    bool required = false;
    for (const auto& r : row["required"])
        required = required || r == "guardian_backend";
    CHECK(required);

    // The detail schema inherits the row via allOf, so it carries the field too.
    CHECK(spec["components"]["schemas"]["DevicesDetail"].dump().find("DevicesListRow") !=
          std::string::npos);

    // The prose that used to say "5 fields" must not.
    const auto desc = spec["paths"]["/devices"]["get"]["description"].get<std::string>();
    CHECK(desc.find("5 fields") == std::string::npos);
    CHECK(desc.find("guardian_backend") != std::string::npos);
}

TEST_CASE("openapi documents: the plugin-config success responses reference the {data, meta} "
          "envelope schemas the handlers return",
          "[openapi][structure][responses]") {
    // plugin_config_routes.cpp answers GET/PUT of a value as {data: <entry>, meta}, the secret
    // PUT as {data: <metadata>, meta}, GET/PUT of a kill switch as {data: <switch>, meta}, and
    // both DELETEs as {deleted: true, meta} (no data wrapper). Each row names the operation, the
    // schema its 200 must reference, and that schema's required members. The schema's property
    // keys must equal its required members exactly, on purpose: a new optional top-level member is
    // an envelope change a client should be told about, so it has to update this table. The 200
    // description must also state the envelope, because a generated client reads that text.
    struct Row {
        const char* path;
        const char* method;
        const char* schema;
        std::set<std::string> required;
    };
    const std::vector<Row> rows = {
        {"/plugin-config/{plugin}/{key}", "get", "PluginConfigEntryResponse", {"data", "meta"}},
        {"/plugin-config/{plugin}/{key}", "put", "PluginConfigEntryResponse", {"data", "meta"}},
        {"/plugin-config/{plugin}/{key}/secret", "put", "PluginConfigSecretMetaResponse",
         {"data", "meta"}},
        {"/plugin-config/{plugin}/{key}", "delete", "PluginConfigDeleteResponse",
         {"deleted", "meta"}},
        {"/plugin-config/{plugin}/{key}/secret", "delete", "PluginConfigDeleteResponse",
         {"deleted", "meta"}},
        {"/plugin-config/{plugin}/kill-switch", "get", "PluginConfigKillSwitchResponse",
         {"data", "meta"}},
        {"/plugin-config/{plugin}/kill-switch", "put", "PluginConfigKillSwitchResponse",
         {"data", "meta"}},
    };
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        for (const auto& row : rows) {
            INFO(row.method << " " << row.path);
            const json* ok = find_at(spec, {"paths", row.path, row.method, "responses", "200"});
            CHECK(ok != nullptr);
            if (ok == nullptr)
                continue;
            const json* ref_node = find_at(*ok, {"content", "application/json", "schema", "$ref"});
            CHECK((ref_node != nullptr && ref_node->is_string()));
            if (ref_node != nullptr && ref_node->is_string())
                CHECK(ref_node->get<std::string>() ==
                      std::string("#/components/schemas/") + row.schema);
            const json* description = find_at(*ok, {"description"});
            CHECK((description != nullptr && description->is_string()));
            if (description != nullptr && description->is_string())
                CHECK(description->get<std::string>().find("meta: {api_version}") !=
                      std::string::npos);
            const json* required = find_at(spec, {"components", "schemas", row.schema, "required"});
            const json* properties =
                find_at(spec, {"components", "schemas", row.schema, "properties"});
            CHECK((required != nullptr && required->is_array()));
            CHECK((properties != nullptr && properties->is_object()));
            if (required != nullptr && required->is_array())
                CHECK(set_of(*required) == row.required);
            if (properties != nullptr && properties->is_object())
                CHECK(keys_of(*properties) == row.required);
        }
    }
}

// #6500 item 7: the value-level body checker (openapi_body_check.hpp) that the /config and
// /dex/score-policy route tests use is itself pinned here, on hand-made bodies against the real
// served schemas, so a checker that quietly stopped catching a kind of disagreement fails here
// instead of turning those route tests into false greens.
TEST_CASE("openapi body checker: a conforming body passes and each kind of disagreement is caught",
          "[openapi][value]") {
    namespace oa = yuzu::test::openapi;
    const json spec = json::parse(openapi_spec_json());
    const json set_schema = oa::ok_response_schema(spec, "/config/{key}", "put");
    const json policy_schema = oa::ok_response_schema(spec, "/dex/score-policy", "get");
    REQUIRE(set_schema.is_object());
    REQUIRE(policy_schema.is_object());

    const json good_set = {{"data", {{"key", "log_level"}, {"value", "debug"}, {"applied", true},
                                     {"effect", "immediate"}}},
                           {"meta", {{"api_version", "v1"}}}};
    CHECK(oa::body_violations(spec, set_schema, good_set).empty());
    const auto mutated = [&](const std::function<void(json&)>& f) {
        json b = good_set;
        f(b);
        return oa::body_violations(spec, set_schema, b);
    };
    const auto mentions = [](const std::vector<std::string>& v, const std::string& needle) {
        return std::any_of(v.begin(), v.end(), [&](const std::string& m) {
            return m.find(needle) != std::string::npos;
        });
    };

    // A wrong JSON type: a string where a boolean is declared, a number where a string is.
    CHECK(mentions(mutated([](json& b) { b["data"]["applied"] = "true"; }), "$.data.applied"));
    CHECK(mentions(mutated([](json& b) { b["data"]["key"] = 7; }), "$.data.key"));
    // A required member missing.
    CHECK(mentions(mutated([](json& b) { b["data"].erase("effect"); }), "'effect' is missing"));
    CHECK(mentions(mutated([](json& b) { b.erase("meta"); }), "'meta' is missing"));
    // An undeclared member, in the data object and in the referenced meta.
    CHECK(mentions(mutated([](json& b) { b["data"]["extra"] = 1; }), "$.data.extra"));
    CHECK(mentions(mutated([](json& b) { b["meta"]["extra"] = 1; }), "$.meta.extra"));
    // A value outside the declared enum.
    CHECK(mentions(mutated([](json& b) { b["data"]["effect"] = "later"; }), "enum"));
    // A whole number is an integer; a fraction is not.
    json doc = {{"data", {{"document", {{"version", 1.5}}}, {"revision", "default"},
                          {"source", "default"}}},
                {"meta", {{"api_version", "v1"}}}};
    CHECK(mentions(oa::body_violations(spec, policy_schema, doc), "$.data.document.version"));
    doc["data"]["document"]["version"] = 1;
    CHECK(oa::body_violations(spec, policy_schema, doc).empty());
    // Recursion through allOf -> $ref -> array items: an override with an unknown key.
    doc["data"]["document"]["overrides"] = json::array({{{"image", "a.exe"}, {"bogus", 1}}});
    CHECK(mentions(oa::body_violations(spec, policy_schema, doc),
                   "$.data.document.overrides[0].bogus"));
    // The coverage helpers agree with the schema's own spelling.
    const auto declared = oa::declared_member_paths(spec, policy_schema);
    CHECK(declared.contains("$.data.document.overrides[].model.per_device_event_cap"));
    CHECK(declared.contains("$.data.dry_run"));
    CHECK(oa::seen_member_paths(doc).contains("$.data.document.overrides[].image"));
    // A schema keyword the checker does not model is reported, never skipped.
    CHECK(mentions(oa::body_violations(spec, json{{"not", json::object()}}, json::object()),
                   "not modelled"));
}

// The other direction of the check: a member every real body carries but the schema does not list
// as `required`. It is the only guard on a `required` entry dropped from the served text, so it is
// proven here to find a gap, to stay quiet when there is none, and to ignore a member some body
// lacks.
TEST_CASE("openapi body checker: always_present_not_required finds a required entry dropped from the schema",
          "[openapi][value]") {
    namespace oa = yuzu::test::openapi;
    const json spec = json::parse(openapi_spec_json());

    // Hand-made schema: `a` required, `b` declared but not.
    const json schema = {{"type", "object"},
                         {"required", json::array({"a"})},
                         {"properties", {{"a", {{"type", "string"}}}, {"b", {{"type", "string"}}}}}};
    const json both = {{"a", "x"}, {"b", "y"}};
    CHECK(oa::always_present_not_required(spec, schema, {both, both}, "$") ==
          std::set<std::string>{"b"});
    // A body without `b` shows it is optional: no gap.
    CHECK(oa::always_present_not_required(spec, schema, {both, json{{"a", "x"}}}, "$").empty());
    // Declaring it required closes the gap.
    json tightened = schema;
    tightened["required"] = json::array({"a", "b"});
    CHECK(oa::always_present_not_required(spec, tightened, {both}, "$").empty());
    // A path the schema does not declare is reported, not skipped.
    CHECK(oa::always_present_not_required(spec, schema, {both}, "$.nope") ==
          std::set<std::string>{"<path not declared: $.nope>"});

    // The real case the route tests rely on: dropping `required: [data, meta]` from the served
    // DexScorePolicyData is invisible to a conforming body and is found only here.
    const json policy_schema = oa::ok_response_schema(spec, "/dex/score-policy", "get");
    REQUIRE(policy_schema.is_object());
    const json real = {{"data", {{"document", json::object()}, {"revision", "default"},
                                 {"source", "default"}}},
                       {"meta", {{"api_version", "v1"}}}};
    CHECK(oa::always_present_not_required(spec, policy_schema, {real}, "$").empty());
    json dropped = spec;
    REQUIRE(dropped["components"]["schemas"]["DexScorePolicyData"].contains("required"));
    dropped["components"]["schemas"]["DexScorePolicyData"].erase("required");
    CHECK(oa::always_present_not_required(dropped, policy_schema, {real}, "$") ==
          std::set<std::string>{"data", "meta"});
}

// The other kinds of disagreement the value checker is trusted to catch, each on a hand-made
// schema so the test does not depend on what the served document happens to declare today.
TEST_CASE("openapi body checker: bounds, nullable, oneOf and additionalProperties are enforced",
          "[openapi][value]") {
    namespace oa = yuzu::test::openapi;
    const json spec = json::object();
    const auto bad = [&](const json& schema, const json& body) {
        return !oa::body_violations(spec, schema, body).empty();
    };

    const json bounded = {{"type", "integer"}, {"minimum", 1}, {"maximum", 3}};
    CHECK_FALSE(bad(bounded, 2));
    CHECK(bad(bounded, 0));
    CHECK(bad(bounded, 4));
    CHECK(bad(bounded, 2.5)); // a fraction is not an integer

    const json lengths = {{"type", "string"}, {"minLength", 2}, {"maxLength", 3}};
    CHECK_FALSE(bad(lengths, "ab"));
    CHECK(bad(lengths, "a"));
    CHECK(bad(lengths, "abcd"));

    const json items = {{"type", "array"}, {"minItems", 1}, {"maxItems", 2},
                        {"items", {{"type", "string"}}}};
    CHECK_FALSE(bad(items, json::array({"a"})));
    CHECK(bad(items, json::array()));
    CHECK(bad(items, json::array({"a", "b", "c"})));
    CHECK(bad(items, json::array({"a", 1}))); // an element of the wrong type

    const json plain = {{"type", "string"}};
    json nullable = plain;
    nullable["nullable"] = true;
    CHECK_FALSE(bad(nullable, json()));
    CHECK(bad(plain, json()));

    const json one_of = {{"oneOf", json::array({{{"type", "string"}}, {{"type", "integer"}}})}};
    CHECK_FALSE(bad(one_of, "x"));
    CHECK_FALSE(bad(one_of, 1));
    CHECK(bad(one_of, true));
    // Known limit: oneOf is checked as at-least-one, so a value matching two alternatives passes.
    // Flip this to CHECK when the checker enforces exactly one.
    const json overlapping = {{"oneOf", json::array({{{"type", "integer"}}, {{"type", "number"}}})}};
    CHECK_FALSE(bad(overlapping, 1));

    const json closed = {{"type", "object"}, {"properties", {{"a", {{"type", "string"}}}}}};
    CHECK_FALSE(bad(closed, json{{"a", "x"}}));
    CHECK(bad(closed, json{{"a", "x"}, {"b", 1}}));
    json open = closed;
    open["additionalProperties"] = true;
    CHECK_FALSE(bad(open, json{{"a", "x"}, {"b", 1}}));
    json typed_extra = closed;
    typed_extra["additionalProperties"] = {{"type", "integer"}};
    CHECK_FALSE(bad(typed_extra, json{{"a", "x"}, {"b", 1}}));
    CHECK(bad(typed_extra, json{{"a", "x"}, {"b", "no"}}));
}

// The score-policy request-size text is a hand copy of the body-cap row and of the policy limit.
// Pin it, so changing either without the served document fails here instead of leaving the
// integrator-facing figure wrong.
TEST_CASE("openapi documents: the score-policy request-size text matches the body-cap row and the policy limit",
          "[openapi][structure][responses]") {
    const json spec = json::parse(openapi_spec_json());
    const auto cap = resolve_body_cap("PUT", "/api/v1/dex/score-policy");
    CHECK(resolve_body_cap("DELETE", "/api/v1/dex/score-policy").max_body_bytes ==
          cap.max_body_bytes);
    // 411 is declared below only while an unmeasurable body is refused.
    REQUIRE(cap.requires_measurable);
    REQUIRE(cap.max_body_bytes % 1024 == 0);
    REQUIRE(kDexScorePolicyMaxBytes % 1024 == 0);
    const std::string cap_text = std::to_string(cap.max_body_bytes / 1024) + " KiB";
    const std::string limit_text = std::to_string(kDexScorePolicyMaxBytes / 1024) + " KiB";

    const auto response_text = [&](const char* method, const char* status) -> std::string {
        const json* node = find_at(spec, {"paths", "/dex/score-policy", method, "responses",
                                          status, "description"});
        return node != nullptr && node->is_string() ? node->get<std::string>() : std::string{};
    };

    const json* put_description = find_at(spec, {"paths", "/dex/score-policy", "put", "description"});
    REQUIRE((put_description != nullptr && put_description->is_string()));
    const std::string put = put_description->get<std::string>();
    CHECK(put.find("at most " + limit_text) != std::string::npos);
    CHECK(put.find("up to " + cap_text) != std::string::npos);
    for (const char* method : {"put", "delete"}) {
        INFO(method);
        CHECK(response_text(method, "413").find(cap_text) != std::string::npos);
        CHECK_FALSE(response_text(method, "411").empty());
    }

    // Every figure written as `N KiB` in the request-size texts must be one of the two limits, so a
    // stale figure in the PUT 400 text or in a 413 text fails here. A figure in another unit or
    // spelling (`1 MiB`, `320KiB`) is not seen.
    const json* put_400 =
        find_at(spec, {"paths", "/dex/score-policy", "put", "responses", "400", "description"});
    REQUIRE((put_400 != nullptr && put_400->is_string()));
    const std::set<std::string> allowed{limit_text, cap_text};
    const std::regex figure("[0-9]+ KiB");
    for (const std::string& text : {put, put_400->get<std::string>(), response_text("put", "413"),
                                    response_text("delete", "413")}) {
        INFO(text);
        for (std::sregex_iterator it(text.begin(), text.end(), figure), end; it != end; ++it)
            CHECK(allowed.contains(it->str()));
    }
}

// G01: `blocked` is a status of its own in the compliance schemas and the status table.
TEST_CASE("openapi_spec_json(): the compliance schemas and the status table declare blocked",
          "[openapi][compliance]") {
    using json = nlohmann::json;
    const json spec = json::parse(yuzu::server::openapi_spec_json());
    const auto& schemas = spec.at("components").at("schemas");

    for (const char* name : {"ComplianceSummaryCounts", "ComplianceFleetSummary"}) {
        INFO(name);
        const auto& schema = schemas.at(name);
        REQUIRE(schema.at("properties").contains("blocked"));
        CHECK(schema.at("properties").at("blocked").at("type") == "integer");
        bool required = false;
        for (const auto& r : schema.at("required"))
            required = required || r == "blocked";
        CHECK(required);
    }
    const auto status_text =
        schemas.at("CompliancePolicyAgentStatus").at("properties").at("status").at("description");
    CHECK(status_text.get<std::string>().find("blocked") != std::string::npos);

    // The "Status values" table is a guide, served in the with-guides document.
    const auto& with_guides = yuzu::server::openapi_spec_with_guides_json();
    CHECK(with_guides.find("[\"blocked\", \"Policy evaluation refused to dispatch") !=
          std::string::npos);
}

// The Baseline deploy and delete operations: the version token on the deploy answer, the query
// and header parameters, the result schemas' keys (against what the handlers write), and a 413
// that claims nothing about when the body is read.
TEST_CASE(
    "openapi documents: the Guardian Baseline deploy and delete operations match their handlers",
    "[openapi][structure][envelope][guardian_baseline][baseline_lifecycle]") {
    using json = nlohmann::json;
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        const json& paths = spec["paths"];
        const json& deploy =
            paths.at("/guaranteed-state/baselines/{baseline_id}/deploy").at("post");
        const json& del = paths.at("/guaranteed-state/baselines/{baseline_id}").at("delete");
        CHECK(deploy.at("operationId") == "postGuaranteedStateBaselinesByBaselineIdDeploy");
        CHECK(del.at("operationId") == "deleteGuaranteedStateBaselinesByBaselineId");

        // The deploy answer carries the token the deploy produced.
        CHECK(deploy.at("responses").at("200").at("headers").contains("ETag"));
        CHECK(deploy.at("responses").at("200").at("headers").contains("Sec-Audit-Failed"));
        CHECK(del.at("responses").at("200").at("headers").contains("Sec-Audit-Failed"));

        const auto param_names = [](const json& op) {
            std::set<std::string> out;
            for (const auto& prm : op.at("parameters"))
                out.insert(prm.at("in").get<std::string>() + ":" +
                           prm.at("name").get<std::string>());
            return out;
        };
        CHECK(param_names(deploy) == std::set<std::string>{"path:baseline_id", "header:If-Match"});
        CHECK(param_names(del) == std::set<std::string>{"path:baseline_id", "header:If-Match",
                                                        "query:acknowledge_empty_rule_set"});
        // The acknowledgement is a body field on the deploy and a query parameter on the DELETE,
        // which takes no body.
        CHECK(deploy.at("requestBody").at("required") == false);
        CHECK(key_set(deploy.at("requestBody")
                          .at("content")
                          .at("application/json")
                          .at("schema")
                          .at("properties")) ==
              std::set<std::string>{"acknowledge_empty_rule_set"});
        CHECK_FALSE(del.contains("requestBody"));

        // Every status the handlers answer is declared, and none claims the cap acts before the
        // body is read.
        for (const char* code : {"200", "400", "401", "403", "404", "412", "500", "503"})
            CHECK(deploy.at("responses").contains(code));
        for (const char* code : {"200", "400", "401", "403", "404", "412", "503"})
            CHECK(del.at("responses").contains(code));
        CHECK(deploy.at("responses")
                  .at("413")
                  .at("description")
                  .get<std::string>()
                  .find("before the body is read") == std::string::npos);

        // The deploy result is the write-result keys plus the deploy block.
        const json deploy_result = resolve_ref(spec, deploy.at("responses")
                                                         .at("200")
                                                         .at("content")
                                                         .at("application/json")
                                                         .at("schema")
                                                         .at("properties")
                                                         .at("data"));
        CHECK(key_set(deploy_result.at("properties")) ==
              std::set<std::string>{"baseline_id", "name", "description", "lifecycle", "updated_at",
                                    "member_rule_ids", "members_changed_since_deploy",
                                    "redeploy_required", "deploy", "audit_persisted"});
        CHECK(key_set(deploy_result.at("properties").at("deploy").at("properties")) ==
              std::set<std::string>{"was_deployed", "member_count", "fan_out", "agents",
                                    "generation_bump"});
        CHECK(
            deploy_result.at("properties").at("deploy").at("properties").at("fan_out").at("enum") ==
            json::array({"dispatched", "not_dispatched", "deferred"}));
        const json delete_result = resolve_ref(spec, del.at("responses")
                                                         .at("200")
                                                         .at("content")
                                                         .at("application/json")
                                                         .at("schema")
                                                         .at("properties")
                                                         .at("data"));
        CHECK(key_set(delete_result.at("properties")) ==
              std::set<std::string>{"baseline_id", "name", "was_deployed", "fan_out", "agents",
                                    "generation_bump", "audit_persisted"});
        CHECK(delete_result.at("properties").at("generation_bump").at("enum") ==
              json::array({"applied", "failed"}));
        CHECK(delete_result.at("properties").at("fan_out").at("enum") ==
              json::array({"dispatched", "not_dispatched", "deferred", "not_applicable"}));
    }
}

// The Baseline detail schema is an allOf (the summary plus the detail members), so the generic
// response-pin table cannot read its properties; pin its keys against the handler here.
TEST_CASE("openapi documents: the Guardian Baseline detail schema names every key the handler writes",
          "[openapi][structure][envelope][guardian_baseline]") {
    using json = nlohmann::json;
    const std::set<std::string> summary_keys = {
        "baseline_id", "name", "description", "lifecycle", "deployed_by", "created_by",
        "updated_by", "deployed_at", "created_at", "updated_at", "member_count", "drifted",
        "snapshot_state", "include_group_count", "exclude_group_count"};
    for (const bool with_guides : {false, true}) {
        INFO("form: " << form_name(with_guides));
        const json spec = json::parse(document_text(with_guides));
        const json& get =
            spec["paths"].at("/guaranteed-state/baselines/{baseline_id}").at("get");
        CHECK(get.at("operationId") == "getGuaranteedStateBaselinesByBaselineId");
        // The detail answer carries the version token as an ETag header, and so do the writes.
        CHECK(get.at("responses").at("200").at("headers").contains("ETag"));
        const json& baseline_paths = spec["paths"];
        CHECK(baseline_paths.at("/guaranteed-state/baselines")
                  .at("post")
                  .at("responses")
                  .at("201")
                  .at("headers")
                  .contains("ETag"));
        CHECK(baseline_paths.at("/guaranteed-state/baselines/{baseline_id}")
                  .at("put")
                  .at("responses")
                  .at("200")
                  .at("headers")
                  .contains("ETag"));
        // The size cap is not claimed to act before the body is read.
        for (const char* method : {"post", "put"}) {
            const json& op = (std::string(method) == "post"
                                  ? baseline_paths.at("/guaranteed-state/baselines")
                                  : baseline_paths.at("/guaranteed-state/baselines/{baseline_id}"))
                                 .at(method);
            const std::string d = op.at("responses").at("413").at("description");
            CHECK(d.find("before the body is read") == std::string::npos);
        }
        const json& schema = get.at("responses")
                                 .at("200")
                                 .at("content")
                                 .at("application/json")
                                 .at("schema");
        CHECK(key_set(schema.at("properties")) == std::set<std::string>{"data", "meta"});
        const json detail = resolve_ref(spec, schema.at("properties").at("data"));
        REQUIRE(detail.contains("allOf"));
        REQUIRE(detail["allOf"].size() == 2);
        const json summary = resolve_ref(spec, detail["allOf"][0]);
        CHECK(key_set(summary.at("properties")) == summary_keys);
        const json& extra = detail["allOf"][1];
        CHECK(key_set(extra.at("properties")) ==
              std::set<std::string>{"members", "deployed_snapshot_members", "assignment", "census",
                                    "census_basis", "census_member_set"});
        const json member = extra["properties"]["members"].at("items");
        CHECK(key_set(member.at("properties")) ==
              std::set<std::string>{"rule_id", "name", "severity", "enforcement_mode",
                                    "rule_resolved", "census"});
        const json census = resolve_ref(spec, member["properties"].at("census"));
        CHECK(key_set(census.at("properties")) ==
              std::set<std::string>{"compliant", "drifted", "errored", "unknown", "uncertain",
                                    "total"});
        CHECK(key_set(extra["properties"]["assignment"].at("properties")) ==
              std::set<std::string>{"include_groups", "exclude_groups"});
        CHECK(extra["properties"]["census_basis"].at("enum") == json::array({"raw"}));
        CHECK(extra["properties"]["census_member_set"].at("enum") == json::array({"live"}));
        CHECK(summary.at("properties")["snapshot_state"].at("enum") ==
              json::array({"ok", "none", "unreadable"}));
        // The list route's pagination object carries the truncation flag.
        const json& list = spec["paths"]
                               .at("/guaranteed-state/baselines")
                               .at("get")
                               .at("responses")
                               .at("200")
                               .at("content")
                               .at("application/json")
                               .at("schema");
        CHECK(key_set(list["properties"]["pagination"].at("properties")) ==
              std::set<std::string>{"total", "start", "page_size", "truncated"});
    }
}

// The eight derived hardware keys are declared on both closed record schemas and the bodies the
// serializers emit validate against them, derivable or not. Kills a schema that lacks a key (the
// closed checker reports it as undeclared), one that drops a key from `required`, or a key typed
// differently from what the serializer writes.
TEST_CASE("openapi_spec_json(): the derived hardware keys are declared and the served bodies conform",
          "[openapi][value][derived]") {
    namespace oa = yuzu::test::openapi;
    const json spec = json::parse(openapi_spec_json());
    const auto& schemas = spec["components"]["schemas"];
    constexpr std::array<const char*, 4> value_keys{"device_type", "cpu_family", "cpu_generation",
                                                    "marketing_name"};
    for (const char* name : {"HardwareCiRecord", "HardwareCiScalars"}) {
        INFO(name);
        const json& schema = schemas[name];
        for (const char* key : value_keys) {
            INFO(key);
            const std::string source = std::string(key) + "_source";
            const bool integer = std::string(key) == "cpu_generation";
            REQUIRE(schema["properties"].contains(key));
            REQUIRE(schema["properties"].contains(source));
            CHECK(schema["properties"][key]["type"] == (integer ? "integer" : "string"));
            CHECK(schema["properties"][key]["nullable"] == true);
            CHECK(schema["properties"][source]["type"] == "string");
            CHECK(schema["properties"][source]["nullable"] == true);
            for (const auto& k : {std::string(key), source})
                CHECK(std::find(schema["required"].begin(), schema["required"].end(), k) !=
                      schema["required"].end());
        }
    }

    const json scalars_schema = {{"$ref", "#/components/schemas/HardwareCiScalars"}};
    const json record_schema = {{"$ref", "#/components/schemas/HardwareCiRecord"}};
    DeviceCiSection cpu;
    cpu.kind = "cpu";
    cpu.level = "ok";
    cpu.rows = {{"0", "Apple M4", "10", "10", "-", "-", "-"}};
    for (const bool derivable : {true, false}) {
        INFO(derivable);
        DeviceCiRecord rec;
        rec.blob_version = 2;
        if (derivable) {
            rec.model = "Mac16,10";
            rec.cpu_model = "Apple M4";
        }
        const json scalars = hardware_ci_scalars_json(rec);
        CHECK(oa::body_violations(spec, scalars_schema, scalars).empty());
        HardwareCiDetail detail;
        detail.ci = std::optional<DeviceCiRecord>(rec);
        detail.ci_sections = std::vector<DeviceCiSection>{cpu};
        // The inner `ci` object (sections included), never the outer HardwareRecord.
        const json ci = hardware_ci_json(detail, 0)["ci"];
        REQUIRE(ci.contains("sections"));
        CHECK(oa::body_violations(spec, record_schema, ci).empty());
        // A body with a derived key removed is reported.
        json missing = scalars;
        missing.erase("device_type_source");
        CHECK_FALSE(oa::body_violations(spec, scalars_schema, missing).empty());
    }
}

// The refresh contract is stated where a consumer reads it: both change signals on the bulk row
// say the derived cells are not covered by them.
TEST_CASE("openapi_spec_json(): HardwareCiPageRow states the derived cells are outside content_hash "
          "and changed_at",
          "[openapi][derived]") {
    const json spec = json::parse(openapi_spec_json());
    const json& row = spec["components"]["schemas"]["HardwareCiPageRow"]["properties"];
    for (const char* key : {"content_hash", "changed_at"}) {
        INFO(key);
        const std::string d = row[key]["description"].get<std::string>();
        CHECK(d.find("derived cells") != std::string::npos);
        CHECK(d.find("not covered by") != std::string::npos);
    }
    CHECK(row["content_hash"]["description"].get<std::string>().find(
              "taken from the row whether or not the hash is equal") != std::string::npos);
    CHECK(row["changed_at"]["description"].get<std::string>().find("every row of a full walk") !=
          std::string::npos);
}

// The outbound credential routes state their answers where a consumer reads them: the 409 tokens
// of each route, the rule that a credential the scheme refuses is 400 before the numbers are
// compared, and the numbers a reply holds. `next_staged_at` is a nullable integer.
TEST_CASE("openapi_spec_json(): the outbound credential routes name their 409 answers and the "
          "numbers of a reply",
          "[openapi][outbound]") {
    const json spec = json::parse(openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const json& staged_at =
        spec["components"]["schemas"]["OutboundConnection"]["properties"]["next_staged_at"];
    CHECK(staged_at["type"] == "integer");
    CHECK(staged_at["nullable"] == true);

    const auto operation = [&](const std::string& path, const char* method) -> const json& {
        const std::string key = "/outbound/connections/{id}" + path;
        REQUIRE(spec["paths"].contains(key));
        REQUIRE(spec["paths"][key].contains(method));
        return spec["paths"][key][method];
    };
    const auto has = [](const json& text, std::string_view needle) {
        return text.get<std::string>().find(needle) != std::string::npos;
    };
    const json& stage = operation("/credential/stage", "post");
    const json& promote = operation("/credential/promote", "post");
    const json& discard = operation("/credential/discard", "post");
    const auto answer_409 = [](const json& op) -> const json& {
        return op["responses"]["409"]["description"];
    };

    // Stage: 400 before the numbers are compared, then both 409 tokens.
    CHECK(has(stage["description"], "answered before the numbers are compared"));
    CHECK(has(stage["description"], "current_unusable"));
    CHECK(has(answer_409(stage), "changed"));
    CHECK(has(answer_409(stage), "current_unusable"));
    CHECK(has(answer_409(stage), "error.reason"));
    // Promote and discard name theirs.
    for (const char* token : {"changed", "next_missing", "next_unusable"})
        CHECK(has(answer_409(promote), token));
    for (const char* token : {"changed", "next_missing"})
        CHECK(has(answer_409(discard), token));
    CHECK(has(answer_409(promote), "error.reason"));
    CHECK(has(answer_409(discard), "error.reason"));
    // Every reply holds the numbers the call committed.
    for (const json* op : {&stage, &promote, &discard}) {
        CHECK(has((*op)["responses"]["200"]["description"], "{id, revision, next_revision}"));
        CHECK(has((*op)["description"], "new_next_revision"));
    }
    // The test: its 409 tokens, the wait of its 429, and a closed reply.
    const json& test = operation("/credential/test", "post");
    for (const char* token :
         {"test_not_supported", "changed", "next_missing", "next_unusable", "error.reason"})
        CHECK(has(answer_409(test), token));
    CHECK(has(test["responses"]["429"]["description"], "test_too_soon"));
    CHECK(test["responses"]["429"]["headers"].contains("Retry-After"));
    CHECK(has(test["responses"]["503"]["description"], "test_busy"));
    CHECK(
        has(test["responses"]["503"]["description"], "test_failed; retry_after_ms is one minute"));
    CHECK(has(test["responses"]["503"]["headers"]["Retry-After"]["description"], "test_failed"));
    CHECK(has(test["description"], "does not show that the resource accepts that token"));
    const json& reply =
        spec["components"]["schemas"]["OutboundCredentialTestResult"]["properties"]["data"];
    CHECK(reply["required"].size() == 5);
    CHECK(reply["properties"].size() == 6); // and audit_persisted
    CHECK(reply["properties"]["result"]["enum"] ==
          json({"ok", "refused", "unavailable", "invalid_response"}));
    CHECK(reply["properties"]["status_class"]["enum"] ==
          json({"2xx", "3xx", "4xx", "5xx", "none"}));
    // A delete takes a staged credential with it.
    CHECK(has(operation("", "delete")["description"], "staged next credential"));

    // The guide lists the four credential operations under Write and their audit verbs. Only the
    // document with guides carries it.
    const json guided = json::parse(yuzu::server::openapi_spec_with_guides_json(), nullptr,
                                    /*allow_exceptions=*/false);
    REQUIRE_FALSE(guided.is_discarded());
    const json* guide = nullptr;
    for (const auto& tag : guided["tags"]) {
        if (tag.value("name", "") == "Outbound Connections" && tag.contains("x-yuzu-guide"))
            guide = &tag["x-yuzu-guide"];
    }
    REQUIRE(guide != nullptr);
    const std::string permissions = (*guide)["access"]["permissions"].dump();
    CHECK(permissions.find("stage, test, promote and discard") != std::string::npos);
    const std::string audit = (*guide)["access"]["audit"].dump();
    for (const char* verb :
         {"outbound.connection.credential.stage", "outbound.connection.credential.promote",
          "outbound.connection.credential.discard", "outbound.connection.credential.test"})
        CHECK(audit.find(verb) != std::string::npos);
    const std::string notes = (*guide)["access"]["notes"].dump();
    CHECK(notes.find("outbound.connection.credential.*") != std::string::npos);
}

// The TLS trust settings of an outbound connection: the read view, the body of a create and of a
// replace, and the answers that name them.
TEST_CASE("openapi_spec_json(): the outbound connection routes document the tls settings",
          "[openapi][outbound][outbound_tls]") {
    const json spec = json::parse(openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto has = [](const json& text, std::string_view needle) {
        return text.get<std::string>().find(needle) != std::string::npos;
    };

    // The read view: null or the seven members, none required for a reply that holds only an id.
    const json& schemas = spec.at("components").at("schemas");
    const json& view = schemas.at("OutboundConnection").at("properties").at("tls");
    CHECK(view.at("type") == "object");
    CHECK(view.at("nullable") == true);
    CHECK(view.at("properties").size() == 7);
    CHECK(view.at("required") == json({"ca_pem", "ca_certificates", "spki_pins", "min_version",
                                    "client_cert_pem", "client_certificate", "client_key"}));
    const json& client = view.at("properties").at("client_certificate");
    CHECK(client.at("nullable") == true);
    CHECK(client.at("required") == json({"sha256", "not_before", "not_after"}));
    CHECK(view.at("properties").at("client_key").at("type") == "string");
    CHECK(view.at("properties").at("min_version").at("enum") == json({"1.2", "1.3"}));
    const json& certificate = view.at("properties").at("ca_certificates").at("items");
    CHECK(certificate.at("required") == json({"sha256", "not_after"}));

    // The body: one named schema, nullable, closed, with the limits of the code.
    const json& input = schemas.at("OutboundTlsInput");
    CHECK(input.at("nullable") == true);
    CHECK(input.at("additionalProperties") == false);
    CHECK(input.at("properties").size() == 5);
    CHECK(input.at("properties").at("ca_pem").at("maxLength") == 24576);
    CHECK(input.at("properties").at("client_cert_pem").at("maxLength") == 12288);
    CHECK(input.at("properties").at("client_key").at("maxLength") == 64);
    // The empty text is allowed and means none: a read shows an empty name for a connection without
    // a client certificate, so a client that checks a body against the schema can send it back.
    const std::string key_pattern = input.at("properties").at("client_key").at("pattern");
    CHECK(key_pattern == "^([a-z0-9][a-z0-9_-]{0,63})?$");
    CHECK(has(input.at("properties").at("client_key").at("description"), "Empty means none"));
    {
        const std::regex key_rule(key_pattern);
        CHECK(std::regex_match(std::string{}, key_rule));
        CHECK(std::regex_match(std::string{"vendor-a"}, key_rule));
        CHECK(std::regex_match(std::string(64, 'a'), key_rule));
        CHECK_FALSE(std::regex_match(std::string(65, 'a'), key_rule));
        CHECK_FALSE(std::regex_match(std::string{"_a"}, key_rule));
        CHECK_FALSE(std::regex_match(std::string{"-a"}, key_rule));
        CHECK_FALSE(std::regex_match(std::string{"A"}, key_rule));
        CHECK_FALSE(std::regex_match(std::string{"a/b"}, key_rule));
    }
    CHECK_FALSE(input.at("properties").contains("client_certificate"));
    CHECK(input.at("properties").at("spki_pins").at("maxItems") == 8);
    CHECK(input.at("properties").at("spki_pins").at("items").at("minLength") == 44);
    CHECK(input.at("properties").at("spki_pins").at("items").at("maxLength") == 44);
    CHECK(input.at("properties").at("min_version").at("enum") == json({"1.2", "1.3"}));
    CHECK(has(input.at("description"), "tls_required"));
    CHECK(has(input.at("description"), "credential_required"));
    CHECK(has(input.at("description"), "not a secret"));
    CHECK(has(input.at("description"), "bad_client_key"));
    CHECK(has(input.at("description"), "client_key_source_unavailable"));
    CHECK(has(input.at("description"), "does not occur in a running server"));
    // What the vendor receives, and who sends.
    CHECK(has(input.at("description"), "only when it asks for one"));
    CHECK(has(input.at("description"), "Only the server that leads sends"));
    CHECK(has(input.at("description"), "pause, resume and delete work"));
    // What each refusal is: a weak leaf or a weak signature is the write rules' (bad_body), an
    // intermediate under 2048 bits is the TLS library's (bad_client_key).
    CHECK(has(input.at("description"), "is signed with SHA-1 or MD5."));
    CHECK(has(input.at("description"), "refused as 400 bad_body when its first certificate"));
    CHECK(has(input.at("description"),
              "an intermediate with an RSA key under 2048 bits, for one), is 400 bad_client_key"));
    CHECK(has(input.at("description"), "its requests are held"));
    CHECK_FALSE(has(input.at("description"), "still"));
    CHECK(has(input.at("description"), "400 bad_body"));

    const auto body_schema = [&](const char* path, const char* method) -> const json& {
        REQUIRE(spec.at("paths").contains(path));
        const json& body = spec.at("paths").at(path).at(method).at("requestBody");
        return body.at("content").at("application/json").at("schema");
    };
    for (const json* schema : {&body_schema("/outbound/connections", "post"),
                               &body_schema("/outbound/connections/{id}", "put")}) {
        CHECK(schema->at("properties").at("tls").at("$ref") ==
              "#/components/schemas/OutboundTlsInput");
        CHECK(schema->at("additionalProperties") == false);
    }

    // The replace names its two rules and the answers that carry them.
    const json& put = spec.at("paths").at("/outbound/connections/{id}").at("put");
    CHECK(has(put.at("description"), "409 tls_required"));
    CHECK(has(put.at("description"), "version floor may change"));
    CHECK(has(put.at("responses").at("409").at("description"), "tls_required"));
    CHECK(has(put.at("responses").at("409").at("description"), "changed"));
    CHECK(has(put.at("responses").at("400").at("description"), "credential_required"));
    CHECK(has(put.at("responses").at("400").at("description"), "bad_tls"));
    CHECK(has(put.at("responses").at("400").at("description"), "bad_client_key"));
    const json& post = spec.at("paths").at("/outbound/connections").at("post");
    CHECK(has(post.at("description"), "a client certificate with the name of its key file"));
    CHECK(has(post.at("responses").at("400").at("description"), "bad_tls"));
    CHECK(has(post.at("responses").at("400").at("description"), "bad_client_key"));
    const json& list = spec.at("paths").at("/outbound/connections").at("get");
    CHECK(has(list.at("description"), "TLS settings"));
    const json& get = spec.at("paths").at("/outbound/connections/{id}").at("get");
    CHECK(has(get.at("description"), "TLS settings"));
    // The test of a staged credential names the two holds a client certificate can end it in.
    const json& trial =
        spec.at("paths").at("/outbound/connections/{id}/credential/test").at("post");
    CHECK(has(trial.at("responses").at("409").at("description"), "client_key_unavailable"));
    CHECK(has(trial.at("responses").at("409").at("description"), "client_certificate_expired"));
}

// The import of a request pack: the operation, its two query parameters, its raw body in both
// media types, and one answer for every refusal the import can give, each naming its closed reason.
TEST_CASE("openapi_spec_json(): the request pack import names its parameters, its bodies and every "
          "refusal",
          "[openapi][outbound][outbound_pack_import]") {
    namespace ob = yuzu::server::outbound;
    const json spec = json::parse(openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    const auto has = [](const json& text, std::string_view needle) {
        return text.get<std::string>().find(needle) != std::string::npos;
    };
    REQUIRE(spec.at("paths").contains("/outbound/packs"));
    const json& path = spec.at("paths").at("/outbound/packs");
    REQUIRE(path.contains("get"));
    REQUIRE(path.contains("post"));
    const json& post = path.at("post");
    CHECK(post.at("operationId") == "postOutboundPacks");

    // Both query parameters, required, with the form the import checks.
    REQUIRE(post.at("parameters").size() == 2);
    const json& sha256 = post.at("parameters").at(0);
    CHECK(sha256.at("name") == "sha256");
    CHECK(sha256.at("in") == "query");
    CHECK(sha256.at("required") == true);
    CHECK(sha256.at("schema").at("pattern") == "^[0-9A-Fa-f]{64}$");
    const json& origin = post.at("parameters").at(1);
    CHECK(origin.at("name") == "origin");
    CHECK(origin.at("in") == "query");
    CHECK(origin.at("required") == true);
    CHECK(origin.at("schema").at("minLength") == 1);
    CHECK(origin.at("schema").at("maxLength") == static_cast<int>(ob::kMaxOriginBytes));

    // The file is the raw body, in the two media types the handler takes, and nothing else.
    const json& body = post.at("requestBody");
    CHECK(body.at("required") == true);
    CHECK(body.at("content").size() == 2);
    for (const char* media : {"application/octet-stream", "application/json"}) {
        INFO(media);
        REQUIRE(body.at("content").contains(media));
        CHECK(body.at("content").at(media).at("schema").at("format") == "binary");
    }
    CHECK(has(post.at("description"), "256 KiB"));

    // 200 and 201 carry the same result; only the 201 names a Location.
    const json& ok = post.at("responses");
    const std::string result = "#/components/schemas/OutboundPackImportResult";
    CHECK(ok.at("200").at("content").at("application/json").at("schema").at("$ref") == result);
    CHECK(ok.at("201").at("content").at("application/json").at("schema").at("$ref") == result);
    CHECK(ok.at("201").at("headers").contains("Location"));
    CHECK_FALSE(ok.at("200").at("headers").contains("Location"));
    const json& schemas = spec.at("components").at("schemas");
    const json& extra =
        schemas.at("OutboundPackImportResult").at("properties").at("data").at("allOf");
    CHECK(extra.at(0).at("$ref") == "#/components/schemas/OutboundPackSummary");
    CHECK(extra.at(1).at("required") == json::array({"already_stored"}));

    // Every refusal the import gives is an answer of the operation and names its closed reason.
    for (std::uint8_t i = 0; i <= static_cast<std::uint8_t>(ob::PackImportError::OutcomeUnknown);
         ++i) {
        const auto error = static_cast<ob::PackImportError>(i);
        const std::string name{ob::pack_import_error_name(error)};
        const std::string status = std::to_string(ob::pack_import_refusal_of(error).status);
        INFO(name << " -> " << status);
        REQUIRE(ok.contains(status));
        CHECK(has(ok.at(status).at("description"), name));
    }
    CHECK(has(ok.at("403").at("description"), "not_administrator"));
    CHECK(has(ok.at("503").at("description"), "administrator_unavailable"));
    for (const char* status : {"401", "403", "411", "413"})
        CHECK(ok.contains(status));

    // The source of a version is said in words where the packs are read, and only what this build
    // does is said.
    for (const char* name : {"OutboundPackSummary", "OutboundPackResult"}) {
        INFO(name);
        const json& schema = std::string_view{name} == "OutboundPackResult"
                                 ? schemas.at(name).at("properties").at("data")
                                 : schemas.at(name);
        CHECK(schema.at("properties").contains("source_note"));
        CHECK(schema.at("properties").at("source_note").at("enum") ==
              json({"shipped with this server's packs", "imported, not checked by Yuzu"}));
        CHECK(schema.at("required").dump().find("\"source_note\"") != std::string::npos);
        CHECK_FALSE(
            has(schema.at("properties").at("source").at("description"), "only the packs it ships"));
    }
    CHECK_FALSE(has(path.at("get").at("description"), "records only the packs it ships"));
    CHECK(has(path.at("get").at("description"), "source_note"));
    CHECK_FALSE(has(spec.at("paths").at("/outbound/packs/{id}").at("get").at("description"),
                    "records only"));
}

// The get of one outbound request declares the answer for a stored row that cannot be parsed.
TEST_CASE("openapi_spec_json(): the get of one outbound request declares its 422 unreadable_row",
          "[openapi][outbound]") {
    const json spec = json::parse(openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/outbound/requests/{id}"));
    REQUIRE(spec["paths"]["/outbound/requests/{id}"].contains("get"));
    const json& responses = spec["paths"]["/outbound/requests/{id}"]["get"]["responses"];
    REQUIRE(responses.contains("422"));
    const std::string text = responses["422"]["description"].get<std::string>();
    CHECK(text.find("unreadable_row") != std::string::npos);
    CHECK(text.find("cancel or abandon by id") != std::string::npos);
    CHECK(responses["422"]["content"]["application/json"]["schema"]["$ref"] ==
          "#/components/schemas/A4ErrorEnvelope");
}

TEST_CASE("openapi_spec_json(): the check of an outbound request says only class C is looked at",
          "[openapi][outbound_duplicate]") {
    // The text of the `check` object, wherever the document keeps it. A caller must not read an
    // unflagged request of another class as one that was looked at.
    const std::string& spec = yuzu::server::openapi_spec_json();
    CHECK(spec.find("Only a request of guarantee class C (a definition that declares "
                    "probe_reconcile) is looked at") != std::string::npos);
    CHECK(spec.find("A delivered request that was sent more than once is read once more") ==
          std::string::npos);
}

// The batch submit states its bounds, its result words and its refusals where a consumer reads
// them.
TEST_CASE("openapi_spec_json(): the outbound batch submit states its bounds, result words and "
          "refusals",
          "[openapi][outbound][batch]") {
    namespace ob = yuzu::server::outbound;
    const json spec = json::parse(openapi_spec_json(), nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(spec.is_discarded());
    REQUIRE(spec["paths"].contains("/outbound/requests/batch"));
    const json& path = spec["paths"]["/outbound/requests/batch"];
    REQUIRE(path.contains("post"));
    CHECK(path.size() == 1);
    const json& post = path["post"];
    CHECK(post["operationId"] == "postOutboundRequestsBatch");
    CHECK(post["tags"][0] == "Outbound Requests");

    // The request: 1 to the REST limit of items, a caller key on each, one lifetime, no approval.
    const json& body = post["requestBody"]["content"]["application/json"]["schema"];
    CHECK(body["additionalProperties"] == false);
    CHECK(body["required"] == json::array({"items"}));
    CHECK_FALSE(body["properties"].contains("approval_id"));
    CHECK(body["properties"]["ttl_seconds"]["maximum"] == ob::kMaxTtl.count());
    const json& items = body["properties"]["items"];
    CHECK(items["minItems"] == 1);
    CHECK(items["maxItems"] == ob::kRestBatchMaxItems);
    const json& item = items["items"];
    CHECK(item["additionalProperties"] == false);
    CHECK_FALSE(item["properties"].contains("ttl_seconds"));
    CHECK_FALSE(item["properties"].contains("approval_id"));
    const auto& required = item["required"];
    CHECK(std::find(required.begin(), required.end(), "caller_key") != required.end());

    // The answer: the five result words of the code, and the refusals that are the single submit's.
    const json& responses = post["responses"];
    CHECK(responses["200"]["content"]["application/json"]["schema"]["$ref"] ==
          "#/components/schemas/OutboundRequestBatchResult");
    for (const char* code : {"400", "401", "403", "411", "413", "429", "503"}) {
        INFO(code);
        CHECK(responses.contains(code));
    }
    CHECK_FALSE(responses.contains("202"));
    CHECK(responses["200"]["headers"].contains("Sec-Audit-Failed"));
    const json& schema = spec["components"]["schemas"]["OutboundRequestBatchResult"];
    const json& words = schema["properties"]["data"]["properties"]["items"]["items"]["properties"]
                              ["result"]["enum"];
    json from_code = json::array();
    for (const auto word :
         {ob::BatchResult::Queued, ob::BatchResult::Existing, ob::BatchResult::Refused,
          ob::BatchResult::NotAttempted, ob::BatchResult::Unknown})
        from_code.push_back(std::string{ob::batch_result_name(word)});
    CHECK(words == from_code);
    for (const auto& word : from_code) {
        INFO(word);
        CHECK(schema["properties"]["data"]["properties"].contains(word.get<std::string>()));
    }

    // The text names the audit verb, the limits and the two reasons the runner adds.
    const std::string text = post["description"].get<std::string>();
    const auto mentions = [&](std::string_view needle) {
        return text.find(needle) != std::string::npos;
    };
    CHECK(mentions(ob::kBatchAuditAction));
    CHECK(mentions(ob::kBatchTimeLimitReason));
    CHECK(mentions(ob::kBatchEarlierItemReason));
    CHECK(mentions("not one transaction"));
    CHECK(mentions("a failure row on the call does not mean that nothing was queued"));
    CHECK(mentions("Sec-Audit-Failed"));
    CHECK(mentions("1 MiB"));
    CHECK(mentions("5,000 JSON values"));
    CHECK(mentions(std::to_string(ob::kBatchTimeLimit.count()) + " seconds"));
    CHECK(mentions("100 outbound requests"));
    // The stopping server, what not_attempted says, and what a repeat does.
    CHECK(mentions(ob::kBatchServerStoppingReason));
    CHECK(mentions("checked before each item but the first"));
    CHECK(mentions("not_attempted means that this call did not queue the item; an earlier call "
                   "may have."));
    CHECK(mentions("send the same body again with the same caller keys"));
    CHECK(mentions("An existing item may have ended unsent, so read its state."));
    CHECK(mentions("A closed connection does not stop a batch."));
    CHECK(mentions("with the counts and, when the batch stopped, the reason and the item"));
    CHECK(mentions("An opening row, a closing row or an item's success row that was not stored "
                   "sets Sec-Audit-Failed"));
    // A body over 1 MiB is refused with 413 before it is read, so its variables cannot be counted
    // against that bound: the 400 does not name it.
    CHECK_FALSE(mentions("variable names and values over 1 MiB together"));
    CHECK_FALSE(post["responses"]["400"]["description"].get<std::string>().find(
                    "too many bytes of variables") != std::string::npos);
    // The header is named for both the 200 and the error answers that stopped the first item.
    const std::string header_text =
        post["responses"]["200"]["headers"]["Sec-Audit-Failed"]["description"].get<std::string>();
    CHECK(header_text.find("a row of the call or an item's success row") != std::string::npos);
    for (const char* status : {"429", "503"})
        CHECK(post["responses"][status]["headers"].contains("Sec-Audit-Failed"));
    // The typed answer names every reason that is not the name of a fault.
    const json& entry = spec["components"]["schemas"]["OutboundRequestBatchResult"]["properties"]
                          ["data"]["properties"]["items"]["items"]["properties"];
    const std::string reason_text = entry["reason"]["description"].get<std::string>();
    for (const auto reason : {ob::kBatchTimeLimitReason, ob::kBatchServerStoppingReason,
                              ob::kBatchEarlierItemReason})
        CHECK(reason_text.find(reason) != std::string::npos);
}
