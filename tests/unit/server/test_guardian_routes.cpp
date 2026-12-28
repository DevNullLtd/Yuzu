/**
 * test_guardian_routes.cpp — handler-level coverage for the Guardian dashboard
 * Baseline routes (POST /fragments/guardian/baseline*). Governance Gate-3 QA
 * found these handlers had zero handler-level tests — only the BaselineStore
 * underneath was covered, leaving the access-control surface (403 on Write /
 * Push / Delete) and the deploy fleet-convergence logic untested.
 *
 * Pattern follows test_rest_guaranteed_state.cpp: register GuardianRoutes
 * against an in-process TestRouteSink (the HttpRouteSink seam) and dispatch
 * synthesised requests through the captured handlers. No real HTTP server, no
 * acceptor thread, no #438 TSan trap.
 *
 * Form fields are supplied via the request's query string: httplib merges URL
 * query params and x-www-form-urlencoded body params into one req.params map,
 * and the handlers read req.get_param_value(...), so a query-string param is
 * indistinguishable from a posted form field to the handler under test.
 *
 * Coverage:
 *   - create: form → store round-trip + audit; dup-name conflict (inline 200);
 *     403 when Write is denied
 *   - deploy: lifecycle→deployed + snapshot written + push fan-out invoked +
 *     audit; 403 when Push is denied (and no push fired)
 *   - delete: removes the row; a deployed Baseline triggers a convergence push;
 *     403 when Delete is denied
 *   - SECURITY PROPERTY: editing a *deployed* Baseline's members does NOT change
 *     what the fleet enforces (deployed_member_rule_ids stays on the snapshot)
 *     until a Push-gated re-deploy — the membership half of the Write-without-
 *     Push fix.
 */

#include "baseline_commit_fault.hpp"
#include "baseline_store.hpp"
#include "guardian_api_local.hpp" // make_local_guardian_api (#7553)
#include "guardian_model.hpp"
#include "guardian_routes.hpp"
#include "guardian_rule_body_shape.hpp"
#include "guaranteed_state_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "test_route_sink.hpp"
#include "url_attr_scan.hpp"
#include "web_utils.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include <atomic>
#include <catch2/catch_test_macros.hpp>

#include <algorithm>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <ctime>
#include <stdexcept>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// The /guardian page shell (defined in guardian_ui.cpp).
extern const char* const kGuardianHtml;

using namespace yuzu::server;

extern const char* const kGuardianDetailPageHtml;

namespace {

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every
// Harness below constructs its own GuaranteedStateStore against a clone of
// this schema (ADR-0038 migration). Shared key "guardianstate" with every
// other GuaranteedStateStore test file — same setup callback shape, so the
// shared-key REPLAY verification (test_helpers.hpp) passes.
yuzu::test::PgTestTemplate guardianstate_tpl{"guardianstate", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardianstate template: store failed to migrate");
}};

// Shared key "baselinestore" — SAME setup-callback shape as
// test_baseline_store.cpp's own template (ADR-0055 migration), so the
// shared-key replay verification (test_helpers.hpp) passes.
yuzu::test::PgTestTemplate baselinestore_tpl{"baselinestore", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    BaselineStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("baselinestore template: store failed to migrate");
}};

GuaranteedStateRuleRow make_rule(std::string rule_id, std::string name) {
    GuaranteedStateRuleRow r;
    r.rule_id = std::move(rule_id);
    r.name = std::move(name);
    r.yaml_source = "apiVersion: yuzu.io/v1alpha1\nkind: GuaranteedStateRule\n";
    r.version = 1;
    r.enabled = true;
    r.enforcement_mode = "enforce";
    r.severity = "high";
    r.os_target = "windows";
    r.scope_expr = "";
    r.created_at = "2026-06-05T12:00:00Z";
    r.updated_at = "2026-06-05T12:00:00Z";
    r.created_by = "alice";
    r.updated_by = "alice";
    return r;
}

// #4252: make_rule() leaves spec_json empty, so its rule always falls back to
// the OS-only rule under guardian::guardian_guard_supported_on_platform. This
// variant stamps a minimal spec_json carrying a real spark.type (the input the
// guard-type-aware check actually reads), for tests exercising Service-vs-
// Registry/File platform-support differences. `os_target` defaults to "" (all
// OSes) since these tests need to reach agents on multiple platforms from one
// rule.
GuaranteedStateRuleRow make_rule_with_spark(std::string rule_id, std::string name,
                                            std::string spark_type, std::string os_target = "") {
    GuaranteedStateRuleRow r = make_rule(std::move(rule_id), std::move(name));
    r.os_target = std::move(os_target);
    r.spec_json = R"({"spark":{"type":")" + spark_type + R"("},"assertion":{},"remediation":{}})";
    return r;
}

// A Guard an agent can arm: a recognised spark and assertion that fit together.
GuaranteedStateRuleRow armable_rule(std::string rule_id, std::string name) {
    auto r = make_rule(std::move(rule_id), std::move(name));
    r.spec_json = R"({"spark":{"type":"registry-change","params":{"hive":"HKLM"}},)"
                  R"("assertion":{"type":"registry-value-equals","params":{"value_name":"Start",)"
                  R"("expected":"4"}},"remediation":{"type":"alert-only"}})";
    return r;
}

struct AuditRecord {
    std::string action;
    std::string result;
    std::string target_id;
    std::string detail;
};

struct PushCall {
    std::string scope;
    bool full_sync;
};

// Harness: real GuaranteedStateStore (Postgres, ADR-0038) + BaselineStore
// (Postgres, ADR-0055) behind GuardianRoutes, dispatched through TestRouteSink.
// `gs_db_pg`/`gs_pool` come FIRST (before `store`) so they outlive it even if
// construction throws. Mirrors AuthDbPg's shape exactly
// (test_auth_db_pg_helper.hpp): `gs_db_pg` stays `std::optional` and is
// `.emplace()`d only AFTER the Harness() body's own SKIP check — constructing
// PostgresTestDb unconditionally (e.g. via a default member-initializer) would
// touch Postgres before the SKIP-when-unconfigured check runs.
struct Harness {
    std::optional<yuzu::test::PostgresTestDb> gs_db_pg;
    std::optional<yuzu::server::pg::PgPool> gs_pool;
    // Separate clone + pool from gs_db_pg/gs_pool above (ADR-0055 migration,
    // its own "baselinestore" template) — BaselineStore and
    // GuaranteedStateStore are independent Postgres schemas; a single shared
    // clone would need a THIRD, harness-specific template key mirroring the
    // structural union of both, which no other file needs (test_access_
    // review_model.cpp's RbacStore/EnginePrincipalStore harness is the same
    // shape: one pool per store).
    std::optional<yuzu::test::PostgresTestDb> bl_db_pg;
    std::optional<yuzu::server::pg::PgPool> bl_pool;

    std::unique_ptr<GuaranteedStateStore> store;
    std::unique_ptr<BaselineStore> baselines;

    // Count of the BaselineStore post-mutation hook firing (update, delete, and a
    // deployed create), so a test can pin how often each fragment action fires it.
    int baseline_mutations{0};

    std::string session_user{"alice"};
    // When >= 0, only the first `auth_live_calls` look-ups counted in `auth_calls` resolve: a
    // credential that stops resolving part-way through a request.
    int auth_live_calls{-1};
    int auth_calls{0};
    // Runs on each look-up with its 1-based count, before it answers: lets a test make another
    // writer's change land at a chosen point of a request (the Baseline update resolves its actor
    // after its read and before its write).
    std::function<void(int)> on_auth_call;
    auth::Role session_role{auth::Role::admin};
    // Non-empty simulates a service-scoped API token session (SEC-2: the
    // fleet-wide/identity-bearing Guardian fragments blanket-deny these —
    // perm_fn_'s service-token branch checks only the ITServiceOwner role,
    // never the token's own service-tag scope). Default empty preserves every
    // other test's ordinary-operator session.
    std::string session_token_scope_service;
    // A non-empty value models a session an MCP token authenticated.
    std::string session_mcp_tier;

    // "Securable:Operation" entries the perm_fn should DENY (default: grant all).
    std::set<std::string> denied;

    // Registry JSON the agents_json_fn returns — tests set this to inject connected
    // agents (with "os") so the platform "not implemented" fold can be exercised.
    std::string agents_json{"[]"};

    /// The MCP tier of the token the mock session carries ("" = a cookie session).
    std::string session_mcp_tier;
    std::vector<AuditRecord> audit_log;
    // `audit_ok=false` models an audit store that cannot persist (the row is lost and
    // the seam returns false); `audit_throws` models a sink that throws.
    bool audit_ok{true};
    bool audit_throws{false};
    int audit_attempts{0}; // every call, persisted or not
    std::vector<PushCall> pushes;
    // What the push stub returns: the agent count, -1 (unparseable scope) or -2 (a store read
    // the fan-out depends on degraded).
    int push_result{1};
    // Every perm_fn call, so a test can prove a polled fragment makes exactly
    // its own one gate check and no extra capability probes (S2).
    int perm_calls{0};
    std::vector<std::string> perm_ops; // "Securable:Operation" of each perm_fn call
    // Step-up stub: records each labelled call; `step_up_pass=false` writes the
    // production 401 envelope (meta.mfa_step_up_required) and refuses.
    bool step_up_pass{true};
    std::vector<std::string> step_up_labels;

    // Real MetricsRegistry (#4252) so tests can assert on
    // yuzu_server_guardian_platform_matrix_stale_total{spark_type} — the
    // detectability signal for the double-count exclusion predicate.
    yuzu::MetricsRegistry metrics;

    GuardianRoutes routes;
    yuzu::server::test::TestRouteSink sink;

    // Default true: every existing test wires the real `metrics` member above.
    // `Harness(/*with_metrics=*/false)` exercises the `metrics_ == nullptr`
    // degrade path (the nullable-dependency default `register_routes` itself
    // documents) — cpp-safety flagged this path as untested in the #4252 Gate 3
    // review.
    // `with_baseline_store=false` registers the routes with no BaselineStore wired (a null
    // pointer), while `baselines` still exists for the test's own assertions.
    // `with_guard_store=false` registers the routes with no Guard store wired, while `store`
    // still exists for the test's own seeding and assertions.
    explicit Harness(bool with_metrics = true, bool with_push = true,
                     bool with_baseline_store = true, bool with_guard_store = true) {
        if (yuzu::test::pg_admin_dsn_env() == nullptr) {
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        }
        gs_db_pg.emplace(guardianstate_tpl);
        INFO("[Harness] guaranteed-state fixture status (blank == database came up OK): "
             << gs_db_pg->error());
        REQUIRE(gs_db_pg->available());
        gs_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = gs_db_pg->dsn(), .size = 4});
        REQUIRE(gs_pool->valid());
        store = std::make_unique<GuaranteedStateStore>(*gs_pool);
        REQUIRE(store->is_open());

        bl_db_pg.emplace(baselinestore_tpl);
        INFO("[Harness] baseline fixture status (blank == database came up OK): "
             << bl_db_pg->error());
        REQUIRE(bl_db_pg->available());
        bl_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = bl_db_pg->dsn(), .size = 4});
        REQUIRE(bl_pool->valid());
        baselines = std::make_unique<BaselineStore>(*bl_pool);
        REQUIRE(baselines->is_open());
        baselines->set_on_baseline_mutation([this] { ++baseline_mutations; });

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            ++auth_calls;
            if (on_auth_call)
                on_auth_call(auth_calls);
            if (session_user.empty() || (auth_live_calls >= 0 && auth_calls > auth_live_calls))
                return std::nullopt;
            auth::Session s;
            s.username = session_user;
            s.role = session_role;
            s.token_scope_service = session_token_scope_service;
            s.mcp_tier = session_mcp_tier;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& securable, const std::string& op) -> bool {
            ++perm_calls;
            perm_ops.push_back(securable + ":" + op);
            if (denied.count(securable + ":" + op)) {
                res.status = 403; // mirror production: the perm_fn owns the 403.
                return false;
            }
            return true;
        };
        // S3 (#4041): the guard page's read gate is the list-read gate, not perm_fn. This harness
        // fakes it exactly as it fakes perm_fn (a mirror: one counted gate check, the same
        // `denied` set, an unfiltered scope), so the cases here keep testing RENDERING. Confinement
        // is NOT tested here -- test_guardian_guard_page_real_gate_authz.cpp drives the real gate.
        auto list_read_fn = [this](const httplib::Request&, httplib::Response& res,
                                   const std::string& securable,
                                   const std::string& op) -> yuzu::server::ListReadGate {
            ++perm_calls;
            if (denied.count(securable + ":" + op)) {
                res.status = 403; // mirror production: the gate owns the 403.
                return {};
            }
            yuzu::server::ListReadGate g;
            g.admitted = true; // scope stays nullopt: unfiltered
            return g;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string&,
                               const std::string& target_id, const std::string& detail) -> bool {
            ++audit_attempts;
            if (audit_throws)
                throw std::runtime_error("audit sink down");
            if (!audit_ok)
                return false;
            audit_log.push_back({action, result, target_id, detail});
            return true;
        };
        auto emit_fn = [](const std::string&, const httplib::Request&, const nlohmann::json&,
                          const nlohmann::json&) {};
        auto agents_json_fn = [this]() -> std::string { return agents_json; };
        auto push_fn = [this](const std::string& scope, bool full_sync) -> int {
            pushes.push_back({scope, full_sync});
            return push_result;
        };

        routes.set_list_read_fn(list_read_fn);
        routes.register_routes(sink, auth_fn, perm_fn, audit_fn, emit_fn,
                               with_guard_store ? store.get() : nullptr,
                               with_baseline_store ? baselines.get() : nullptr, agents_json_fn,
                               with_push ? GuardianRoutes::PushFn{push_fn} : GuardianRoutes::PushFn{},
                               with_metrics ? &metrics : nullptr,
                               [this](const httplib::Request&, httplib::Response& res,
                                      const auth::Session&, const std::string& label) -> bool {
                                   step_up_labels.push_back(label);
                                   if (step_up_pass)
                                       return true;
                                   res.status = 401;
                                   res.set_content(
                                       R"({"error":{"code":401,"message":"step-up required"},)"
                                       R"("meta":{"mfa_step_up_required":true,)"
                                       R"("challenge_url":"/login/mfa/stepup"}})",
                                       "application/json");
                                   return false;
                               });
        // A browser sends these on every same-origin post; tests that probe the
        // cross-origin refusal override or clear them.
        sink.default_headers = same_site();
    }

    // Same-site headers a browser fetch would carry.
    static std::unordered_map<std::string, std::string> same_site() {
        return {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
    }

    void seed_guard(const std::string& rule_id, const std::string& name) {
        REQUIRE(store->create_rule(make_rule(rule_id, name)));
    }

    // Seed a rule directly (bypassing seed_guard's plain make_rule) — for tests
    // that need a real spark.type (#4252 guard-type-aware platform support).
    void seed_rule(const GuaranteedStateRuleRow& rule) {
        REQUIRE(store->create_rule(rule));
    }

    // Seed a real (agent, rule) status row via a Guardian event — mirrors
    // RestGsHarness::seed_status in test_rest_guaranteed_state.cpp. event_type
    // drives the derived state per event_state_from_type (guaranteed_state_
    // store.cpp): "guard.compliant"/"drift.remediated" -> compliant,
    // "drift.detected" -> drifted, "remediation.failed"/"guard.unhealthy"/
    // "guard.errored" -> errored. The census keeps the verdict with the greatest ordering key,
    // which this helper derives from `ts` (whole seconds): an EQUAL ts is a tie that the later
    // arrival wins, and an EARLIER ts leaves the verdict and flags the row order_uncertain, so
    // use a strictly increasing ts per (agent, rule) to overwrite a verdict without a flag.
    void seed_status(const std::string& event_id, const std::string& agent_id,
                     const std::string& rule_id, const std::string& event_type,
                     const std::string& ts = "2026-09-01T00:00:00Z") {
        GuaranteedStateEventRow e;
        e.event_id = event_id;
        e.rule_id = rule_id;
        e.agent_id = agent_id;
        e.event_type = event_type;
        e.severity = "info";
        e.timestamp = ts;
        e.agent_ns = yuzu::test::iso8601_to_ns(ts);
        REQUIRE(store->insert_event(e).has_value());
    }

    // Set up a Baseline directly in the store (state setup for deploy/edit/delete
    // handler tests). Uses a caller-supplied id so the route path is predictable.
    void seed_baseline(const std::string& id, const std::string& name,
                       const std::vector<std::string>& member_rule_ids) {
        Baseline b;
        b.baseline_id = id;
        b.name = name;
        REQUIRE(baselines->create_baseline(b));
        if (!member_rule_ids.empty())
            REQUIRE(baselines->set_members(id, member_rule_ids));
    }

    int audit_count(const std::string& action, const std::string& result) const {
        int n = 0;
        for (const auto& a : audit_log)
            if (a.action == action && a.result == result)
                ++n;
        return n;
    }

    std::optional<Baseline> baseline_named(const std::string& name) const {
        for (auto& b : baselines->list_baselines())
            if (b.name == name)
                return b;
        return std::nullopt;
    }
};

constexpr const char* kBaselinesPath = "/fragments/guardian/baselines";

} // namespace

TEST_CASE("create_baseline_from_form persists the Baseline + members + audit",
          "[pg][guardian_routes][baseline][create]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");

    auto res = h.sink.dispatch("POST",
                               std::string(kBaselinesPath) + "?name=BL1&guards=GuardOne&guards=GuardTwo",
                               /*body=*/"", "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);

    auto bl = h.baseline_named("BL1");
    REQUIRE(bl.has_value());
    CHECK(bl->lifecycle == kBaselineDraft);
    auto members = h.baselines->get_members(bl->baseline_id);
    CHECK(members.size() == 2);
    CHECK(h.audit_count("guaranteed_state.baseline.create", "success") == 1);
}

TEST_CASE("create_baseline_from_form reports a duplicate name without a second row",
          "[pg][guardian_routes][baseline][create][conflict]") {
    Harness h;
    auto path = std::string(kBaselinesPath) + "?name=Dupe";
    REQUIRE(h.sink.dispatch("POST", path, "", "application/x-www-form-urlencoded") != nullptr);

    auto res = h.sink.dispatch("POST", path, "", "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    // htmx does not swap 4xx bodies, so the conflict surfaces as 200 + a banner.
    CHECK(res->status == 200);
    CHECK(res->body.find("already exists") != std::string::npos);
    // The banner keeps its stable gs-error-banner marker (the Spark load generator keys on it).
    CHECK(res->body.find("gs-error-banner") != std::string::npos);
    CHECK(h.baselines->list_baselines().size() == 1);
}

TEST_CASE("create_baseline_from_form is gated on GuaranteedState:Write",
          "[pg][guardian_routes][baseline][create][rbac]") {
    Harness h;
    h.denied = {"GuaranteedState:Write"};

    auto res = h.sink.dispatch("POST", std::string(kBaselinesPath) + "?name=BL1", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 403);
    CHECK(h.baselines->list_baselines().empty());
    CHECK(h.audit_count("guaranteed_state.baseline.create", "success") == 0);
}

TEST_CASE("deploy_baseline marks deployed, writes the snapshot, and pushes fleet-wide",
          "[pg][guardian_routes][baseline][deploy]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);

    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->lifecycle == kBaselineDeployed);
    CHECK_FALSE(bl->deployed_snapshot.empty());

    // Fleet convergence: exactly one full_sync push, and the gate now enforces g1.
    REQUIRE(h.pushes.size() == 1);
    CHECK(h.pushes[0].full_sync == true);
    auto enforced = h.baselines->deployed_member_rule_ids();
    REQUIRE(enforced.has_value());
    CHECK(enforced->count("g1") == 1);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "success") == 1);
}

TEST_CASE("baseline deploy and delete refusals mark a lost audit row with Sec-Audit-Failed",
          "[pg][guardian_routes][baseline][deploy][delete][audit]") {
    Harness h;
    h.audit_ok = false;

    // An absent baseline is refused (a `denied` row); a lost row sets the header and leaves the
    // refusal body as it was.
    auto d = h.sink.dispatch("POST", "/fragments/guardian/baseline/nope/deploy?acknowledge_empty_rule_set=true", "",
                             "application/x-www-form-urlencoded");
    REQUIRE(d != nullptr);
    CHECK(d->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(d->body.find("Baseline not found") != std::string::npos);

    auto x = h.sink.dispatch("POST", "/fragments/guardian/baseline/nope/delete", "",
                             "application/x-www-form-urlencoded");
    REQUIRE(x != nullptr);
    CHECK(x->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(x->body.find("Baseline not found") != std::string::npos);
    CHECK(h.audit_attempts == 2);

    // Control: with the sink working, the same refusals carry no header.
    h.audit_ok = true;
    auto ok = h.sink.dispatch("POST", "/fragments/guardian/baseline/nope/deploy?acknowledge_empty_rule_set=true", "",
                              "application/x-www-form-urlencoded");
    REQUIRE(ok != nullptr);
    CHECK(ok->get_header_value("Sec-Audit-Failed").empty());
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "denied") == 1);
}

TEST_CASE("deploy_baseline is gated on GuaranteedState:Push (no push when denied)",
          "[pg][guardian_routes][baseline][deploy][rbac]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.denied = {"GuaranteedState:Push"};

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 403);

    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->lifecycle == kBaselineDraft); // still a draft
    CHECK(h.pushes.empty());                // the fleet was never touched
    auto enforced = h.baselines->deployed_member_rule_ids();
    REQUIRE(enforced.has_value());
    CHECK(enforced->empty());
}

TEST_CASE("deploy_baseline on a store degraded AFTER open reports degraded, never "
          "\"Baseline not found\"",
          "[pg][guardian_routes][baseline][deploy][degraded]") {
    // Pins governance UP-3 / the store_ok fix: get_baseline's is_open() is a
    // bool cached at construction, never re-probed, so a connection lost
    // AFTER open (not before) reaches a REAL query failure, not the trivial
    // "never opened" guard case. Pattern: test_access_review_model.cpp's R1
    // (`engine_db->drop_now()` mid-test, dropping the database out from under
    // an already-`is_open()==true` store). Also pins the compliance-officer
    // finding that the "degraded" audit emission on deploy_baseline was
    // itself untested.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"}); // genuinely exists before the drop

    // drop_now(), not reset(): the destructor may only QUEUE the drop
    // (PgDeferredDropper), and the deploy below must find the database gone.
    h.bl_db_pg->drop_now(); // DROP DATABASE ... WITH (FORCE) — kills bl_pool's connections

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200); // errors render inline in the modal, not as an HTTP error
    CHECK(res->body.find("degraded") != std::string::npos);
    CHECK(res->body.find("not found") == std::string::npos); // must NOT misreport as absent

    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "degraded") == 1);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "denied") == 0);
    CHECK(h.pushes.empty()); // never reached the push fan-out
}

// ═════════════════════════════════════════════════════════════════════════
// Governance finding SEC-2 (governance.d/4037-guardian-read-twins.*.jsonl):
// ADR-0038 fix — a degraded agent_rule_statuses() read on the per-guard and
// per-baseline detail pages now renders a distinct "degraded" placeholder,
// never a silent empty census indistinguishable from "no devices report
// this guard/baseline". Sabotages ONLY the census table
// (guardian_agent_rule_status) via a raw connection — NOT the
// bl_db_pg->drop_now()/DROP-DATABASE pattern the deploy_baseline degrade
// test above uses — because get_rule() (a DIFFERENT table,
// guaranteed_state_rules) must keep succeeding so the page reaches the
// census read instead of falling through to the earlier, differently-
// handled "Guard/Baseline not found" placeholder (get_rule's own degrade is
// pinned by its own test, "guard detail page: a degraded rule read ...").
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("guard detail page: a degraded status read renders a degrade placeholder, "
          "never an empty census",
          "[pg][guardian_routes][guard][degraded][adr0038]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.agents_json = R"([{"agent_id":"WS-1","hostname":"ws1","os":"windows"}])";

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guardian_agent_rule_status")};
        REQUIRE(d.ok());
    }

    auto res = h.sink.Get("/fragments/guardian/guard/g1/page");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200); // fragments render inline, not as an HTTP error
    CHECK(res->body.find("degraded") != std::string::npos);
    // Must NOT render as though zero devices report this guard, and must not
    // fall through to the earlier "Guard not found" placeholder either — the
    // guard genuinely exists (get_rule still succeeds), only the status read
    // failed.
    CHECK(res->body.find("Guard not found") == std::string::npos);
}

TEST_CASE("baseline detail page: a degraded status read renders a degrade placeholder, "
          "never an empty per-member rollup",
          "[pg][guardian_routes][baseline][degraded][adr0038]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guardian_agent_rule_status")};
        REQUIRE(d.ok());
    }

    auto res = h.sink.Get("/fragments/guardian/baseline/bl1/page");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body.find("degraded") != std::string::npos);
    CHECK(res->body.find("Baseline not found") == std::string::npos);
}

TEST_CASE("editing a deployed Baseline does not change what the fleet enforces until re-deploy",
          "[pg][guardian_routes][baseline][snapshot][security]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    h.seed_baseline("bl1", "BL1", {"g1"});

    // Deploy with just g1 → that is the enforced set.
    REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                            "application/x-www-form-urlencoded") != nullptr);
    {
        auto enforced = h.baselines->deployed_member_rule_ids();
        REQUIRE(enforced.has_value());
        CHECK(enforced->size() == 1);
        CHECK(enforced->count("g1") == 1);
    }
    const std::size_t pushes_after_deploy = h.pushes.size();

    // Edit members to {g1, g2} via the Write-gated update handler (no re-deploy).
    const auto edit_token = h.baselines->get_baseline("bl1")->updated_at;
    auto res = h.sink.dispatch("POST",
                               "/fragments/guardian/baseline/bl1?name=BL1&guards=GuardOne&guards=GuardTwo"
                               "&expected_updated_at=" + std::to_string(edit_token),
                               "", "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);

    // Live membership changed...
    CHECK(h.baselines->get_members("bl1").size() == 2);
    // ...but the ENFORCED set (the deployed snapshot) did NOT — and no push fired.
    {
        auto enforced = h.baselines->deployed_member_rule_ids();
        REQUIRE(enforced.has_value());
        CHECK(enforced->size() == 1);
        CHECK(enforced->count("g1") == 1);
        CHECK(enforced->count("g2") == 0);
    }
    CHECK(h.pushes.size() == pushes_after_deploy); // update did not converge the fleet

    // A Push-gated re-deploy is what promotes the edit to the enforced set.
    REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                            "application/x-www-form-urlencoded") != nullptr);
    auto enforced = h.baselines->deployed_member_rule_ids();
    REQUIRE(enforced.has_value());
    CHECK(enforced->size() == 2);
    CHECK(enforced->count("g2") == 1);
}

TEST_CASE("delete_baseline_action removes a deployed Baseline and converges the fleet",
          "[pg][guardian_routes][baseline][delete]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                            "application/x-www-form-urlencoded") != nullptr);
    const std::size_t pushes_before_delete = h.pushes.size();

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);

    CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
    auto enforced_after_delete = h.baselines->deployed_member_rule_ids();
    REQUIRE(enforced_after_delete.has_value());
    CHECK(enforced_after_delete->empty());
    CHECK(h.pushes.size() == pushes_before_delete + 1); // convergence push for the removed set
    CHECK(h.audit_count("guaranteed_state.baseline.delete", "success") == 1);
}

TEST_CASE("delete_baseline_action is gated on GuaranteedState:Delete",
          "[pg][guardian_routes][baseline][delete][rbac]") {
    Harness h;
    h.seed_baseline("bl1", "BL1", {});
    h.denied = {"GuaranteedState:Delete"};

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 403);
    CHECK(h.baselines->get_baseline("bl1").has_value()); // still there
    CHECK(h.pushes.empty());                             // the fleet was never touched
}

namespace {

// The last audit row recorded for `action`, or nullptr.
const AuditRecord* last_audit(const Harness& h, const std::string& action) {
    const AuditRecord* found = nullptr;
    for (const auto& a : h.audit_log)
        if (a.action == action)
            found = &a;
    return found;
}

bool has(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

} // namespace

TEST_CASE("the dashboard Baseline deploy and delete routes refuse an MCP-token session",
          "[pg][guardian_routes][baseline][deploy][delete][mcp_tier]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.seed_baseline("bl2", "BL2", {"g1"});
    const int perm_before = h.perm_calls;
    const int mutations_before = h.baseline_mutations;

    h.session_mcp_tier = "supervised";

    SECTION("deploy: 403, a toast naming the MCP tool, a denied row, nothing stored or pushed") {
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
                                   "application/x-www-form-urlencoded");
        REQUIRE(res != nullptr);
        CHECK(res->status == 403);
        CHECK(res->body.find("deploy_guardian_baseline") != std::string::npos);
        CHECK(res->get_header_value("HX-Trigger").find("deploy_guardian_baseline") !=
              std::string::npos);
        CHECK(h.audit_count("guaranteed_state.baseline.deploy", "denied") == 1);
        CHECK(h.audit_count("guaranteed_state.baseline.deploy", "success") == 0);
        const auto* row = last_audit(h, "guaranteed_state.baseline.deploy");
        REQUIRE(row != nullptr);
        CHECK(row->target_id == "bl1");
        CHECK(row->detail.find("mcp_tier='supervised'") != std::string::npos);
        CHECK(h.pushes.empty());
        CHECK(h.baseline_mutations == mutations_before);
        CHECK(h.perm_calls == perm_before); // refused before the permission gate
        auto bl = h.baselines->get_baseline("bl1");
        REQUIRE(bl.has_value());
        CHECK(bl->lifecycle != kBaselineDeployed);
        CHECK(bl->deployed_snapshot.empty());
    }

    SECTION("delete: 403, a toast naming the MCP tool, a denied row, the Baseline kept") {
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl2/delete", "",
                                   "application/x-www-form-urlencoded");
        REQUIRE(res != nullptr);
        CHECK(res->status == 403);
        CHECK(res->body.find("delete_guardian_baseline") != std::string::npos);
        CHECK(res->get_header_value("HX-Trigger").find("delete_guardian_baseline") !=
              std::string::npos);
        CHECK(h.audit_count("guaranteed_state.baseline.delete", "denied") == 1);
        CHECK(h.audit_count("guaranteed_state.baseline.delete", "success") == 0);
        const auto* row = last_audit(h, "guaranteed_state.baseline.delete");
        REQUIRE(row != nullptr);
        CHECK(row->target_id == "bl2");
        CHECK(row->detail.find("mcp_tier='supervised'") != std::string::npos);
        CHECK(h.pushes.empty());
        CHECK(h.baseline_mutations == mutations_before);
        CHECK(h.perm_calls == perm_before);
        CHECK(h.baselines->get_baseline("bl2").has_value());
    }

    SECTION("a plain cookie session (no mcp_tier) still deploys and deletes") {
        h.session_mcp_tier.clear();
        auto dep = h.sink.dispatch("POST",
                                   "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true",
                                   "", "application/x-www-form-urlencoded");
        REQUIRE(dep != nullptr);
        CHECK(dep->status == 200);
        CHECK(h.audit_count("guaranteed_state.baseline.deploy", "success") == 1);
        CHECK(h.pushes.size() == 1);
        auto del = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl2/delete", "",
                                   "application/x-www-form-urlencoded");
        REQUIRE(del != nullptr);
        CHECK(del->status == 200);
        CHECK(h.audit_count("guaranteed_state.baseline.delete", "success") == 1);
        CHECK_FALSE(h.baselines->get_baseline("bl2").has_value());
    }
}

TEST_CASE("deploy_baseline: a push that reports a degraded store read audits degraded and warns",
          "[pg][guardian_routes][baseline][deploy][degraded]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.push_result = -2;

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "degraded") == 1);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "success") == 0);
    const auto* row = last_audit(h, "guaranteed_state.baseline.deploy");
    REQUIRE(row != nullptr);
    CHECK(has(row->detail, "a store read degraded - fan-out deferred to reconcile"));
    const auto toast = res->get_header_value("HX-Trigger");
    CHECK(has(toast, "\"level\":\"warning\""));
    CHECK(has(toast, "a store read degraded"));
    CHECK_FALSE(has(toast, "rule store degraded"));
}

TEST_CASE("deploy_baseline: with no push function wired it is NOT audited as a store degrade",
          "[pg][guardian_routes][baseline][deploy][degraded]") {
    Harness h{/*with_metrics=*/true, /*with_push=*/false};
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "degraded") == 0);
    const auto* row = last_audit(h, "guaranteed_state.baseline.deploy");
    REQUIRE(row != nullptr);
    CHECK(row->result == "success");
    CHECK(has(row->detail, "push not wired/failed"));
    const auto toast = res->get_header_value("HX-Trigger");
    CHECK(has(toast, "\"level\":\"warning\""));
    CHECK(has(toast, "fleet fan-out not sent - push not wired or failed"));
    CHECK_FALSE(has(toast, "Baseline deployed"));
}

TEST_CASE("delete_baseline_action: every outcome of the convergence push is told apart",
          "[pg][guardian_routes][baseline][delete][degraded]") {
    const std::string action = "guaranteed_state.baseline.delete";
    SECTION("a store read degraded: audited degraded, warning toast") {
        Harness h;
        h.seed_guard("g1", "GuardOne");
        h.seed_baseline("bl1", "BL1", {"g1"});
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                                "application/x-www-form-urlencoded") != nullptr);
        h.push_result = -2;
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true", "",
                                   "application/x-www-form-urlencoded");
        REQUIRE(res != nullptr);
        CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
        const auto* row = last_audit(h, action);
        REQUIRE(row != nullptr);
        CHECK(row->result == "degraded");
        CHECK(has(row->detail, "fan-out deferred to reconcile"));
        CHECK(has(row->detail, "a store read degraded"));
        const auto toast = res->get_header_value("HX-Trigger");
        CHECK(has(toast, "\"level\":\"warning\""));
        CHECK(has(toast, "a store read degraded"));
    }
    SECTION("agents reached: success with the count") {
        Harness h;
        h.seed_guard("g1", "GuardOne");
        h.seed_baseline("bl1", "BL1", {"g1"});
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                                "application/x-www-form-urlencoded") != nullptr);
        h.push_result = 4;
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true", "",
                                   "application/x-www-form-urlencoded");
        REQUIRE(res != nullptr);
        const auto* row = last_audit(h, action);
        REQUIRE(row != nullptr);
        CHECK(row->result == "success");
        CHECK(has(row->detail, "reconciled agents=4"));
        CHECK(has(res->get_header_value("HX-Trigger"), "\"level\":\"success\""));
    }
    SECTION("zero agents is still a reconciled count") {
        Harness h;
        h.seed_guard("g1", "GuardOne");
        h.seed_baseline("bl1", "BL1", {"g1"});
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                                "application/x-www-form-urlencoded") != nullptr);
        h.push_result = 0;
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true", "",
                                "application/x-www-form-urlencoded") != nullptr);
        const auto* row = last_audit(h, action);
        REQUIRE(row != nullptr);
        CHECK(row->result == "success");
        CHECK(has(row->detail, "reconciled agents=0"));
    }
    SECTION("a draft: no push at all") {
        Harness h;
        h.seed_baseline("bl1", "BL1", {});
        h.push_result = -2;  // would read as a degrade if the push were (wrongly) consulted
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true", "",
                                   "application/x-www-form-urlencoded");
        REQUIRE(res != nullptr);
        CHECK(h.pushes.empty());
        const auto* row = last_audit(h, action);
        REQUIRE(row != nullptr);
        CHECK(row->result == "success");
        CHECK(has(row->detail, "(draft)"));
        CHECK(has(res->get_header_value("HX-Trigger"), "\"level\":\"success\""));
    }
    SECTION("no push function wired: success, but the fleet was not re-converged") {
        Harness h{/*with_metrics=*/true, /*with_push=*/false};
        h.seed_guard("g1", "GuardOne");
        h.seed_baseline("bl1", "BL1", {"g1"});
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                                "application/x-www-form-urlencoded") != nullptr);
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true", "",
                                   "application/x-www-form-urlencoded");
        REQUIRE(res != nullptr);
        CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
        const auto* row = last_audit(h, action);
        REQUIRE(row != nullptr);
        CHECK(row->result == "success");
        CHECK(has(row->detail,
                  "(was deployed; push not wired or failed; fleet not re-converged)"));
        CHECK_FALSE(has(row->detail, "fan-out deferred to reconcile"));
        CHECK(has(res->get_header_value("HX-Trigger"), "\"level\":\"warning\""));
    }
}

TEST_CASE("update_baseline_from_form is gated on GuaranteedState:Write",
          "[pg][guardian_routes][baseline][update][rbac]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.denied = {"GuaranteedState:Write"};

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1?name=Renamed", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 403);
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->name == "BL1");                          // rename did not happen
    CHECK(h.baselines->get_members("bl1").size() == 1); // members untouched
}

TEST_CASE("update_baseline_from_form without Read refuses before the form can be shown again",
          "[pg][guardian_routes][baseline][update][rbac]") {
    // Every refusal of a save re-renders the edit form with the stored name and members, so a
    // caller who holds Write but not Read, and so could never open the form, must be refused
    // before any of that is built.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.denied = {"GuaranteedState:Read"};

    // A stale token would normally earn the re-rendered form with the stored contents.
    auto res = h.sink.dispatch("POST",
                               "/fragments/guardian/baseline/bl1?name=Renamed&expected_updated_at=1",
                               "", "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 403);
    CHECK(res->body.find("BL1") == std::string::npos);
    CHECK(res->body.find("GuardOne") == std::string::npos);
    CHECK(res->body.find("<form") == std::string::npos);
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->name == "BL1");
    CHECK(h.baselines->get_members("bl1").size() == 1);
}

TEST_CASE("update_baseline_from_form with no Guard store refuses and keeps the members",
          "[pg][guardian_routes][baseline][update]") {
    // With no open Guard store no posted name can be resolved, and the edit form can show its member
    // chips only as raw rule ids, so an empty resolved list would replace every stored member with
    // nothing.
    Harness h{/*with_metrics=*/true, /*with_push=*/true, /*with_baseline_store=*/true,
              /*with_guard_store=*/false};
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});

    const auto before = h.baselines->get_baseline("bl1");
    REQUIRE(before.has_value());
    auto res = h.sink.dispatch("POST",
                               "/fragments/guardian/baseline/bl1?name=Renamed&expected_updated_at=" +
                                   std::to_string(before->updated_at),
                               "", "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200); // htmx inline-banner convention
    CHECK(res->body.find("Guard store unavailable. Try again later.") != std::string::npos);
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->name == "BL1");
    CHECK(h.baselines->get_members("bl1").size() == 1);

    // A create that names a Guard is refused the same way and stores nothing.
    auto created = h.sink.dispatch("POST", std::string(kBaselinesPath) + "?name=BL2&guards=GuardOne",
                                   "", "application/x-www-form-urlencoded");
    REQUIRE(created != nullptr);
    CHECK(created->status == 200);
    CHECK(created->body.find("Guard store unavailable. Try again later.") != std::string::npos);
    CHECK(h.baselines->list_baselines().size() == 1);

    // A create that names no Guard, or only a blank one, needs no name lookup and succeeds with no
    // members.
    auto none = h.sink.dispatch("POST", std::string(kBaselinesPath) + "?name=BL3", "",
                                "application/x-www-form-urlencoded");
    REQUIRE(none != nullptr);
    CHECK(none->body.find("Guard store unavailable") == std::string::npos);
    auto blank = h.sink.dispatch("POST", std::string(kBaselinesPath) + "?name=BL4&guards=", "",
                                 "application/x-www-form-urlencoded");
    REQUIRE(blank != nullptr);
    CHECK(blank->body.find("Guard store unavailable") == std::string::npos);
    CHECK(h.baselines->list_baselines().size() == 3);
}

TEST_CASE("create_baseline_from_form rejects an unknown member Guard name",
          "[pg][guardian_routes][baseline][create]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");

    auto res = h.sink.dispatch(
        "POST", std::string(kBaselinesPath) + "?name=BL1&guards=GuardOne&guards=NoSuchGuard", "",
        "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200); // htmx inline-banner convention
    CHECK(res->body.find("Unknown Guard") != std::string::npos);
    // The unknown name is rejected before the Baseline is created — nothing persists.
    CHECK(h.baselines->list_baselines().empty());
}

// ── Full-page detail routes (governance Gate-3 QA: the /page fragments + page
//    shells had zero handler-level tests; the GuaranteedState:Read gate and the
//    shell auth-redirect are the access-control properties these lock). ─────────

TEST_CASE("guard/baseline /page fragments are gated on GuaranteedState:Read",
          "[pg][guardian_routes][page][rbac]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.denied = {"GuaranteedState:Read"};

    auto g = h.sink.dispatch("GET", "/fragments/guardian/guard/g1/page", "", "");
    REQUIRE(g != nullptr);
    CHECK(g->status == 403);
    auto b = h.sink.dispatch("GET", "/fragments/guardian/baseline/bl1/page", "", "");
    REQUIRE(b != nullptr);
    CHECK(b->status == 403);
}

// ── SEC-2 regression coverage: a service-scoped API token (e.g. a token
// carrying the seeded ITServiceOwner role's GuaranteedState:Read grant) must
// be blanket-denied on every fleet-wide/identity-bearing Guardian fragment —
// perm_fn_'s service-token branch checks only the ITServiceOwner ROLE, never
// the token's own service-tag scope, so perm_fn_ alone is not confinement.
// /status and /guards/ /events had NO permission-gate test at all before this. ──

TEST_CASE("Guardian data fragments deny a service-scoped token, regardless of "
          "GuaranteedState:Read",
          "[pg][guardian_routes][rbac][security]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.session_token_scope_service = "printers"; // any non-empty service scope

    auto status = h.sink.dispatch("GET", "/fragments/guardian/status", "", "");
    REQUIRE(status != nullptr);
    CHECK(status->status == 403);

    auto guards = h.sink.dispatch("GET", "/fragments/guardian/guards", "", "");
    REQUIRE(guards != nullptr);
    CHECK(guards->status == 403);

    auto events = h.sink.dispatch("GET", "/fragments/guardian/events", "", "");
    REQUIRE(events != nullptr);
    CHECK(events->status == 403);

    auto guard_page = h.sink.dispatch("GET", "/fragments/guardian/guard/g1/page", "", "");
    REQUIRE(guard_page != nullptr);
    CHECK(guard_page->status == 403);
    CHECK(guard_page->body.find("GuardOne") == std::string::npos); // no identity leaked

    auto baselines = h.sink.dispatch("GET", "/fragments/guardian/baselines", "", "");
    REQUIRE(baselines != nullptr);
    CHECK(baselines->status == 403);

    auto baseline_page = h.sink.dispatch("GET", "/fragments/guardian/baseline/bl1/page", "", "");
    REQUIRE(baseline_page != nullptr);
    CHECK(baseline_page->status == 403);

    // Important finding from external review (PR #3156): the create/edit
    // FORM fragments were missed alongside the data-bearing fragments above
    // - baseline-form and the edit form both seed a Member-guards datalist
    // from store_->list_rules(), disclosing the fleet-wide rule catalogue
    // (and, for edit, one baseline's own name + members) to an otherwise-
    // unconfined service-scoped token.
    auto guard_form = h.sink.dispatch("GET", "/fragments/guardian/guard-form", "", "");
    REQUIRE(guard_form != nullptr);
    CHECK(guard_form->status == 403);

    auto baseline_form = h.sink.dispatch("GET", "/fragments/guardian/baseline-form", "", "");
    REQUIRE(baseline_form != nullptr);
    CHECK(baseline_form->status == 403);

    auto baseline_edit = h.sink.dispatch("GET", "/fragments/guardian/baseline/bl1/edit", "", "");
    REQUIRE(baseline_edit != nullptr);
    CHECK(baseline_edit->status == 403);
    CHECK(baseline_edit->body.find("BL1") == std::string::npos); // no identity leaked
    CHECK(baseline_edit->body.find("GuardOne") == std::string::npos);

    // Denied before any READ audit (no evidence of unauthorized DATA access to
    // conflate with a legitimate one) — but the denial itself IS recorded, one
    // row per fragment probed, so a probing service token leaves a trace.
    REQUIRE(h.audit_log.size() == 9);
    for (const auto& a : h.audit_log) {
        CHECK(a.action == "guaranteed_state.fragment.access_denied");
        CHECK(a.result == "denied");
    }
}

TEST_CASE("status/guards/events fragments are gated on GuaranteedState:Read (previously untested)",
          "[pg][guardian_routes][rbac]") {
    Harness h;
    h.denied = {"GuaranteedState:Read"};

    auto status = h.sink.dispatch("GET", "/fragments/guardian/status", "", "");
    REQUIRE(status != nullptr);
    CHECK(status->status == 403);

    auto guards = h.sink.dispatch("GET", "/fragments/guardian/guards", "", "");
    REQUIRE(guards != nullptr);
    CHECK(guards->status == 403);

    auto events = h.sink.dispatch("GET", "/fragments/guardian/events", "", "");
    REQUIRE(events != nullptr);
    CHECK(events->status == 403);

    auto baselines = h.sink.dispatch("GET", "/fragments/guardian/baselines", "", "");
    REQUIRE(baselines != nullptr);
    CHECK(baselines->status == 403);
}

TEST_CASE("an ordinary (non-service-scoped) session still reaches every Guardian fragment",
          "[pg][guardian_routes][rbac]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    // session_token_scope_service left empty (default) — the ordinary path.

    for (const char* path :
         {"/fragments/guardian/status", "/fragments/guardian/guards",
          "/fragments/guardian/events", "/fragments/guardian/guard/g1/page",
          "/fragments/guardian/baselines", "/fragments/guardian/baseline/bl1/page",
          "/fragments/guardian/guard-form", "/fragments/guardian/baseline-form",
          "/fragments/guardian/baseline/bl1/edit"}) {
        auto res = h.sink.dispatch("GET", path, "", "");
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
    }
}

// ── Governance finding (guardian-confinement-2298 Gate 2/4/5/6, six
// independent confirmations): the six MUTATING fragments below had NO
// service-scoped-token deny at all, unlike their six GET siblings above in
// this same file — deploy_baseline's fleet-wide full_sync push meant a
// service-scoped token could change what every OTHER service's agents
// enforce, not just read it. Mutation-tested per chaos-injector's CH-1
// design: this test was confirmed to fail (403 becomes 200, h.pushes gains
// an entry) when deny_service_scoped_mutation_'s call sites are reverted,
// before being restored to this passing state. ──

TEST_CASE("Guardian MUTATING fragments deny a service-scoped token, regardless of "
          "GuaranteedState:Write/Push/Delete, and nothing changes",
          "[pg][guardian_routes][rbac][security]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.session_token_scope_service = "printers"; // any non-empty service scope

    auto create_guard = h.sink.dispatch("POST", "/fragments/guardian/guards?name=NewGuard", "",
                                        "application/x-www-form-urlencoded");
    REQUIRE(create_guard != nullptr);
    CHECK(create_guard->status == 403);

    auto enable = h.sink.dispatch("POST", "/fragments/guardian/guard/g1/enabled?value=0", "",
                                  "application/x-www-form-urlencoded");
    REQUIRE(enable != nullptr);
    CHECK(enable->status == 403);

    auto create_baseline = h.sink.dispatch("POST", "/fragments/guardian/baselines?name=NewBL", "",
                                           "application/x-www-form-urlencoded");
    REQUIRE(create_baseline != nullptr);
    CHECK(create_baseline->status == 403);

    auto deploy = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                                  "application/x-www-form-urlencoded");
    REQUIRE(deploy != nullptr);
    CHECK(deploy->status == 403);

    auto update = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1?name=Renamed", "",
                                  "application/x-www-form-urlencoded");
    REQUIRE(update != nullptr);
    CHECK(update->status == 403);

    auto del = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(del != nullptr);
    CHECK(del->status == 403);

    // The load-bearing assertions: NOT ONE of the six attempts had any effect.
    CHECK(h.pushes.empty()); // deploy never reached push_fn_ — no fleet convergence
    auto rules = h.store->list_rules();
    REQUIRE(rules.has_value());
    CHECK(rules->size() == 1); // still just g1 — create_guard never persisted
    auto g1 = h.store->get_rule("g1");
    REQUIRE(g1.has_value());
    REQUIRE(g1->has_value());
    CHECK((*g1)->enabled == true); // enable(value=0) never applied
    CHECK(h.baselines->list_baselines().size() == 1); // still just BL1 — create_baseline never persisted
    auto bl1 = h.baseline_named("BL1");
    REQUIRE(bl1.has_value());
    CHECK(bl1->lifecycle == kBaselineDraft); // deploy never applied
    CHECK(bl1->baseline_id == "bl1");        // delete never applied (still present)

    // Each denial reuses its own action's real success-path verb (result=denied)
    // — deliberately NOT a shared generic verb, since (unlike the read fragments'
    // /status etc., which have no per-open success audit to extend) all six of
    // these mutations already have one.
    REQUIRE(h.audit_log.size() == 6);
    const std::vector<std::string> expected_actions = {
        "guaranteed_state.rule.create",     "guaranteed_state.rule.update",
        "guaranteed_state.baseline.create", "guaranteed_state.baseline.deploy",
        "guaranteed_state.baseline.update", "guaranteed_state.baseline.delete"};
    for (std::size_t i = 0; i < h.audit_log.size(); ++i) {
        CHECK(h.audit_log[i].action == expected_actions[i]);
        CHECK(h.audit_log[i].result == "denied");
    }
}

TEST_CASE("Guardian mutating fragments are still gated on GuaranteedState:Write/Push/Delete "
          "(previously untested)",
          "[pg][guardian_routes][rbac]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.denied = {"GuaranteedState:Write", "GuaranteedState:Push", "GuaranteedState:Delete"};

    auto create_guard = h.sink.dispatch("POST", "/fragments/guardian/guards?name=NewGuard", "",
                                        "application/x-www-form-urlencoded");
    REQUIRE(create_guard != nullptr);
    CHECK(create_guard->status == 403);

    auto deploy = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                                  "application/x-www-form-urlencoded");
    REQUIRE(deploy != nullptr);
    CHECK(deploy->status == 403);

    auto del = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(del != nullptr);
    CHECK(del->status == 403);
}

TEST_CASE("the per-guard drilldown emits a guaranteed_state.rule.view audit-on-open, scoped to "
          "the CORRECT guard",
          "[pg][guardian_routes][audit][security]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo"); // a second guard in scope, to prove target_id isn't hardcoded

    auto res = h.sink.dispatch("GET", "/fragments/guardian/guard/g2/page", "", "");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    REQUIRE(h.audit_count("guaranteed_state.rule.view", "success") == 1);
    CHECK(h.audit_log[0].target_id == "g2"); // the OPENED guard, not the first-seeded one
    // Every other fragment is NOT the worst-disclosure surface and stays
    // un-audited (matches its existing set-and-proceed dashboard-read posture).
    CHECK(h.audit_log.size() == 1);
}

TEST_CASE("guard/baseline /page fragments render a seeded id",
          "[pg][guardian_routes][page][render]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});

    auto g = h.sink.dispatch("GET", "/fragments/guardian/guard/g1/page", "", "");
    REQUIRE(g != nullptr);
    CHECK(g->status == 200);
    CHECK(g->body.find("GuardOne") != std::string::npos);
    CHECK(g->body.find("All guards") != std::string::npos); // back-link present

    auto b = h.sink.dispatch("GET", "/fragments/guardian/baseline/bl1/page", "", "");
    REQUIRE(b != nullptr);
    CHECK(b->status == 200);
    CHECK(b->body.find("BL1") != std::string::npos);
    CHECK(b->body.find("All baselines") != std::string::npos);
}

TEST_CASE("guard/baseline /page fragments return a graceful stub for an unknown id",
          "[pg][guardian_routes][page][notfound]") {
    Harness h;
    auto g = h.sink.dispatch("GET", "/fragments/guardian/guard/nope/page", "", "");
    REQUIRE(g != nullptr);
    CHECK(g->status == 200);
    CHECK(g->body.find("not found") != std::string::npos);

    auto b = h.sink.dispatch("GET", "/fragments/guardian/baseline/nope/page", "", "");
    REQUIRE(b != nullptr);
    CHECK(b->status == 200);
    CHECK(b->body.find("not found") != std::string::npos);
}

TEST_CASE("guard/baseline detail page shells redirect an unauthenticated request",
          "[pg][guardian_routes][page][auth]") {
    Harness h;
    h.session_user = ""; // unauthenticated → auth_fn returns nullopt

    auto g = h.sink.dispatch("GET", "/guardian/guard/g1", "", "");
    REQUIRE(g != nullptr);
    CHECK((g->status == 301 || g->status == 302 || g->status == 303));
    CHECK(g->get_header_value("Location") == "/login");

    auto b = h.sink.dispatch("GET", "/guardian/baseline/bl1", "", "");
    REQUIRE(b != nullptr);
    CHECK((b->status == 301 || b->status == 302 || b->status == 303));
    CHECK(b->get_header_value("Location") == "/login");
}

TEST_CASE("guard/baseline detail page shells serve the shell with the fragment URL substituted",
          "[pg][guardian_routes][page][auth]") {
    Harness h;
    auto g = h.sink.dispatch("GET", "/guardian/guard/g1", "", "");
    REQUIRE(g != nullptr);
    CHECK(g->status == 200);
    CHECK(g->body.find("/fragments/guardian/guard/g1/page") != std::string::npos); // {{FRAGMENT}}
    auto b = h.sink.dispatch("GET", "/guardian/baseline/bl1", "", "");
    REQUIRE(b != nullptr);
    CHECK(b->status == 200);
    CHECK(b->body.find("/fragments/guardian/baseline/bl1/page") != std::string::npos);
}

// The slate restyle changed two things an operator sees and no assertion pinned either, so a
// revert would have passed: the header's primary action is the solid btn-primary, and a guard's
// state reads "Enabled"/"Disabled" (it was upper-case).
TEST_CASE("/guardian shell: the New Guard header action is btn-primary",
          "[guardian_routes][page]") {
    const std::string_view shell{kGuardianHtml};
    const auto label = shell.find("+ New Guard");
    REQUIRE(label != std::string_view::npos);
    const auto open = shell.rfind("<button", label);
    REQUIRE(open != std::string_view::npos);
    const auto tag = shell.substr(open, label - open);
    CHECK(tag.find("btn-primary") != std::string_view::npos);
    CHECK(tag.find("btn-secondary") == std::string_view::npos);
}

TEST_CASE("guards fragment: a guard state reads Enabled or Disabled and never upper-case",
          "[pg][guardian_routes][page]") {
    Harness h;
    h.seed_guard("g-on", "GuardOn");
    auto off = make_rule("g-off", "GuardOff");
    off.enabled = false;
    h.seed_rule(off);

    auto g = h.sink.dispatch("GET", "/fragments/guardian/guards", "", "");
    REQUIRE(g != nullptr);
    CHECK(g->status == 200);
    CHECK(g->body.find(">Enabled</span>") != std::string::npos);
    CHECK(g->body.find(">Disabled</span>") != std::string::npos);
    CHECK(g->body.find("ENABLED") == std::string::npos);
    CHECK(g->body.find("DISABLED") == std::string::npos);
}

// Governance sec-H1: the Guard page renders `severity` into a CSS class attribute.
// A hostile severity (seeded straight into the store, bypassing create-time enum
// validation) must be html-escaped at the output, never reflected raw.
TEST_CASE("guard /page escapes a hostile severity in the class attribute",
          "[pg][guardian_routes][page][security]") {
    Harness h;
    auto r = make_rule("g1", "GuardOne");
    r.severity = "\"><img src=x onerror=alert(1)>";
    REQUIRE(h.store->create_rule(r));

    auto g = h.sink.dispatch("GET", "/fragments/guardian/guard/g1/page", "", "");
    REQUIRE(g != nullptr);
    CHECK(g->status == 200);
    // The security property: the payload's '<' and '"' must be HTML-escaped so it
    // cannot break out of the class attribute. (The inert text "onerror=alert"
    // survives escaping as harmless &lt;-quoted text — that's expected.)
    CHECK(g->body.find("<img") == std::string::npos);      // no raw tag injected
    CHECK(g->body.find("sev-\"><") == std::string::npos);  // attribute not broken out
    CHECK(g->body.find("&lt;img") != std::string::npos);   // proof it was escaped
}

// json-dump-depth-guard fix (#2437-class), C1: render_guard_page_fragment
// parses a rule's stored spec_json back out and render_assertion_values'
// as_str() dump()s any non-string params value (both named fields and the
// unknown-key catch-all loop). B1/B2 close the REST write side, but this
// read path stays reachable against a row written before that fix shipped,
// or by direct DB manipulation - seed the poisoned row DIRECTLY via the
// store (bypassing the now-guarded REST routes), mirroring this branch's
// established pattern for proving a read-side guard independently (see
// test_guardian_push_builder.cpp's build_agent_push depth tests). A raw
// string, never materialised as a live nlohmann::json object at this depth:
// kMcpMaxJsonDepth is 32, the 40-deep bracket chain below is comfortably
// past it and still trivially safe to construct/parse directly in this test
// process, orders of magnitude short of the ~100,000-level depth that
// actually SIGSEGVs the real as_str() dump() call this guard exists to
// prevent.
TEST_CASE("guard /page renders an explicit invalid-data state for a spec_json "
          "nested past the depth guard, never a crash or a false not-found",
          "[pg][guardian_routes][page][security][depth]") {
    Harness h;
    auto r = make_rule("g-deep", "DeepGuard");
    r.spec_json =
        R"({"spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM","nested":)" +
        std::string(40, '[') + std::string(40, ']') +
        R"(}},"remediation":{"type":"alert-only"}})";
    REQUIRE(h.store->create_rule(r));

    auto g = h.sink.dispatch("GET", "/fragments/guardian/guard/g-deep/page", "", "");
    REQUIRE(g != nullptr);
    CHECK(g->status == 200); // fragments render inline, not as an HTTP error
    // The guard genuinely exists (get_rule succeeds) - must render as such,
    // never as though the rule were absent.
    CHECK(g->body.find("DeepGuard") != std::string::npos);
    CHECK(g->body.find("Guard not found") == std::string::npos);
    // Distinct, explicit invalid-data state - not a silently empty "What it
    // checks" section, and not the pre-existing "not available" wording used
    // for a genuinely absent/legacy spec (a different condition entirely).
    CHECK(g->body.find("could not be displayed") != std::string::npos);
    CHECK(g->body.find("structured spec is not available") == std::string::npos);
}

// Positive control: an ordinary, safely-nested structured spec_json still
// renders its assertion values normally - the depth guard above must not
// regress the happy-path "What it checks" render.
TEST_CASE("guard /page still renders assertion values normally for an "
          "ordinary structured spec_json",
          "[pg][guardian_routes][page][security][depth]") {
    Harness h;
    auto r = make_rule("g-safe", "SafeGuard");
    r.spec_json =
        R"({"spark":{"type":"registry-change","params":{}},)"
        R"("assertion":{"type":"registry-value-equals","params":{"hive":"HKLM",)"
        R"("key":"SOFTWARE\\YuzuTest","value_name":"Flag","value_type":"REG_DWORD",)"
        R"("expected":"1"}},"remediation":{"type":"alert-only"}})";
    REQUIRE(h.store->create_rule(r));

    auto g = h.sink.dispatch("GET", "/fragments/guardian/guard/g-safe/page", "", "");
    REQUIRE(g != nullptr);
    CHECK(g->status == 200);
    CHECK(g->body.find("SafeGuard") != std::string::npos);
    CHECK(g->body.find("could not be displayed") == std::string::npos);
    CHECK(g->body.find("HKLM") != std::string::npos); // real assertion value rendered
}

// ── Platform honesty: macOS/Linux agents are no-ops, never "armed" ──────────────
// The agent-side Guardian arms guards on Windows only today; an operator must never
// read a connected Mac as compliant/protected when it enforces nothing.

// Deploy `guard_id` via a fresh Baseline so it actually reaches the fleet — the
// not-implemented surfaces are gated on deployment (a draft Guard reaches no device).
namespace {
void deploy_via_baseline(Harness& h, const std::string& guard_id, const std::string& bid = "bl1") {
    h.seed_baseline(bid, bid, {guard_id});
    auto dep = h.sink.dispatch("POST", "/fragments/guardian/baseline/" + bid + "/deploy?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(dep != nullptr);
    REQUIRE(dep->status == 200);
}
} // namespace

TEST_CASE("overview reports macOS agents as not-implemented, never compliant",
          "[pg][guardian_routes][platform][notimpl]") {
    Harness h;
    // A Guard that targets ALL OSes (empty os_target) so it also targets the Mac,
    // delivered by a DEPLOYED Baseline (not-implemented is gated on deployment).
    auto rule = make_rule("g1", "GuardOne");
    rule.os_target = "";
    REQUIRE(h.store->create_rule(rule));
    deploy_via_baseline(h, "g1");
    // One connected macOS agent (the agent reports os="darwin"); no Windows agents.
    h.agents_json = R"([{"agent_id":"mac-1","hostname":"macbook","os":"darwin"}])";

    SECTION("fleet overview shows the honesty banner + a not-implemented census class") {
        auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("Windows only") != std::string::npos);     // honesty banner
        CHECK(body.find("macOS 1") != std::string::npos);          // per-platform count
        CHECK(body.find("Not implemented") != std::string::npos);  // census legend entry
        // The lone agent is an unenforceable Mac — there is no compliant device-guard
        // cell, so the green "compliant" census segment is never emitted.
        CHECK(body.find("% compliant") == std::string::npos);
    }

    SECTION("per-device drill-down lists the Mac as 'not yet implemented'") {
        auto res = h.sink.Get("/fragments/guardian/guard/g1/page");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("not yet implemented") != std::string::npos);
        CHECK(body.find("macbook") != std::string::npos);
        CHECK(body.find("no-op on macOS") != std::string::npos);
        // It must NEVER render the Mac as compliant.
        CHECK(body.find("&#9679; compliant") == std::string::npos);
    }
}

TEST_CASE("an UNDEPLOYED all-OS Guard does not inflate the not-implemented census",
          "[pg][guardian_routes][platform][notimpl]") {
    Harness h;
    auto rule = make_rule("g1", "GuardOne");
    rule.os_target = "";  // targets macOS…
    REQUIRE(h.store->create_rule(rule));
    // …but it is a member of no deployed Baseline, so it reaches no device.
    h.agents_json = R"([{"agent_id":"mac-1","hostname":"macbook","os":"darwin"}])";

    SECTION("fleet census shows no not-implemented class, AND no banner, for the "
            "undeployed guard") {
        auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
        REQUIRE(res != nullptr);
        // #4252 banner-semantics decision: PAIR-level, not agent-level. The
        // connected Mac owns zero actually-unenforced pairs (its only targeting
        // rule is undeployed, so it reaches no device) — the honesty banner must
        // NOT fire for it. Pre-#4252 this asserted the banner STILL fired here
        // (agent-level: "any connected Mac trips it"), which was itself the
        // over-attribution this fix corrects on the banner, mirroring the
        // census fix below.
        CHECK(res->body.find("Windows only") == std::string::npos);
        // …and the per-device-guard census has no not-implemented pairs (nothing deployed).
        CHECK(res->body.find("Not implemented") == std::string::npos);
    }
    SECTION("per-device drill-down lists no devices for the undeployed guard") {
        auto res = h.sink.Get("/fragments/guardian/guard/g1/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("not yet implemented") == std::string::npos);
        CHECK(res->body.find("macbook") == std::string::npos);
    }
}

TEST_CASE("a deployed Windows-only Guard does not list connected macOS agents",
          "[pg][guardian_routes][platform][notimpl]") {
    Harness h;
    auto rule = make_rule("g1", "WinGuard");  // make_rule sets os_target = "windows"
    REQUIRE(h.store->create_rule(rule));
    deploy_via_baseline(h, "g1");
    h.agents_json = R"([{"agent_id":"mac-1","hostname":"macbook","os":"darwin"}])";

    // Even deployed, the guard targets Windows only, so the Mac is out of scope — not
    // listed as a device and not flagged not-implemented (os_target excludes it).
    auto res = h.sink.Get("/fragments/guardian/guard/g1/page");
    REQUIRE(res != nullptr);
    CHECK(res->body.find("not yet implemented") == std::string::npos);
    CHECK(res->body.find("macbook") == std::string::npos);
}

// ── #4252: guard-type-aware platform support — the double-count fix ──────────
// guardian_guard_supported_on_platform now knows Service guards arm (observe-
// only) on Linux, not just Windows. The core regression: a real Linux Service
// status row must be counted ONCE, never also folded into the synthetic
// not-implemented bucket for the same (agent, rule) pair, across every
// fragment route that computes the census.

TEST_CASE("#4252: a real Linux Service status row is never ALSO folded into "
          "not-implemented — 2 pairs / 50% compliant, not 3 pairs / 33%",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h;
    auto rule = make_rule_with_spark("svc1", "ServiceGuard", "service-status-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "svc1");

    // One online Linux agent reporting real DRIFT, one online Windows agent
    // reporting real COMPLIANCE. Pre-#4252, guardian_enforced_on_platform's
    // blanket Windows-only check ALSO counted the Linux agent as
    // not-implemented for this rule — 3 pairs / 33% compliant instead of the
    // correct 2 pairs / 50%.
    h.agents_json = R"([
        {"agent_id":"lin-1","hostname":"linuxbox","os":"linux"},
        {"agent_id":"win-1","hostname":"winbox","os":"windows"}
    ])";
    h.seed_status("e1", "lin-1", "svc1", "drift.detected");
    h.seed_status("e2", "win-1", "svc1", "guard.compliant");

    SECTION("fleet overview (view=fleet): 50% compliant, no not-implemented, no banner") {
        auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("50% compliant") != std::string::npos);
        CHECK(body.find("Not implemented") == std::string::npos);
        // Both agents own a real, currently-enforced pair — the pair-level
        // honesty banner must not fire for either of them.
        CHECK(body.find("Windows only") == std::string::npos);
    }

    SECTION("by-guard view (view=guard): the card shows the real drift, not not-impl") {
        auto res = h.sink.Get("/fragments/guardian/status?view=guard");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("drifted on 1 of 2 agents") != std::string::npos);
        CHECK(body.find("not impl") == std::string::npos);
    }

    SECTION("by-baseline view (view=baseline): the card shows 50% compliant, no not-impl chip") {
        auto res = h.sink.Get("/fragments/guardian/status?view=baseline");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("50% compliant") != std::string::npos);
        CHECK(body.find("1 of 1 guards drifting") != std::string::npos);
        CHECK(body.find("not impl") == std::string::npos);
    }

    SECTION("guard detail page: both devices listed with real state, no not-implemented row") {
        auto res = h.sink.Get("/fragments/guardian/guard/svc1/page");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("linuxbox") != std::string::npos);
        CHECK(body.find("winbox") != std::string::npos);
        CHECK(body.find("&#9679; drifted") != std::string::npos);
        CHECK(body.find("&#9679; compliant") != std::string::npos);
        CHECK(body.find("not yet implemented") == std::string::npos);
    }

    SECTION("baseline detail page: 50% compliant, no not-implemented") {
        auto res = h.sink.Get("/fragments/guardian/baseline/bl1/page");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("50%") != std::string::npos);
        CHECK(body.find("Not implemented") == std::string::npos);
    }
}

TEST_CASE("a guard.errored lifecycle event renders the pair as errored on the overview and "
          "the guard detail page (C-1)",
          "[pg][guardian_routes][census]") {
    Harness h;
    auto rule = make_rule_with_spark("svc1", "ServiceGuard", "service-status-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "svc1");
    h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
    h.seed_status("e1", "lin-1", "svc1", "guard.errored");

    SECTION("fleet overview: Unhealthy Guards is 1 and the worst-of badge is Action required") {
        auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("<div class=\"stat-num bad\">1</div><div class=\"stat-label\">"
                        "Unhealthy Guards</div>") != std::string::npos);
        CHECK(body.find("Action required") != std::string::npos);
        CHECK(body.find("All compliant") == std::string::npos);
    }
    SECTION("guard detail page lists the device as errored") {
        auto res = h.sink.Get("/fragments/guardian/guard/svc1/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("&#9679; errored") != std::string::npos);
    }
}

TEST_CASE("#4252: Registry/File stay Windows-only, and Service stays unsupported "
          "on macOS — unaffected by the Linux Service fix",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h;
    SECTION("a deployed Registry guard still flags a Linux agent as not-implemented") {
        auto rule = make_rule_with_spark("reg1", "RegGuard", "registry-change");
        h.seed_rule(rule);
        deploy_via_baseline(h, "reg1");
        h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
        auto res = h.sink.Get("/fragments/guardian/guard/reg1/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("not yet implemented") != std::string::npos);
        CHECK(res->body.find("linuxbox") != std::string::npos);
    }
    SECTION("a deployed File guard still flags a Linux agent as not-implemented") {
        auto rule = make_rule_with_spark("file1", "FileGuard", "file-change");
        h.seed_rule(rule);
        deploy_via_baseline(h, "file1");
        h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
        auto res = h.sink.Get("/fragments/guardian/guard/file1/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("not yet implemented") != std::string::npos);
        CHECK(res->body.find("linuxbox") != std::string::npos);
    }
    SECTION("a deployed Service guard still flags a macOS agent as not-implemented") {
        auto rule = make_rule_with_spark("svc2", "ServiceGuard2", "service-status-change");
        h.seed_rule(rule);
        deploy_via_baseline(h, "svc2");
        h.agents_json = R"([{"agent_id":"mac-1","hostname":"macbook","os":"darwin"}])";
        auto res = h.sink.Get("/fragments/guardian/guard/svc2/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("not yet implemented") != std::string::npos);
        CHECK(res->body.find("macbook") != std::string::npos);
    }
}

TEST_CASE("#4252: a real status row for a DIFFERENT rule (same agent) does not "
          "wrongly suppress THIS rule's genuine not-implemented pair",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h;
    // ruleA: no spec_json -> unknown spark.type -> falls back to the
    // Windows-only rule, targets all OSes so it also reaches the Mac.
    auto ruleA = make_rule("regA", "RegA");
    ruleA.os_target = "";
    h.seed_rule(ruleA);
    // ruleB: a Service guard (Linux+Windows supported, not macOS) — deployed
    // alongside ruleA so both are live at once.
    auto ruleB = make_rule_with_spark("svcB", "SvcB", "service-status-change");
    h.seed_rule(ruleB);
    h.seed_baseline("bl1", "bl1", {"regA", "svcB"});
    auto dep = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(dep != nullptr);
    REQUIRE(dep->status == 200);

    h.agents_json = R"([{"agent_id":"mac-1","hostname":"macbook","os":"darwin"}])";
    // mac-1 has a REAL status row for ruleB only. The exclusion index is keyed
    // by (agent, rule) — this must NOT suppress ruleA's genuine
    // not-implemented pair for the SAME agent.
    h.seed_status("e1", "mac-1", "svcB", "guard.compliant");

    auto resA = h.sink.Get("/fragments/guardian/guard/regA/page");
    REQUIRE(resA != nullptr);
    CHECK(resA->body.find("not yet implemented") != std::string::npos);
    CHECK(resA->body.find("macbook") != std::string::npos);

    auto resB = h.sink.Get("/fragments/guardian/guard/svcB/page");
    REQUIRE(resB != nullptr);
    CHECK(resB->body.find("&#9679; compliant") != std::string::npos);
    CHECK(resB->body.find("not yet implemented") == std::string::npos);

    // Fleet view: 1 real compliant pair (svcB) + 1 genuine not-implemented pair
    // (regA), never folded together.
    auto resFleet = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(resFleet != nullptr);
    CHECK(resFleet->body.find("50% compliant") != std::string::npos);
    CHECK(resFleet->body.find("Not implemented") != std::string::npos);
}

TEST_CASE("#4252: malformed or unknown spark.type falls back to the Windows-only "
          "rule — never regresses Registry/File support",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h;
    SECTION("non-string spark.type") {
        auto rule = make_rule("bad1", "Bad1");
        rule.os_target = "";
        rule.spec_json = R"({"spark":{"type":123}})";
        h.seed_rule(rule);
        deploy_via_baseline(h, "bad1");
        h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
        auto res = h.sink.Get("/fragments/guardian/guard/bad1/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("not yet implemented") != std::string::npos);
    }
    SECTION("missing spark block entirely") {
        auto rule = make_rule("bad2", "Bad2");
        rule.os_target = "";
        rule.spec_json = R"({"assertion":{}})";
        h.seed_rule(rule);
        deploy_via_baseline(h, "bad2");
        h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
        auto res = h.sink.Get("/fragments/guardian/guard/bad2/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("not yet implemented") != std::string::npos);
    }
    SECTION("unparseable spec_json") {
        auto rule = make_rule("bad3", "Bad3");
        rule.os_target = "";
        rule.spec_json = "{not valid json";
        h.seed_rule(rule);
        deploy_via_baseline(h, "bad3");
        h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
        auto res = h.sink.Get("/fragments/guardian/guard/bad3/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("not yet implemented") != std::string::npos);
    }
}

TEST_CASE("#4252: an agent with MULTIPLE unenforced pairs is counted ONCE in the "
          "pair-level honesty banner",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h;
    auto rule1 = make_rule("reg1", "Reg1");
    rule1.os_target = "";
    auto rule2 = make_rule("reg2", "Reg2");
    rule2.os_target = "";
    h.seed_rule(rule1);
    h.seed_rule(rule2);
    h.seed_baseline("bl1", "bl1", {"reg1", "reg2"});
    auto dep = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(dep != nullptr);
    REQUIRE(dep->status == 200);
    // One Mac targeted by BOTH deployed rules -> 2 unenforced pairs, but the
    // SAME agent -> the banner's per-platform count must be 1, not 2.
    h.agents_json = R"([{"agent_id":"mac-1","hostname":"macbook","os":"darwin"}])";

    auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(res != nullptr);
    CHECK(res->body.find("macOS 1") != std::string::npos);
    CHECK(res->body.find("macOS 2") == std::string::npos);
}

TEST_CASE("#4252: a Linux agent whose Service guard never arms and never reports "
          "vanishes from the denominator entirely — not double-counted a second way",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h;
    auto rule = make_rule_with_spark("svc1", "ServiceGuard", "service-status-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "svc1");
    // Connected Linux agent targeted by the deployed Service rule, but it NEVER
    // reports any status event for it — the accepted #4252 limitation: agent-
    // side arm failure (D-Bus unavailable, hitting every containerized/compose
    // agent including this repo's own UAT rigs; a disabled build flag; or an
    // invalid unit name) leaves no event for the server to observe. Since
    // guardian_guard_supported_on_platform now says Linux Service IS
    // supported, this pair is no longer folded into "not implemented" either
    // — it must simply be ABSENT everywhere, exactly like an unreported
    // Windows pair already is, never counted twice.
    h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";

    SECTION("fleet overview: no pairs at all, no not-implemented, no banner") {
        auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("Not implemented") == std::string::npos);
        CHECK(body.find("Windows only") == std::string::npos);
        CHECK(body.find("No device check-ins recorded yet") != std::string::npos);
    }

    SECTION("guard detail page: the agent is not listed at all") {
        auto res = h.sink.Get("/fragments/guardian/guard/svc1/page");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("linuxbox") == std::string::npos);
        CHECK(body.find("not yet implemented") == std::string::npos);
        CHECK(body.find("No device has reported this Guard's state yet") != std::string::npos);
    }

    SECTION("baseline detail page: no pairs at all, no not-implemented") {
        auto res = h.sink.Get("/fragments/guardian/baseline/bl1/page");
        REQUIRE(res != nullptr);
        const std::string& body = res->body;
        CHECK(body.find("Not implemented") == std::string::npos);
        CHECK(body.find("No device check-ins recorded yet") != std::string::npos);
    }
}

TEST_CASE("#4252: a real status row for a pair the support matrix still calls "
          "unsupported fires the platform-matrix-stale detectability counter, "
          "and is not double-counted",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    // NOTE on this fixture: registry-change is genuinely Windows-only, both
    // before and after #4252 — this is deliberate. The counter/exclusion
    // predicate is a GENERAL safety net for "the matrix says unsupported, but
    // a real status row exists anyway" (e.g. a future guard type shipping
    // agent-side before this file's matrix catches up), not something special
    // to Service/Linux specifically. Constructing that disagreement directly
    // (a real status row on a pair the matrix still calls unsupported) is the
    // only way to exercise the mechanism today, since the one case #4252
    // itself fixed (Service on Linux) is now correctly classified "supported"
    // and can never reach this code path (see the sibling double-count test
    // above, which asserts exactly that — 0 hits on this counter there).
    Harness h;
    auto rule = make_rule_with_spark("reg1", "RegGuard", "registry-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "reg1");
    h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
    h.seed_status("e1", "lin-1", "reg1", "drift.detected");

    auto counter = [&] {
        return h.metrics
            .counter("yuzu_server_guardian_platform_matrix_stale_total",
                     {{"spark_type", "registry-change"}})
            .value();
    };
    CHECK(counter() == 0.0);

    // Fleet view (call site #1) detects + suppresses the double-count, firing once.
    auto resFleet = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(resFleet != nullptr);
    CHECK(resFleet->body.find("Not implemented") == std::string::npos);
    CHECK(counter() == 1.0);

    // Baseline detail page (call site #3) independently re-derives the same
    // condition for the SAME pair on its own render — a separate render-time
    // detection each time a fragment is loaded, not deduplicated across fragments.
    auto resBaseline = h.sink.Get("/fragments/guardian/baseline/bl1/page");
    REQUIRE(resBaseline != nullptr);
    CHECK(counter() == 2.0);

    // Guard detail page (call site #4) was ALREADY pair-deduped before #4252
    // (its `seen` set), so it was never at risk of the double-count and
    // deliberately does not fire this counter.
    auto resGuard = h.sink.Get("/fragments/guardian/guard/reg1/page");
    REQUIRE(resGuard != nullptr);
    CHECK(resGuard->body.find("&#9679; drifted") != std::string::npos);
    CHECK(resGuard->body.find("not yet implemented") == std::string::npos);
    CHECK(counter() == 2.0);
}

TEST_CASE("#4252: the fixed Linux-Service case never reaches the "
          "platform-matrix-stale counter (it is now correctly classified "
          "supported, not merely double-count-suppressed)",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h;
    auto rule = make_rule_with_spark("svc1", "ServiceGuard", "service-status-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "svc1");
    h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
    h.seed_status("e1", "lin-1", "svc1", "drift.detected");

    auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(res != nullptr);
    CHECK(h.metrics
              .counter("yuzu_server_guardian_platform_matrix_stale_total",
                       {{"spark_type", "service-status-change"}})
              .value() == 0.0);
}

// ── #4252 consolidated round: governance Gate 2/3/6 findings ─────────────────
// A crafted agent_id/rule_id pair embedding the internal join separator must
// never be treated as equivalent to an unrelated (agent, rule) pair. This is a
// regression test for a HIGH finding independently confirmed by
// security-guardian, architect, and compliance-officer against a delimited-
// string composite key (`agent_id + '\x1f' + rule_id`) — the fold now uses a
// real PairStatusKey{agent_id, rule_id} struct + hash functor instead, so no
// separator choice matters.
TEST_CASE("#4252: a crafted \\x1f-embedded agent_id cannot collide with an "
          "unrelated pair's status row (PairStatusKey, not a delimited string)",
          "[pg][guardian_routes][platform][notimpl][4252][security]") {
    Harness h;
    // Genuinely unsupported on Linux (Windows-only guard type) — the pair under
    // test owns NO real status row of its own, so it must render "not
    // implemented".
    auto ruleX = make_rule_with_spark("ruleX", "RegistryGuard", "registry-change");
    h.seed_rule(ruleX);
    deploy_via_baseline(h, "ruleX", "bl1");

    // A second, unrelated rule whose id is chosen so that, under the OLD
    // delimited-string pair_key, agent "agentA" + this rule_id byte-for-byte
    // equals the crafted pair below: pair_key("agentA", "extra\x1fruleX") ==
    // "agentA" '\x1f' "extra" '\x1f' "ruleX" == pair_key("agentA\x1fextra", "ruleX").
    const std::string unrelated_rule_id = std::string("extra") + '\x1f' + "ruleX";
    auto unrelated = make_rule_with_spark(unrelated_rule_id, "Unrelated", "service-status-change");
    h.seed_rule(unrelated);
    deploy_via_baseline(h, unrelated_rule_id, "bl2");
    // A real status row for the UNRELATED pair only — agent "agentA" on
    // `unrelated_rule_id`, nothing to do with ruleX.
    h.seed_status("e1", "agentA", unrelated_rule_id, "guard.compliant");

    // The pair actually under test: a Linux agent whose id happens to embed the
    // separator byte, targeted by ruleX. It owns no status row of its own.
    // Built via nlohmann::json::dump() rather than a hand-typed literal — a raw
    // control byte is not legal unescaped inside a JSON string, and dump()
    // guarantees the correct escape (parse_online_agent_os round-trips it back
    // to the same raw byte create_rule/insert_event stored above via the store's
    // C++ API, which goes straight to parameterised SQL, no JSON envelope).
    const std::string crafted_agent_id = std::string("agentA") + '\x1f' + "extra";
    nlohmann::json agents = nlohmann::json::array();
    agents.push_back(
        {{"agent_id", crafted_agent_id}, {"hostname", "linuxbox"}, {"os", "linux"}});
    h.agents_json = agents.dump();

    auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(res != nullptr);
    // Pre-fix, the collision made has_real_status() wrongly report a real
    // status row for (crafted_agent_id, "ruleX") — silently dropping it from
    // every bucket, so this pair never rendered "Not implemented" at all.
    CHECK(res->body.find("Not implemented") != std::string::npos);
}

// Detectability fix (#4252 consolidated round): an unrecognised spark.type
// token must fold to the "unknown" label, never leak as its own unbounded
// Prometheus series (governance Gate 2/3 finding, cheap fix already shipped —
// this pins it). Read via serialize(), not counter(garbage).value(), because
// calling counter() with an unseen label combination would itself create the
// phantom series this test exists to prove absent.
TEST_CASE("#4252: an unrecognised spark.type folds to the 'unknown' metric label, "
          "never its own series",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h;
    auto rule = make_rule_with_spark("garbage1", "GarbageGuard", "garbage-xyz-not-a-real-type");
    h.seed_rule(rule);
    deploy_via_baseline(h, "garbage1");
    h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
    // Real status row so the pair is a stale-matrix-vs-reality disagreement
    // (matrix falls back to Windows-only for an unrecognised type, so a Linux
    // report here is exactly the "already reports real status" trigger).
    h.seed_status("e1", "lin-1", "garbage1", "guard.compliant");

    auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(res != nullptr);

    // quality-engineer (Gate 8 re-review): asserting the "unknown" label is
    // merely PRESENT in the dump is non-discriminating — register_routes
    // pre-seeds it at 0 regardless of whether this fold ever fires. Assert the
    // actual counter VALUE via the real MetricsRegistry API instead (safe here
    // — "unknown" is pre-seeded, so this read creates no phantom series, unlike
    // reading the raw garbage token directly would).
    CHECK(h.metrics
              .counter("yuzu_server_guardian_platform_matrix_stale_total",
                       {{"spark_type", "unknown"}})
              .value() == 1.0);
    const std::string dump = h.metrics.serialize();
    CHECK(dump.find("garbage-xyz-not-a-real-type") == std::string::npos);
}

// cpp-safety (#4252 Gate 3): the metrics_ == nullptr degrade path — every
// other test wires a real MetricsRegistry, so this path was untested. Must
// not crash, and must simply not emit the counter.
TEST_CASE("#4252: GuardianRoutes with metrics=nullptr degrades cleanly (no crash, "
          "no counter emission)",
          "[pg][guardian_routes][platform][notimpl][4252]") {
    Harness h{/*with_metrics=*/false};
    auto rule = make_rule_with_spark("reg1", "RegGuard", "registry-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "reg1");
    h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";
    // Real status row for a pair the matrix calls unsupported — exactly the
    // note_platform_matrix_stale() trigger, exercised here with metrics_ null.
    h.seed_status("e1", "lin-1", "reg1", "guard.compliant");

    auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    // No crash reaching this line already proves the null-check holds. The
    // exclusion logic itself doesn't depend on metrics_ at all — the real
    // status row still correctly suppresses the synthetic not-implemented
    // fold and renders as the sole, fully compliant pair.
    CHECK(res->body.find("100% compliant") != std::string::npos);
    CHECK(res->body.find("Not implemented") == std::string::npos);
}

// ═════════════════════════════════════════════════════════════════════════
// PR-C (posture): honest Guardian states. No example Guards or events, no
// DEMO banner; absent, degraded and empty are three different texts; the
// toggle and Deploy actions confirm before they post; the 24 h drift readout
// reads a real 24 h window.
// ═════════════════════════════════════════════════════════════════════════

namespace {

// No store at all: the only harness that needs no Postgres. Proves the
// formerly-mocked fragments render an explicit unavailable state.
struct NoStoreHarness {
    GuardianRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    NoStoreHarness() {
        auto auth_fn = [](const httplib::Request&,
                          httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "alice";
            s.role = auth::Role::admin;
            return s;
        };
        auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                          const std::string&) { return true; };
        auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                           const std::string&, const std::string&, const std::string&) -> bool {
            return true;
        };
        auto emit_fn = [](const std::string&, const httplib::Request&, const nlohmann::json&,
                          const nlohmann::json&) {};
        routes.register_routes(sink, auth_fn, perm_fn, audit_fn, emit_fn, nullptr, nullptr,
                               [] { return std::string{"[]"}; },
                               [](const std::string&, bool) { return 0; });
    }
};

std::string iso_utc_ago(int seconds_ago) {
    const std::time_t t = std::time(nullptr) - seconds_ago;
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

} // namespace

TEST_CASE("guards and events fragments with no store render an unavailable state, "
          "never example data",
          "[guardian_routes][honest][mock_removed]") {
    NoStoreHarness h;
    for (const char* path : {"/fragments/guardian/guards", "/fragments/guardian/events",
                             "/fragments/guardian/status"}) {
        INFO(path);
        auto res = h.sink.Get(path);
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
        CHECK(res->body.find("Guardian store unavailable") != std::string::npos);
        CHECK(res->body.find("DEMO DATA") == std::string::npos);
        CHECK(res->body.find("block-smb-445") == std::string::npos);
        CHECK(res->body.find("DESKTOP-A3F") == std::string::npos);
        CHECK(res->body.find("No Guards defined yet") == std::string::npos);
        CHECK(res->body.find("No drift events yet") == std::string::npos);
    }
}

TEST_CASE("guards fragment: a live empty store says no Guards, a degraded read says unavailable",
          "[pg][guardian_routes][honest][degraded]") {
    Harness h;
    auto empty = h.sink.Get("/fragments/guardian/guards");
    REQUIRE(empty != nullptr);
    CHECK(empty->body.find("No Guards defined yet") != std::string::npos);
    CHECK(empty->body.find("temporarily unavailable") == std::string::npos);
    CHECK(empty->body.find("DEMO DATA") == std::string::npos);

    h.seed_guard("g1", "GuardOne");
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guaranteed_state_rules CASCADE")};
        REQUIRE(d.ok());
    }
    auto degraded = h.sink.Get("/fragments/guardian/guards");
    REQUIRE(degraded != nullptr);
    CHECK(degraded->status == 200);
    CHECK(degraded->body.find("Guards temporarily unavailable") != std::string::npos);
    // A degraded read must never read as an empty list.
    CHECK(degraded->body.find("No Guards defined yet") == std::string::npos);
    CHECK(degraded->body.find("DEMO DATA") == std::string::npos);
}

TEST_CASE("events fragment: a live empty log is honest, and the polled route probes nothing "
          "beyond its own gate",
          "[pg][guardian_routes][honest][events]") {
    Harness h;
    h.perm_calls = 0;
    auto res = h.sink.Get("/fragments/guardian/events");
    REQUIRE(res != nullptr);
    CHECK(res->body.find("No drift events yet") != std::string::npos);
    CHECK(res->body.find("DEMO DATA") == std::string::npos);
    CHECK(res->body.find("DESKTOP-A3F") == std::string::npos);
    // S2: the 5 s poll makes exactly the route's own GuaranteedState:Read check;
    // a render-time capability probe here would write an audit row per tick.
    CHECK(h.perm_calls == 1);
}

TEST_CASE("guard toggle and baseline Deploy/Re-deploy ask for confirmation before posting",
          "[pg][guardian_routes][confirm]") {
    Harness h;
    h.seed_rule(armable_rule("g1", "GuardOne"));
    h.seed_baseline("bl1", "BL1", {"g1"});

    auto guards = h.sink.Get("/fragments/guardian/guards");
    REQUIRE(guards != nullptr);
    const auto toggle = guards->body.find("hx-post=\"/fragments/guardian/guard/g1/enabled?value=0\"");
    REQUIRE(toggle != std::string::npos);
    const auto toggle_end = guards->body.find("</button>", toggle);
    const std::string toggle_tag = guards->body.substr(toggle, toggle_end - toggle);
    CHECK(toggle_tag.find("hx-confirm=\"Disable this Guard?") != std::string::npos);
    // The copy must say the change is state-only.
    CHECK(toggle_tag.find("next Baseline deploy or reconcile") != std::string::npos);

    // Draft Baseline: "Deploy" button on the list.
    auto list = h.sink.Get(kBaselinesPath);
    REQUIRE(list != nullptr);
    const auto dep = list->body.find("hx-post=\"/fragments/guardian/baseline/bl1/deploy\"");
    REQUIRE(dep != std::string::npos);
    const std::string dep_tag = list->body.substr(dep, list->body.find("</button>", dep) - dep);
    CHECK(dep_tag.find("hx-confirm=\"Deploy this Baseline?") != std::string::npos);
    CHECK(dep_tag.find("every in-scope agent enforces") != std::string::npos);

    // Deployed: "Re-deploy" on the list and on the Baseline page.
    auto deployed = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                                    "application/x-www-form-urlencoded");
    REQUIRE(deployed != nullptr);
    auto list2 = h.sink.Get(kBaselinesPath);
    REQUIRE(list2 != nullptr);
    CHECK(list2->body.find("hx-confirm=\"Re-deploy this Baseline?") != std::string::npos);

    auto page = h.sink.Get("/fragments/guardian/baseline/bl1/page");
    REQUIRE(page != nullptr);
    CHECK(page->body.find("/deploy',{confirm:'Re-deploy this Baseline?") != std::string::npos);
}

TEST_CASE("fleet status shows a 24 h drift readout that excludes older events",
          "[pg][guardian_routes][status][g3]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_status("e-new-det", "A1", "g1", "drift.detected", iso_utc_ago(600));
    h.seed_status("e-new-det2", "A2", "g1", "drift.detected", iso_utc_ago(1200));
    h.seed_status("e-new-rem", "A1", "g1", "drift.remediated", iso_utc_ago(300));
    h.seed_status("e-old-det", "A3", "g1", "drift.detected", iso_utc_ago(3 * 86400));

    auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(res != nullptr);
    const auto sec = res->body.find("Drift activity (24h)");
    REQUIRE(sec != std::string::npos);
    const std::string win = res->body.substr(sec, 700);
    // Two detections and one remediation in the window; the 3-day-old one is out.
    CHECK(win.find("warn\">2</div><div class=\"stat-label\">Drift events") != std::string::npos);
    CHECK(win.find("good\">1</div><div class=\"stat-label\">Auto-reverted") != std::string::npos);
    // The 7-day card still counts all three detections.
    CHECK(res->body.find("warn\">3</div><div class=\"stat-label\">Drift detected") !=
          std::string::npos);
}

// -- N3: Guard edit / delete twins ----------------------------------------------------

namespace {
constexpr const char* kGuardUpdate = "/fragments/guardian/guard/g1/update";
constexpr const char* kGuardDelete = "/fragments/guardian/guard/g1/delete";
constexpr const char* kForm = "application/x-www-form-urlencoded";

// A Watch (audit-mode) Guard: make_rule() defaults to enforce.
void seed_watch(Harness& h) {
    auto r = make_rule("g1", "GuardOne");
    r.enforcement_mode = "audit";
    h.seed_rule(r);
}
} // namespace

TEST_CASE("guard update: saves metadata, bumps the version, audits the update verb",
          "[pg][guardian_routes][guard][update]") {
    Harness h;
    seed_watch(h);
    auto res = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=Renamed&severity=high&enabled=0",
                               kForm, Harness::same_site());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto row = h.store->get_rule("g1");
    REQUIRE(row);
    REQUIRE(*row);
    CHECK((*row)->name == "Renamed");
    CHECK((*row)->severity == "high");
    CHECK_FALSE((*row)->enabled);
    CHECK((*row)->version == 2);
    CHECK(h.audit_count("guaranteed_state.rule.update", "success") == 1);
    REQUIRE(h.step_up_labels.size() == 1);
    CHECK(h.step_up_labels[0] == "POST /fragments/guardian/guard/{id}/update");
}

TEST_CASE("guard update: step-up refusal leaves the Guard untouched and passes the 401 envelope",
          "[pg][guardian_routes][guard][update]") {
    Harness h;
    seed_watch(h);
    h.step_up_pass = false;
    auto res = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=Renamed", kForm,
                               Harness::same_site());
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(res->body.find("mfa_step_up_required") != std::string::npos);
    CHECK((**h.store->get_rule("g1")).name == "GuardOne");
    CHECK(h.audit_count("guaranteed_state.rule.update", "success") == 0);
}

TEST_CASE("guard update and delete: a service-scoped token is denied before any mutation",
          "[pg][guardian_routes][guard][update][delete]") {
    Harness h;
    seed_watch(h);
    h.session_token_scope_service = "svc";
    auto u = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=X", kForm, Harness::same_site());
    auto d = h.sink.dispatch("POST", std::string(kGuardDelete), "confirm_name=GuardOne", kForm,
                             Harness::same_site());
    REQUIRE(u);
    REQUIRE(d);
    CHECK(u->status == 403);
    CHECK(d->status == 403);
    CHECK(h.step_up_labels.empty());
    CHECK((**h.store->get_rule("g1")).name == "GuardOne");
    CHECK(h.audit_count("guaranteed_state.rule.update", "denied") == 1);
    CHECK(h.audit_count("guaranteed_state.rule.delete", "denied") == 1);
}

TEST_CASE("guard update and delete: a cross-origin or header-less post is refused with csrf_denied",
          "[pg][guardian_routes][guard][update][delete]") {
    Harness h;
    seed_watch(h);
    h.sink.default_headers.clear(); // the second post is header-less on purpose
    std::unordered_map<std::string, std::string> evil{{"Host", "yuzu.test"},
                                                      {"Origin", "https://evil.example"}};
    auto u = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=X", kForm, evil);
    auto d = h.sink.dispatch("POST", std::string(kGuardDelete), "confirm_name=GuardOne", kForm);
    REQUIRE(u);
    REQUIRE(d);
    CHECK(u->status == 403);
    CHECK(d->status == 403);
    CHECK(h.step_up_labels.empty());
    REQUIRE(h.store->get_rule("g1").has_value());
    CHECK(*h.store->get_rule("g1"));
    bool csrf = false;
    for (const auto& a : h.audit_log)
        csrf = csrf || (a.result == "denied" && a.detail == "csrf_denied");
    CHECK(csrf);
}

TEST_CASE("guard update: a different Mode is a 400 and Watch/echoed Mode is accepted",
          "[pg][guardian_routes][guard][update]") {
    Harness h;
    seed_watch(h);

    auto bad = h.sink.dispatch("POST", std::string(kGuardUpdate), "mode=enforce&name=X", kForm,
                               Harness::same_site());
    REQUIRE(bad);
    CHECK(bad->status == 400);
    CHECK((**h.store->get_rule("g1")).name == "GuardOne");
    CHECK(h.audit_count("guaranteed_state.rule.update", "denied") == 1);
    auto ok = h.sink.dispatch("POST", std::string(kGuardUpdate), "mode=watch&name=Y", kForm,
                              Harness::same_site());
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

TEST_CASE("guard update: unknown Guard is 404, bad severity and empty name are 400",
          "[pg][guardian_routes][guard][update]") {
    Harness h;
    seed_watch(h);
    auto nf = h.sink.dispatch("POST", "/fragments/guardian/guard/nope/update", "name=X", kForm,
                              Harness::same_site());
    auto sev = h.sink.dispatch("POST", std::string(kGuardUpdate), "severity=bogus", kForm,
                               Harness::same_site());
    auto nm = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=", kForm, Harness::same_site());
    REQUIRE(nf);
    REQUIRE(sev);
    REQUIRE(nm);
    CHECK(nf->status == 404);
    CHECK(sev->status == 400);
    CHECK(nm->status == 400);

    // enabled is a closed 0/1: "true" must neither disable nor enable the Guard.
    auto en = h.sink.dispatch("POST", std::string(kGuardUpdate), "enabled=true", kForm,
                              Harness::same_site());
    REQUIRE(en);
    CHECK(en->status == 400);
    CHECK((**h.store->get_rule("g1")).enabled);
}

TEST_CASE("guard update: promoting-risk check refuses an enforce Guard on a denylisted target",
          "[pg][guardian_routes][guard][update]") {
    Harness h;
    auto r = make_rule("g1", "GuardOne");
    r.enforcement_mode = "enforce";
    r.spec_json = R"({"spark":{"type":"registry-change"},"assertion":{"type":"registry-value-equals",)"
                  R"("params":{"key":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",)"
                  R"("value_name":"x","expected":"1"}},"remediation":{}})";
    h.seed_rule(r);
    auto res = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=Renamed", kForm,
                               Harness::same_site());
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK((**h.store->get_rule("g1")).name == "GuardOne");
}

TEST_CASE("guard delete: requires the typed name, then removes the Guard and audits the verb",
          "[pg][guardian_routes][guard][delete]") {
    Harness h;
    seed_watch(h);
    auto no = h.sink.dispatch("POST", std::string(kGuardDelete), "confirm_name=guardone", kForm,
                              Harness::same_site());
    REQUIRE(no);
    CHECK(no->status == 400);
    CHECK(*h.store->get_rule("g1"));
    auto yes = h.sink.dispatch("POST", std::string(kGuardDelete), "confirm_name=GuardOne", kForm,
                               Harness::same_site());
    REQUIRE(yes);
    CHECK(yes->status == 200);
    CHECK_FALSE(*h.store->get_rule("g1"));
    CHECK(h.audit_count("guaranteed_state.rule.delete", "success") == 1);
    REQUIRE_FALSE(h.step_up_labels.empty());
    CHECK(h.step_up_labels.back() == "POST /fragments/guardian/guard/{id}/delete");
    auto gone = h.sink.dispatch("POST", std::string(kGuardDelete), "confirm_name=GuardOne", kForm,
                                Harness::same_site());
    REQUIRE(gone);
    CHECK(gone->status == 404);
}

TEST_CASE("guard update and delete are gated on GuaranteedState Write and Delete",
          "[pg][guardian_routes][guard][update][delete]") {
    Harness h;
    seed_watch(h);
    h.denied = {"GuaranteedState:Write", "GuaranteedState:Delete"};
    auto u = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=X", kForm, Harness::same_site());
    auto d = h.sink.dispatch("POST", std::string(kGuardDelete), "confirm_name=GuardOne", kForm,
                             Harness::same_site());
    REQUIRE(u);
    REQUIRE(d);
    CHECK(u->status == 403);
    CHECK(d->status == 403);
    CHECK(h.step_up_labels.empty());
}

TEST_CASE("guard page: Edit and Delete are drawn only when the Write / Delete probe passes",
          "[pg][guardian_routes][guard][page]") {
    Harness h;
    seed_watch(h);
    const std::string page = "/fragments/guardian/guard/g1/page";
    auto all = h.sink.Get(page);
    REQUIRE(all);
    CHECK(all->body.find("data-gp-act=\"edit\"") != std::string::npos);
    CHECK(all->body.find("data-gp-act=\"delete\"") != std::string::npos);
    CHECK(all->body.find("onclick=\"gpEdit") == std::string::npos);

    h.denied = {"GuaranteedState:Delete"};
    auto no_del = h.sink.Get(page);
    REQUIRE(no_del);
    CHECK(no_del->status == 200); // the probe's 403 never reaches the real response
    CHECK(no_del->body.find("data-gp-act=\"edit\"") != std::string::npos);
    CHECK(no_del->body.find("data-gp-act=\"delete\"") == std::string::npos);

    h.denied = {"GuaranteedState:Write", "GuaranteedState:Delete"};
    auto ro = h.sink.Get(page);
    REQUIRE(ro);
    CHECK(ro->status == 200);
    CHECK(ro->body.find("data-gp-act=") == std::string::npos);

    // Exactly Read + Write + Delete per page render; the polled events fragment adds none.
    h.denied.clear();
    h.perm_calls = 0;
    h.sink.Get(page);
    CHECK(h.perm_calls == 3);
}

TEST_CASE("guard page shell: dialog module loads first and the delete copy is the #4304 sentence",
          "[guardian_routes][guard][page][ui]") {
    const std::string html = kGuardianDetailPageHtml;
    const auto dlg = html.find("/static/yuzu-dialog.js");
    const auto ctl = html.find("data-gp-act");
    REQUIRE(dlg != std::string::npos);
    REQUIRE(ctl != std::string::npos);
    CHECK(dlg < ctl);
    CHECK(html.find("Deletes the Guard and its live compliance state; agents already enforcing it keep enforcing until the next push (#4304).") !=
          std::string::npos);
    // The dialog carries no row token, so it must NOT claim a concurrent-edit check (#8952 D-up-1:
    // only the REST and MCP twins compare against the row they read).
    CHECK(html.find("does not check for a concurrent edit") != std::string::npos);
    CHECK(html.find("Last write wins") == std::string::npos);
    CHECK(html.find("(read-only)") != std::string::npos);
}

// ═════════════════════════════════════════════════════════════════════════
// #5795 review remediation — ADR-0033 §9 fail-closed audit, the remaining
// same-site gates, the detail-page toggle confirmation, degraded get_rule.
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("guard update and delete fail closed when the audit row cannot be written",
          "[pg][guardian_routes][guard][update][delete][audit]") {
    Harness h;
    seed_watch(h);
    h.audit_ok = false;

    auto u = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=Renamed&severity=high", kForm,
                             Harness::same_site());
    REQUIRE(u);
    CHECK(u->status == 503);
    CHECK(u->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(u->body.find("updated") == std::string::npos);
    auto row = h.store->get_rule("g1");
    REQUIRE(row);
    REQUIRE(*row);
    CHECK((*row)->name == "GuardOne"); // no row, no mutation
    CHECK((*row)->version == 1);

    auto d = h.sink.dispatch("POST", std::string(kGuardDelete), "confirm_name=GuardOne", kForm,
                             Harness::same_site());
    REQUIRE(d);
    CHECK(d->status == 503);
    CHECK(d->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(d->body.find("deleted") == std::string::npos);
    CHECK(*h.store->get_rule("g1")); // still there
    // Both routes tried to write the row (so the refusal is the fail-closed branch,
    // not a request that never reached the audit step), and neither row persisted.
    CHECK(h.audit_attempts == 2);
    CHECK(h.audit_count("guaranteed_state.rule.update", "success") == 0);
    CHECK(h.audit_count("guaranteed_state.rule.delete", "success") == 0);
}

TEST_CASE("guard update and delete fail closed when the audit sink throws",
          "[pg][guardian_routes][guard][update][delete][audit]") {
    Harness h;
    seed_watch(h);
    h.audit_throws = true;

    auto u = h.sink.dispatch("POST", std::string(kGuardUpdate), "name=Renamed", kForm,
                             Harness::same_site());
    auto d = h.sink.dispatch("POST", std::string(kGuardDelete), "confirm_name=GuardOne", kForm,
                             Harness::same_site());
    REQUIRE(u);
    REQUIRE(d);
    CHECK(u->status == 503);
    CHECK(d->status == 503);
    CHECK(u->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(d->get_header_value("Sec-Audit-Failed") == "true");
    CHECK((**h.store->get_rule("g1")).name == "GuardOne");
    CHECK(*h.store->get_rule("g1"));
}

TEST_CASE("guard Enable/Disable toggle fails closed when the audit row cannot be written",
          "[pg][guardian_routes][guard][audit]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    REQUIRE((**h.store->get_rule("g1")).enabled);
    h.audit_ok = false;
    auto r = h.sink.dispatch("POST", "/fragments/guardian/guard/g1/enabled?value=0", "",
                             "application/x-www-form-urlencoded");
    REQUIRE(r);
    // The fragment convention is 200 + a banner (htmx drops 4xx bodies); the header
    // and the untouched Guard are the fail-closed evidence.
    CHECK(r->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(r->body.find("audit record could not be written") != std::string::npos);
    CHECK((**h.store->get_rule("g1")).enabled);
    CHECK(h.audit_attempts == 1);
    CHECK(h.audit_count("guaranteed_state.rule.update", "success") == 0);

    h.audit_ok = true;
    auto ok = h.sink.dispatch("POST", "/fragments/guardian/guard/g1/enabled?value=0", "",
                              "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK_FALSE((**h.store->get_rule("g1")).enabled);
    CHECK(h.audit_count("guaranteed_state.rule.update", "success") == 1);
}

TEST_CASE("every cookie-authorized Guardian mutation refuses a cross-origin post",
          "[pg][guardian_routes][guard][baseline][csrf]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    const std::unordered_map<std::string, std::string> evil{{"Host", "yuzu.test"},
                                                            {"Origin", "https://evil.example"}};
    const char* const paths[] = {
        "/fragments/guardian/guards?name=NewGuard",
        "/fragments/guardian/guard/g1/enabled?value=0",
        "/fragments/guardian/baselines?name=NewBL",
        "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true",
        "/fragments/guardian/baseline/bl1/delete",
        "/fragments/guardian/baseline/bl1?name=Renamed",
    };
    for (const char* path : paths) {
        CAPTURE(path);
        auto r = h.sink.dispatch("POST", path, "", "application/x-www-form-urlencoded", evil);
        REQUIRE(r);
        CHECK(r->status == 403);
    }
    int csrf = 0;
    for (const auto& a : h.audit_log)
        csrf += (a.result == "denied" && a.detail == "csrf_denied") ? 1 : 0;
    CHECK(csrf == 6);
    // Nothing changed.
    CHECK((**h.store->get_rule("g1")).enabled);
    CHECK(h.pushes.empty());
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->name == "BL1");
}

TEST_CASE("guard detail page: Enable/Disable asks for confirmation, like the list",
          "[pg][guardian_routes][guard][page][confirm]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    auto page = h.sink.Get("/fragments/guardian/guard/g1/page");
    REQUIRE(page);
    const auto at = page->body.find("gpAction('POST','/fragments/guardian/guard/g1/enabled?value=0'");
    REQUIRE(at != std::string::npos);
    const std::string tag = page->body.substr(at, page->body.find("</button>", at) - at);
    CHECK(tag.find("{confirm:'Disable this Guard?") != std::string::npos);
    CHECK(tag.find("next Baseline deploy or reconcile") != std::string::npos);
}

TEST_CASE("guard detail page: a degraded rule read is not shown as Guard not found",
          "[pg][guardian_routes][guard][degraded][adr0038]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guaranteed_state_rules CASCADE")};
        REQUIRE(d.ok());
    }
    auto res = h.sink.Get("/fragments/guardian/guard/g1/page");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("temporarily unavailable") != std::string::npos);
    CHECK(res->body.find("Guard not found") == std::string::npos);
    // A genuinely absent Guard still says so.
    Harness h2;
    auto missing = h2.sink.Get("/fragments/guardian/guard/nope/page");
    REQUIRE(missing);
    CHECK(missing->body.find("Guard not found") != std::string::npos);
}

// ── URL path-segment encoding: the census host link carries ONE encoded segment ──

TEST_CASE("guard detail census: an agent-supplied id is encoded in the /viz/host link, and a "
          "dot-only id gets no link",
          "[pg][guardian_routes][census][url_path_segment]") {
    Harness h;
    auto rule = make_rule_with_spark("svc1", "ServiceGuard", "service-status-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "svc1");

    const std::vector<std::string> ids = {"../../fragments/device/live/run?id=x", "a/b",
                                          "x?y#z", "..", "ok-1"};
    nlohmann::json agents = nlohmann::json::array();
    int n = 0;
    for (const auto& id : ids) {
        agents.push_back({{"agent_id", id}, {"hostname", "host" + std::to_string(n)},
                          {"os", "linux"}});
        h.seed_status("e" + std::to_string(n), id, "svc1", "guard.compliant");
        ++n;
    }
    h.agents_json = agents.dump();

    auto res = h.sink.Get("/fragments/guardian/guard/svc1/page");
    REQUIRE(res != nullptr);
    const auto urls = yuzu::test::url_attr_values(res->body);

    for (const auto& id : {ids[0], ids[1], ids[2], ids[4]}) {
        INFO("id=" << id);
        CHECK(yuzu::test::has_url(urls, "/viz/host/" + yuzu::server::url_path_segment(id)));
    }
    for (const auto& u : urls) {
        CHECK_FALSE(yuzu::test::path_has_dot_segment(u));
        if (u.rfind("/viz/host/", 0) == 0)
            CHECK(yuzu::test::path_slashes(u) == 3);
    }
    // The dot-only device is still listed by name, just not linked.
    CHECK(res->body.find("host3") != std::string::npos);
    CHECK_FALSE(yuzu::test::has_url(urls, "/viz/host/.."));
}

TEST_CASE("guardian overview: 'All compliant' is never shown over an uncertain pair (#5690)",
          "[pg][guardian_routes][ordering]") {
    Harness h;
    auto rule = make_rule_with_spark("svc1", "ServiceGuard", "service-status-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "svc1");
    h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"}])";

    h.seed_status("e1", "lin-1", "svc1", "guard.compliant", "2026-09-01T10:00:00Z");
    {
        auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("All compliant") != std::string::npos);
        CHECK(res->body.find("ordering uncertain") == std::string::npos);
        // The census caption no longer claims "as of last check-in".
        CHECK(res->body.find("as of last check-in") == std::string::npos);
        CHECK(res->body.find("verdict projected by event order") != std::string::npos);
    }
    // An older verdict arriving later is refused and flags the pair.
    h.seed_status("e2", "lin-1", "svc1", "drift.detected", "2026-09-01T09:00:00Z");
    {
        auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
        REQUIRE(res != nullptr);
        CHECK(res->body.find("All compliant") == std::string::npos);
        CHECK(res->body.find("Compliant, ordering uncertain") != std::string::npos);
        CHECK(res->body.find("worst-badge worst-warn") != std::string::npos);
        CHECK(res->body.find("1 guard(s) with uncertain ordering or an unreflected verdict") !=
              std::string::npos);
    }
}

TEST_CASE("every compliance figure shows an uncertain pair beside it (#5690)",
          "[pg][guardian_routes][ordering]") {
    Harness h;
    auto rule = make_rule_with_spark("svc1", "ServiceGuard", "service-status-change");
    h.seed_rule(rule);
    deploy_via_baseline(h, "svc1");
    h.agents_json = R"([{"agent_id":"lin-1","hostname":"linuxbox","os":"linux"},)"
                    R"({"agent_id":"lin-2","hostname":"otherbox","os":"linux"}])";
    // lin-1: a newer verdict, then an older one arriving later (refused, flagged). lin-2: clean.
    h.seed_status("a1", "lin-1", "svc1", "guard.compliant", "2026-09-01T10:00:00Z");
    h.seed_status("a2", "lin-1", "svc1", "drift.detected", "2026-09-01T09:00:00Z");
    h.seed_status("b1", "lin-2", "svc1", "guard.compliant", "2026-09-01T10:00:00Z");
    const std::string phrase = "1 pair with uncertain ordering or an unreflected verdict";
    const std::string pointer =
        "See the Guaranteed State guide, section 'When a verdict is flagged or does not move'.";

    // The pointer sits inside the note that starts at `note_start`, before that note's closing div.
    auto note_contains_pointer = [&](const std::string& body, const std::string& note_start) {
        const auto start = body.find(note_start);
        if (start == std::string::npos)
            return false;
        const auto close = body.find("</div>", start);
        const auto at = body.find(pointer, start);
        return close != std::string::npos && at != std::string::npos && at < close;
    };

    auto count_of = [&](const std::string& body) {
        std::size_t count = 0;
        for (std::size_t pos = body.find(phrase); pos != std::string::npos;
             pos = body.find(phrase, pos + 1))
            ++count;
        return count;
    };
    SECTION("the overview census hint") {
        auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
        REQUIRE(res != nullptr);
        CHECK(count_of(res->body) >= 1);
    }
    SECTION("the per-guard row on the guard view") {
        auto res = h.sink.Get("/fragments/guardian/status?view=guard");
        REQUIRE(res != nullptr);
        CHECK(count_of(res->body) >= 1);
    }
    SECTION("the per-baseline row on the baseline view") {
        auto res = h.sink.Get("/fragments/guardian/status?view=baseline");
        REQUIRE(res != nullptr);
        CHECK(count_of(res->body) >= 1);
    }
    SECTION("the guard page: a note under the hero and a marker on the device row") {
        auto res = h.sink.Get("/fragments/guardian/guard/svc1/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find(phrase + ": each device is counted") != std::string::npos);
        CHECK(res->body.find("&middot; ordering uncertain") != std::string::npos);
        // The note and the row marker both point at the runbook section.
        std::size_t pointers = 0;
        for (std::size_t pos = res->body.find(pointer); pos != std::string::npos;
             pos = res->body.find(pointer, pos + 1))
            ++pointers;
        CHECK(pointers == 2);
        CHECK(note_contains_pointer(res->body, phrase + ": each device is counted"));
    }
    SECTION("the baseline page: a note under the hero and a count on the guard row") {
        auto res = h.sink.Get("/fragments/guardian/baseline/bl1/page");
        REQUIRE(res != nullptr);
        CHECK(res->body.find(phrase + ": the figures above") != std::string::npos);
        CHECK(res->body.find("1 uncertain") != std::string::npos);
        CHECK(res->body.find(pointer) != std::string::npos);
        CHECK(note_contains_pointer(res->body, phrase + ": the figures above"));
    }
}

// -- #5675: the dashboard and the shared rollup agree after a device's census is deleted --
//
// Every figure is read BEFORE and AFTER `delete_agent`: a test that only looked at the cascade
// outcome would pass with an empty-bodied method.
TEST_CASE("a decommissioned device leaves the Guardian overview, the guard views and the rollup "
          "(#5675)",
          "[pg][guardian_routes][decommission]") {
    Harness h;
    h.seed_rule(make_rule_with_spark("r1", "GuardOne", "service-status-change"));
    h.seed_rule(make_rule_with_spark("r2", "GuardTwo", "service-status-change"));
    h.seed_baseline("bl1", "bl1", {"r1", "r2"});
    {
        auto dep = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true", "",
                                   "application/x-www-form-urlencoded");
        REQUIRE(dep != nullptr);
        REQUIRE(dep->status == 200);
    }
    h.agents_json = R"([{"agent_id":"WS-1","hostname":"ws-one-host","os":"linux"},)"
                    R"({"agent_id":"WS-2","hostname":"ws-two-host","os":"linux"}])";
    // r1 is errored on both devices, r2 on WS-1 only.
    h.seed_status("a1", "WS-1", "r1", "guard.errored");
    h.seed_status("a2", "WS-2", "r1", "guard.errored");
    h.seed_status("a3", "WS-1", "r2", "guard.errored");

    const auto page = [&](const char* path) {
        auto res = h.sink.Get(path);
        REQUIRE(res != nullptr);
        REQUIRE(res->status == 200);
        return res->body;
    };
    const auto unhealthy_card = [](int n) {
        return "<div class=\"stat-num bad\">" + std::to_string(n) +
               "</div><div class=\"stat-label\">Unhealthy Guards</div>";
    };
    const auto rollup_errored = [&] {
        const auto rollup = guardian_status_rollup(*h.store, std::nullopt, {"WS-1", "WS-2"});
        REQUIRE(rollup.has_value());
        return rollup->errored_rules;
    };

    // Before.
    {
        const std::string fleet = page("/fragments/guardian/status?view=fleet");
        CHECK(has(fleet, unhealthy_card(2)));
        CHECK(rollup_errored() == 2);
        const std::string by_guard = page("/fragments/guardian/status?view=guard");
        CHECK(has(by_guard, "enforcement failing on 2"));
        CHECK(has(by_guard, "enforcement failing on 1"));
        const std::string r1 = page("/fragments/guardian/guard/r1/page");
        CHECK(has(r1, "Error <b>2</b>"));
        CHECK(has(r1, "ws-one-host"));
        CHECK(has(r1, "ws-two-host"));
    }

    REQUIRE(h.store->delete_agent("WS-1"));

    // After: WS-1 is gone from every census read, WS-2 is untouched, and the shared rollup agrees
    // with the fragment (r2 was errored on WS-1 only, so one fewer rule is errored).
    {
        const std::string fleet = page("/fragments/guardian/status?view=fleet");
        CHECK(has(fleet, unhealthy_card(1)));
        CHECK_FALSE(has(fleet, unhealthy_card(2)));
        CHECK(rollup_errored() == 1);
        const std::string by_guard = page("/fragments/guardian/status?view=guard");
        CHECK(has(by_guard, "enforcement failing on 1"));
        CHECK_FALSE(has(by_guard, "enforcement failing on 2"));
        CHECK(has(by_guard, "No device reports yet")); // r2 had no other reporter
        const std::string r1 = page("/fragments/guardian/guard/r1/page");
        CHECK(has(r1, "Error <b>1</b>"));
        CHECK_FALSE(has(r1, "Error <b>2</b>"));
        CHECK_FALSE(has(r1, "ws-one-host"));
        CHECK(has(r1, "ws-two-host"));
        const auto left = h.store->agent_rule_statuses_for_agent("WS-1");
        REQUIRE(left.has_value());
        CHECK(left->empty());
    }
}

TEST_CASE("dashboard guard create refuses a name over 256 bytes and stores nothing",
          "[pg][guardian_routes][guard][create][sg5]") {
    Harness h;
    const std::string huge(257, 'n');
    auto res = h.sink.dispatch("POST", "/fragments/guardian/guards?name=" + huge, /*body=*/"",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->body.find("name must be at most 256 bytes") != std::string::npos);
    auto rules = h.store->list_rules();
    REQUIRE(rules.has_value());
    CHECK(rules->empty());
}

TEST_CASE("dashboard guard create and edit accept a name of exactly 256 bytes",
          "[pg][guardian_routes][guard][create][update][sg5]") {
    Harness h;
    const std::string exact(256, 'n');
    // A file-exists trigger needs only its two required params, so the create reaches the store.
    auto created = h.sink.dispatch("POST",
                                   "/fragments/guardian/guards?name=" + exact +
                                       "&trigger_type=file-exists&file-exists__path=/etc/x"
                                       "&file-exists__expected=present",
                                   /*body=*/"", "application/x-www-form-urlencoded");
    REQUIRE(created != nullptr);
    CHECK(created->body.find("name must be at most 256 bytes") == std::string::npos);
    auto rules = h.store->list_rules();
    REQUIRE(rules.has_value());
    REQUIRE(rules->size() == 1);
    CHECK((*rules)[0].name == exact);

    h.seed_guard("edit-me", "short");
    const std::string exact_edit(256, 'e');
    auto edited = h.sink.dispatch(
        "POST", "/fragments/guardian/guard/edit-me/update?name=" + exact_edit + "&severity=low", "",
        "application/x-www-form-urlencoded");
    REQUIRE(edited != nullptr);
    CHECK(edited->status == 200);
    auto row = h.store->get_rule("edit-me");
    REQUIRE(row.has_value());
    REQUIRE(row->has_value());
    CHECK((*row)->name == exact_edit);
}

TEST_CASE("dashboard guard edit: an over-long stored name stays editable, a new over-long name is refused",
          "[pg][guardian_routes][guard][update][sg5]") {
    Harness h;
    const std::string stored_name(300, 's'); // stored before the 256-byte bound existed
    h.seed_guard("long-name", stored_name);

    // The edit dialog posts the unchanged name with every save.
    auto keep = h.sink.dispatch(
        "POST", "/fragments/guardian/guard/long-name/update?name=" + stored_name + "&severity=low", "",
        "application/x-www-form-urlencoded");
    REQUIRE(keep != nullptr);
    CHECK(keep->status == 200);
    auto row = h.store->get_rule("long-name");
    REQUIRE(row.has_value());
    REQUIRE(row->has_value());
    CHECK((*row)->severity == "low");

    // A different over-long name is refused and nothing changes.
    auto bad = h.sink.dispatch("POST",
                               "/fragments/guardian/guard/long-name/update?name=" + std::string(300, 'x') +
                                   "&severity=high",
                               "", "application/x-www-form-urlencoded");
    REQUIRE(bad != nullptr);
    CHECK(bad->status == 400);
    CHECK(bad->body.find("name must be at most 256 bytes") != std::string::npos);
    auto after = h.store->get_rule("long-name");
    REQUIRE(after.has_value());
    REQUIRE(after->has_value());
    CHECK((*after)->severity == "low");
    CHECK((*after)->name == stored_name);
}

// ── Baseline dashboard fragments: pins of the CURRENT rendering over the shared read model ─────
// The list card, the Baseline page banner and the status-view card all render the "changes
// pending" signal from ONE predicate (`baseline_members_drifted`), the same one the REST and MCP
// twins use through `build_baseline_summary`. An unreadable deployed snapshot therefore reads as
// pending on every one of them.

namespace {

// Mark `id` deployed with exactly this snapshot text (a valid JSON array, or junk).
void deploy_with_snapshot(Harness& h, const std::string& id, const std::string& snapshot) {
    auto b = h.baselines->get_baseline(id);
    REQUIRE(b.has_value());
    b->lifecycle = kBaselineDeployed;
    b->deployed_snapshot = snapshot;
    REQUIRE(h.baselines->update_baseline(*b).has_value());
}

} // namespace

TEST_CASE("baseline list fragment: member count and the included / excluded group text",
          "[pg][guardian_routes][baseline][fragment]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    h.seed_baseline("bl1", "Both", {"g1", "g2"});
    REQUIRE(h.baselines
                ->set_assignment("bl1", {{"g-a", kAssignInclude},
                                         {"g-b", kAssignInclude},
                                         {"g-c", kAssignExclude}})
                .has_value());
    h.seed_baseline("bl2", "None", {"g1"});
    h.seed_baseline("bl3", "ExcludeOnly", {});
    REQUIRE(h.baselines->set_assignment("bl3", {{"g-x", kAssignExclude}}).has_value());

    auto res = h.sink.Get(kBaselinesPath);
    REQUIRE(res != nullptr);
    REQUIRE(res->status == 200);
    CHECK(has(res->body, "<span>2 Guards</span>"));
    CHECK(has(res->body, "2 included &middot; 1 excluded group(s)"));
    CHECK(has(res->body, "<span>1 Guards</span>"));
    CHECK(has(res->body, "No management groups assigned"));
    CHECK(has(res->body, "<span>0 Guards</span>"));
    CHECK(has(res->body, "0 included &middot; 1 excluded group(s)"));
}

TEST_CASE("baseline list fragment: changes pending shows for a drifted deployed Baseline only",
          "[pg][guardian_routes][baseline][fragment]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");

    SECTION("a clean deployed Baseline has no marker") {
        h.seed_baseline("bl1", "Clean", {"g1", "g2"});
        deploy_with_snapshot(h, "bl1", R"(["g1","g2"])");
        auto res = h.sink.Get(kBaselinesPath);
        REQUIRE(res != nullptr);
        CHECK(has(res->body, "lifecycle-deployed"));
        CHECK_FALSE(has(res->body, "changes pending"));
    }
    SECTION("a draft never shows the marker") {
        h.seed_baseline("bl1", "Draft", {"g1", "g2"});
        auto res = h.sink.Get(kBaselinesPath);
        REQUIRE(res != nullptr);
        CHECK(has(res->body, "lifecycle-draft"));
        CHECK_FALSE(has(res->body, "changes pending"));
    }
    SECTION("members changed since the deploy") {
        h.seed_baseline("bl1", "Drifted", {"g1", "g2"});
        deploy_with_snapshot(h, "bl1", R"(["g1"])");
        auto res = h.sink.Get(kBaselinesPath);
        REQUIRE(res != nullptr);
        CHECK(has(res->body, "class=\"baseline-pending\">changes pending</span>"));
    }
    SECTION("an unreadable deployed snapshot reads as changes pending") {
        h.seed_baseline("bl1", "Unreadable", {"g1", "g2"});
        deploy_with_snapshot(h, "bl1", "this is not json");
        auto res = h.sink.Get(kBaselinesPath);
        REQUIRE(res != nullptr);
        CHECK(has(res->body, "class=\"baseline-pending\">changes pending</span>"));
    }
    SECTION("a snapshot with a non-string element is unreadable too") {
        h.seed_baseline("bl1", "Mixed", {"g1"});
        deploy_with_snapshot(h, "bl1", R"(["g1",7])");
        auto res = h.sink.Get(kBaselinesPath);
        REQUIRE(res != nullptr);
        CHECK(has(res->body, "changes pending"));
    }
}

TEST_CASE("baseline page banner and status card: the pending signal follows the shared drift "
          "predicate",
          "[pg][guardian_routes][baseline][fragment]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");

    SECTION("drifted: banner and status-card pill") {
        h.seed_baseline("bl1", "Drifted", {"g1", "g2"});
        deploy_with_snapshot(h, "bl1", R"(["g1"])");
        auto page = h.sink.Get("/fragments/guardian/baseline/bl1/page");
        REQUIRE(page != nullptr);
        CHECK(has(page->body, "Member Guards changed since last deploy"));
        auto status = h.sink.Get("/fragments/guardian/status?view=baseline");
        REQUIRE(status != nullptr);
        CHECK(has(status->body, "<span class=\"gs-cpill sev-medium\">changes pending</span>"));
    }
    SECTION("clean: neither shows") {
        h.seed_baseline("bl1", "Clean", {"g1", "g2"});
        deploy_with_snapshot(h, "bl1", R"(["g1","g2"])");
        auto page = h.sink.Get("/fragments/guardian/baseline/bl1/page");
        REQUIRE(page != nullptr);
        CHECK_FALSE(has(page->body, "Member Guards changed since last deploy"));
        auto status = h.sink.Get("/fragments/guardian/status?view=baseline");
        REQUIRE(status != nullptr);
        CHECK_FALSE(has(status->body, "changes pending"));
    }
    SECTION("unreadable snapshot: the one shared predicate shows the banner and the pill") {
        for (const char* bad : {"this is not json", R"(["g1",7])", ""}) {
            INFO(bad);
            h.seed_baseline("bl1", "Unreadable", {"g1", "g2"});
            deploy_with_snapshot(h, "bl1", bad);
            auto page = h.sink.Get("/fragments/guardian/baseline/bl1/page");
            REQUIRE(page != nullptr);
            CHECK(has(page->body, "Member Guards changed since last deploy"));
            auto status = h.sink.Get("/fragments/guardian/status?view=baseline");
            REQUIRE(status != nullptr);
            CHECK(has(status->body, "<span class=\"gs-cpill sev-medium\">changes pending</span>"));
            REQUIRE(h.baselines->delete_baseline("bl1").has_value());
        }
    }
}

// #7815: each form write resolves the caller again for the creator or updater it stamps. When
// that look-up yields nothing, nothing is written.
TEST_CASE("Guardian form writes do nothing when the caller no longer resolves",
          "[pg][guardian_routes][7815]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.auth_live_calls = 1; // the mutation guard resolves; the handler's own look-up does not

    const auto post = [&](const std::string& path) {
        INFO(path);
        h.auth_calls = 0;
        REQUIRE(h.sink.dispatch("POST", path, "", "application/x-www-form-urlencoded") != nullptr);
        CHECK(h.auth_calls == 2);
    };

    // A file-exists trigger needs only its two params, so the form is otherwise complete.
    post("/fragments/guardian/guards?name=NewGuard&trigger_type=file-exists"
         "&file-exists__path=/etc/x&file-exists__expected=present");
    auto rules = h.store->list_rules();
    REQUIRE(rules.has_value());
    CHECK(rules->size() == 1);

    post(std::string(kBaselinesPath) + "?name=BL2");
    CHECK(h.baselines->list_baselines().size() == 1);

    // The edit save needs its version token to get as far as resolving the caller.
    post("/fragments/guardian/baseline/bl1?name=Renamed&expected_updated_at=" +
         std::to_string(h.baselines->get_baseline("bl1")->updated_at));
    CHECK(h.baseline_named("BL1").has_value());

    post("/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->lifecycle != kBaselineDeployed);
    CHECK(h.pushes.empty());
}

// #7553: REST and MCP `errored_rules` come from GuardianApi::status; the dashboard folds an
// offline agent to unknown. Given the same online set, as here, the two give the same number.
// In production the sets can differ: the dashboard sees only its own replica's sessions.
TEST_CASE("dashboard and GuardianApi::status agree on errored rules when an agent is offline",
          "[pg][guardian_routes][guard][status]") {
    Harness h;
    h.seed_rule(make_rule_with_spark("r1", "GuardOne", "service-status-change"));
    h.seed_rule(make_rule_with_spark("r2", "GuardTwo", "service-status-change"));
    h.seed_status("a1", "WS-1", "r1", "guard.errored");
    h.seed_status("a2", "WS-2", "r2", "guard.errored");
    // r1 errored on both: an online errored agent keeps it out of the offline-only figure.
    h.seed_status("a3", "WS-2", "r1", "guard.errored");
    h.agents_json = R"([{"agent_id":"WS-1","hostname":"ws1","os":"linux"}])"; // WS-2 offline

    auto api = yuzu::server::make_local_guardian_api(h.store.get(), nullptr, [] {
        return std::optional{std::vector<std::string>{"WS-1"}};
    });
    const auto rollup = api->status(std::nullopt);
    REQUIRE(rollup.has_value());
    CHECK(rollup->errored_rules == 1);
    CHECK(rollup->offline_errored_rules == 1);

    auto res = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(res != nullptr);
    REQUIRE(res->status == 200);
    CHECK(has(res->body, "<div class=\"stat-num bad\">1</div><div class=\"stat-label\">"
                         "Unhealthy Guards</div>"));
    CHECK(has(res->body, "1 more on offline agents only"));

    // Everyone online: no offline line at all.
    h.agents_json = R"([{"agent_id":"WS-1","hostname":"ws1","os":"linux"},)"
                    R"({"agent_id":"WS-2","hostname":"ws2","os":"linux"}])";
    auto all_online = h.sink.Get("/fragments/guardian/status?view=fleet");
    REQUIRE(all_online != nullptr);
    REQUIRE(all_online->status == 200);
    CHECK(has(all_online->body, "<div class=\"stat-num bad\">2</div><div class=\"stat-label\">"
                                "Unhealthy Guards</div>"));
    CHECK_FALSE(has(all_online->body, "offline agents only"));
}

// #10326: a refused dashboard create writes the `denied` row the REST and MCP twins write; an
// accepted create writes none. The text is the refusal banner, minus control bytes.
TEST_CASE("dashboard guard create writes one denied audit row per refusal and none on success",
          "[pg][guardian_routes][guard][create][audit][10326]") {
    Harness h;
    const std::string reg =
        "&registry-value-equals__hive=HKLM&registry-value-equals__key=SOFTWARE%5CYuzuTest"
        "&registry-value-equals__value_name=Flag&registry-value-equals__value_type=";
    const auto post = [&](const std::string& query) {
        return h.sink.dispatch("POST", "/fragments/guardian/guards?" + query, "",
                               "application/x-www-form-urlencoded");
    };
    const std::string verb = "guaranteed_state.rule.create";

    SECTION("a refusal from the spec validator: one denied row with the REST fields") {
        auto res = post("name=g10326&trigger_type=registry-value-equals" + reg +
                        "REG_BOGUS&registry-value-equals__expected=1");
        REQUIRE(res != nullptr);
        REQUIRE(h.audit_log.size() == 1);
        const auto& row = h.audit_log.front();
        CHECK(row.action == verb);
        CHECK(row.result == "denied");
        CHECK(row.target_id.empty());
        CHECK_FALSE(row.detail.empty());
        CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    }
    SECTION("another refusal: missing name") {
        auto res = post("name=&trigger_type=registry-value-equals");
        REQUIRE(res != nullptr);
        CHECK(h.audit_count(verb, "denied") == 1);
        CHECK(h.audit_log.size() == 1);
        CHECK(h.audit_log.front().detail == "Name is required.");
    }
    SECTION("another refusal: a name over the byte cap") {
        auto res = post("name=" + std::string(guardian::kRuleNameMaxBytes + 1, 'a') +
                        "&trigger_type=registry-value-equals");
        REQUIRE(res != nullptr);
        CHECK(h.audit_count(verb, "denied") == 1);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log.front().detail.find(std::string(guardian::kRuleNameText)) !=
              std::string::npos);
    }
    SECTION("an unknown trigger type: the echoed value is neutralised in the detail") {
        auto res = post("name=g10326&trigger_type=bad%0Aresult%3Dsuccess");
        REQUIRE(res != nullptr);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log.front().result == "denied");
        CHECK(h.audit_log.front().detail.find('\n') == std::string::npos);
    }
    SECTION("a lost denied row marks the response and still renders the banner") {
        h.audit_ok = false;
        auto res = post("name=&trigger_type=registry-value-equals");
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
        CHECK(res->body.find("Name is required.") != std::string::npos);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("an accepted create writes no denied row") {
        auto res = post("name=g10326&trigger_type=registry-value-equals" + reg +
                        "REG_DWORD&registry-value-equals__expected=16");
        REQUIRE(res != nullptr);
        CHECK(h.audit_count(verb, "denied") == 0);
        CHECK(h.audit_count(verb, "success") == 1);
    }
}

// ═════════════════════════════════════════════════════════════════════════
// Characterization of the four Baseline fragment actions (create, update,
// deploy, delete): one case per branch of each handler, pinning the response
// status, the full body, the HX-Trigger header, the audit rows, and the store
// state left behind. These pin the CURRENT behaviour, including the parts that
// read oddly (each is flagged "as it stands"); a later change to how the four
// actions are built must leave them green unchanged.
// ═════════════════════════════════════════════════════════════════════════

namespace {

constexpr const char* kFormType = "application/x-www-form-urlencoded";
constexpr const char* kCreateVerb = "guaranteed_state.baseline.create";
constexpr const char* kUpdateVerb = "guaranteed_state.baseline.update";
constexpr const char* kDeployVerb = "guaranteed_state.baseline.deploy";
constexpr const char* kDeleteVerb = "guaranteed_state.baseline.delete";

std::unique_ptr<httplib::Response> post_form(Harness& h, const std::string& path) {
    return h.sink.dispatch("POST", path, "", kFormType);
}

// A baseline edit save as the form posts it: the query plus the Baseline's current version
// token (the edit save needs one). An id that is not stored gets token 0.
std::unique_ptr<httplib::Response> post_update(Harness& h, const std::string& id,
                                               const std::string& query) {
    const auto bl = h.baselines->get_baseline(id);
    return post_form(h, "/fragments/guardian/baseline/" + id + "?" + query +
                            "&expected_updated_at=" + std::to_string(bl ? bl->updated_at : 0));
}

// The two out-of-band list refreshes the update / deploy / delete actions append, rebuilt from
// the read routes AFTER the action ran (so they carry the post-action state).
std::string lists_oob(Harness& h) {
    auto b = h.sink.Get(kBaselinesPath);
    auto g = h.sink.Get("/fragments/guardian/guards");
    REQUIRE(b != nullptr);
    REQUIRE(g != nullptr);
    return "<div id=\"guardian-baselines\" hx-swap-oob=\"innerHTML\">" + b->body +
           "</div><div id=\"guardian-guards\" hx-swap-oob=\"innerHTML\">" + g->body + "</div>";
}

std::string baselines_oob(Harness& h) {
    auto b = h.sink.Get(kBaselinesPath);
    REQUIRE(b != nullptr);
    return "<div id=\"guardian-baselines\" hx-swap-oob=\"innerHTML\">" + b->body + "</div>";
}

std::string modal_panel(const std::string& msg) {
    return "<div class=\"gs-modal-card\"><div class=\"gs-modal-body\"><div class=\"empty-state\">" +
           msg + "</div></div><div class=\"gs-modal-footer\"><button type=\"button\" "
           "class=\"btn btn-secondary\" onclick=\"guardianCloseModal()\">Close</button></div></div>";
}

std::string form_banner(const std::string& msg) {
    return "<div class=\"gs-error-banner gs-banner err\">" + html_escape(msg) + "</div>";
}

std::string create_form_body(Harness& h) {
    auto f = h.sink.Get("/fragments/guardian/baseline-form");
    REQUIRE(f != nullptr);
    return f->body;
}

std::string edit_form_body(Harness& h, const std::string& id) {
    auto f = h.sink.Get("/fragments/guardian/baseline/" + id + "/edit");
    REQUIRE(f != nullptr);
    return f->body;
}

std::string created_card(const std::string& name, std::size_t members) {
    return "<div class=\"gs-modal-card\">"
           "<div class=\"gs-modal-header\"><h3>Baseline created</h3>"
           "<button type=\"button\" class=\"gs-modal-close\" onclick=\"guardianCloseModal()\" "
           "aria-label=\"Close\">&times;</button></div>"
           "<div class=\"gs-modal-body\"><div class=\"kv\">"
           "<div class=\"k\">Name</div><div>" + html_escape(name) + "</div>"
           "<div class=\"k\">Member Guards</div><div>" + std::to_string(members) + "</div>"
           "<div class=\"k\">Lifecycle</div><div>draft</div></div>"
           "<div class=\"mock-note\">Created as a draft. Assign it to management groups and deploy it "
           "from the Baseline's detail panel.</div></div>"
           "<div class=\"gs-modal-footer\">"
           "<button type=\"button\" class=\"btn btn-secondary\" "
           "hx-get=\"/fragments/guardian/baseline-form\" hx-target=\"#guardian-modal-content\" "
           "hx-swap=\"innerHTML\">Create another</button>"
           "<button type=\"button\" class=\"btn btn-secondary\" onclick=\"guardianCloseModal()\">"
           "Close</button></div></div>";
}

// A Baseline seeded with a description and a distinct creator, so a test can see which fields an
// action leaves alone.
void seed_described(Harness& h, const std::string& id, const std::string& name,
                    const std::string& description, const std::vector<std::string>& members) {
    Baseline b;
    b.baseline_id = id;
    b.name = name;
    b.description = description;
    b.created_by = "seed-creator";
    b.updated_by = "seed-creator";
    REQUIRE(h.baselines->create_baseline(b));
    if (!members.empty())
        REQUIRE(h.baselines->set_members(id, members));
}

// Runs raw SQL against the Baseline store's clone (to make one store call fail on purpose).
void baseline_db_exec(Harness& h, const std::string& sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.bl_db_pg->dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    REQUIRE(r.ok());
}

void refuse_writes_on_baselines(Harness& h, const std::string& event) {
    baseline_db_exec(h,
                     "CREATE FUNCTION baseline_store.yuzu_test_refuse() RETURNS trigger "
                     "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'yuzu_test_refused'; END $$");
    baseline_db_exec(h, "CREATE TRIGGER yuzu_test_refuse_trg BEFORE " + event +
                            " ON baseline_store.baselines FOR EACH ROW "
                            "EXECUTE FUNCTION baseline_store.yuzu_test_refuse()");
}

void drop_member_table(Harness& h) {
    baseline_db_exec(h, "DROP TABLE baseline_store.baseline_rules");
}

std::uint64_t generation(Harness& h) {
    auto g = h.store->current_policy_generation();
    REQUIRE(g.has_value());
    return *g;
}

const std::string kReDeployToast =
    std::string(R"({"guardianModalClose":true,"showToast":{"message":"Saved )") +
    "\xE2\x80\x94" + R"( Re-deploy to apply to agents","level":"warning"}})";
constexpr const char* kSavedToast =
    R"({"guardianModalClose":true,"showToast":{"message":"Baseline saved","level":"success"}})";
constexpr const char* kDeployedToast = R"({"showToast":{"message":"Baseline deployed","level":"success"}})";
constexpr const char* kDeployDegradedToast =
    R"json({"showToast":{"message":"Baseline saved; fleet fan-out deferred - a store read degraded, reconcile will converge","level":"warning"}})json";
constexpr const char* kDeployNotPushedToast =
    R"json({"showToast":{"message":"Baseline saved; fleet fan-out not sent - push not wired or failed","level":"warning"}})json";
constexpr const char* kDeletedToast =
    R"({"guardianModalClose":true,"showToast":{"message":"Baseline deleted","level":"success"}})";
constexpr const char* kDeleteDegradedToast =
    R"json({"guardianModalClose":true,"showToast":{"message":"Baseline deleted; fleet fan-out deferred - a store read degraded, reconcile will converge","level":"warning"}})json";
constexpr const char* kDeleteNotPushedToast =
    R"json({"guardianModalClose":true,"showToast":{"message":"Baseline deleted; the fleet push did not run, so agents were not re-converged","level":"warning"}})json";

} // namespace

// ── create ────────────────────────────────────────────────────────────────

TEST_CASE("baseline create (fragment): success pins body, toast, audit row and stored fields",
          "[pg][guardian_routes][baseline][create][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    h.session_user = "carol";
    const auto gen_before = generation(h);

    auto res = post_form(h, std::string(kBaselinesPath) +
                                "?name=BL1&description=Pilot+set&guards=GuardOne&guards=GuardTwo");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("HX-Trigger") ==
          R"({"showToast":{"message":"Baseline created","level":"success"}})");
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());

    auto bl = h.baseline_named("BL1");
    REQUIRE(bl.has_value());
    CHECK(bl->baseline_id.size() == 12);
    CHECK(bl->description == "Pilot set");
    CHECK(bl->lifecycle == kBaselineDraft);
    CHECK(bl->created_by == "carol");
    CHECK(bl->updated_by == "carol");
    CHECK(bl->deployed_by.empty());
    CHECK(bl->deployed_at == 0);
    CHECK(bl->deployed_snapshot.empty());
    CHECK(h.baselines->get_members(bl->baseline_id) == std::vector<std::string>{"g1", "g2"});

    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kCreateVerb);
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].target_id == bl->baseline_id);
    CHECK(h.audit_log[0].detail == "BL1 (members=2, draft)");

    // A draft create fires no store mutation hook, pushes nothing and leaves the generation alone.
    CHECK(h.baseline_mutations == 0);
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);

    CHECK(res->body == created_card("BL1", 2) + baselines_oob(h));
}

TEST_CASE("baseline create (fragment): a name with markup is escaped in the card",
          "[pg][guardian_routes][baseline][create][characterization]") {
    Harness h;
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=%3Cb%3Eone%3C%2Fb%3E");
    REQUIRE(res != nullptr);
    CHECK(res->body == created_card("<b>one</b>", 0) + baselines_oob(h));
    CHECK(res->body.find("<b>one</b>") == std::string::npos);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail == "<b>one</b> (members=0, draft)");
}

TEST_CASE("baseline create (fragment): a repeated Guard counts once in the card, the audit row and the store",
          "[pg][guardian_routes][baseline][create][characterization]") {
    // The member count in the card and the audit detail is the number of distinct Guards stored:
    // the store collapses a repeated rule id to one row and the count says so.
    // (httplib drops a pair repeated byte for byte, so the second spelling is percent-encoded.)
    Harness h;
    h.seed_guard("g1", "GuardOne");
    auto res = post_form(h, std::string(kBaselinesPath) +
                                "?name=BL1&guards=GuardOne&guards=&guards=Guard%4Fne");
    REQUIRE(res != nullptr);
    auto bl = h.baseline_named("BL1");
    REQUIRE(bl.has_value());
    CHECK(h.baselines->get_members(bl->baseline_id).size() == 1);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail == "BL1 (members=1, draft)");
    CHECK(res->body == created_card("BL1", 1) + baselines_oob(h));
}

TEST_CASE("baseline create (fragment): a missing name re-renders the form, writes nothing, audits nothing",
          "[pg][guardian_routes][baseline][create][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=&guards=GuardOne");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == form_banner("Name is required.") + create_form_body(h));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.baselines->list_baselines().empty());
    CHECK(h.audit_log.empty());
    CHECK(h.audit_attempts == 0);
}

TEST_CASE("baseline create (fragment): unknown Guard names are listed together and nothing is written",
          "[pg][guardian_routes][baseline][create][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    auto res = post_form(h, std::string(kBaselinesPath) +
                                "?name=BL1&guards=GuardOne&guards=Nope+A&guards=Nope+B");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body ==
          form_banner("Unknown Guard(s): Nope A, Nope B. Pick from the dropdown.") +
              create_form_body(h));
    CHECK(h.baselines->list_baselines().empty());
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline create (fragment): a duplicate name is an inline banner, one row, no audit row",
          "[pg][guardian_routes][baseline][create][characterization]") {
    Harness h;
    REQUIRE(post_form(h, std::string(kBaselinesPath) + "?name=Dupe") != nullptr);
    h.audit_log.clear();

    auto res = post_form(h, std::string(kBaselinesPath) + "?name=Dupe&description=second");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body ==
          form_banner("Create failed: baseline name 'Dupe' already exists") + create_form_body(h));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.baselines->list_baselines().size() == 1);
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline create (fragment): with no Baseline store wired the form carries the banner",
          "[pg][guardian_routes][baseline][create][characterization]") {
    Harness h{/*with_metrics=*/true, /*with_push=*/true, /*with_baseline_store=*/false};
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=BL1");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == form_banner("Baseline store unavailable.") + create_form_body(h));
    CHECK(h.baselines->list_baselines().empty());
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline create (fragment): a store degraded after open shows the raw store error",
          "[pg][guardian_routes][baseline][create][degraded][characterization]") {
    // As it stands: the banner carries the store's own error text after "Create failed: ", and no
    // audit row is written for the failure.
    Harness h;
    h.bl_db_pg->drop_now();
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=BL1");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(has(res->body, "<div class=\"gs-error-banner gs-banner err\">Create failed: "));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline create (fragment): members failing leave no Baseline and write no audit row",
          "[pg][guardian_routes][baseline][create][partial][characterization]") {
    // One transaction: the Baseline row goes with its members, so a member failure leaves nothing
    // behind and the same form can be sent again.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    drop_member_table(h);

    auto res = post_form(h, std::string(kBaselinesPath) + "?name=BL1&guards=GuardOne");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(has(res->body, "<div class=\"gs-error-banner gs-banner err\">Create failed: "));
    CHECK_FALSE(has(res->body, "Baseline created"));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK_FALSE(h.baseline_named("BL1").has_value());
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline create (fragment): a refused commit says the outcome is not confirmed",
          "[pg][guardian_routes][baseline][create][partial]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    yuzu::test::install_baseline_commit_fault(h.bl_db_pg->dsn(), "INSERT");
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=BL1&guards=GuardOne");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(has(res->body, "Create failed: the outcome is not confirmed. Check the Baselines list to "
                         "see whether it was created before trying again."));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline create (fragment): the stored name is the trimmed one",
          "[pg][guardian_routes][baseline][create][name]") {
    Harness h;
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=++Padded++");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    auto bl = h.baseline_named("Padded");
    REQUIRE(bl.has_value());
    CHECK(bl->name == "Padded");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail == "Padded (members=0, draft)");
    CHECK(res->body == created_card("Padded", 0) + baselines_oob(h));

    // The same name with different padding is the same name.
    h.audit_log.clear();
    auto again = post_form(h, std::string(kBaselinesPath) + "?name=Padded+");
    REQUIRE(again != nullptr);
    CHECK(again->body == form_banner("Create failed: baseline name 'Padded' already exists") +
                             create_form_body(h));
    CHECK(h.baselines->list_baselines().size() == 1);
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline create (fragment): names the REST and MCP twins refuse are refused here too",
          "[pg][guardian_routes][baseline][create][name]") {
    Harness h;
    struct Case {
        std::string query_name;
        std::string message;
    };
    const std::vector<Case> cases{
        {"+++", "name must not be blank"},
        {"Core%09x", "name must not contain control characters"},
        {"Core%0A", "name must not contain control characters"},
        {"Co%7Fre", "name must not contain control characters"},
        {"%FF%FE", "name must be valid UTF-8"},
        {std::string(201, 'n'), "name must be 1 to 200 bytes"},
        {"+" + std::string(201, 'n') + "+", "name must be 1 to 200 bytes"},
    };
    for (const auto& c : cases) {
        INFO(c.message);
        auto res = post_form(h, std::string(kBaselinesPath) + "?name=" + c.query_name);
        REQUIRE(res != nullptr);
        CHECK(res->body == form_banner(c.message) + create_form_body(h));
        CHECK(res->get_header_value("HX-Trigger").empty());
    }
    CHECK(h.baselines->list_baselines().empty());
    CHECK(h.audit_log.empty());
    // 200 bytes after trimming is accepted.
    auto ok = post_form(h, std::string(kBaselinesPath) + "?name=+" + std::string(200, 'n') + "+");
    REQUIRE(ok != nullptr);
    CHECK(h.baseline_named(std::string(200, 'n')).has_value());
}

TEST_CASE("baseline create (fragment): a caller that stops resolving after validation creates nothing",
          "[pg][guardian_routes][baseline][create][characterization]") {
    Harness h;
    h.auth_live_calls = 1; // the mutation guard resolves; the handler's own look-up does not
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=BL1");
    REQUIRE(res != nullptr);
    CHECK(h.auth_calls == 2);
    CHECK(res->status == 200); // the credential gate owns any 401; this stub writes none
    CHECK(res->body.empty());
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.baselines->list_baselines().empty());
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline create (fragment): a caller that stops resolving does not stop a validation banner",
          "[pg][guardian_routes][baseline][create][characterization]") {
    // The caller is resolved only after the name and members validate, so a refusal banner is
    // written without a second look-up.
    Harness h;
    h.auth_live_calls = 1;
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=");
    REQUIRE(res != nullptr);
    CHECK(h.auth_calls == 1);
    h.auth_live_calls = -1; // the read route below resolves the caller again
    CHECK(res->body == form_banner("Name is required.") + create_form_body(h));
}

TEST_CASE("baseline create (fragment): a lost audit row sets Sec-Audit-Failed and the create still stands",
          "[pg][guardian_routes][baseline][create][audit][characterization]") {
    Harness h;
    h.audit_ok = false;
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=BL1");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->get_header_value("HX-Trigger") ==
          R"({"showToast":{"message":"Baseline created","level":"success"}})");
    CHECK(h.audit_attempts == 1);
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_named("BL1").has_value());
    CHECK(res->body == created_card("BL1", 0) + baselines_oob(h));
}

TEST_CASE("baseline create (fragment): an audit sink that throws is treated as a lost row",
          "[pg][guardian_routes][baseline][create][audit][characterization]") {
    Harness h;
    h.audit_throws = true;
    auto res = post_form(h, std::string(kBaselinesPath) + "?name=BL1");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(h.baseline_named("BL1").has_value());
}

// ── update ────────────────────────────────────────────────────────────────

TEST_CASE("baseline update (fragment): a draft rename and member replace pins body, toast, audit, fields",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    seed_described(h, "bl1", "BL1", "keep this text", {"g1"});
    h.session_user = "bob";

    auto res = post_update(h, "bl1", "name=Renamed&guards=GuardTwo");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("HX-Trigger") == kSavedToast);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());

    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->name == "Renamed");
    CHECK(bl->description == "keep this text"); // the form has no description field
    CHECK(bl->lifecycle == kBaselineDraft);
    CHECK(bl->created_by == "seed-creator");
    CHECK(bl->updated_by == "bob");
    CHECK(bl->deployed_by.empty());
    CHECK(bl->deployed_at == 0);
    CHECK(bl->deployed_snapshot.empty());
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g2"});

    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kUpdateVerb);
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].target_id == "bl1");
    CHECK(h.audit_log[0].detail == "Renamed (members=1)");

    CHECK(h.baseline_mutations == 0); // a draft's edit changes nothing an agent enforces: no hook
    CHECK(h.pushes.empty());
    CHECK(res->body == lists_oob(h));
}

TEST_CASE("baseline update (fragment): an absent guards field clears every member",
          "[pg][guardian_routes][baseline][update][characterization]") {
    // As it stands (the edit form always posts its chips): a post with no `guards` is a replace
    // with the empty set.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    h.seed_baseline("bl1", "BL1", {"g1", "g2"});

    auto res = post_update(h, "bl1", "name=BL1");
    REQUIRE(res != nullptr);
    CHECK(res->get_header_value("HX-Trigger") == kSavedToast);
    CHECK(h.baselines->get_members("bl1").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail == "BL1 (members=0)");
    CHECK(res->body == lists_oob(h));
}

TEST_CASE("baseline update (fragment): a deployed Baseline keeps its deploy state and asks for a re-deploy",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    seed_described(h, "bl1", "BL1", "desc", {"g1"});
    h.session_user = "deployer";
    REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true") != nullptr);
    auto before = h.baselines->get_baseline("bl1");
    REQUIRE(before.has_value());
    REQUIRE(before->lifecycle == kBaselineDeployed);
    h.audit_log.clear();
    h.pushes.clear();
    h.baseline_mutations = 0;
    const auto gen_before = generation(h);
    h.session_user = "editor";

    auto res = post_update(h, "bl1", "name=BL1b&guards=GuardOne&guards=GuardTwo");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("HX-Trigger") == kReDeployToast);

    auto after = h.baselines->get_baseline("bl1");
    REQUIRE(after.has_value());
    CHECK(after->name == "BL1b");
    CHECK(after->description == "desc");
    CHECK(after->lifecycle == kBaselineDeployed);
    CHECK(after->deployed_snapshot == before->deployed_snapshot);
    CHECK(after->deployed_snapshot == R"(["g1"])");
    CHECK(after->deployed_by == "deployer");
    CHECK(after->deployed_at == before->deployed_at);
    CHECK(after->updated_by == "editor");
    CHECK(h.baselines->get_members("bl1").size() == 2);

    // The update does not move what the fleet enforces: no push, no generation bump.
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
    CHECK(h.baseline_mutations == 1);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].detail == "BL1b (members=2)");
    CHECK(res->body == lists_oob(h));
}

TEST_CASE("baseline update (fragment): a missing name re-renders the edit form and changes nothing",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    auto res = post_update(h, "bl1", "name=&guards=GuardOne");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == form_banner("Name is required.") + edit_form_body(h, "bl1"));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline update (fragment): an unknown id re-renders the edit form with a not-found banner",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h;
    auto res = post_update(h, "nope", "name=X");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == form_banner("Baseline not found.") + edit_form_body(h, "nope"));
    CHECK(h.baselines->list_baselines().empty());
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline update (fragment): unknown Guard names leave the name and members untouched",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    auto res = post_update(h, "bl1", "name=Renamed&guards=Ghost");
    REQUIRE(res != nullptr);
    CHECK(res->body ==
          form_banner("Unknown Guard(s): Ghost. Pick from the dropdown.") + edit_form_body(h, "bl1"));
    CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g1"});
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline update (fragment): renaming onto another Baseline's name is a banner, members kept",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "Taken", {});
    h.seed_baseline("bl2", "Mine", {"g1"});
    auto res = post_update(h, "bl2", "name=Taken");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body ==
          form_banner("Save failed: baseline name 'Taken' already exists") + edit_form_body(h, "bl2"));
    CHECK(h.baselines->get_baseline("bl2")->name == "Mine");
    CHECK(h.baselines->get_members("bl2") == std::vector<std::string>{"g1"}); // not reached
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline update (fragment): the name is trimmed and the shared name rules apply",
          "[pg][guardian_routes][baseline][update][name]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "Taken", {});
    h.seed_baseline("bl2", "Mine", {"g1"});
    // Padding around the name is removed: the trimmed name is what is stored and audited.
    auto ok = post_update(h, "bl2", "name=++Renamed++&guards=GuardOne");
    REQUIRE(ok != nullptr);
    CHECK(ok->get_header_value("HX-Trigger") == kSavedToast);
    CHECK(h.baselines->get_baseline("bl2")->name == "Renamed");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail == "Renamed (members=1)");
    // Padding does not make a taken name a free one.
    auto clash = post_update(h, "bl2", "name=+Taken&guards=GuardOne");
    REQUIRE(clash != nullptr);
    CHECK(clash->body == form_banner("Save failed: baseline name 'Taken' already exists") +
                             edit_form_body(h, "bl2"));
    // A control byte is refused with the same text the REST and MCP twins give.
    auto ctrl = post_update(h, "bl2", "name=Re%09named&guards=GuardOne");
    REQUIRE(ctrl != nullptr);
    CHECK(ctrl->body ==
          form_banner("name must not contain control characters") + edit_form_body(h, "bl2"));
    CHECK(h.baselines->get_baseline("bl2")->name == "Renamed");
}

TEST_CASE("baseline update (fragment): a refused row write shows the store error and keeps the members",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    refuse_writes_on_baselines(h, "UPDATE");

    auto res = post_update(h, "bl1", "name=Renamed");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(has(res->body, "<div class=\"gs-error-banner gs-banner err\">Save failed: update failed: "));
    CHECK(has(res->body, "yuzu_test_refused"));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g1"});
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline update (fragment): a refused commit says the outcome is not confirmed and writes no audit row",
          "[pg][guardian_routes][baseline][update][fault]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    // Every statement of the save succeeds and its commit is refused: the form must not say the
    // save failed outright, because the change may or may not be stored.
    yuzu::test::install_baseline_commit_fault(h.bl_db_pg->dsn());

    auto res = post_update(h, "bl1", "name=Renamed&guards=GuardOne");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body ==
          form_banner("Save failed: the outcome is not confirmed. Reload the Baseline to see "
                      "whether the change was stored before saving again.") +
              edit_form_body(h, "bl1"));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
    // The refused commit kept nothing.
    CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g1"});
}

TEST_CASE("baseline update (fragment): members failing to save roll the whole edit back, no audit row",
          "[pg][guardian_routes][baseline][update][partial][characterization]") {
    // The name and the members are written in one transaction: when the member replace fails
    // nothing is stored, the banner says the save failed, and no audit row is written.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    drop_member_table(h);

    auto res = post_update(h, "bl1", "name=Renamed&guards=GuardOne");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(has(res->body, "<div class=\"gs-error-banner gs-banner err\">Save failed: "));
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline update (fragment): a caller that stops resolving after validation saves nothing",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.auth_live_calls = 1;
    auto res = post_update(h, "bl1", "name=Renamed");
    REQUIRE(res != nullptr);
    CHECK(h.auth_calls == 2);
    CHECK(res->status == 200);
    CHECK(res->body.empty());
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g1"});
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline update (fragment): with no Baseline store wired the edit form carries the banner",
          "[pg][guardian_routes][baseline][update][characterization]") {
    Harness h{/*with_metrics=*/true, /*with_push=*/true, /*with_baseline_store=*/false};
    h.seed_baseline("bl1", "BL1", {});
    auto res = post_update(h, "bl1", "name=Renamed");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == form_banner("Baseline store unavailable.") + edit_form_body(h, "bl1"));
    CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline update (fragment): a store degraded after open reads as not found",
          "[pg][guardian_routes][baseline][update][degraded][characterization]") {
    // As it stands: unlike deploy, update does not tell a store fault from an absent Baseline.
    Harness h;
    h.seed_baseline("bl1", "BL1", {});
    h.bl_db_pg->drop_now();
    auto res = post_update(h, "bl1", "name=Renamed");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == form_banner("Baseline not found.") + edit_form_body(h, "bl1"));
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline update (fragment): a lost audit row sets Sec-Audit-Failed and the update still stands",
          "[pg][guardian_routes][baseline][update][audit][characterization]") {
    Harness h;
    h.seed_baseline("bl1", "BL1", {});
    h.audit_ok = false;
    auto res = post_update(h, "bl1", "name=Renamed");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->get_header_value("HX-Trigger") == kSavedToast);
    CHECK(h.baselines->get_baseline("bl1")->name == "Renamed");
    CHECK(h.audit_attempts == 1);
    CHECK(res->body == lists_oob(h));
}

// ── update: the version token the edit form carries ────────────────────────

namespace {
constexpr const char* kBaselineChangedText =
    "This Baseline changed since you opened it. Reload it and try again.";

// Another writer moves the Baseline on after the form was built: the name and the members change
// and the version token with them.
void change_baseline_elsewhere(Harness& h, const std::string& id, const std::string& name,
                               const std::vector<std::string>& members) {
    REQUIRE(
        h.baselines->update_baseline_atomic(id, name, std::nullopt, "other-writer", std::nullopt));
    REQUIRE(h.baselines->set_members(id, members));
}
} // namespace

TEST_CASE("baseline edit form: carries the Baseline's updated_at as a hidden field",
          "[pg][guardian_routes][baseline][update][version]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    const auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    const std::string body = edit_form_body(h, "bl1");
    CHECK(body.find("<input type=\"hidden\" name=\"expected_updated_at\" value=\"" +
                    std::to_string(bl->updated_at) + "\">") != std::string::npos);
    // The create form has no Baseline to version.
    CHECK(create_form_body(h).find("expected_updated_at") == std::string::npos);
}

TEST_CASE("baseline edit form: a Baseline whose members cannot be read is not offered for editing",
          "[pg][guardian_routes][baseline][update][version]") {
    // The Baseline row reads fine but the member read faults. The form must not render with a
    // valid token and an empty member list: a save of it would replace the stored members with
    // nothing.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    REQUIRE(h.baselines->get_baseline("bl1").has_value());
    drop_member_table(h);
    const std::string body = edit_form_body(h, "bl1");
    CHECK(body.find("Baseline temporarily unavailable") != std::string::npos);
    CHECK(body.find("expected_updated_at") == std::string::npos);
    CHECK(body.find("<form") == std::string::npos);
    CHECK(body.find("BL1") == std::string::npos);
}

TEST_CASE("baseline edit form: a Baseline that does not exist is not offered for editing",
          "[pg][guardian_routes][baseline][update][version]") {
    Harness h;
    const std::string body = edit_form_body(h, "nope");
    CHECK(body.find("Baseline not found") != std::string::npos);
    CHECK(body.find("expected_updated_at") == std::string::npos);
    CHECK(body.find("<form") == std::string::npos);
}

TEST_CASE("baseline update (fragment): a form with the current token saves",
          "[pg][guardian_routes][baseline][update][version]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    h.seed_baseline("bl1", "BL1", {"g1"});
    const auto token = h.baselines->get_baseline("bl1")->updated_at;
    auto res = post_form(h, "/fragments/guardian/baseline/bl1?name=Renamed&guards=GuardTwo"
                            "&expected_updated_at=" + std::to_string(token));
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("HX-Trigger") == kSavedToast);
    CHECK(h.baselines->get_baseline("bl1")->name == "Renamed");
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g2"});
    CHECK(h.audit_log.size() == 1);
}

TEST_CASE("baseline update (fragment): a form with a stale token is refused and writes nothing",
          "[pg][guardian_routes][baseline][update][version]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    h.seed_baseline("bl1", "BL1", {"g1"});
    const auto stale = h.baselines->get_baseline("bl1")->updated_at;
    change_baseline_elsewhere(h, "bl1", "ElsewhereName", {"g1", "g2"});
    const auto current = h.baselines->get_baseline("bl1");
    REQUIRE(current.has_value());
    REQUIRE(current->updated_at != stale);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1?name=FormName&guards=GuardOne"
                            "&expected_updated_at=" + std::to_string(stale));
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    // The banner, then the form rebuilt from what is stored now (it carries the new token).
    CHECK(res->body == form_banner(kBaselineChangedText) + edit_form_body(h, "bl1"));
    CHECK(res->body.find("value=\"" + std::to_string(current->updated_at) + "\"") !=
          std::string::npos);
    CHECK(res->get_header_value("HX-Trigger").empty());
    const auto after = h.baselines->get_baseline("bl1");
    REQUIRE(after.has_value());
    CHECK(after->name == "ElsewhereName");
    CHECK(after->updated_by == "other-writer");
    CHECK(after->updated_at == current->updated_at);
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g1", "g2"});
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline update (fragment): a token that goes stale between the read and the write writes nothing",
          "[pg][guardian_routes][baseline][update][version]") {
    // The compare is part of the write itself, not only of the first read.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    const auto token = h.baselines->get_baseline("bl1")->updated_at;
    // The hook runs on the server's request thread: it records what happened and the assertions
    // run on this thread.
    std::atomic<bool> moved{false};
    std::atomic<bool> renamed{false};
    h.on_auth_call = [&](int n) {
        if (n == 2 && !moved) { // the update's own actor look-up: after its read, before its write
            moved = true;
            renamed = h.baselines
                          ->update_baseline_atomic("bl1", "Interleaved", std::nullopt,
                                                   "other-writer", std::nullopt)
                          .has_value();
        }
    };
    auto res = post_form(h, "/fragments/guardian/baseline/bl1?name=FormName&guards=GuardOne"
                            "&expected_updated_at=" + std::to_string(token));
    REQUIRE(res != nullptr);
    CHECK(moved);
    CHECK(renamed);
    CHECK(res->body == form_banner(kBaselineChangedText) + edit_form_body(h, "bl1"));
    CHECK(h.baselines->get_baseline("bl1")->name == "Interleaved");
    CHECK(h.audit_log.empty());
}

TEST_CASE("baseline update (fragment): a form without the token is refused and writes nothing",
          "[pg][guardian_routes][baseline][update][version]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    h.seed_baseline("bl1", "BL1", {"g1", "g2"});
    const auto before = h.baselines->get_baseline("bl1");
    REQUIRE(before.has_value());
    // With guards, with the guards field absent (which would clear the members), and with no name.
    for (const char* q : {"name=FormName&guards=GuardOne", "name=FormName", ""}) {
        auto res = post_form(h, std::string("/fragments/guardian/baseline/bl1?") + q);
        REQUIRE(res != nullptr);
        INFO("query: " << q);
        CHECK(res->status == 200);
        // The banner, then the form rebuilt from what is stored, with its token.
        CHECK(res->body == form_banner(kBaselineChangedText) + edit_form_body(h, "bl1"));
        CHECK(res->body.find("name=\"expected_updated_at\" value=\"" +
                             std::to_string(before->updated_at) + "\"") != std::string::npos);
        CHECK(res->get_header_value("HX-Trigger").empty());
    }
    const auto after = h.baselines->get_baseline("bl1");
    REQUIRE(after.has_value());
    CHECK(after->name == "BL1");
    CHECK(after->updated_at == before->updated_at);
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g1", "g2"});
    CHECK(h.audit_log.empty());
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline update (fragment): a malformed token is refused and writes nothing",
          "[pg][guardian_routes][baseline][update][version]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    for (const char* bad : {"", "abc", "-1", "+5", "1.5", "12abc", "%2012", "99999999999999999999"}) {
        auto res = post_form(h, std::string("/fragments/guardian/baseline/bl1?name=FormName"
                                            "&guards=GuardOne&expected_updated_at=") + bad);
        REQUIRE(res != nullptr);
        INFO("token: " << bad);
        CHECK(res->status == 200);
        CHECK(res->body == form_banner(kBaselineChangedText) + edit_form_body(h, "bl1"));
        CHECK(res->get_header_value("HX-Trigger").empty());
    }
    CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g1"});
    CHECK(h.audit_log.empty());
}

// ── deploy ────────────────────────────────────────────────────────────────

TEST_CASE("baseline deploy (fragment): success pins body, toast, audit row, fields, push and generation",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    seed_described(h, "bl1", "BL1", "keep this text", {"g2", "g1"});
    h.session_user = "dana";
    h.push_result = 3;
    const auto gen_before = generation(h);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("HX-Trigger") == kDeployedToast);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());

    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->name == "BL1");
    CHECK(bl->description == "keep this text");
    CHECK(bl->lifecycle == kBaselineDeployed);
    CHECK(bl->deployed_snapshot == R"(["g1","g2"])"); // the live members, ordered by rule id
    CHECK(bl->deployed_by == "dana");
    CHECK(bl->updated_by == "dana");
    CHECK(bl->created_by == "seed-creator");
    CHECK(bl->deployed_at > 0);

    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeployVerb);
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].target_id == "bl1");
    CHECK(h.audit_log[0].detail == "BL1 deployed fleet-wide (agents=3, members=2)");

    REQUIRE(h.pushes.size() == 1);
    CHECK(h.pushes[0].scope.empty());
    CHECK(h.pushes[0].full_sync == true);
    CHECK(generation(h) == gen_before + 1);
    CHECK(h.baseline_mutations == 1);
    CHECK(res->body == lists_oob(h));
}

TEST_CASE("baseline deploy (fragment): an empty Baseline deploys an empty snapshot",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    // As it stands: a Baseline with no members deploys, snapshots "[]" and pushes.
    Harness h;
    h.seed_baseline("bl1", "BL1", {});
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->get_header_value("HX-Trigger") == kDeployedToast);
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->lifecycle == kBaselineDeployed);
    CHECK(bl->deployed_snapshot == "[]");
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail == "BL1 deployed fleet-wide (agents=1, members=0)");
    CHECK(h.pushes.size() == 1);
}

TEST_CASE("baseline deploy (fragment): a re-deploy refreshes the snapshot and the deploying principal",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_guard("g2", "GuardTwo");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.session_user = "first";
    REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true") != nullptr);
    REQUIRE(h.baselines->set_members("bl1", {"g1", "g2"}));
    h.session_user = "second";
    h.audit_log.clear();

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->deployed_snapshot == R"(["g1","g2"])");
    CHECK(bl->deployed_by == "second");
    CHECK(bl->updated_by == "second");
    CHECK(h.pushes.size() == 2);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail == "BL1 deployed fleet-wide (agents=1, members=2)");
}

TEST_CASE("baseline deploy (fragment): every push outcome has its own toast and audit result",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});

    SECTION("-1: the push did not run") {
        h.push_result = -1;
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        CHECK(res->get_header_value("HX-Trigger") == kDeployNotPushedToast);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "success");
        CHECK(h.audit_log[0].detail == "BL1 deployed fleet-wide (push not wired/failed, members=1)");
        CHECK(res->body == lists_oob(h));
    }
    SECTION("-2: a store read degraded") {
        h.push_result = -2;
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        CHECK(res->get_header_value("HX-Trigger") == kDeployDegradedToast);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "degraded");
        CHECK(h.audit_log[0].detail ==
              "BL1 deployed fleet-wide (a store read degraded - fan-out deferred to reconcile, "
              "members=1)");
        CHECK(res->body == lists_oob(h));
    }
    SECTION("zero agents reached is still a success") {
        h.push_result = 0;
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        CHECK(res->get_header_value("HX-Trigger") == kDeployedToast);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "success");
        CHECK(h.audit_log[0].detail == "BL1 deployed fleet-wide (agents=0, members=1)");
    }
    // In every outcome the Baseline is persisted as deployed and the generation was bumped.
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->lifecycle == kBaselineDeployed);
    CHECK(h.pushes.size() == 1);
}

TEST_CASE("baseline deploy (fragment): no push function wired audits success with the not-wired detail",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    Harness h{/*with_metrics=*/true, /*with_push=*/false};
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    const auto gen_before = generation(h);
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->get_header_value("HX-Trigger") == kDeployNotPushedToast);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].detail == "BL1 deployed fleet-wide (push not wired/failed, members=1)");
    CHECK(generation(h) == gen_before + 1);
    CHECK(res->body == lists_oob(h));
}

TEST_CASE("baseline deploy (fragment): an unknown id is a modal panel and a denied audit row",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    Harness h;
    auto res = post_form(h, "/fragments/guardian/baseline/nope/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == modal_panel("Baseline not found."));
    CHECK(res->get_header_value("HX-Trigger").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeployVerb);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_id == "nope");
    CHECK(h.audit_log[0].detail == "no such baseline");
    CHECK(h.pushes.empty());
}

TEST_CASE("baseline deploy (fragment): with no Baseline store wired it is a panel and a denied row",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    Harness h{/*with_metrics=*/true, /*with_push=*/true, /*with_baseline_store=*/false};
    h.seed_baseline("bl1", "BL1", {});
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->body == modal_panel("Baseline store unavailable."));
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].detail == "baseline store unavailable");
    CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDraft);
    CHECK(h.pushes.empty());
}

TEST_CASE("baseline deploy (fragment): a baseline read that degrades is its own panel and degraded row",
          "[pg][guardian_routes][baseline][deploy][degraded][characterization]") {
    Harness h;
    h.seed_baseline("bl1", "BL1", {});
    h.bl_db_pg->drop_now();
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body ==
          modal_panel("Deploy failed: baseline store degraded, could not read the baseline. Retry."));
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "degraded");
    CHECK(h.audit_log[0].target_id == "bl1");
    CHECK(h.audit_log[0].detail == "baseline read degraded");
    CHECK(h.pushes.empty());
}

TEST_CASE("baseline deploy (fragment): a member read that degrades aborts before any write",
          "[pg][guardian_routes][baseline][deploy][degraded][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    drop_member_table(h);
    const auto gen_before = generation(h);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == modal_panel("Deploy failed: baseline store degraded, could not read the "
                                   "current member set. Retry."));
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "degraded");
    CHECK(h.audit_log[0].detail.rfind("member read degraded: ", 0) == 0);
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl.has_value());
    CHECK(bl->lifecycle == kBaselineDraft);
    CHECK(bl->deployed_snapshot.empty());
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
}

TEST_CASE("baseline deploy (fragment): a refused row write is a failure row, no push, no generation bump",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    refuse_writes_on_baselines(h, "UPDATE");
    const auto gen_before = generation(h);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(has(res->body, "<div class=\"gs-modal-card\"><div class=\"gs-modal-body\">"
                         "<div class=\"empty-state\">Deploy failed: "));
    CHECK(has(res->body, "yuzu_test_refused"));
    CHECK(res->get_header_value("HX-Trigger").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "failure");
    CHECK(h.audit_log[0].target_id == "bl1");
    CHECK(h.audit_log[0].detail.rfind("update failed: ", 0) == 0);
    CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDraft);
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
}

TEST_CASE("baseline deploy (fragment): a caller that stops resolving after the reads deploys nothing",
          "[pg][guardian_routes][baseline][deploy][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.auth_live_calls = 1;
    const auto gen_before = generation(h);
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(h.auth_calls == 2);
    CHECK(res->status == 200);
    CHECK(res->body.empty());
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDraft);
    CHECK(h.audit_log.empty());
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
    CHECK(h.baseline_mutations == 0);
}

TEST_CASE("baseline deploy (fragment): a lost audit row sets Sec-Audit-Failed and the deploy still stands",
          "[pg][guardian_routes][baseline][deploy][audit][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.audit_ok = false;
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->get_header_value("HX-Trigger") == kDeployedToast);
    CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDeployed);
    CHECK(h.pushes.size() == 1);
    CHECK(h.audit_attempts == 1);
    CHECK(res->body == lists_oob(h));
}

TEST_CASE("baseline fragment routes: /deploy and /delete never reach the update handler",
          "[pg][guardian_routes][baseline][deploy][delete][update][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    seed_described(h, "bl1", "BL1", "desc", {"g1"});

    SECTION("a deploy post carrying update fields renames and re-members nothing") {
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?name=Hijacked&guards=&acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        auto bl = h.baselines->get_baseline("bl1");
        REQUIRE(bl.has_value());
        CHECK(bl->name == "BL1");
        CHECK(h.baselines->get_members("bl1") == std::vector<std::string>{"g1"});
        CHECK(bl->lifecycle == kBaselineDeployed);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].action == kDeployVerb);
    }
    SECTION("deploy is gated on Push alone: Write denied does not stop it") {
        h.denied = {"GuaranteedState:Write"};
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
        CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDeployed);
    }
    SECTION("deploy is not reachable with Push denied even when Write is granted") {
        h.denied = {"GuaranteedState:Push"};
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?name=Hijacked");
        REQUIRE(res != nullptr);
        CHECK(res->status == 403);
        CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
        CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDraft);
    }
    SECTION("delete is gated on Delete alone: Write denied does not stop it") {
        h.denied = {"GuaranteedState:Write"};
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete");
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
        CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
    }
    SECTION("a delete post carrying update fields renames nothing and is not an update") {
        h.denied = {"GuaranteedState:Delete"};
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete?name=Hijacked");
        REQUIRE(res != nullptr);
        CHECK(res->status == 403);
        CHECK(h.baselines->get_baseline("bl1")->name == "BL1");
    }
    SECTION("the bare route is the update, gated on Write alone") {
        h.denied = {"GuaranteedState:Push", "GuaranteedState:Delete"};
        auto res = post_update(h, "bl1", "name=Renamed");
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
        CHECK(h.baselines->get_baseline("bl1")->name == "Renamed");
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].action == kUpdateVerb);
    }
}

// ── delete ────────────────────────────────────────────────────────────────

TEST_CASE("baseline delete (fragment): a draft is removed with a success toast and no push",
          "[pg][guardian_routes][baseline][delete][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    const auto gen_before = generation(h);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("HX-Trigger") == kDeletedToast);
    CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
    CHECK(h.baselines->get_members("bl1").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeleteVerb);
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].target_id == "bl1");
    CHECK(h.audit_log[0].detail == "BL1 (draft)");
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
    CHECK(h.baseline_mutations == 1);
    CHECK(res->body == lists_oob(h));
}

TEST_CASE("baseline delete (fragment): a deployed Baseline bumps the generation and pushes once",
          "[pg][guardian_routes][baseline][delete][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true") != nullptr);
    h.audit_log.clear();
    h.pushes.clear();
    h.baseline_mutations = 0;
    h.push_result = 2;
    const auto gen_before = generation(h);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->get_header_value("HX-Trigger") == kDeletedToast);
    REQUIRE(h.pushes.size() == 1);
    CHECK(h.pushes[0].scope.empty());
    CHECK(h.pushes[0].full_sync == true);
    CHECK(generation(h) == gen_before + 1);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].detail == "BL1 (was deployed; reconciled agents=2)");
    CHECK(h.baseline_mutations == 1);
    CHECK(res->body == lists_oob(h));
}

TEST_CASE("baseline delete (fragment): the deployed push outcomes carry their full toasts",
          "[pg][guardian_routes][baseline][delete][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true") != nullptr);
    h.audit_log.clear();

    SECTION("-1: the push did not run") {
        h.push_result = -1;
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        CHECK(res->get_header_value("HX-Trigger") == kDeleteNotPushedToast);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "success");
        CHECK(h.audit_log[0].detail ==
              "BL1 (was deployed; push not wired or failed; fleet not re-converged)");
    }
    SECTION("-2: a store read degraded") {
        h.push_result = -2;
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        CHECK(res->get_header_value("HX-Trigger") == kDeleteDegradedToast);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "degraded");
        CHECK(h.audit_log[0].detail ==
              "BL1 (was deployed; a store read degraded - fan-out deferred to reconcile)");
    }
    CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
}

namespace {

constexpr const char* kDeployBumpFailedToast =
    R"json({"showToast":{"message":"Baseline deployed, but the policy generation was not raised: agents that were offline are not told until it is raised. See When a deploy or delete does not finish in the Guaranteed State manual.","level":"warning"}})json";
constexpr const char* kDeleteBumpFailedToast =
    R"json({"guardianModalClose":true,"showToast":{"message":"Baseline deleted, but the policy generation was not raised: agents that were offline are not told until it is raised. See When a deploy or delete does not finish in the Guaranteed State manual.","level":"warning"}})json";

// The generation row is gone, so the raise a deploy or a delete makes matches nothing.
void remove_generation_row(Harness& h) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(
        conn.get(),
        "DELETE FROM guaranteed_state_store.guardian_meta WHERE key = 'policy_generation'")};
    REQUIRE(r.ok());
}

} // namespace

TEST_CASE("baseline deploy (fragment): a failed generation raise is its own warning, whatever the push did",
          "[pg][guardian_routes][baseline][deploy][generation_bump]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    remove_generation_row(h);

    // A push that reached agents and a push that degraded both get the same answer: the raise is
    // what tells an agent that was offline, so the "reconcile will converge" wording is never used.
    for (const int pushed : {3, -2, -1}) {
        INFO("push_result " << pushed);
        h.push_result = pushed;
        h.audit_log.clear();
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("HX-Trigger") == kDeployBumpFailedToast);
        CHECK(res->get_header_value("HX-Trigger").find("reconcile will converge") ==
              std::string::npos);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "degraded");
        CHECK(h.audit_log[0].detail.find(" generation_bump=failed") != std::string::npos);
        CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDeployed);
    }
}

TEST_CASE("baseline delete (fragment): a failed generation raise is its own warning, whatever the push did",
          "[pg][guardian_routes][baseline][delete][generation_bump]") {
    for (const int pushed : {3, -2, -1}) {
        INFO("push_result " << pushed);
        Harness h;
        h.seed_guard("g1", "GuardOne");
        h.seed_baseline("bl1", "BL1", {"g1"});
        REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true") !=
                nullptr);
        remove_generation_row(h);
        h.audit_log.clear();
        h.push_result = pushed;
        auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true");
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("HX-Trigger") == kDeleteBumpFailedToast);
        CHECK(res->get_header_value("HX-Trigger").find("reconcile will converge") ==
              std::string::npos);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "degraded");
        CHECK(h.audit_log[0].detail.find(" generation_bump=failed") != std::string::npos);
        CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
    }
}

TEST_CASE("baseline deploy (fragment): a lost connection after the write says the outcome is not confirmed",
          "[pg][guardian_routes][baseline][deploy][unconfirmed]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    yuzu::test::install_baseline_connection_drop(h.bl_db_pg->dsn(), "UPDATE");
    const auto gen_before = generation(h);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body ==
          modal_panel("The outcome of the deploy is not confirmed: the connection was lost after "
                      "the change was sent. Read the Baseline before repeating."));
    CHECK(res->get_header_value("HX-Trigger").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeployVerb);
    CHECK(h.audit_log[0].result == "failure");
    CHECK(h.audit_log[0].target_id == "bl1");
    // The same detail the REST and MCP twins write: the name and the member set read before the write.
    CHECK(h.audit_log[0].detail.starts_with("outcome unconfirmed name=BL1 members=1 members_sha256="));
    CHECK(h.audit_log[0].detail.size() ==
          std::string("outcome unconfirmed name=BL1 members=1 members_sha256=").size() + 64);
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
}

TEST_CASE("baseline delete (fragment): a lost connection after the write says the outcome is not confirmed",
          "[pg][guardian_routes][baseline][delete][unconfirmed]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true") !=
            nullptr);
    h.audit_log.clear();
    h.pushes.clear();
    yuzu::test::install_baseline_connection_drop(h.bl_db_pg->dsn(), "DELETE");
    const auto gen_before = generation(h);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body ==
          modal_panel("The outcome of the delete is not confirmed: the connection was lost after "
                      "the change was sent. Read the Baseline before repeating."));
    CHECK(res->get_header_value("HX-Trigger").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeleteVerb);
    CHECK(h.audit_log[0].result == "failure");
    CHECK(h.audit_log[0].target_id == "bl1");
    // The same detail the REST and MCP twins write: the name and the member set read before the write.
    CHECK(h.audit_log[0].detail.starts_with("outcome unconfirmed name=BL1 members=1 members_sha256="));
    CHECK(h.audit_log[0].detail.size() ==
          std::string("outcome unconfirmed name=BL1 members=1 members_sha256=").size() + 64);
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
}

TEST_CASE("baseline delete (fragment): an unknown id is a modal panel and a denied audit row",
          "[pg][guardian_routes][baseline][delete][characterization]") {
    Harness h;
    auto res = post_form(h, "/fragments/guardian/baseline/nope/delete");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body == modal_panel("Baseline not found."));
    CHECK(res->get_header_value("HX-Trigger").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeleteVerb);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_id == "nope");
    CHECK(h.audit_log[0].detail == "no such baseline");
    CHECK(h.pushes.empty());
}

TEST_CASE("baseline delete (fragment): with no Baseline store wired it is a panel and a denied row",
          "[pg][guardian_routes][baseline][delete][characterization]") {
    Harness h{/*with_metrics=*/true, /*with_push=*/true, /*with_baseline_store=*/false};
    h.seed_baseline("bl1", "BL1", {});
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete");
    REQUIRE(res != nullptr);
    CHECK(res->body == modal_panel("Baseline store unavailable."));
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].detail == "baseline store unavailable");
    CHECK(h.baselines->get_baseline("bl1").has_value());
}

TEST_CASE("baseline delete (fragment): a baseline read that degrades is its own panel and degraded row",
          "[pg][guardian_routes][baseline][delete][degraded]") {
    // A store fault is not a missing Baseline: the panel says to retry and the row is `degraded`,
    // as the deploy action answers the same status.
    Harness h;
    h.seed_baseline("bl1", "BL1", {});
    h.bl_db_pg->drop_now();
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->body ==
          modal_panel("Delete failed: baseline store degraded, could not read the baseline. Retry."));
    CHECK(res->get_header_value("HX-Trigger").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeleteVerb);
    CHECK(h.audit_log[0].result == "degraded");
    CHECK(h.audit_log[0].target_id == "bl1");
    CHECK(h.audit_log[0].detail == "baseline read degraded");
    CHECK(h.pushes.empty());
}

TEST_CASE("baseline delete (fragment): a refused row delete is a failure row and no push",
          "[pg][guardian_routes][baseline][delete][characterization]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy?acknowledge_empty_rule_set=true") != nullptr);
    h.audit_log.clear();
    h.pushes.clear();
    refuse_writes_on_baselines(h, "DELETE");
    const auto gen_before = generation(h);

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=true");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(has(res->body, "<div class=\"gs-modal-card\"><div class=\"gs-modal-body\">"
                         "<div class=\"empty-state\">Delete failed: "));
    CHECK(has(res->body, "yuzu_test_refused"));
    CHECK(res->get_header_value("HX-Trigger").empty());
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "failure");
    CHECK(h.audit_log[0].detail.rfind("delete failed: ", 0) == 0);
    CHECK(h.baselines->get_baseline("bl1").has_value());
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
}

TEST_CASE("baseline delete (fragment): the caller is resolved for the MCP-tier check and no more",
          "[pg][guardian_routes][baseline][delete][characterization]") {
    // As it stands: the delete handler reads no session of its own. The mutation guard resolves the
    // caller once and the MCP-tier check once; a credential that stops resolving after those two
    // does not stop the delete, and a third look-up never happens.
    Harness h;
    h.seed_baseline("bl1", "BL1", {});
    h.auth_live_calls = 2;
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete");
    REQUIRE(res != nullptr);
    CHECK(h.auth_calls == 2);
    CHECK(res->get_header_value("HX-Trigger") == kDeletedToast);
    CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
    CHECK(h.audit_log.size() == 1);
}

TEST_CASE("baseline delete (fragment): a lost audit row sets Sec-Audit-Failed and the delete still stands",
          "[pg][guardian_routes][baseline][delete][audit][characterization]") {
    Harness h;
    h.seed_baseline("bl1", "BL1", {});
    h.audit_ok = false;
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/delete");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->get_header_value("HX-Trigger") == kDeletedToast);
    CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
    CHECK(h.audit_attempts == 1);
    CHECK(res->body == lists_oob(h));
}

// ── the empty-rule-set acknowledgement on the Baseline deploy and delete actions ──────────────────

namespace {

constexpr const char* kAckQueryForTest = "?acknowledge_empty_rule_set=true";


// What a refused action must leave: the Baseline as it was, no fan-out, no generation move.
void check_refusal_changed_nothing(Harness& h, const std::string& id, std::uint64_t gen_before,
                                   const std::string& lifecycle) {
    const auto bl = h.baselines->get_baseline(id);
    REQUIRE(bl.has_value());
    CHECK(bl->lifecycle == lifecycle);
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);
    CHECK(h.baseline_mutations == 0);
}

} // namespace

TEST_CASE("baseline deploy (fragment): a Baseline with no member an agent can arm needs the "
          "acknowledgement",
          "[pg][guardian_routes][baseline][deploy][interlock]") {
    // An empty Baseline, one whose only member has no structured spec and one whose only member is
    // disabled all arm nothing: the deploy is refused until it is acknowledged.
    Harness h;
    h.seed_guard("plain", "Plain");
    auto off = armable_rule("off", "Off");
    off.enabled = false;
    h.seed_rule(off);
    h.seed_baseline("empty", "Empty", {});
    h.seed_baseline("plainbl", "PlainBl", {"plain"});
    h.seed_baseline("offbl", "OffBl", {"off"});
    const auto gen_before = generation(h);

    for (const std::string id : {"empty", "plainbl", "offbl"}) {
        INFO(id);
        h.audit_log.clear();
        auto res = post_form(h, "/fragments/guardian/baseline/" + id + "/deploy");
        REQUIRE(res != nullptr);
        CHECK(res->status == 400);
        CHECK(res->get_header_value("Content-Type").starts_with("text/plain"));
        CHECK(res->body.find("Deploy refused") != std::string::npos);
        CHECK(res->body.size() < 200); // the page action shows a short failure body as its toast
        CHECK(res->get_header_value("HX-Trigger").find("\"showToast\"") != std::string::npos);
        CHECK(res->get_header_value("HX-Trigger").find("\"level\":\"warning\"") !=
              std::string::npos);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].action == kDeployVerb);
        CHECK(h.audit_log[0].result == "denied");
        CHECK(h.audit_log[0].target_id == id);
        CHECK(h.audit_log[0].detail.starts_with("empty rule set not acknowledged rules="));
        if (id == "empty") {
            // No member, so the Guard store is never read: the figure says so rather than 0.
            CHECK(h.audit_log[0].detail ==
                  "empty rule set not acknowledged rules=unread members=0 effective=0");
        }
        check_refusal_changed_nothing(h, id, gen_before, kBaselineDraft);
    }
    // Only the value true acknowledges; a false or a stray value does not.
    for (const std::string v : {"false", "1", "yes", ""}) {
        auto res = post_form(h, "/fragments/guardian/baseline/empty/deploy?acknowledge_empty_rule_set=" + v);
        REQUIRE(res != nullptr);
        CHECK(res->status == 400);
    }
    check_refusal_changed_nothing(h, "empty", gen_before, kBaselineDraft);
}

TEST_CASE("baseline deploy (fragment): an acknowledged empty Baseline deploys an empty snapshot",
          "[pg][guardian_routes][baseline][deploy][interlock]") {
    // The deploy of a Baseline that arms nothing is the same action once acknowledged, whether the
    // acknowledgement rides the query or the form body.
    for (const bool in_body : {false, true}) {
        Harness h;
        h.seed_baseline("bl1", "BL1", {});
        std::unique_ptr<httplib::Response> res;
        if (in_body)
            res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy",
                                  "acknowledge_empty_rule_set=true", kFormType);
        else
            res = post_form(h, std::string("/fragments/guardian/baseline/bl1/deploy") +
                                   kAckQueryForTest);
        REQUIRE(res != nullptr);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("HX-Trigger") == kDeployedToast);
        auto bl = h.baselines->get_baseline("bl1");
        REQUIRE(bl.has_value());
        CHECK(bl->lifecycle == kBaselineDeployed);
        CHECK(bl->deployed_snapshot == "[]");
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log[0].result == "success");
        CHECK(h.audit_log[0].detail == "BL1 deployed fleet-wide (agents=1, members=0)");
        CHECK(h.pushes.size() == 1);
    }
}

TEST_CASE("baseline deploy (fragment): a Baseline with an armable member deploys without the "
          "acknowledgement",
          "[pg][guardian_routes][baseline][deploy][interlock]") {
    Harness h;
    h.seed_rule(armable_rule("g1", "GuardOne"));
    h.seed_guard("g2", "GuardTwo"); // a plain member beside it does not matter
    h.seed_baseline("bl1", "BL1", {"g1", "g2"});
    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("HX-Trigger") == kDeployedToast);
    CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDeployed);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].detail == "BL1 deployed fleet-wide (agents=1, members=2)");
}

TEST_CASE("baseline deploy (fragment): an unreadable Guard list refuses the deploy",
          "[pg][guardian_routes][baseline][deploy][interlock][degraded]") {
    Harness h;
    h.seed_rule(armable_rule("g1", "GuardOne"));
    h.seed_baseline("bl1", "BL1", {"g1"});
    const auto gen_before = generation(h);
    h.gs_db_pg->drop_now();
    // Acknowledged or not, a Guard list that cannot be read is a failure, not an empty set.
    for (const char* q : {"", "?acknowledge_empty_rule_set=true"}) {
        auto res = post_form(h, std::string("/fragments/guardian/baseline/bl1/deploy") + q);
        REQUIRE(res != nullptr);
        CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDraft);
    }
    CHECK(h.pushes.empty());
    CHECK(h.baseline_mutations == 0);
    (void)gen_before;
}

TEST_CASE("baseline delete (fragment): a deployed Baseline needs the acknowledgement, a draft does not",
          "[pg][guardian_routes][baseline][delete][interlock]") {
    Harness h;
    h.seed_rule(armable_rule("g1", "GuardOne"));
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.seed_baseline("draft", "Draft", {"g1"});
    REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy") != nullptr);
    h.audit_log.clear();
    h.pushes.clear();
    h.baseline_mutations = 0;
    const auto gen_before = generation(h);

    auto refused = post_form(h, "/fragments/guardian/baseline/bl1/delete");
    REQUIRE(refused != nullptr);
    CHECK(refused->status == 400);
    CHECK(refused->get_header_value("Content-Type").starts_with("text/plain"));
    CHECK(refused->body.find("Delete refused") != std::string::npos);
    CHECK(refused->body.size() < 200);
    CHECK(refused->get_header_value("HX-Trigger").find("\"showToast\"") != std::string::npos);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeleteVerb);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].detail == "deployed baseline delete not acknowledged");
    check_refusal_changed_nothing(h, "bl1", gen_before, kBaselineDeployed);
    CHECK(h.baselines->get_members("bl1").size() == 1);

    // A value other than true is no acknowledgement.
    auto not_true = post_form(h, "/fragments/guardian/baseline/bl1/delete?acknowledge_empty_rule_set=false");
    REQUIRE(not_true != nullptr);
    CHECK(not_true->status == 400);
    CHECK(h.baselines->get_baseline("bl1").has_value());

    // A draft is removed with no acknowledgement and no fan-out.
    h.audit_log.clear();
    auto draft = post_form(h, "/fragments/guardian/baseline/draft/delete");
    REQUIRE(draft != nullptr);
    CHECK(draft->status == 200);
    CHECK(draft->get_header_value("HX-Trigger") == kDeletedToast);
    CHECK_FALSE(h.baselines->get_baseline("draft").has_value());
    CHECK(h.pushes.empty());

    // The acknowledged delete of the deployed Baseline converges the fleet, as it always did.
    h.audit_log.clear();
    h.push_result = 2;
    auto ok = post_form(h, std::string("/fragments/guardian/baseline/bl1/delete") + kAckQueryForTest);
    REQUIRE(ok != nullptr);
    CHECK(ok->status == 200);
    CHECK(ok->get_header_value("HX-Trigger") == kDeletedToast);
    CHECK_FALSE(h.baselines->get_baseline("bl1").has_value());
    REQUIRE(h.pushes.size() == 1);
    CHECK(generation(h) == gen_before + 1);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].detail == "BL1 (was deployed; reconciled agents=2)");
}

TEST_CASE("baseline buttons carry the acknowledgement only where the action will need it",
          "[pg][guardian_routes][baseline][confirm][interlock]") {
    Harness h;
    h.seed_rule(armable_rule("live", "Live"));
    h.seed_guard("plain", "Plain");
    h.seed_baseline("armed", "Armed", {"live"});
    h.seed_baseline("emptybl", "EmptyBl", {});
    h.seed_baseline("plainbl", "PlainBl", {"plain"});

    // The list: a Baseline with an armable member keeps the button as it was; one that arms
    // nothing posts with the acknowledgement and its confirmation says what that acknowledges.
    auto list = h.sink.Get(kBaselinesPath);
    REQUIRE(list != nullptr);
    const auto tag_of = [&](const std::string& id) {
        const auto at = list->body.find("hx-post=\"/fragments/guardian/baseline/" + id + "/deploy");
        REQUIRE(at != std::string::npos);
        return list->body.substr(at, list->body.find("</button>", at) - at);
    };
    const auto armed = tag_of("armed");
    CHECK(armed.find("/deploy\" hx-swap=\"none\"") != std::string::npos);
    CHECK(armed.find("acknowledge_empty_rule_set") == std::string::npos);
    CHECK(armed.find("Confirming acknowledges") == std::string::npos);
    for (const std::string id : {"emptybl", "plainbl"}) {
        const auto tag = tag_of(id);
        INFO(id);
        CHECK(tag.find("/deploy?acknowledge_empty_rule_set=true\" hx-swap=\"none\"") !=
              std::string::npos);
        // The usual confirmation is kept, with the acknowledgement's wording after it.
        CHECK(tag.find("hx-confirm=\"Deploy this Baseline? This changes what every in-scope agent "
                       "enforces: the fleet enforces the union of all deployed Baselines.") !=
              std::string::npos);
        CHECK(tag.find("No Guard in this Baseline can be armed by an agent") !=
              std::string::npos);
        CHECK(tag.find("Confirming acknowledges this.") != std::string::npos);
    }

    // The Baseline page: the same rule for the deploy button, and a deployed Baseline's delete
    // button carries the acknowledgement while a draft's does not.
    const auto page_of = [&](const std::string& id) {
        auto p = h.sink.Get("/fragments/guardian/baseline/" + id + "/page");
        REQUIRE(p != nullptr);
        return p->body;
    };
    const auto armed_page = page_of("armed");
    CHECK(armed_page.find("/deploy',{confirm:'Deploy this Baseline?") != std::string::npos);
    CHECK(armed_page.find("/delete',{confirm:'Delete this baseline?") != std::string::npos);
    CHECK(armed_page.find("acknowledge_empty_rule_set") == std::string::npos);
    const auto empty_page = page_of("emptybl");
    CHECK(empty_page.find("/deploy?acknowledge_empty_rule_set=true',{confirm:'Deploy this "
                          "Baseline?") != std::string::npos);
    CHECK(empty_page.find("Confirming acknowledges this.") != std::string::npos);
    CHECK(empty_page.find("/delete',{confirm:'Delete this baseline?") != std::string::npos);

    REQUIRE(post_form(h, std::string("/fragments/guardian/baseline/armed/deploy")) != nullptr);
    const auto deployed_page = page_of("armed");
    CHECK(deployed_page.find("/delete?acknowledge_empty_rule_set=true',{confirm:'Delete this "
                             "baseline? Guards it uniquely delivers will be removed from agents on "
                             "the next reconcile. This Baseline is deployed: confirming also "
                             "acknowledges") != std::string::npos);
    // The row buttons of every Baseline stay free of quote characters that would end the script
    // string or the attribute early.
    CHECK(deployed_page.find("acknowledges that every Guard only this Baseline delivers stops being "
                             "enforced on all in-scope agents.',go:'/guardian'") !=
          std::string::npos);
}

TEST_CASE("baseline confirmation texts carry no character that breaks the button that quotes them",
          "[pg][guardian_routes][baseline][confirm][interlock]") {
    // The list buttons quote the text in an HTML attribute (double quotes) and the page buttons in a
    // single-quoted script string; a quote, backslash or line break in it breaks the button.
    Harness h;
    h.seed_baseline("emptybl", "EmptyBl", {});
    REQUIRE(post_form(h, std::string("/fragments/guardian/baseline/emptybl/deploy") +
                             kAckQueryForTest) != nullptr);
    const auto forbidden = [](const std::string& t) {
        return t.find_first_of("'\"\\\n\r") != std::string::npos;
    };

    // Re-deploying a deployed Baseline that arms nothing carries both the deploy and the delete text.
    const auto list = h.sink.Get(kBaselinesPath);
    REQUIRE(list != nullptr);
    const auto at = list->body.find("hx-confirm=\"");
    REQUIRE(at != std::string::npos);
    const auto start = at + std::string("hx-confirm=\"").size();
    const auto stop = list->body.find("\">", start);
    REQUIRE(stop != std::string::npos);
    const auto list_text = list->body.substr(start, stop - start);
    CHECK(list_text.find("Confirming acknowledges this.") != std::string::npos);
    CHECK_FALSE(forbidden(list_text));

    auto page = h.sink.Get("/fragments/guardian/baseline/emptybl/page");
    REQUIRE(page != nullptr);
    std::size_t from = 0;
    int seen = 0;
    for (;;) {
        const auto c = page->body.find("{confirm:'", from);
        if (c == std::string::npos)
            break;
        const auto begin = c + std::string("{confirm:'").size();
        // The script string ends at the first apostrophe: it must be the one the page wrote.
        const auto end = page->body.find('\'', begin);
        REQUIRE(end != std::string::npos);
        const auto text = page->body.substr(begin, end - begin);
        INFO(text);
        CHECK_FALSE(forbidden(text));
        const auto after = page->body.substr(end, 16);
        CHECK((after.starts_with("'})") || after.starts_with("',go:'/guardian'")));
        ++seen;
        from = end;
    }
    CHECK(seen == 2);
    CHECK(page->body.find("Confirming acknowledges this.") != std::string::npos);
    CHECK(page->body.find("stops being enforced on all in-scope agents.'") != std::string::npos);
}

TEST_CASE("baseline page deploy button carries the acknowledgement when the Guard store holds no rule",
          "[pg][guardian_routes][baseline][confirm][interlock]") {
    // The list and the page decide from the same fact: the Guard rows were read. A successful read
    // of an empty store is a read, so a Baseline with no armable member needs the acknowledgement.
    Harness h;
    h.seed_baseline("emptybl", "EmptyBl", {});

    auto list = h.sink.Get(kBaselinesPath);
    REQUIRE(list != nullptr);
    CHECK(list->body.find("/deploy?acknowledge_empty_rule_set=true\" hx-swap=\"none\"") !=
          std::string::npos);
    auto page = h.sink.Get("/fragments/guardian/baseline/emptybl/page");
    REQUIRE(page != nullptr);
    CHECK(page->body.find("/deploy?acknowledge_empty_rule_set=true',{confirm:'Deploy this "
                          "Baseline?") != std::string::npos);
    CHECK(page->body.find("Confirming acknowledges this.") != std::string::npos);

    // The request the page button sends is accepted.
    auto sent = post_form(h, std::string("/fragments/guardian/baseline/emptybl/deploy") +
                                 kAckQueryForTest);
    REQUIRE(sent != nullptr);
    CHECK(sent->status == 200);
    CHECK(h.baselines->get_baseline("emptybl")->lifecycle == kBaselineDeployed);
}

TEST_CASE("baseline buttons carry no acknowledgement when the member read degrades",
          "[pg][guardian_routes][baseline][confirm][degraded]") {
    // A member read that failed is not "no armable member": the list and the page leave the deploy
    // button without the acknowledgement, and the operation decides and refuses with its own message.
    Harness h;
    h.seed_rule(armable_rule("live", "Live"));
    h.seed_baseline("bl1", "BL1", {"live"});
    drop_member_table(h);

    auto list = h.sink.Get(kBaselinesPath);
    REQUIRE(list != nullptr);
    CHECK(list->body.find("/deploy?acknowledge_empty_rule_set=true") == std::string::npos);
    CHECK(list->body.find("/fragments/guardian/baseline/bl1/deploy") != std::string::npos);
    auto page = h.sink.Get("/fragments/guardian/baseline/bl1/page");
    REQUIRE(page != nullptr);
    CHECK(page->body.find("/deploy?acknowledge_empty_rule_set=true") == std::string::npos);
    CHECK(page->body.find("/fragments/guardian/baseline/bl1/deploy") != std::string::npos);
}

TEST_CASE("baseline list and page: a member read that degrades says the members are unreadable",
          "[pg][guardian_routes][baseline][fragment][degraded]") {
    // The empty list a failed read leaves behind is not "0 Guards" and says nothing about drift: a
    // deployed Baseline must not show the changes-pending marker from it.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    deploy_with_snapshot(h, "bl1", R"(["g1"])");
    drop_member_table(h);

    auto list = h.sink.Get(kBaselinesPath);
    REQUIRE(list != nullptr);
    CHECK(has(list->body, "lifecycle-deployed"));
    CHECK(has(list->body, "members unreadable"));
    CHECK_FALSE(has(list->body, "0 Guards"));
    CHECK_FALSE(has(list->body, "changes pending"));
    CHECK_FALSE(has(list->body, "acknowledge_empty_rule_set"));

    auto page = h.sink.Get("/fragments/guardian/baseline/bl1/page");
    REQUIRE(page != nullptr);
    CHECK(has(page->body, "The members of this Baseline could not be read. Reload the page to try again."));
    CHECK(has(page->body, "Member guards (unreadable)"));
    CHECK(has(page->body, "<b>Members unreadable</b>"));
    CHECK_FALSE(has(page->body, "No Guards in this Baseline"));
    CHECK_FALSE(has(page->body, "Member Guards changed since last deploy"));
    // The tiles that are computed from the member list say so, rather than reading 0 and green,
    // and the Observe-baseline note (which also depends on the members) is withheld.
    CHECK_FALSE(has(page->body, "<div class=\"n good\">0</div><div class=\"l\">Guards drifting"));
    CHECK(has(page->body, "<div class=\"n mute\">unreadable</div><div class=\"l\">Guards drifting"));
    CHECK(has(page->body, "<div class=\"n mute\">unreadable</div><div class=\"l\">Drift detected"));
    CHECK_FALSE(has(page->body, "Observe baseline"));
    // The deploy button carries no acknowledgement (the delete of a deployed Baseline does).
    CHECK_FALSE(has(page->body, "/deploy?acknowledge_empty_rule_set"));
}

TEST_CASE("baseline list: members that cannot be read are logged once per render",
          "[pg][guardian_routes][baseline][fragment][degraded]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.seed_baseline("bl2", "BL2", {"g1"});
    h.seed_baseline("bl3", "BL3", {"g1"});
    drop_member_table(h);

    yuzu::test::LogCapture capture;
    auto list = h.sink.Get(kBaselinesPath);
    capture.stop();
    REQUIRE(list != nullptr);
    const std::string logged = capture.text();
    const std::string needle = "guardian baseline list: the members";
    std::size_t lines = 0;
    for (auto at = logged.find(needle); at != std::string::npos; at = logged.find(needle, at + 1))
        ++lines;
    CHECK(lines == 1);
    CHECK(logged.find("the members of 3 of 3 Baselines could not be read") != std::string::npos);
    CHECK(logged.find("first error: ") != std::string::npos);
}

TEST_CASE("baseline buttons carry no acknowledgement when the Guard rows cannot be read",
          "[pg][guardian_routes][baseline][confirm][degraded]") {
    // A degraded Guard read decides nothing: the list and the page both leave the button as it was
    // and the operation answers with its own message.
    Harness h;
    h.seed_rule(armable_rule("live", "Live"));
    h.seed_baseline("emptybl", "EmptyBl", {});
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guaranteed_state_rules CASCADE")};
        REQUIRE(d.ok());
    }

    auto list = h.sink.Get(kBaselinesPath);
    REQUIRE(list != nullptr);
    CHECK(list->body.find("/fragments/guardian/baseline/emptybl/deploy\" hx-swap=\"none\"") !=
          std::string::npos);
    CHECK(list->body.find("acknowledge_empty_rule_set") == std::string::npos);
    CHECK(list->body.find("Confirming acknowledges") == std::string::npos);

    auto page = h.sink.Get("/fragments/guardian/baseline/emptybl/page");
    REQUIRE(page != nullptr);
    CHECK(page->body.find("/deploy',{confirm:'Deploy this Baseline?") != std::string::npos);
    CHECK(page->body.find("acknowledge_empty_rule_set") == std::string::npos);
    CHECK(page->body.find("Confirming acknowledges") == std::string::npos);
}

TEST_CASE("baseline deploy and delete (fragment) count one lifecycle result per attempt",
          "[pg][guardian_routes][baseline][deploy][delete][metrics]") {
    Harness h;
    const auto count = [&](const char* action, const char* result) {
        return static_cast<std::uint64_t>(
            h.metrics
                .counter("yuzu_server_guardian_baseline_lifecycle_total",
                         {{"action", action}, {"surface", "dashboard"}, {"result", result}})
                .value());
    };
    h.seed_baseline("emptybl", "EmptyBl", {});

    // No acknowledgement for a Baseline that arms nothing: refused, counted once.
    auto refused = post_form(h, "/fragments/guardian/baseline/emptybl/deploy");
    REQUIRE(refused != nullptr);
    CHECK(refused->status == 400);
    CHECK(count("deploy", "refused") == 1);
    CHECK(count("deploy", "applied") == 0);

    auto ok = post_form(h, std::string("/fragments/guardian/baseline/emptybl/deploy") +
                               kAckQueryForTest);
    REQUIRE(ok != nullptr);
    CHECK(count("deploy", "applied") == 1);
    CHECK(count("deploy", "refused") == 1);

    auto del_refused = post_form(h, "/fragments/guardian/baseline/emptybl/delete");
    REQUIRE(del_refused != nullptr);
    CHECK(count("delete", "refused") == 1);
    auto del_ok = post_form(h, std::string("/fragments/guardian/baseline/emptybl/delete") +
                                   kAckQueryForTest);
    REQUIRE(del_ok != nullptr);
    CHECK(count("delete", "applied") == 1);

    // The request an MCP-tier session sends never reaches the operation and is not counted.
    h.seed_baseline("other", "Other", {});
    h.session_mcp_tier = "tier1";
    auto blocked = post_form(h, "/fragments/guardian/baseline/other/deploy");
    REQUIRE(blocked != nullptr);
    CHECK(blocked->status == 403);
    CHECK(count("deploy", "refused") == 1);
    CHECK(count("deploy", "applied") == 1);
}

TEST_CASE("baseline deploy (fragment): a Baseline that changes after the read is refused whole",
          "[pg][guardian_routes][baseline][deploy][precondition]") {
    // The dashboard sends no If-Match, and the write still compares the version token of the row the
    // deploy read: a member edit that lands before the write leaves the Baseline a draft and the
    // fleet untouched, and the operator is told to review it again.
    Harness h;
    h.seed_rule(armable_rule("g1", "GuardOne"));
    h.seed_rule(armable_rule("g2", "GuardTwo"));
    h.seed_baseline("bl1", "BL1", {"g1"});
    const auto gen_before = generation(h);
    // The mutation guard and the MCP-tier check resolve the caller first; the handler resolves it a
    // third time, after its reads and before the write: change the Baseline there.
    h.on_auth_call = [&](int n) {
        if (n == 3)
            REQUIRE(h.baselines->set_members("bl1", {"g1", "g2"}).has_value());
    };

    auto res = post_form(h, "/fragments/guardian/baseline/bl1/deploy");
    REQUIRE(res != nullptr);
    CHECK(res->status == 409);
    CHECK(res->get_header_value("Content-Type").starts_with("text/plain"));
    CHECK(res->body.find("Deploy refused: the Baseline changed") != std::string::npos);
    CHECK(res->body.find("Nothing was deployed.") != std::string::npos);
    CHECK(res->get_header_value("HX-Trigger").find("\"level\":\"warning\"") != std::string::npos);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeployVerb);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_id == "bl1");
    CHECK(h.audit_log[0].detail == "baseline changed since it was read");
    CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDraft);
    CHECK(h.pushes.empty());
    CHECK(generation(h) == gen_before);

    // The edit that caused it was the test's own, one mutation; a second deploy reads the new token.
    h.on_auth_call = nullptr;
    h.audit_log.clear();
    auto again = post_form(h, "/fragments/guardian/baseline/bl1/deploy");
    REQUIRE(again != nullptr);
    CHECK(again->status == 200);
    CHECK(h.baselines->get_baseline("bl1")->lifecycle == kBaselineDeployed);
}

TEST_CASE("baseline delete (fragment): a Baseline that changes after the read is refused whole",
          "[pg][guardian_routes][baseline][delete][precondition]") {
    // A delete reads one row and writes with that row's version token. A row the write does not
    // match (the trigger here skips the delete, which is what the statement sees when the row's
    // token moved after the read) is a refusal: the Baseline stays and the fleet is not converged.
    Harness h;
    h.seed_rule(armable_rule("g1", "GuardOne"));
    h.seed_baseline("bl1", "BL1", {"g1"});
    REQUIRE(post_form(h, "/fragments/guardian/baseline/bl1/deploy") != nullptr);
    h.audit_log.clear();
    h.pushes.clear();
    h.baseline_mutations = 0;
    baseline_db_exec(h,
                     "CREATE FUNCTION baseline_store.yuzu_test_skip() RETURNS trigger "
                     "LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$");
    baseline_db_exec(h, "CREATE TRIGGER yuzu_test_skip_trg BEFORE DELETE ON baseline_store.baselines "
                        "FOR EACH ROW EXECUTE FUNCTION baseline_store.yuzu_test_skip()");
    const auto gen_before = generation(h);

    auto res = post_form(h, std::string("/fragments/guardian/baseline/bl1/delete") + kAckQueryForTest);
    REQUIRE(res != nullptr);
    CHECK(res->status == 409);
    CHECK(res->get_header_value("Content-Type").starts_with("text/plain"));
    CHECK(res->body.find("Delete refused: the Baseline changed") != std::string::npos);
    CHECK(res->body.find("Nothing was deleted.") != std::string::npos);
    CHECK(res->get_header_value("HX-Trigger").find("\"level\":\"warning\"") != std::string::npos);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == kDeleteVerb);
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].detail == "baseline changed since it was read");
    check_refusal_changed_nothing(h, "bl1", gen_before, kBaselineDeployed);

TEST_CASE("guard detail page: a supervised-tier token's render probes no ticketed pair, so the "
          "gate writes no approval-required row for it",
          "[pg][guardian_routes][guard][security]") {
    // GuaranteedState:Write and :Delete are ticketed at the supervised tier on this transport, and
    // probing the gate for a token caller writes one auth.approval_required row per probe. The
    // render answers both from the session (mcp::approval_gated_hint) and never asks the gate.
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.agents_json = R"([{"agent_id":"WS-1","hostname":"ws1","os":"windows"}])";
    h.session_mcp_tier = "supervised";

    auto res = h.sink.Get("/fragments/guardian/guard/g1/page");
    REQUIRE(res != nullptr);
    CHECK(res->status == 200);
    for (const auto& op : h.perm_ops) {
        CHECK(op != "GuaranteedState:Write");
        CHECK(op != "GuaranteedState:Delete");
    }

    // Control: a cookie session still probes both, so the controls render for it.
    Harness cookie;
    cookie.seed_guard("g1", "GuardOne");
    cookie.agents_json = R"([{"agent_id":"WS-1","hostname":"ws1","os":"windows"}])";
    auto res2 = cookie.sink.Get("/fragments/guardian/guard/g1/page");
    REQUIRE(res2 != nullptr);
    CHECK(res2->status == 200);
    CHECK(std::count(cookie.perm_ops.begin(), cookie.perm_ops.end(), "GuaranteedState:Write") == 1);
    CHECK(std::count(cookie.perm_ops.begin(), cookie.perm_ops.end(), "GuaranteedState:Delete") == 1);
}


TEST_CASE("deploy_baseline keeps a rename saved while the deploy was running",
          "[pg][guardian_routes][baseline][deploy]") {
    Harness h;
    h.seed_rule(make_rule("a1", "AuditOne"));
    h.seed_baseline("bl1", "Before", {"a1"});
    // The deploy looks the session up after it has read the Baseline and before it writes.
    // The first look-up is the route's own, before the read; the second is the deploy's.
    bool renamed = false;
    h.on_auth_call = [&](int n) {
        if (n == 2)
            renamed = h.baselines
                          ->update_baseline_atomic("bl1", "After", std::nullopt, "bob",
                                                   std::nullopt)
                          .has_value();
    };

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    auto bl = h.baselines->get_baseline("bl1");
    REQUIRE(bl);
    CHECK(bl->lifecycle == kBaselineDeployed);
    CHECK(bl->name == "After");
    CHECK(renamed);
}
