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

#include "baseline_store.hpp"
#include "guardian_api_local.hpp" // make_local_guardian_api (#7553)
#include "guardian_model.hpp"
#include "guardian_routes.hpp"
#include "guardian_audit_only.hpp"
#include "guardian_push_intent.hpp" // kPushAuditOnlyRefused
#include "mcp_policy.hpp"
#include "guardian_rule_body_shape.hpp"
#include "guaranteed_state_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "test_route_sink.hpp"
#include "url_attr_scan.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include <catch2/catch_test_macros.hpp>
#include <functional>

#include <algorithm>

#include <httplib.h>
#include <nlohmann/json.hpp>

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
// An audit rule on a registry target; `key` decides whether the audit-only allow-list admits it.
GuaranteedStateRuleRow make_audit_rule(std::string rule_id, std::string name,
                                       const std::string& key = "SYSTEM\\CurrentControlSet\\Control\\Lsa",
                                       const std::string& value = "RunAsPPL",
                                       std::string mode = "audit") {
    GuaranteedStateRuleRow r = make_rule(std::move(rule_id), std::move(name));
    r.enforcement_mode = std::move(mode);
    r.spec_json = nlohmann::json{{"spark", {{"type", "registry-change"}}},
                                 {"assertion",
                                  {{"type", "registry-value-equals"},
                                   {"params", {{"hive", "HKLM"},
                                               {"key", key},
                                               {"value_name", value},
                                               {"value_type", "REG_DWORD"},
                                               {"expected", "1"}}}}}}
                      .dump();
    return r;
}

GuaranteedStateRuleRow make_rule_with_spark(std::string rule_id, std::string name,
                                            std::string spark_type, std::string os_target = "") {
    GuaranteedStateRuleRow r = make_rule(std::move(rule_id), std::move(name));
    r.os_target = std::move(os_target);
    r.spec_json = R"({"spark":{"type":")" + spark_type + R"("},"assertion":{},"remediation":{}})";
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

    std::string session_user{"alice"};
    // When >= 0, only the first `auth_live_calls` look-ups counted in `auth_calls` resolve: a
    // credential that stops resolving part-way through a request.
    int auth_live_calls{-1};
    int auth_calls{0};
    auth::Role session_role{auth::Role::admin};
    // Non-empty simulates a service-scoped API token session (SEC-2: the
    // fleet-wide/identity-bearing Guardian fragments blanket-deny these —
    // perm_fn_'s service-token branch checks only the ITServiceOwner role,
    // never the token's own service-tag scope). Default empty preserves every
    // other test's ordinary-operator session.
    std::string session_token_scope_service;
    /// The MCP tier of the token the mock session carries ("" = a cookie session).
    std::string session_mcp_tier;
    /// When true the mock perm_fn applies the supervised-tier ticket gate exactly as the
    /// production mirror does (AuthRoutes: requires_approval, then rest_audit_only_admits), so a
    /// test sees what the real gate would answer without a database-backed AuthRoutes.
    bool mirror_supervised_gate{false};
    /// Every perm_fn call as "Securable:Operation".
    std::vector<std::string> perm_ops;

    // "Securable:Operation" entries the perm_fn should DENY (default: grant all).
    std::set<std::string> denied;

    // Registry JSON the agents_json_fn returns — tests set this to inject connected
    // agents (with "os") so the platform "not implemented" fold can be exercised.
    std::string agents_json{"[]"};

    std::vector<AuditRecord> audit_log;
    /// Runs on every audit call before the row is stored: lets a test change state in the window
    /// between a handler's first look and its write (an `attempted` row is written right there).
    std::function<void(const std::string& action, const std::string& result)> audit_hook;
    // `audit_ok=false` models an audit store that cannot persist (the row is lost and
    // the seam returns false); `audit_throws` models a sink that throws.
    bool audit_ok{true};
    bool audit_throws{false};
    int audit_attempts{0}; // every call, persisted or not
    std::vector<PushCall> pushes;
    // What the push stub returns: the agent count, -1 (unparseable scope) or -2 (a store read
    // the fan-out depends on degraded).
    std::function<void()> push_hook; // runs inside the fan-out, after the deploy write
    int push_result{1};
    // Every perm_fn call, so a test can prove a polled fragment makes exactly
    // its own one gate check and no extra capability probes (S2).
    int perm_calls{0};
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
    explicit Harness(bool with_metrics = true, bool with_push = true) {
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

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            ++auth_calls;
            if (session_user.empty() || (auth_live_calls >= 0 && auth_calls > auth_live_calls))
                return std::nullopt;
            auth::Session s;
            s.username = session_user;
            s.role = session_role;
            s.token_scope_service = session_token_scope_service;
            s.mcp_tier = session_mcp_tier;
            return s;
        };
        auto perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                              const std::string& securable, const std::string& op) -> bool {
            ++perm_calls;
            perm_ops.push_back(securable + ":" + op);
            if (mirror_supervised_gate && session_mcp_tier == "supervised" &&
                yuzu::server::mcp::requires_approval(session_mcp_tier, securable, op) &&
                !guardian::rest_audit_only_admits(session_mcp_tier, securable, op, req.method,
                                                  req.path)) {
                res.status = guardian::admission_unreadable() ? 503 : 403; // as the mirror
                return false;
            }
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
            if (audit_hook)
                audit_hook(action, result);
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
            if (push_hook)
                push_hook();
            return push_result;
        };

        routes.set_list_read_fn(list_read_fn);
        routes.register_routes(sink, auth_fn, perm_fn, audit_fn, emit_fn, store.get(),
                               baselines.get(), agents_json_fn,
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

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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
    auto d = h.sink.dispatch("POST", "/fragments/guardian/baseline/nope/deploy", "",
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
    auto ok = h.sink.dispatch("POST", "/fragments/guardian/baseline/nope/deploy", "",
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

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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
    REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
                            "application/x-www-form-urlencoded") != nullptr);
    {
        auto enforced = h.baselines->deployed_member_rule_ids();
        REQUIRE(enforced.has_value());
        CHECK(enforced->size() == 1);
        CHECK(enforced->count("g1") == 1);
    }
    const std::size_t pushes_after_deploy = h.pushes.size();

    // Edit members to {g1, g2} via the Write-gated update handler (no re-deploy).
    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1?name=BL1&guards=GuardOne&guards=GuardTwo",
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
    REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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
    REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
                            "application/x-www-form-urlencoded") != nullptr);
    const std::size_t pushes_before_delete = h.pushes.size();

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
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

TEST_CASE("deploy_baseline: a push that reports a degraded store read audits degraded and warns",
          "[pg][guardian_routes][baseline][deploy][degraded]") {
    Harness h;
    h.seed_guard("g1", "GuardOne");
    h.seed_baseline("bl1", "BL1", {"g1"});
    h.push_result = -2;

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
                                "application/x-www-form-urlencoded") != nullptr);
        h.push_result = -2;
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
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
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
                                "application/x-www-form-urlencoded") != nullptr);
        h.push_result = 4;
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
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
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
                                "application/x-www-form-urlencoded") != nullptr);
        h.push_result = 0;
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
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
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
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
        REQUIRE(h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
                                "application/x-www-form-urlencoded") != nullptr);
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/delete", "",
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

    auto deploy = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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

    auto deploy = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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
    auto dep = h.sink.dispatch("POST", "/fragments/guardian/baseline/" + bid + "/deploy", "",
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
    auto dep = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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
    auto dep = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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
    h.seed_guard("g1", "GuardOne");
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
    auto deployed = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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
        "/fragments/guardian/baseline/bl1/deploy",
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
        auto dep = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl1/deploy", "",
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

    post("/fragments/guardian/baseline/bl1?name=Renamed");
    CHECK(h.baseline_named("BL1").has_value());

    post("/fragments/guardian/baseline/bl1/deploy");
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


// ── the audit-only admission (guardian_audit_only.hpp) on the Baseline fragments ─────────────────
// A supervised token is ticketed on GuaranteedState:Write and :Push on a REST transport; the four
// fragments below are admitted without a ticket only when everything they create, store or send
// is an audit rule on the allow-list. Exact outcomes, with the mirror applied by the mock gate.

TEST_CASE("audit-only fragments: a supervised token creates, edits and deploys an audit-only "
          "Baseline without a ticket",
          "[pg][guardian_routes][baseline][audit_only]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_rule(make_audit_rule("a2", "AuditTwo", "SOFTWARE\\Policies\\Microsoft\\Windows Defender",
                                "PUAProtection"));

    auto created = h.sink.dispatch("POST", "/fragments/guardian/baselines",
                                   "name=AuditBL&guards=AuditOne", "application/x-www-form-urlencoded");
    REQUIRE(created != nullptr);
    CHECK(created->status == 200);
    CHECK(created->body.find("Baseline created") != std::string::npos);

    auto list = h.baselines->list_baselines();
    REQUIRE(list.size() == 1);
    const std::string id = list.front().baseline_id;

    auto edited = h.sink.dispatch("POST", "/fragments/guardian/baseline/" + id,
                                  "name=AuditBL2&guards=AuditOne&guards=AuditTwo",
                                  "application/x-www-form-urlencoded");
    REQUIRE(edited != nullptr);
    CHECK(edited->status == 200);
    CHECK(h.baselines->get_baseline(id)->name == "AuditBL2");

    auto deployed = h.sink.dispatch("POST", "/fragments/guardian/baseline/" + id + "/deploy", "",
                                    "application/x-www-form-urlencoded");
    REQUIRE(deployed != nullptr);
    CHECK(deployed->status == 200);
    CHECK(h.baselines->get_baseline(id)->lifecycle == kBaselineDeployed);
    REQUIRE(h.pushes.size() == 1);
}

TEST_CASE("audit-only fragments: an enforce member, a target outside the allow-list or an unknown "
          "guard makes create, edit and deploy a 403 and changes nothing",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_rule(make_audit_rule("e1", "EnforceOne", "SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL",
                                "enforce"));
    h.seed_rule(make_audit_rule("s1", "SecretAudit", "SAM\\SAM", "F"));

    for (const char* guards : {"guards=EnforceOne", "guards=AuditOne&guards=EnforceOne",
                               "guards=SecretAudit", "guards=NoSuchGuard"}) {
        INFO(guards);
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baselines",
                                   std::string("name=BL&") + guards, "application/x-www-form-urlencoded");
        REQUIRE(res != nullptr);
        CHECK(res->status == 403);
        CHECK(h.baselines->list_baselines().empty());
    }

    // A draft baseline made with an enforce member (by an untiered session), then each action by
    // the supervised token.
    h.session_mcp_tier.clear();
    h.seed_baseline("bl-enf", "BLEnf", {"e1"});
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    h.session_mcp_tier = "supervised";
    auto deploy = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-enf/deploy", "",
                                  "application/x-www-form-urlencoded");
    REQUIRE(deploy != nullptr);
    CHECK(deploy->status == 403);
    CHECK(h.baselines->get_baseline("bl-enf")->lifecycle == kBaselineDraft);
    CHECK(h.pushes.empty());

    auto edit = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok",
                                "name=BLOk&guards=EnforceOne", "application/x-www-form-urlencoded");
    REQUIRE(edit != nullptr);
    CHECK(edit->status == 403);
    CHECK(h.baselines->get_members("bl-ok") == std::vector<std::string>{"a1"});

    // An edit replaces the member set, so a baseline that holds an enforce member today is not
    // editable by the supervised token even when every posted guard is audit-only.
    auto edit_enf = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-enf",
                                    "name=BLEnf&guards=AuditOne", "application/x-www-form-urlencoded");
    REQUIRE(edit_enf != nullptr);
    CHECK(edit_enf->status == 403);
    CHECK(h.baselines->get_members("bl-enf") == std::vector<std::string>{"e1"});

    // An audit-only baseline's deploy is refused while ANOTHER deployed baseline holds an enforce
    // rule: the push that follows sends the union.
    h.session_mcp_tier.clear();
    auto d1 = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-enf/deploy", "",
                              "application/x-www-form-urlencoded");
    REQUIRE(d1 != nullptr);
    CHECK(d1->status == 200); // an untiered session is unchanged by the carve-out
    h.pushes.clear();
    h.session_mcp_tier = "supervised";
    auto d2 = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                              "application/x-www-form-urlencoded");
    REQUIRE(d2 != nullptr);
    CHECK(d2->status == 403);
    CHECK(h.baselines->get_baseline("bl-ok")->lifecycle == kBaselineDraft);
    CHECK(h.pushes.empty());
}

TEST_CASE("audit-only fragments: the deploy answers plainly when the fan-out refused the send set",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    h.push_result = yuzu::server::guardian::kPushAuditOnlyRefused; // the rules changed in between

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->body.find("nothing was sent") != std::string::npos);
    CHECK(res->body.find("push not wired") == std::string::npos);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "denied") == 1);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "success") == 0);
}

TEST_CASE("audit-only fragments: an unreadable store is a refusal, never an admission",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.gs_db_pg->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{PQexec(conn.get(), "DROP TABLE guaranteed_state_store.guaranteed_state_rules CASCADE")};
        REQUIRE(d.ok());
    }
    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->status == 503); // an unreadable store is retryable, not a ticket refusal
    CHECK(h.pushes.empty());
}

TEST_CASE("audit-only fragments: a put-back that finds another deploy, or cannot write, says so",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    h.push_result = yuzu::server::guardian::kPushAuditOnlyRefused;
    const auto deploy = [&] {
        return h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                               "application/x-www-form-urlencoded");
    };

    SECTION("another deploy landed: it is left as it is") {
        h.push_hook = [&] {
            auto b = h.baselines->get_baseline("bl-ok");
            REQUIRE(b.has_value());
            b->deployed_by = "carol";
            REQUIRE(h.baselines->update_baseline(*b).has_value());
        };
        auto res = deploy();
        REQUIRE(res != nullptr);
        CHECK(h.baselines->get_baseline("bl-ok")->lifecycle == kBaselineDeployed);
        CHECK(h.baselines->get_baseline("bl-ok")->deployed_by == "carol");
        CHECK(h.audit_count("guaranteed_state.baseline.deploy", "denied") == 1);
        CHECK(std::any_of(h.audit_log.begin(), h.audit_log.end(), [](const auto& r) {
            return r.detail.find("no longer held this request's deploy") != std::string::npos;
        }));
    }
    SECTION("the restore cannot write: a failure row and a plain message") {
        std::uint64_t generation_at_send = 0;
        h.push_hook = [&] {
            generation_at_send = h.store->current_policy_generation().value_or(0);
            h.bl_db_pg->drop_now();
        };
        auto res = deploy();
        // The refused set may still be stored, so the reconcile is not told to re-read it.
        CHECK(h.store->current_policy_generation().value_or(0) == generation_at_send);
        REQUIRE(res != nullptr);
        CHECK(res->body.find("could not be put back") != std::string::npos);
        CHECK(h.audit_count("guaranteed_state.baseline.deploy", "failure") == 1);
    }
}

// ── the deploy write seam, the audit-before-change rule and the set rules of the admission ───────

TEST_CASE("audit-only fragments: a rule that becomes an enforce rule between the first look and the "
          "write leaves the Baseline as it was and the audit row says so",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    // The admission's `attempted` row is written after the pre-persist judgement and before the
    // write: flip the rule to enforce exactly there.
    h.audit_hook = [&](const std::string& action, const std::string& result) {
        if (action != "guaranteed_state.baseline.deploy" || result != "attempted")
            return;
        auto row = h.store->get_rule("a1");
        REQUIRE(row.has_value());
        REQUIRE(row->has_value());
        auto flipped = **row;
        flipped.enforcement_mode = "enforce";
        REQUIRE(h.store->update_rule(flipped).has_value());
    };

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->body.find("Nothing was sent") != std::string::npos);
    CHECK(h.baselines->get_baseline("bl-ok")->lifecycle == kBaselineDraft);
    CHECK(h.baselines->get_baseline("bl-ok")->deployed_snapshot.empty());
    CHECK(h.baselines->get_baseline("bl-ok")->deployed_by.empty());
    CHECK(h.baselines->get_baseline("bl-ok")->deployed_at == 0);
    const auto deployed = h.baselines->deployed_member_rule_ids();
    REQUIRE(deployed.has_value());
    CHECK(deployed->empty()); // what the heartbeat reconcile reads
    CHECK(h.pushes.empty());
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "denied") == 1);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "success") == 0);
}

TEST_CASE("audit-only fragments: a fan-out refusal after the write puts the Baseline back",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    h.push_result = yuzu::server::guardian::kPushAuditOnlyRefused;
    const auto generation_before = h.store->current_policy_generation().value_or(0);

    auto res = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                               "application/x-www-form-urlencoded");
    REQUIRE(res != nullptr);
    CHECK(res->body.find("nothing was sent") != std::string::npos);
    CHECK(h.baselines->get_baseline("bl-ok")->lifecycle == kBaselineDraft);
    // The deploy moved the generation and the put-back moved it again, so a reconcile converges
    // the agents to the set that was in force before.
    CHECK(h.store->current_policy_generation().value_or(0) >= generation_before + 2);
    CHECK(h.audit_count("guaranteed_state.baseline.deploy", "denied") == 1);
    const auto deployed = h.baselines->deployed_member_rule_ids();
    REQUIRE(deployed.has_value());
    CHECK(deployed->empty());
}

TEST_CASE("audit-only fragments: an admitted call whose audit row cannot be stored changes nothing",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    h.audit_ok = false;

    auto create = h.sink.dispatch("POST", "/fragments/guardian/baselines", "name=BL2&guards=AuditOne",
                                  "application/x-www-form-urlencoded");
    REQUIRE(create != nullptr);
    CHECK(create->status == 503);
    CHECK(h.baselines->list_baselines().size() == 1); // only the seeded one

    auto edit = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok",
                                "name=Renamed&guards=AuditOne", "application/x-www-form-urlencoded");
    REQUIRE(edit != nullptr);
    CHECK(edit->status == 503);
    CHECK(h.baselines->get_baseline("bl-ok")->name == "BLOk");

    auto deploy = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                                  "application/x-www-form-urlencoded");
    REQUIRE(deploy != nullptr);
    CHECK(deploy->status == 503);
    CHECK(h.baselines->get_baseline("bl-ok")->lifecycle == kBaselineDraft);
    CHECK(h.pushes.empty());

    // The same calls with the audit store healthy succeed and carry the admission marker.
    h.audit_ok = true;
    auto ok = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                              "application/x-www-form-urlencoded");
    REQUIRE(ok != nullptr);
    CHECK(h.baselines->get_baseline("bl-ok")->lifecycle == kBaselineDeployed);
    bool marked = false;
    for (const auto& r : h.audit_log)
        if (r.result == "attempted" && r.detail.find("admission=audit_only_no_ticket") != std::string::npos)
            marked = true;
    CHECK(marked);
}

TEST_CASE("audit-only fragments: an empty or all-dangling set is not admitted, and a deploy of a "
          "Baseline with no members of its own is not either",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    h.seed_baseline("bl-empty", "BLEmpty", {});

    // A create with no guards, and an edit down to no guards.
    auto create = h.sink.dispatch("POST", "/fragments/guardian/baselines", "name=BL2",
                                  "application/x-www-form-urlencoded");
    REQUIRE(create != nullptr);
    CHECK(create->status == 403);
    auto edit = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok", "name=BLOk",
                                "application/x-www-form-urlencoded");
    REQUIRE(edit != nullptr);
    CHECK(edit->status == 403);
    CHECK(h.baselines->get_members("bl-ok") == std::vector<std::string>{"a1"});

    // Another Baseline is already deployed, so the union is not empty; the empty one is still
    // refused: deploying it would withdraw its (no) guards from the fleet without a ticket.
    h.session_mcp_tier.clear();
    auto d1 = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok/deploy", "",
                              "application/x-www-form-urlencoded");
    REQUIRE(d1 != nullptr);
    REQUIRE(h.baselines->get_baseline("bl-ok")->lifecycle == kBaselineDeployed); // the union is not empty
    h.session_mcp_tier = "supervised";
    auto d2 = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-empty/deploy", "",
                              "application/x-www-form-urlencoded");
    REQUIRE(d2 != nullptr);
    CHECK(d2->status == 403);
    CHECK(h.baselines->get_baseline("bl-empty")->lifecycle == kBaselineDraft);
}

TEST_CASE("audit-only fragments: an edit is judged on the Baseline's own members and the posted "
          "guards, not on what other Baselines have deployed",
          "[pg][guardian_routes][baseline][audit_only]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_rule(make_audit_rule("e1", "EnforceOne", "SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL",
                                "enforce"));
    h.seed_baseline("bl-enf", "BLEnf", {"e1"});
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    h.session_mcp_tier.clear();
    auto d = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-enf/deploy", "",
                             "application/x-www-form-urlencoded");
    REQUIRE(d != nullptr);
    REQUIRE(h.baselines->get_baseline("bl-enf")->lifecycle == kBaselineDeployed);
    h.session_mcp_tier = "supervised";

    // bl-enf is deployed and holds an enforce rule: its edit still needs a ticket, since the edit
    // would drop that rule.
    auto edit_enf = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-enf",
                                    "name=BLEnf&guards=AuditOne", "application/x-www-form-urlencoded");
    REQUIRE(edit_enf != nullptr);
    CHECK(edit_enf->status == 403);
    // An edit of the audit-only Baseline sends nothing, so the deployed enforce rule elsewhere
    // does not block it (deploy and push judge the union).
    auto edit_ok = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok",
                                   "name=BLOk2&guards=AuditOne", "application/x-www-form-urlencoded");
    REQUIRE(edit_ok != nullptr);
    CHECK(edit_ok->status == 200);
    CHECK(h.baselines->get_baseline("bl-ok")->name == "BLOk2");
}

TEST_CASE("audit-only fragments: a store failure after the `attempted` row writes a failure outcome "
          "row, so the trail never stops at attempted",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.seed_baseline("bl-ok", "BLOk", {"a1"});
    h.seed_baseline("bl-other", "BLOther", {"a1"});

    // A rename onto an existing name conflicts in the store, after the admission's row.
    auto edit = h.sink.dispatch("POST", "/fragments/guardian/baseline/bl-ok",
                                "name=BLOther&guards=AuditOne", "application/x-www-form-urlencoded");
    REQUIRE(edit != nullptr);
    CHECK(h.audit_count("guaranteed_state.baseline.update", "attempted") == 1);
    CHECK(h.audit_count("guaranteed_state.baseline.update", "failure") == 1);
    CHECK(h.audit_count("guaranteed_state.baseline.update", "success") == 0);

    auto create = h.sink.dispatch("POST", "/fragments/guardian/baselines",
                                  "name=BLOther&guards=AuditOne", "application/x-www-form-urlencoded");
    REQUIRE(create != nullptr);
    CHECK(h.audit_count("guaranteed_state.baseline.create", "attempted") == 1);
    CHECK(h.audit_count("guaranteed_state.baseline.create", "failure") == 1);
}

TEST_CASE("audit-only fragments: a caller without GuaranteedState:Read is not admitted, so the "
          "refusal says nothing about what is stored",
          "[pg][guardian_routes][baseline][audit_only][security]") {
    Harness h;
    h.mirror_supervised_gate = true;
    h.session_mcp_tier = "supervised";
    h.seed_rule(make_audit_rule("a1", "AuditOne"));
    h.denied.insert("GuaranteedState:Read");
    for (const char* guards : {"name=BL&guards=AuditOne", "name=BL&guards=NoSuchGuard"}) {
        INFO(guards);
        auto res = h.sink.dispatch("POST", "/fragments/guardian/baselines", guards,
                                   "application/x-www-form-urlencoded");
        REQUIRE(res != nullptr);
        CHECK(res->status == 403);
    }
    CHECK(h.baselines->list_baselines().empty());
}
